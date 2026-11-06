// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Native VSM configuration and all-VP run exclusion.
//!
//! Hyper-V validates `VsmPartitionConfig`; the parent separately commits
//! mapped RAM's default protections before admitting further VP runs.

use crate::MshvPartitionInner;
use crate::vtl::PartitionVtlExt;
use crate::vtl::VtlError;
use crate::vtl::VtlId;
use hvdef::HvX64RegisterName;
use hvdef::hypercall::HvRegisterAssoc;
use mshv_ioctls::VcpuFd;
use pal::unix::pthread::Pthread;
use virt::VpIndex;

struct QuiescedVtlUpdate<'a>(&'a MshvPartitionInner);

impl Drop for QuiescedVtlUpdate<'_> {
    fn drop(&mut self) {
        self.0
            .vtl_quiescing
            .store(false, std::sync::atomic::Ordering::Release);
        for vp in &self.0.vps {
            if let Some(waker) = &*vp.waker.read() {
                waker.wake_by_ref();
            }
        }
    }
}

impl MshvPartitionInner {
    pub(super) fn retry_vtl_operation<T>(
        &self,
        mut operation: impl FnMut() -> Result<T, VtlError>,
    ) -> Result<T, VtlError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match operation() {
                Err(error) if error.is_busy() && std::time::Instant::now() < deadline => {
                    for vp in &self.vps {
                        if let Some(thread) = *vp.thread.read() {
                            if thread != Pthread::current() {
                                thread.signal(libc::SIGRTMIN())?;
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                result => return result,
            }
        }
    }

    pub(super) fn with_quiesced_vtls<T>(
        &self,
        operation: impl FnOnce() -> Result<T, VtlError>,
    ) -> Result<T, VtlError> {
        let _lock = self
            .vtl_update_lock
            .try_lock()
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EBUSY))?;
        self.vtl_quiescing
            .store(true, std::sync::atomic::Ordering::Release);
        let _quiesced = QuiescedVtlUpdate(self);
        // Exclude entry into MSHV_RUN_VP for the entire multi-ioctl update.
        let _runs = self.retry_vtl_operation(|| {
            self.vtl_run_lock
                .try_write()
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EBUSY).into())
        })?;
        operation()
    }

    pub(super) fn enable_guest_vtl(
        &self,
        vtl: VtlId,
        flags: hvdef::hypercall::EnablePartitionVtlFlags,
    ) -> hvdef::HvResult<()> {
        self.with_quiesced_vtls(|| self.retry_vtl_operation(|| self.vmfd.enable_vtl(vtl, flags)))
            .map_err(|error| {
                tracelimit::warn_ratelimited!(
                    ?vtl,
                    error = &error as &dyn std::error::Error,
                    "guest VTL enable failed"
                );
                error.guest_error()
            })
    }

    pub(super) fn configure_guest_vtl(
        &self,
        vcpufd: &VcpuFd,
        vp: VpIndex,
        vtl: VtlId,
        register: &HvRegisterAssoc,
    ) -> Result<(), VtlError> {
        self.with_quiesced_vtls(|| {
            let state = self.retry_vtl_operation(|| self.vmfd.vtl_state())?;
            if state.enabled_vtls & vtl.mask() == 0 {
                return Err(hvdef::HvError::InvalidVtlState.into());
            }
            let mut old = [HvRegisterAssoc::from((
                HvX64RegisterName::VsmPartitionConfig,
                0u64,
            ))];
            self.retry_vtl_operation(|| {
                crate::vtl::get_registers(vcpufd, vp.index(), vtl, &mut old).map_err(Into::into)
            })?;
            let old = hvdef::HvRegisterVsmPartitionConfig::from(old[0].value.as_u64());
            if let Err(error) = self.retry_vtl_operation(|| {
                crate::vtl::set_registers(vcpufd, vp.index(), vtl, std::slice::from_ref(register))
                    .map_err(Into::into)
            }) {
                if matches!(&error, VtlError::Io(_)) {
                    self.vtl_configuration_failed
                        .store(true, std::sync::atomic::Ordering::Release);
                }
                return Err(error);
            }
            let config = hvdef::HvRegisterVsmPartitionConfig::from(register.value.as_u64());
            if config.enable_vtl_protection() && !old.enable_vtl_protection() {
                // The hypervisor validates the value but leaves child RAM defaults to
                // the parent. No VP can resume until every mapped RAM range is covered.
                let flags =
                    hvdef::HvMapGpaFlags::from(u32::from(config.default_vtl_protection_mask()));
                for ram in self.mem_layout.ram() {
                    let mut pages = (ram.range.start() / hvdef::HV_PAGE_SIZE)
                        ..(ram.range.end() / hvdef::HV_PAGE_SIZE);
                    loop {
                        let batch: Vec<_> = pages
                            .by_ref()
                            .take(crate::vtl::MAX_PROTECTION_PAGES)
                            .collect();
                        if batch.is_empty() {
                            break;
                        }
                        if let Err(error) = self.retry_vtl_operation(|| {
                            self.vmfd
                                .modify_vtl_protection(vtl, &batch, flags)
                                .map_err(|error| {
                                    tracelimit::error_ratelimited!(
                                        ?vtl,
                                        gpa_page = batch[0],
                                        pages_processed = error.pages_processed,
                                        error = &error.error as &dyn std::error::Error,
                                        "failed to apply native VTL default protections"
                                    );
                                    VtlError::Io(error.error)
                                })
                        }) {
                            // Enabling protection is irreversible. Fail closed if its
                            // default permissions could only be applied partially.
                            self.vtl_configuration_failed
                                .store(true, std::sync::atomic::Ordering::Release);
                            return Err(error);
                        }
                    }
                }
                tracelimit::info_ratelimited!(
                    ?vtl,
                    enabled_vtls = state.enabled_vtls,
                    config = u64::from(config),
                    "native guest VTL protection enabled"
                );
            }
            Ok(())
        })
    }
}
