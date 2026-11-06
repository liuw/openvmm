// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Native child-VTL management using the tracked MSHV ioctls.
//!
//! IDs are bounded by the wire format, not by today's hypervisor VTL count.
//! The kernel validates the requested creation mask against its hypervisor ABI.
//! Management requires stopped VPs. Switching queues a selection for the next
//! root-scheduler run, after the old exit and register-page updates are consumed.
//! It is not an implementation of a guest VTL call or return.

use crate::KernelError;
use hvdef::HvError;
use hvdef::HvRegisterValue;
use hvdef::hypercall::EnablePartitionVtlFlags;
use hvdef::hypercall::GetSetVpRegisters;
use hvdef::hypercall::HvInputVtl;
use hvdef::hypercall::HvRegisterAssoc;
use hvdef::hypercall::InitialVpContextX64;
use mshv_ioctls::VcpuFd;
use mshv_ioctls::VmFd;
use std::io;
use std::num::NonZeroU16;
use std::os::fd::AsRawFd;
use thiserror::Error;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

/// Number of bits in the kernel's VTL sets, not a host capability.
pub const MAX_VTLS: usize = u16::BITS as usize;
const MSHV_PT_BIT_VTL: u32 = 8;
pub(crate) const MAX_PROTECTION_PAGES: usize = 510;
const IOCTL_TYPE: u32 = 0xb8;

/// A VTL identifier representable by the MSHV ABI.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VtlId(u8);

impl VtlId {
    /// The always-present base VTL.
    pub const BASE: Self = Self(0);

    /// Returns the identifier used by the kernel ABI.
    pub const fn value(self) -> u8 {
        self.0
    }

    /// Returns this VTL's bit in a kernel VTL set.
    pub const fn mask(self) -> u16 {
        1 << self.0
    }

    pub(crate) fn input(self) -> HvInputVtl {
        HvInputVtl::new()
            .with_use_target_vtl(true)
            .with_target_vtl_value(self.0)
    }
}

impl TryFrom<u8> for VtlId {
    type Error = VtlError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if usize::from(value) < MAX_VTLS {
            Ok(Self(value))
        } else {
            Err(VtlError::InvalidId(value))
        }
    }
}

impl From<hvdef::Vtl> for VtlId {
    fn from(value: hvdef::Vtl) -> Self {
        Self(value.into())
    }
}

pub(crate) fn vsm_config_target(
    partition_id: u64,
    vp_index: u32,
    caller_vp: u32,
    caller_vtl: VtlId,
    input_vtl: HvInputVtl,
    supported_vtls: u16,
) -> Result<VtlId, HvError> {
    let target = native_vtl_target(
        partition_id,
        vp_index,
        caller_vp,
        caller_vtl,
        input_vtl,
        supported_vtls,
    )?;
    if target == VtlId::BASE {
        return Err(HvError::InvalidParameter);
    }
    Ok(target)
}

fn native_vtl_target(
    partition_id: u64,
    vp_index: u32,
    caller_vp: u32,
    caller_vtl: VtlId,
    input_vtl: HvInputVtl,
    supported_vtls: u16,
) -> Result<VtlId, HvError> {
    if partition_id != hvdef::HV_PARTITION_ID_SELF {
        return Err(HvError::InvalidPartitionId);
    }
    if vp_index != hvdef::HV_VP_INDEX_SELF && vp_index != caller_vp {
        return Err(HvError::InvalidVpIndex);
    }
    if input_vtl.reserved() != 0 {
        return Err(HvError::InvalidParameter);
    }
    let target = if input_vtl.use_target_vtl() {
        VtlId::try_from(input_vtl.target_vtl_value()).map_err(|error| error.guest_error())?
    } else {
        caller_vtl
    };
    if target > caller_vtl || supported_vtls & target.mask() == 0 {
        return Err(HvError::AccessDenied);
    }
    Ok(target)
}

pub(crate) fn translation_target(
    partition_id: u64,
    vp_index: u32,
    caller_vp: u32,
    caller_vtl: VtlId,
    flags: hvdef::hypercall::TranslateGvaControlFlagsX64,
    gva_page: u64,
    supported_vtls: u16,
) -> Result<VtlId, HvError> {
    let target = native_vtl_target(
        partition_id,
        vp_index,
        caller_vp,
        caller_vtl,
        flags.input_vtl(),
        supported_vtls,
    )?;
    let allowed = hvdef::hypercall::TranslateGvaControlFlagsX64::new()
        .with_validate_read(true)
        .with_validate_write(true)
        .with_validate_execute(true)
        .with_privilege_exempt(true)
        .with_set_page_table_bits(true)
        .with_tlb_flush_inhibit(true)
        .with_supervisor_access(true)
        .with_user_access(true)
        .with_enforce_smap(true)
        .with_override_smap(true)
        .with_shadow_stack(true)
        .with_input_vtl(
            HvInputVtl::new()
                .with_use_target_vtl(true)
                .with_target_vtl_value(15),
        );
    if u64::from(flags) & !u64::from(allowed) != 0
        || (flags.tlb_flush_inhibit() && target == caller_vtl)
        || gva_page.checked_mul(hvdef::HV_PAGE_SIZE).is_none()
    {
        return Err(HvError::InvalidParameter);
    }
    Ok(target)
}

/// A rejected identifier, kernel operation, or hypervisor operation.
#[derive(Debug, Error)]
pub enum VtlError {
    /// The identifier cannot be encoded in the wire format.
    #[error("VTL {0} is outside the MSHV identifier range")]
    InvalidId(u8),
    /// No hypervisor status was reported for this kernel failure.
    #[error("MSHV VTL ioctl failed")]
    Io(#[from] io::Error),
    /// The hypervisor's original status, retained across the ioctl.
    #[error("hypervisor rejected VTL operation")]
    Hypervisor(#[from] HvError),
}

impl From<KernelError> for VtlError {
    fn from(error: KernelError) -> Self {
        match error {
            KernelError::Kernel(error) => Self::Io(error),
            KernelError::Hypercall { error, .. } => Self::Hypervisor(error),
        }
    }
}

impl VtlError {
    pub(crate) fn is_busy(&self) -> bool {
        matches!(self, Self::Io(e) if e.raw_os_error() == Some(libc::EBUSY))
    }

    pub(crate) fn guest_error(&self) -> HvError {
        match self {
            Self::Hypervisor(error) => *error,
            Self::InvalidId(_) => HvError::InvalidParameter,
            Self::Io(error) => match error.raw_os_error() {
                Some(libc::EBUSY | libc::EINTR | libc::EAGAIN) => HvError::Timeout,
                Some(libc::EEXIST) => HvError::InvalidVtlState,
                Some(libc::ENOMEM) => HvError::InsufficientMemory,
                Some(libc::EINVAL) => HvError::InvalidParameter,
                _ => HvError::OperationDenied,
            },
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct PartitionVtl {
    vtl: u8,
    flags: u8,
    status: u16,
    reserved: [u8; 4],
}

/// The allowed and enabled partition VTL sets.
#[repr(C)]
#[derive(Debug, Default)]
pub struct PartitionVtlState {
    /// The VTL mask accepted at partition creation.
    pub supported_vtls: u16,
    /// Enabled VTLs, including parent-managed contexts hidden from guest queries.
    pub enabled_vtls: u16,
    /// Flags from the last successful parent enable request for each VTL.
    pub enable_flags: [u8; MAX_VTLS],
    reserved: [u8; 4],
}

#[repr(C)]
#[derive(Default)]
struct Protection {
    gpa_pages: u64,
    page_count: u32,
    map_flags: u32,
    pages_processed: u32,
    vtl: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(Default)]
struct EnableVpVtl {
    context: u64,
    context_size: u32,
    vtl: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(Default)]
struct VpVtl {
    vtl: u8,
    reserved: [u8; 7],
}

/// Refreshed VP VTL sets, the shared page's VTL, and the queued next-run selection.
#[repr(C)]
#[derive(Debug, Default)]
pub struct VpVtlState {
    /// VTLs whose VP contexts currently exist.
    pub enabled_vtls: u16,
    /// The hypervisor's current runnable set, not a promise of next execution.
    pub runnable_vtls: u16,
    register_page_vtl: u8,
    pending_vtl: u8,
    reserved: [u8; 2],
}

impl VpVtlState {
    /// Returns the shared page's last represented VTL, or `None` when invalid.
    /// An unexpected identifier is an error, never a VTL0 fallback.
    pub fn register_page_vtl(&self) -> Result<Option<VtlId>, VtlError> {
        if self.register_page_vtl == 0xff {
            Ok(None)
        } else {
            self.register_page_vtl.try_into().map(Some)
        }
    }

    /// Returns the queued VTL, or `None` after application or cancellation.
    ///
    /// A successful switch request does not immediately change `runnable_vtls`.
    pub fn pending_vtl(&self) -> Result<Option<VtlId>, VtlError> {
        if self.pending_vtl == 0xff {
            Ok(None)
        } else {
            self.pending_vtl.try_into().map(Some)
        }
    }
}

const _: () = {
    assert!(size_of::<PartitionVtl>() == 8);
    assert!(size_of::<PartitionVtlState>() == 24);
    assert!(size_of::<Protection>() == 24);
    assert!(align_of::<Protection>() == 8);
    assert!(size_of::<EnableVpVtl>() == 16);
    assert!(align_of::<EnableVpVtl>() == 8);
    assert!(size_of::<InitialVpContextX64>() == 224);
    assert!(size_of::<VpVtl>() == 8);
    assert!(size_of::<VpVtlState>() == 8);
    assert!(std::mem::offset_of!(mshv_bindings::mshv_create_partition_v2, pt_rsvd) == 18);
    assert!(std::mem::offset_of!(mshv_bindings::mshv_get_set_vp_state, rsvd) == 1);
};

fn ioctl<T>(fd: &impl AsRawFd, request: libc::Ioctl, args: &mut T) -> io::Result<()> {
    // SAFETY: Each private caller pairs a fixed-layout, initialized argument
    // with its ioctl number. Embedded buffers remain borrowed across the call.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), request, std::ptr::from_mut(args)) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(crate) fn configure_partition(
    args: &mut mshv_bindings::mshv_create_partition_v2,
    mask: u16,
) -> Result<(), VtlError> {
    if mask & VtlId::BASE.mask() == 0 {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "VTL mask must include VTL0").into(),
        );
    }
    if mask != VtlId::BASE.mask() {
        args.pt_flags |= 1 << MSHV_PT_BIT_VTL;
        // The current external bindings still name these bytes reserved.
        args.pt_rsvd[..2].copy_from_slice(&mask.to_ne_bytes());
    }
    Ok(())
}

pub(crate) fn select_state(state: &mut mshv_bindings::mshv_get_set_vp_state, vtl: VtlId) {
    state.rsvd[0] = u8::from(vtl.input());
}

/// Partition operations. All VPs must be stopped before invoking these.
pub trait PartitionVtlExt {
    /// Queries refreshed partition VTL state.
    fn vtl_state(&self) -> Result<PartitionVtlState, VtlError>;
    /// Enables an allowed secure VTL without creating its VP contexts.
    fn enable_vtl(&self, vtl: VtlId, flags: EnablePartitionVtlFlags) -> Result<(), VtlError>;
    /// Updates protection in bounded batches, preserving reported partial progress.
    fn modify_vtl_protection(
        &self,
        vtl: VtlId,
        pages: &[u64],
        flags: hvdef::HvMapGpaFlags,
    ) -> Result<(), ProtectionError>;
}

impl PartitionVtlExt for VmFd {
    fn vtl_state(&self) -> Result<PartitionVtlState, VtlError> {
        let mut state = PartitionVtlState::default();
        ioctl(
            self,
            libc::_IOR::<PartitionVtlState>(IOCTL_TYPE, 0x0d),
            &mut state,
        )?;
        Ok(state)
    }

    fn enable_vtl(&self, vtl: VtlId, flags: EnablePartitionVtlFlags) -> Result<(), VtlError> {
        let mut args = PartitionVtl {
            vtl: vtl.value(),
            flags: flags.into(),
            ..Default::default()
        };
        let result = ioctl(
            self,
            libc::_IOWR::<PartitionVtl>(IOCTL_TYPE, 0x0c),
            &mut args,
        );
        if let Some(status) = NonZeroU16::new(args.status) {
            return Err(HvError::from(status).into());
        }
        result.map_err(Into::into)
    }

    fn modify_vtl_protection(
        &self,
        vtl: VtlId,
        pages: &[u64],
        flags: hvdef::HvMapGpaFlags,
    ) -> Result<(), ProtectionError> {
        modify_protection(pages, |pages| {
            let mut args = Protection {
                gpa_pages: pages.as_ptr() as u64,
                page_count: pages.len() as u32,
                map_flags: flags.into(),
                vtl: vtl.value(),
                ..Default::default()
            };
            let result = ioctl(self, libc::_IOWR::<Protection>(IOCTL_TYPE, 0x0e), &mut args);
            (args.pages_processed as usize, result)
        })
    }
}

/// Failure after the last reported committed prefix; changes are not rolled
/// back. A failure to copy the ioctl result can leave further progress unknown.
#[derive(Debug, Error)]
#[error("VTL protection update failed after {pages_processed} pages")]
pub struct ProtectionError {
    /// Reported committed pages across all batches before failure.
    pub pages_processed: usize,
    /// The first failing batch's kernel or protocol error.
    #[source]
    pub error: io::Error,
}

fn modify_protection(
    pages: &[u64],
    mut apply: impl FnMut(&[u64]) -> (usize, io::Result<()>),
) -> Result<(), ProtectionError> {
    if pages.is_empty() {
        return Err(ProtectionError {
            pages_processed: 0,
            error: io::Error::new(io::ErrorKind::InvalidInput, "empty VTL protection request"),
        });
    }
    let mut total = 0;
    for chunk in pages.chunks(MAX_PROTECTION_PAGES) {
        let (processed, result) = apply(chunk);
        if processed > chunk.len() {
            return Err(ProtectionError {
                pages_processed: total,
                error: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid VTL protection progress",
                ),
            });
        }
        total += processed;
        result.map_err(|error| ProtectionError {
            pages_processed: total,
            error,
        })?;
        if processed != chunk.len() {
            return Err(ProtectionError {
                pages_processed: total,
                error: io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete VTL protection update",
                ),
            });
        }
    }
    Ok(())
}

/// VP operations. Stop its run thread before invoking these.
pub trait VpVtlExt {
    /// Queries refreshed enabled and runnable sets.
    fn vtl_state(&self) -> Result<VpVtlState, VtlError>;
    /// Creates a secure VTL context; it need not become runnable immediately.
    fn enable_vtl(&self, vtl: VtlId, context: &InitialVpContextX64) -> Result<(), VtlError>;
    /// Starts an enabled VTL subject to the hypervisor's startup-suspend rules.
    fn start_vtl(&self, vtl: VtlId, context: &InitialVpContextX64) -> Result<(), VtlError>;
    /// Discards this VP's VTL context without disabling the partition VTL.
    fn disable_vtl(&self, vtl: VtlId) -> Result<(), VtlError>;
    /// Queues a VTL for the next root-scheduler run without consuming an exit.
    ///
    /// Replaces any earlier request. Disabling the queued VTL cancels it.
    /// Does not emulate guest VTL return or immediately change the runnable set.
    fn switch_vtl(&self, vtl: VtlId) -> Result<(), VtlError>;
}

fn vp_context_ioctl(
    fd: &VcpuFd,
    request: libc::Ioctl,
    vtl: VtlId,
    context: &InitialVpContextX64,
) -> Result<(), VtlError> {
    let mut args = EnableVpVtl {
        context: std::ptr::from_ref(context) as u64,
        context_size: size_of_val(context) as u32,
        vtl: vtl.value(),
        ..Default::default()
    };
    ioctl(fd, request, &mut args).map_err(Into::into)
}

impl VpVtlExt for VcpuFd {
    fn vtl_state(&self) -> Result<VpVtlState, VtlError> {
        let mut state = VpVtlState::default();
        ioctl(self, libc::_IOR::<VpVtlState>(IOCTL_TYPE, 0x06), &mut state)?;
        Ok(state)
    }

    fn enable_vtl(&self, vtl: VtlId, context: &InitialVpContextX64) -> Result<(), VtlError> {
        vp_context_ioctl(
            self,
            libc::_IOW::<EnableVpVtl>(IOCTL_TYPE, 0x03),
            vtl,
            context,
        )
    }

    fn start_vtl(&self, vtl: VtlId, context: &InitialVpContextX64) -> Result<(), VtlError> {
        vp_context_ioctl(
            self,
            libc::_IOW::<EnableVpVtl>(IOCTL_TYPE, 0x07),
            vtl,
            context,
        )
    }

    fn disable_vtl(&self, vtl: VtlId) -> Result<(), VtlError> {
        let mut args = VpVtl {
            vtl: vtl.value(),
            ..Default::default()
        };
        ioctl(self, libc::_IOW::<VpVtl>(IOCTL_TYPE, 0x04), &mut args).map_err(Into::into)
    }

    fn switch_vtl(&self, vtl: VtlId) -> Result<(), VtlError> {
        let mut args = VpVtl {
            vtl: vtl.value(),
            ..Default::default()
        };
        ioctl(self, libc::_IOW::<VpVtl>(IOCTL_TYPE, 0x05), &mut args).map_err(Into::into)
    }
}

fn register_input(vp_index: u32, vtl: VtlId, count: usize) -> Result<Vec<u8>, KernelError> {
    if count == 0 || count > (hvdef::HV_PAGE_SIZE_USIZE - 16) / size_of::<HvRegisterAssoc>() {
        return Err(KernelError::Kernel(io::Error::from_raw_os_error(
            libc::EINVAL,
        )));
    }
    Ok(GetSetVpRegisters {
        partition_id: 0,
        vp_index,
        target_vtl: vtl.input(),
        rsvd: [0; 3],
    }
    .as_bytes()
    .to_vec())
}

pub(crate) fn get_registers(
    fd: &VcpuFd,
    vp_index: u32,
    vtl: VtlId,
    registers: &mut [HvRegisterAssoc],
) -> Result<(), KernelError> {
    let mut input = register_input(vp_index, vtl, registers.len())?;
    for register in registers.iter() {
        input.extend_from_slice(register.name.as_bytes());
    }
    let mut output = vec![HvRegisterValue::new_zeroed(); registers.len()];
    let mut args = mshv_bindings::mshv_root_hvcall {
        code: hvdef::HypercallCode::HvCallGetVpRegisters.0,
        reps: registers.len() as u16,
        in_sz: input.len() as u16,
        out_sz: size_of_val(output.as_slice()) as u16,
        in_ptr: input.as_ptr() as u64,
        out_ptr: output.as_mut_ptr() as u64,
        ..Default::default()
    };
    fd.hvcall(&mut args)?;
    if usize::from(args.reps) != registers.len() {
        return Err(KernelError::Kernel(io::Error::from_raw_os_error(
            libc::EINTR,
        )));
    }
    for (register, value) in registers.iter_mut().zip(output) {
        register.value = value;
    }
    Ok(())
}

pub(crate) fn set_registers(
    fd: &VcpuFd,
    vp_index: u32,
    vtl: VtlId,
    registers: &[HvRegisterAssoc],
) -> Result<(), KernelError> {
    let mut input = register_input(vp_index, vtl, registers.len())?;
    input.extend_from_slice(registers.as_bytes());
    let mut args = mshv_bindings::mshv_root_hvcall {
        code: hvdef::HypercallCode::HvCallSetVpRegisters.0,
        reps: registers.len() as u16,
        in_sz: input.len() as u16,
        in_ptr: input.as_ptr() as u64,
        ..Default::default()
    };
    fd.hvcall(&mut args)?;
    if usize::from(args.reps) != registers.len() {
        return Err(KernelError::Kernel(io::Error::from_raw_os_error(
            libc::EINTR,
        )));
    }
    Ok(())
}

pub(crate) fn translate_gva(
    fd: &VcpuFd,
    vp_index: u32,
    vtl: VtlId,
    flags: hvdef::hypercall::TranslateGvaControlFlagsX64,
    gva_page: u64,
) -> Result<hvdef::hypercall::TranslateVirtualAddressExOutputX64, KernelError> {
    let input = hvdef::hypercall::TranslateVirtualAddressX64 {
        partition_id: 0,
        vp_index,
        reserved: 0,
        // The guest owns any requested lock. Resuming a higher VTL does not
        // release a parent lock acquired in the lower VTL's register bank.
        control_flags: flags
            .with_input_vtl(vtl.input())
            .with_tlb_flush_inhibit(false),
        gva_page,
    };
    let mut output = hvdef::hypercall::TranslateVirtualAddressExOutputX64::new_zeroed();
    let mut args = mshv_bindings::mshv_root_hvcall {
        code: hvdef::HypercallCode::HvCallTranslateVirtualAddressEx.0,
        in_sz: size_of_val(&input) as u16,
        out_sz: size_of_val(&output) as u16,
        in_ptr: std::ptr::from_ref(&input) as u64,
        out_ptr: std::ptr::from_mut(&mut output) as u64,
        ..Default::default()
    };
    fd.hvcall(&mut args)?;
    Ok(output)
}

pub(crate) fn guest_translation_intercept(
    caller_vtl: VtlId,
    supported_vtls: u16,
    output: &mut hvdef::hypercall::TranslateVirtualAddressExOutputX64,
) -> Result<Option<hvdef::HvX64PendingEvent>, VtlError> {
    use hvdef::hypercall::TranslateGvaResultCode as Code;

    if output.translation_result.result.result_code() != Code::INTERCEPT.0 {
        return Ok(None);
    }
    let event = hvdef::HvX64PendingEventMemoryIntercept::read_from_bytes(
        output.translation_result.event_info.as_bytes(),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid translation intercept"))?;
    let target = VtlId::try_from(event.target_vtl)?;
    if !event.event_header.event_pending()
        || event.event_header.event_type() != hvdef::HV_X64_PENDING_EVENT_MEMORY_INTERCEPT
        || target == VtlId::BASE
        || supported_vtls & target.mask() == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid translation intercept target",
        )
        .into());
    }
    if target > caller_vtl {
        return Ok(Some(output.translation_result.event_info));
    }
    if target == caller_vtl {
        let code = match event.access_type {
            hvdef::HvInterceptAccessType::READ => Code::GPA_NO_READ_ACCESS,
            hvdef::HvInterceptAccessType::WRITE => Code::GPA_NO_WRITE_ACCESS,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid page-table access type",
                )
                .into());
            }
        };
        output.translation_result.result =
            hvdef::hypercall::TranslateGvaResult::new().with_result_code(code.0);
        output.translation_result.event_info = hvdef::HvX64PendingEvent::new_zeroed();
        output.gpa_page = event.guest_physical_address / hvdef::HV_PAGE_SIZE;
    }
    Ok(None)
}

pub(crate) fn release_host_access(fd: &VmFd, pages: &[u64]) -> Result<(), KernelError> {
    if pages.is_empty() || pages.len() > MAX_PROTECTION_PAGES {
        return Err(KernelError::Kernel(io::Error::from_raw_os_error(
            libc::EINVAL,
        )));
    }
    let mut input = hvdef::hypercall::ModifySparseGpaPageHostAccess {
        partition_id: 0,
        host_access: 0,
        reserved: 0,
    }
    .as_bytes()
    .to_vec();
    input.extend_from_slice(pages.as_bytes());
    let mut args = mshv_bindings::mshv_root_hvcall {
        code: hvdef::HypercallCode::HvCallReleaseSparseGpaPageHostAccess.0,
        reps: pages.len() as u16,
        in_sz: input.len() as u16,
        in_ptr: input.as_ptr() as u64,
        ..Default::default()
    };
    fd.hvcall(&mut args)?;
    if usize::from(args.reps) != pages.len() {
        return Err(KernelError::Kernel(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete GPA host-access release",
        )));
    }
    Ok(())
}

pub(crate) fn check_access(
    fd: &VcpuFd,
    vtl: VtlId,
    gpa: u64,
    flags: hvdef::HvMapGpaFlags,
) -> Result<Option<(VtlId, hvdef::HvMapGpaFlags)>, KernelError> {
    use hvdef::hypercall::CheckGpaPageVtlAccessResultCode as ResultCode;

    let header = hvdef::hypercall::CheckSparseGpaPageVtlAccess {
        partition_id: 0,
        target_vtl: vtl.input(),
        desired_access: u8::try_from(u32::from(flags)).map_err(|error| {
            KernelError::Kernel(io::Error::new(io::ErrorKind::InvalidInput, error))
        })?,
        reserved0: 0,
        reserved1: 0,
    };
    let mut input = header.as_bytes().to_vec();
    input.extend_from_slice(&(gpa >> hvdef::HV_PAGE_SHIFT).to_ne_bytes());
    let mut output = hvdef::hypercall::CheckSparseGpaPageVtlAccessOutput::new();
    let mut args = mshv_bindings::mshv_root_hvcall {
        code: hvdef::HypercallCode::HvCallCheckSparseGpaPageVtlAccess.0,
        reps: 1,
        in_sz: input.len() as u16,
        out_sz: size_of_val(&output) as u16,
        in_ptr: input.as_ptr() as u64,
        out_ptr: std::ptr::from_mut(&mut output) as u64,
        ..Default::default()
    };
    fd.hvcall(&mut args)?;
    if args.reps != 1 {
        return Err(KernelError::Kernel(io::Error::from_raw_os_error(
            libc::EINTR,
        )));
    }
    match ResultCode(u32::from(output.result_code())) {
        ResultCode::SUCCESS => Ok(None),
        ResultCode::MEMORY_INTERCEPT => {
            let intercepting_vtl =
                VtlId::try_from(output.intercepting_vtl() as u8).map_err(|error| {
                    KernelError::Kernel(io::Error::new(io::ErrorKind::InvalidData, error))
                })?;
            Ok(Some((
                intercepting_vtl,
                u32::from(output.denied_access()).into(),
            )))
        }
        code => Err(KernelError::Kernel(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected VTL access result {code:?}"),
        ))),
    }
}

#[derive(Default)]
pub(crate) struct ExtraRegisters {
    pub xmm: [u128; 10],
    pub xmm_dirty: bool,
    pub pending_event: Option<hvdef::HvX64PendingEvent>,
}

/// A stopped VP's explicitly selected register bank. Never aliases the shared
/// register page, which kernel VTL queries can invalidate or change.
pub(crate) struct RegisterCache {
    pub vtl: VtlId,
    pub page: hvdef::HvX64RegisterPage,
    pub extra: ExtraRegisters,
}

impl RegisterCache {
    pub fn read(fd: &VcpuFd, vp_index: u32, vtl: VtlId) -> Result<Box<Self>, KernelError> {
        use hvdef::HvX64RegisterName as R;

        let names = (0..16)
            .map(|i| R(R::Rax.0 + i))
            .chain((0..16).map(|i| R(R::Xmm0.0 + i)))
            .chain((0..6).map(|i| R(R::Es.0 + i)))
            .chain([
                R::Rip,
                R::Rflags,
                R::Cr0,
                R::Cr3,
                R::Cr4,
                R::Cr8,
                R::Efer,
                R::Dr7,
                R::InstructionEmulationHints,
            ]);
        let mut registers: Vec<_> = names
            .map(|name| HvRegisterAssoc::from((name, 0u64)))
            .collect();
        get_registers(fd, vp_index, vtl, &mut registers)?;
        let mut cache = Box::new(Self {
            vtl,
            page: hvdef::HvX64RegisterPage::new_zeroed(),
            extra: ExtraRegisters::default(),
        });
        for (i, register) in registers[..16].iter().enumerate() {
            cache.page.gp_registers[i] = register.value.as_u64();
        }
        for (i, register) in registers[16..32].iter().enumerate() {
            if i < 6 {
                cache.page.xmm[i] = register.value.as_u128();
            } else {
                cache.extra.xmm[i - 6] = register.value.as_u128();
            }
        }
        for (segment, register) in cache.page.segment.iter_mut().zip(&registers[32..38]) {
            *segment = register.value.as_segment();
        }
        let values = &registers[38..];
        cache.page.rip = values[0].value.as_u64();
        cache.page.rflags = values[1].value.as_u64();
        cache.page.cr0 = values[2].value.as_u64();
        cache.page.cr3 = values[3].value.as_u64();
        cache.page.cr4 = values[4].value.as_u64();
        cache.page.cr8 = values[5].value.as_u64();
        cache.page.efer = values[6].value.as_u64();
        cache.page.dr7 = values[7].value.as_u64();
        cache.page.instruction_emulation_hints = values[8].value.as_u64().into();
        cache.page.vtl = vtl.value();
        cache.page.is_valid = 1;
        Ok(cache)
    }

    pub fn flush(&mut self, fd: &VcpuFd, vp_index: u32) -> Result<(), KernelError> {
        use hvdef::HvX64RegisterName as R;

        let mut registers = Vec::new();
        if self.page.dirty.general_purpose() {
            registers.extend(
                self.page
                    .gp_registers
                    .iter()
                    .enumerate()
                    .map(|(i, value)| HvRegisterAssoc::from((R(R::Rax.0 + i as u32), *value))),
            );
        }
        if self.page.dirty.instruction_pointer() {
            registers.push((R::Rip, self.page.rip).into());
        }
        if self.page.dirty.flags() {
            registers.push((R::Rflags, self.page.rflags).into());
        }
        if self.page.dirty.segments() {
            registers.extend(
                self.page
                    .segment
                    .iter()
                    .enumerate()
                    .map(|(i, value)| HvRegisterAssoc::from((R(R::Es.0 + i as u32), *value))),
            );
        }
        if self.page.dirty.xmm() {
            registers.extend(
                self.page
                    .xmm
                    .iter()
                    .enumerate()
                    .map(|(i, value)| HvRegisterAssoc::from((R(R::Xmm0.0 + i as u32), *value))),
            );
        }
        if self.extra.xmm_dirty {
            registers.extend(
                self.extra
                    .xmm
                    .iter()
                    .enumerate()
                    .map(|(i, value)| HvRegisterAssoc::from((R(R::Xmm6.0 + i as u32), *value))),
            );
        }
        if let Some(event) = &self.extra.pending_event {
            registers.push((R::PendingEvent0, u128::from(event.reg_0)).into());
            registers.push((R::PendingEvent1, u128::from(event.reg_1)).into());
        }
        if !registers.is_empty() {
            set_registers(fd, vp_index, self.vtl, &registers)?;
        }
        self.page.dirty = hvdef::HvX64RegisterPageDirtyFlags::new();
        self.extra.xmm_dirty = false;
        self.extra.pending_event = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use zerocopy::FromBytes;

    #[test]
    fn validates_native_translation_authority_and_lock_target() {
        let caller = VtlId::try_from(12).unwrap();
        let lower = VtlId::try_from(10).unwrap();
        let partition = hvdef::HV_PARTITION_ID_SELF;
        let flags = hvdef::hypercall::TranslateGvaControlFlagsX64::new()
            .with_validate_read(true)
            .with_tlb_flush_inhibit(true)
            .with_input_vtl(lower.input());
        let check = |partition, vp, flags, page| {
            translation_target(partition, vp, 7, caller, flags, page, u16::MAX)
        };
        assert_eq!(check(partition, 7, flags, 1), Ok(lower));
        assert_eq!(
            check(partition, hvdef::HV_VP_INDEX_SELF, flags, 1),
            Ok(lower)
        );
        assert_eq!(check(0, 7, flags, 1), Err(HvError::InvalidPartitionId));
        assert_eq!(check(partition, 6, flags, 1), Err(HvError::InvalidVpIndex));
        assert_eq!(
            check(
                partition,
                7,
                flags.with_input_vtl(VtlId::try_from(13).unwrap().input()),
                1
            ),
            Err(HvError::AccessDenied)
        );
        assert_eq!(
            check(partition, 7, flags.with_input_vtl(caller.input()), 1),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            check(
                partition,
                7,
                flags
                    .with_input_vtl(HvInputVtl::CURRENT_VTL)
                    .with_tlb_flush_inhibit(false),
                1
            ),
            Ok(caller)
        );
        assert_eq!(
            check(partition, 7, flags.with_input_vtl(VtlId::BASE.input()), 1),
            Ok(VtlId::BASE)
        );
        assert_eq!(
            check(
                partition,
                7,
                flags.with_input_vtl(lower.input().with_reserved(1)),
                1
            ),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            check(partition, 7, (u64::from(flags) | (1 << 11)).into(), 1),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            check(partition, 7, flags, u64::MAX),
            Err(HvError::InvalidParameter)
        );
    }

    #[test]
    fn routes_translation_intercepts_relative_to_guest_caller() {
        use hvdef::hypercall::TranslateGvaResultCode as Code;

        let caller = VtlId::try_from(12).unwrap();
        for target in [11, 12, 13, 16] {
            let event = hvdef::HvX64PendingEventMemoryIntercept {
                event_header: hvdef::HvX64PendingEventMemoryInterceptPendingEventHeader::new()
                    .with_event_pending(true)
                    .with_event_type(hvdef::HV_X64_PENDING_EVENT_MEMORY_INTERCEPT),
                target_vtl: target,
                access_type: hvdef::HvInterceptAccessType::READ,
                access_flags: hvdef::HvX64PendingEventMemoryInterceptAccessFlags::new(),
                _reserved2: 0,
                guest_linear_address: 0,
                guest_physical_address: 0x12345000,
                _reserved3: 0,
            };
            let mut output = hvdef::hypercall::TranslateVirtualAddressExOutputX64::new_zeroed();
            output.translation_result.result =
                hvdef::hypercall::TranslateGvaResult::new().with_result_code(Code::INTERCEPT.0);
            output.translation_result.event_info =
                hvdef::HvX64PendingEvent::read_from_bytes(event.as_bytes()).unwrap();
            let result = guest_translation_intercept(caller, u16::MAX, &mut output);
            match target {
                11 => {
                    assert!(result.unwrap().is_none());
                    assert_eq!(
                        output.translation_result.result.result_code(),
                        Code::INTERCEPT.0
                    );
                    assert!(output.translation_result.event_info.reg_0.event_pending());
                }
                12 => {
                    assert!(result.unwrap().is_none());
                    assert_eq!(
                        output.translation_result.result.result_code(),
                        Code::GPA_NO_READ_ACCESS.0
                    );
                    assert_eq!(output.gpa_page, 0x12345);
                    assert!(!output.translation_result.event_info.reg_0.event_pending());
                }
                13 => assert!(result.unwrap().is_some()),
                _ => assert!(result.is_err()),
            }
        }
    }

    #[test]
    fn validates_native_vsm_register_authority_without_narrowing_vtls() {
        let caller = VtlId::try_from(12).unwrap();
        let lower = VtlId::try_from(10).unwrap();
        let higher = VtlId::try_from(13).unwrap();
        let mask = caller.mask() | lower.mask() | higher.mask() | VtlId::BASE.mask();
        let check = |partition, vp, input| vsm_config_target(partition, vp, 7, caller, input, mask);
        let partition = hvdef::HV_PARTITION_ID_SELF;
        assert_eq!(check(partition, 7, lower.input()), Ok(lower));
        assert_eq!(
            check(partition, hvdef::HV_VP_INDEX_SELF, HvInputVtl::CURRENT_VTL),
            Ok(caller)
        );
        assert_eq!(check(0, 7, lower.input()), Err(HvError::InvalidPartitionId));
        assert_eq!(
            check(partition, 6, lower.input()),
            Err(HvError::InvalidVpIndex)
        );
        assert_eq!(
            check(partition, 7, higher.input()),
            Err(HvError::AccessDenied)
        );
        assert_eq!(
            check(partition, 7, VtlId::try_from(11).unwrap().input()),
            Err(HvError::AccessDenied)
        );
        assert_eq!(
            check(partition, 7, lower.input().with_reserved(1)),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            check(partition, 7, VtlId::BASE.input()),
            Err(HvError::InvalidParameter)
        );
    }

    #[test]
    fn preserves_full_width_vtl_masks_and_selectors() {
        for id in 0..MAX_VTLS as u8 {
            let vtl = VtlId::try_from(id).unwrap();
            let mut args = mshv_bindings::mshv_create_partition_v2::default();
            let mask = VtlId::BASE.mask() | vtl.mask();
            configure_partition(&mut args, mask).unwrap();
            if id != 0 {
                assert_eq!(
                    u16::from_ne_bytes(args.pt_rsvd[..2].try_into().unwrap()),
                    mask
                );
            }
            let mut state = mshv_bindings::mshv_get_set_vp_state::default();
            select_state(&mut state, vtl);
            assert_eq!(state.rsvd, [0x10 | id, 0, 0]);
            let input = register_input(7, vtl, 1).unwrap();
            let registers = GetSetVpRegisters::read_from_bytes(&input).unwrap();
            assert_eq!(registers.vp_index, 7);
            assert_eq!(u8::from(registers.target_vtl), 0x10 | id);
        }
        assert!(VtlId::try_from(MAX_VTLS as u8).is_err());
        assert!(configure_partition(&mut Default::default(), 0x8000).is_err());
        assert!(register_input(7, VtlId::BASE, 0).is_err());
        assert!(register_input(7, VtlId::BASE, 128).is_err());
    }

    #[test]
    fn reports_committed_prefix_across_protection_batches() {
        let pages: Vec<_> = (0..700).collect();
        let mut calls = 0;
        let error = modify_protection(&pages, |chunk| {
            calls += 1;
            match calls {
                1 => {
                    assert_eq!(chunk, &pages[..510]);
                    (510, Ok(()))
                }
                2 => (7, Err(io::Error::from_raw_os_error(libc::EIO))),
                _ => panic!("retried a failed protection update"),
            }
        })
        .unwrap_err();
        assert_eq!(calls, 2);
        assert_eq!(error.pages_processed, 517);
        assert_eq!(error.error.raw_os_error(), Some(libc::EIO));
        assert!(modify_protection(&[], |_| panic!("empty request issued")).is_err());
        assert!(modify_protection(&[0], |_| (0, Ok(()))).is_err());
    }
}
