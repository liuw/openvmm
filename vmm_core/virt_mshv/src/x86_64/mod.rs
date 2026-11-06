// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! x86_64-specific implementation of the mshv hypervisor backend.

mod vm_state;
mod vp_state;

pub use vm_state::MshvVmStateAccess;
pub use vp_state::MshvVpStateAccess;

use crate::Error;
use crate::ErrorInner;
use crate::LinuxMshv;
use crate::MshvIsolationState;
use crate::MshvPartition;
use crate::MshvPartitionInner;
use crate::MshvProcessor;
use crate::MshvProcessorBinder;
use crate::MshvProtoPartition;
use crate::MshvVpRunner;
use crate::VcpuFdExt;
use crate::common_synthetic_features;
use crate::create_vm_with_retry;
use crate::vtl::PartitionVtlExt;
use crate::vtl::VpVtlExt;
use crate::vtl::VtlError;
use crate::vtl::VtlId;

use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use headervec::HeaderVec;
use hv1_hypercall::X64RegisterIo;
use hvdef::HvDeliverabilityNotificationsRegister;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::HvPartitionPropertyCode;
use hvdef::HvProcessorVendor;
use hvdef::HvX64RegisterName;
use hvdef::HvX64RegisterPage;
use hvdef::Vtl;
use hvdef::hypercall::HvRegisterAssoc;
use memory_range::MemoryRange;
use mshv_ioctls::InterruptRequest;
use mshv_ioctls::VcpuFd;
use pal::unix::pthread::Pthread;
use parking_lot::Mutex;
use parking_lot::RwLock;
use pci_core::msi::SignalMsi;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use virt::Hv1;
use virt::PartitionAccessState;
use virt::PartitionConfig;
use virt::ProtoPartition;
use virt::ProtoPartitionConfig;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt::irqcon::MsiRequest;
use virt::state::StateElement as _;
use virt::x86::apic_software_device::ApicSoftwareDevice;
use virt::x86::apic_software_device::ApicSoftwareDevices;
use virt_support_x86emu::emulate::EmuTranslateError;
use virt_support_x86emu::emulate::EmuTranslateResult;
use virt_support_x86emu::emulate::EmulatorSupport;
use virt_support_x86emu::emulate::TranslateGvaSupport;
use virt_support_x86emu::emulate::TranslateMode;
use virt_support_x86emu::emulate::emulate_translate_gva;
use virt_support_x86emu::translate::TranslationRegisters;
use vmcore::reference_time::ReferenceTimeSource;
use x86defs::RFlags;
use x86defs::SegmentRegister;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

mod snp;

pub(crate) use snp::MshvSnpConfig;
pub(super) use snp::SnpError;
pub(crate) use snp::SnpLaunchState;
pub(crate) use snp::SnpPartitionState;
pub(crate) use snp::SnpVpState;
pub(crate) use snp::acquire_snp_host_access;
use snp::prepare_snp_config;
use snp::snp_cpuid_overrides;
use snp::snp_hv_cpuid_overrides;
use snp::snp_sev_features;
use snp::snp_start_vp_vmsa_gpa;

// TODO: Matches upcoming kernel header changes to specify SNP interrupt
// injection type. Update this to use new mshv bindings once that crate is
// updated.
const MSHV_PT_SNP_INJECTION_POLICY_SHIFT: u32 = 6;
const MSHV_PT_SNP_RESTRICTED_INJECTION: u64 = 0;
const MSHV_PT_SNP_NORMAL_INJECTION: u64 = 1;

pub(crate) enum MshvProtoPartitionIsolation {
    None,
    Snp {
        config: Option<Box<MshvSnpConfig>>,
        disable_cpuid_offload: bool,
    },
}

impl virt::Hypervisor for LinuxMshv {
    type ProtoPartition<'a> = MshvProtoPartition<'a>;
    type Partition = MshvPartition;
    type Error = Error;

    fn platform_info(&self) -> virt::PlatformInfo {
        virt::PlatformInfo {}
    }

    fn new_partition<'a>(
        &mut self,
        config: ProtoPartitionConfig<'a>,
    ) -> Result<MshvProtoPartition<'a>, Self::Error> {
        let igvm_snp_config = match &config.isolation {
            virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(snp_config)) => {
                Some(snp_config.as_ref())
            }
            _ => None,
        };
        let isolation = config.isolation.isolation_type();
        validate_vtl_config(self.vtl_mask, &config)?;
        validate_snp_cpuid_offload_config(isolation, self.snp_disable_cpuid_offload)?;
        validate_nested_virt_config(config.nested_virt, config.hv_config.as_ref())?;
        let snp = isolation == virt::IsolationType::Snp;
        let x2apic = matches!(
            config.processor_topology.apic_mode(),
            vm_topology::processor::x86::ApicMode::X2ApicSupported
                | vm_topology::processor::x86::ApicMode::X2ApicEnabled
        );
        let create_args = partition_create_args(
            &config.isolation,
            PartitionCreateOptions {
                x2apic,
                smt: config.processor_topology.smt_enabled(),
                nested: config.nested_virt,
                vtl_mask: self.vtl_mask,
            },
        )?;

        let vmfd = create_vm_with_retry(&self.mshv, &create_args)?;

        // Set synthetic processor features before initialization when the
        // guest interface is configured. SNP partitions require the smaller
        // early-property feature set accepted by the hypervisor.
        if config.hv_config.is_some() || snp {
            let synthetic_features_mask = if snp {
                u64::from(snp_synthetic_features())
            } else if config.nested_virt {
                // Limit the mask to features L0 reports as assignable.
                self.mshv.make_default_synthetic_features_mask()
            } else {
                u64::from(nonisolated_synthetic_features(self.vtl_mask))
            };

            vmfd.set_partition_property(
                HvPartitionPropertyCode::SyntheticProcFeatures.0,
                synthetic_features_mask,
            )
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
        }

        vmfd.initialize()
            .map_err(|e| ErrorInner::CreateVMInitFailed(e.into()))?;
        if self.vtl_mask != 1 {
            let state = vmfd.vtl_state().map_err(ErrorInner::Vtl)?;
            if state.supported_vtls != self.vtl_mask || state.enabled_vtls != 1 {
                return Err(ErrorInner::InvalidConfiguration(
                    "kernel did not honor the requested native VTL mask",
                )
                .into());
            }
        }

        // Guest hypervisors probe architectural MSRs that L0 may not virtualize.
        if config.nested_virt {
            vmfd.set_partition_property(
                HvPartitionPropertyCode::UnimplementedMsrAction.0,
                mshv_bindings::hv_unimplemented_msr_action_HV_UNIMPLEMENTED_MSR_ACTION_IGNORE_WRITE_READ_ZERO
                    as u64,
            )
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
        }

        if snp {
            let snp_policy = igvm_snp_config.as_ref().map_or_else(
                || {
                    let policy = mshv_bindings::snp::get_default_snp_guest_policy();
                    // SAFETY: This generated C union contains a valid u64 view.
                    unsafe { policy.as_uint64 }
                },
                |config| config.policy,
            );
            let vmgexit_offloads = snp_vmgexit_offloads(self.snp_disable_cpuid_offload);
            // SAFETY: This generated C union contains a valid u64 view.
            let vmgexit_offloads = unsafe { vmgexit_offloads.as_uint64 };

            for (code, value) in [
                (HvPartitionPropertyCode::IsolationPolicy, snp_policy),
                (
                    HvPartitionPropertyCode::SevVmgexitOffloads,
                    vmgexit_offloads,
                ),
                (
                    HvPartitionPropertyCode::UnimplementedMsrAction,
                    mshv_bindings::hv_unimplemented_msr_action_HV_UNIMPLEMENTED_MSR_ACTION_IGNORE_WRITE_READ_ZERO
                        as u64,
                ),
            ] {
                vmfd.set_partition_property(code.0, value)
                    .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
            }
        }

        vmfd.set_partition_property(HvPartitionPropertyCode::TimeFreeze.0, 1)
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;

        // Tell the hypervisor how many VPs are in each socket.
        vmfd.set_partition_property(
            HvPartitionPropertyCode::ProcessorsPerSocket.0,
            config.processor_topology.reserved_vps_per_socket() as u64,
        )
        .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;

        let snp_config = if let Some(snp_config) = igvm_snp_config {
            let physical_address_width =
                vmfd.get_partition_property(HvPartitionPropertyCode::PhysicalAddressWidth.0)
                    .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))? as u8;
            Some(Box::new(prepare_snp_config(
                snp_config,
                physical_address_width,
            )?))
        } else {
            None
        };

        let isolation = if snp {
            MshvProtoPartitionIsolation::Snp {
                config: snp_config,
                disable_cpuid_offload: self.snp_disable_cpuid_offload,
            }
        } else {
            MshvProtoPartitionIsolation::None
        };
        let mut proto = MshvProtoPartition::new(config, vmfd, self.vtl_mask)?;
        proto.isolation = isolation;
        Ok(proto)
    }

    fn recognizes_nested_virt(&self) -> bool {
        true
    }
}

struct PartitionCreateOptions {
    x2apic: bool,
    smt: bool,
    nested: bool,
    vtl_mask: u16,
}

impl Default for PartitionCreateOptions {
    fn default() -> Self {
        Self {
            x2apic: false,
            smt: false,
            nested: false,
            vtl_mask: 1,
        }
    }
}

fn partition_create_args(
    isolation: &virt::ProtoPartitionIsolation,
    options: PartitionCreateOptions,
) -> Result<mshv_bindings::mshv_create_partition_v2, Error> {
    let restricted_injection = match isolation {
        virt::ProtoPartitionIsolation::None => None,
        virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
            restricted_injection,
        }) => Some(*restricted_injection),
        virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(config)) => {
            Some(snp_sev_features(config)?.restrict_injection())
        }
        _ => return Err(ErrorInner::IsolationNotSupported.into()),
    };
    let snp = restricted_injection.is_some();
    let mut pt_flags =
        1 << mshv_bindings::MSHV_PT_BIT_LAPIC | 1 << mshv_bindings::MSHV_PT_BIT_GPA_SUPER_PAGES;

    if snp || options.x2apic {
        pt_flags |= 1 << mshv_bindings::MSHV_PT_BIT_X2APIC;
    }
    if options.smt {
        pt_flags |= 1 << mshv_bindings::MSHV_PT_BIT_SMT_ENABLED_GUEST;
    }
    if let Some(restricted_injection) = restricted_injection {
        let injection_policy = if restricted_injection {
            MSHV_PT_SNP_RESTRICTED_INJECTION
        } else {
            MSHV_PT_SNP_NORMAL_INJECTION
        };
        pt_flags |= injection_policy << MSHV_PT_SNP_INJECTION_POLICY_SHIFT;
    }
    if options.nested {
        pt_flags |= 1 << mshv_bindings::MSHV_PT_BIT_NESTED_VIRTUALIZATION;
    }

    let mut args = mshv_bindings::mshv_create_partition_v2 {
        pt_flags: pt_flags | 1 << mshv_bindings::MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
        pt_isolation: if snp {
            mshv_bindings::MSHV_PT_ISOLATION_SNP as u64
        } else {
            mshv_bindings::MSHV_PT_ISOLATION_NONE as u64
        },
        pt_num_cpu_fbanks: mshv_bindings::MSHV_NUM_CPU_FEATURES_BANKS as u16,
        pt_cpu_fbanks: [
            !u64::from(supported_processor_features()),
            !u64::from(supported_processor_features1()),
        ],
        pt_disabled_xsave: !u64::from(supported_xsave_features()),
        ..Default::default()
    };
    crate::vtl::configure_partition(&mut args, options.vtl_mask).map_err(ErrorInner::Vtl)?;
    Ok(args)
}

fn validate_vtl_config(mask: u16, config: &ProtoPartitionConfig<'_>) -> Result<(), Error> {
    if mask & 1 == 0 {
        return Err(ErrorInner::InvalidConfiguration("VTL mask must include VTL0").into());
    }
    if mask != 1
        && (config.isolation.is_isolated() || config.nested_virt || config.hv_config.is_none())
    {
        return Err(ErrorInner::InvalidConfiguration(
            "native VTLs require hv_config, no isolation, and no nested virtualization",
        )
        .into());
    }
    Ok(())
}

fn nonisolated_synthetic_features(vtl_mask: u16) -> hvdef::HvPartitionSyntheticProcessorFeatures {
    common_synthetic_features()
        .with_access_partition_reference_tsc(true)
        .with_access_guest_idle_reg(true)
        .with_access_frequency_regs(true)
        .with_enable_extended_gva_ranges_for_flush_virtual_address_list(true)
        // The current EXO ABI ties AccessVsm specifically to its VTL1 override.
        .with_access_vsm(vtl_mask & VtlId::from(Vtl::Vtl1).mask() != 0)
        .with_start_virtual_processor(vtl_mask != 1)
}

fn snp_synthetic_features() -> hvdef::HvPartitionSyntheticProcessorFeatures {
    hvdef::HvPartitionSyntheticProcessorFeatures::new()
        .with_hypervisor_present(true)
        .with_hv1(true)
        .with_access_partition_reference_counter(true)
        .with_access_synic_regs(true)
        .with_access_synthetic_timer_regs(true)
        // HACK: Do not advertise AccessPartitionReferenceTsc to SNP guests yet.
        // Physical Hyper-V and Cloud Hypervisor both advertise
        // it, relying on the hypervisor/MSHV rather than userspace to service
        // HV_X64_MSR_REFERENCE_TSC and its page. OpenVMM launch-imports GPA
        // 0x3402000 normally; the guest kernel then shares it as its retained
        // Hyper-V `tsc_pg`. MSHV accepts the initial import but later reports
        // that GPA as unaccepted when device I/O begins. Keeping the guest on the
        // reference counter MSR makes virtio-blk write/readback work.
        // Re-enable this after tracing and fixing MSHV's SNP PSC/host-access
        // handling for the shared reference-TSC page.
        .with_access_frequency_regs(true)
        .with_access_intr_ctrl_regs(true)
        .with_access_vp_index(true)
        .with_access_hypercall_regs(true)
        .with_access_guest_idle_reg(true)
        .with_tb_flush_hypercalls(true)
        .with_synthetic_cluster_ipi(true)
        .with_direct_synthetic_timers(true)
}

fn snp_vmgexit_offloads(disable_cpuid: bool) -> mshv_bindings::hv_sev_vmgexit_offload {
    let mut offloads = mshv_bindings::snp::get_default_vmgexit_offload_features();
    if disable_cpuid {
        // SAFETY: The generated accessors correspond to fields in the active
        // bitfield member of this C union.
        unsafe {
            offloads.__bindgen_anon_1.set_nae_cpuid(0);
            offloads.__bindgen_anon_1.set_msr_cpuid(0);
        }
    }
    offloads
}

fn hv1_reference_tsc_page_supported(
    hv1_enabled: bool,
    isolation: virt::IsolationType,
    advertised: bool,
) -> bool {
    // TODO: Reinvestigate advertising the reference TSC page for MSHV SNP
    // when a newer guest kernel with fixed shared reference-TSC-page handling
    // is available.
    hv1_enabled && isolation != virt::IsolationType::Snp && advertised
}

fn validate_snp_cpuid_offload_config(
    isolation: virt::IsolationType,
    disabled: bool,
) -> Result<(), Error> {
    if disabled && isolation != virt::IsolationType::Snp {
        return Err(ErrorInner::InvalidConfiguration(
            "snp_disable_cpuid_offload requires SNP isolation",
        )
        .into());
    }
    Ok(())
}

fn validate_nested_virt_config(
    nested_virt: bool,
    hv_config: Option<&virt::HvConfig>,
) -> Result<(), Error> {
    if nested_virt && hv_config.is_none() {
        return Err(ErrorInner::InvalidConfiguration("nested_virt requires hv_config").into());
    }
    Ok(())
}

impl MshvProtoPartition<'_> {
    /// Build partition capabilities from partition properties instead of
    /// CPUID.
    fn caps_from_properties(&self) -> Result<virt::x86::X86PartitionCapabilities, Error> {
        use virt::x86::X86PartitionCapabilities;
        use virt::x86::XsaveCapabilities;
        use x86defs::cpuid::Vendor;
        use x86defs::xsave::XSAVE_VARIABLE_OFFSET;

        let vendor_id = self
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::ProcessorVendor.0)
            .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?;

        let vendor = match HvProcessorVendor(vendor_id as u32) {
            HvProcessorVendor::AMD => Vendor::AMD,
            HvProcessorVendor::INTEL => Vendor::INTEL,
            HvProcessorVendor::HYGON => Vendor::HYGON,
            v => return Err(ErrorInner::UnsupportedProcessorVendor(v).into()),
        };

        let xsave_states = self
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::XsaveStates.0)
            .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?;

        let max_xsave_data_size = self
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::MaxXsaveDataSize.0)
            .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?;

        let reset_rdx = if self.config.isolation.isolation_type() == virt::IsolationType::Snp {
            0
        } else {
            let mut assoc = [HvRegisterAssoc::from((HvX64RegisterName::Rdx, 0u64))];
            self.bsp
                .get_hvdef_regs(&mut assoc)
                .map_err(ErrorInner::Register)?;
            assoc[0].value.as_u64()
        };

        let x2apic = matches!(
            self.config.processor_topology.apic_mode(),
            vm_topology::processor::x86::ApicMode::X2ApicSupported
                | vm_topology::processor::x86::ApicMode::X2ApicEnabled
        );
        let x2apic_enabled = matches!(
            self.config.processor_topology.apic_mode(),
            vm_topology::processor::x86::ApicMode::X2ApicEnabled
        );

        let hv1 = self.config.hv_config.is_some();
        Ok(X86PartitionCapabilities {
            vendor,
            hv1,
            hv1_reference_tsc_page: hv1_reference_tsc_page_supported(
                hv1,
                self.config.isolation.isolation_type(),
                true,
            ),
            xsave: XsaveCapabilities {
                features: xsave_states,
                supervisor_features: 0,
                standard_len: XSAVE_VARIABLE_OFFSET as u32,
                compact_len: max_xsave_data_size as u32,
                feature_info: [Default::default(); 63],
            },
            x2apic,
            x2apic_enabled,
            reset_rdx,
            cet: false,
            cet_ss: false,
            sgx: false,
            tsc_aux: false,
            tsc_deadline: false,
            vtom: None,
            physical_address_width: self
                .vmfd
                .get_partition_property(HvPartitionPropertyCode::PhysicalAddressWidth.0)
                .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?
                as u8,
            snp_c_bit: None,
            can_freeze_time: false,
            xsaves_state_bv_broken: false,
            dr6_tsx_broken: false,
            nxe_forced_on: false,
            nested_virt: self.config.nested_virt,
        })
    }

    fn max_physical_address_size(&self) -> u8 {
        self.vmfd
            .get_partition_property(HvPartitionPropertyCode::PhysicalAddressWidth.0)
            .expect("failed to get physical address width") as u8
    }
}

impl ProtoPartition for MshvProtoPartition<'_> {
    type Partition = MshvPartition;
    type ProcessorBinder = MshvProcessorBinder;
    type Error = Error;

    fn max_physical_address_size(&self) -> u8 {
        self.max_physical_address_size()
    }

    fn build(
        self,
        config: PartitionConfig<'_>,
    ) -> Result<(Self::Partition, Vec<Self::ProcessorBinder>), Self::Error> {
        let snp_config = match &self.isolation {
            MshvProtoPartitionIsolation::None => None,
            MshvProtoPartitionIsolation::Snp { config, .. } => config.as_deref(),
        };
        if let Some(snp_config) = snp_config {
            // The IGVM VMSA has separate stable userspace backing. It cannot
            // overlap the normal RAM mapping because that would register two
            // different host mappings for the same GPA with MSHV.
            let vmsa_range =
                MemoryRange::new(snp_config.vmsa_gpa..snp_config.vmsa_gpa + hvdef::HV_PAGE_SIZE);
            if config
                .mem_layout
                .ram()
                .iter()
                .any(|range| range.range.overlaps(&vmsa_range))
            {
                return Err(ErrorInner::SnpVmsaOverlapsRam.into());
            }
        }
        let mut cpuid = config.cpuid.to_vec();
        if matches!(&self.isolation, MshvProtoPartitionIsolation::Snp { .. }) {
            let expose_hypervisor = self.config.hv_config.is_some();
            cpuid.extend(snp_cpuid_overrides(expose_hypervisor));
            if expose_hypervisor {
                let native_max_leaf = self
                    .bsp
                    .get_cpuid_values(hvdef::HV_CPUID_FUNCTION_HV_VENDOR_AND_MAX_FUNCTION, 0, 0, 0)
                    .map(|values| values[0])
                    .unwrap_or(hvdef::HV_CPUID_FUNCTION_MS_HV_ISOLATION_CONFIGURATION);
                cpuid.extend(snp_hv_cpuid_overrides(native_max_leaf));
            }
        }
        let cpuid = virt::CpuidLeafSet::new(cpuid);

        // Apply CPUID overrides partition-wide.
        for leaf in cpuid.leaves().iter() {
            let input = hvdef::hypercall::RegisterInterceptResultCpuid {
                partition_id: 0,
                vp_index: hvdef::HV_ANY_VP,
                intercept_type: hvdef::hypercall::HvInterceptType::HvInterceptTypeX64Cpuid,
                parameters: hvdef::hypercall::HvRegisterX64CpuidResultParameters {
                    input: hvdef::hypercall::HvRegisterX64CpuidResultParametersInput {
                        eax: leaf.function,
                        ecx: leaf.index.unwrap_or(0),
                        subleaf_specific: u8::from(leaf.index.is_some()),
                        always_override: 1,
                        padding: 0,
                    },
                    result: hvdef::hypercall::HvRegisterX64CpuidResultParametersOutput {
                        eax: leaf.result[0],
                        eax_mask: leaf.mask[0],
                        ebx: leaf.result[1],
                        ebx_mask: leaf.mask[1],
                        ecx: leaf.result[2],
                        ecx_mask: leaf.mask[2],
                        edx: leaf.result[3],
                        edx_mask: leaf.mask[3],
                    },
                },
                _reserved: 0,
            };
            let mut args = mshv_bindings::mshv_root_hvcall {
                code: hvdef::HypercallCode::HvCallRegisterInterceptResult.0,
                in_sz: size_of_val(&input) as u16,
                in_ptr: std::ptr::addr_of!(input) as u64,
                ..Default::default()
            };
            self.vmfd
                .hvcall(&mut args)
                .map_err(|e| ErrorInner::RegisterCpuid(e.into()))?;
        }

        let caps = {
            let mut cpuid_error = None;
            let cpuid_caps = virt::PartitionCapabilities::from_cpuid(
                self.config.processor_topology,
                &mut |function, index| {
                    self.bsp
                        .get_cpuid_values(function, index, 0, 0)
                        .unwrap_or_else(|err| {
                            cpuid_error.get_or_insert(err);
                            [0; 4]
                        })
                },
            );
            let mut caps = match (cpuid_caps, cpuid_error) {
                (Ok(caps), None) => caps,
                (result, error) => {
                    tracing::warn!(
                        error = error.as_ref().map(|err| err as &dyn std::error::Error),
                        capabilities_error = result
                            .err()
                            .as_ref()
                            .map(|err| err as &dyn std::error::Error),
                        "failed to query CPUID capabilities, falling back to partition properties; some features may be unavailable"
                    );
                    self.caps_from_properties()?
                }
            };
            caps.hv1 = self.config.hv_config.is_some();
            caps.hv1_reference_tsc_page = hv1_reference_tsc_page_supported(
                caps.hv1,
                self.config.isolation.isolation_type(),
                caps.hv1_reference_tsc_page,
            );
            caps.nested_virt = self.config.nested_virt;
            caps.xsaves_state_bv_broken = true;
            caps.can_freeze_time = true;
            caps
        };

        let apic_id_map: Vec<_> = self
            .config
            .processor_topology
            .vps_arch()
            .map(|vp| vp.apic_id)
            .collect();

        let isolation = match self.isolation {
            MshvProtoPartitionIsolation::None => MshvIsolationState::None,
            MshvProtoPartitionIsolation::Snp {
                config,
                disable_cpuid_offload,
            } => MshvIsolationState::Snp(SnpPartitionState::with_config(
                disable_cpuid_offload,
                config,
            )),
        };
        let inner = Arc::new(MshvPartitionInner {
            vmfd: self.vmfd,
            bsp_vcpufd: self.bsp,
            memory: Default::default(),
            gm: config.guest_memory.clone(),
            mem_layout: config.mem_layout.clone(),
            vps: self.vps,
            irq_routes: Default::default(),
            gsi_states: Mutex::new(Box::new(
                [crate::irqfd::GsiState::Unallocated; crate::irqfd::NUM_GSIS],
            )),
            caps,
            synic_ports: Default::default(),
            software_devices: (0..u16::BITS - self.vtl_mask.leading_zeros())
                .map(|_| ApicSoftwareDevices::new(apic_id_map.clone()))
                .collect(),
            isolation,
            time_frozen: Mutex::new(true),
            reset_with_scrub: false.into(),
            vtl_mask: self.vtl_mask,
            vtl_quiescing: false.into(),
            vtl_update_lock: Mutex::new(()),
            vtl_run_lock: RwLock::new(()),
            vtl_configuration_failed: false.into(),
        });
        inner.add_snp_vmsa_mapping()?;

        let partition = MshvPartition {
            synic_ports: Arc::new(virt::synic::SynicPorts::new(inner.clone())),
            inner,
        };

        let vps = self
            .config
            .processor_topology
            .vps()
            .map(|vp| MshvProcessorBinder {
                partition: partition.inner.clone(),
                vpindex: vp.vp_index,
                vcpufd: None,
                snp: None,
            })
            .collect();

        Ok((partition, vps))
    }
}

impl virt::Partition for MshvPartition {
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        self.inner.isolation.initial_vp_state_source()
    }

    fn supports_time_control(&self) -> Option<&dyn virt::PartitionTimeControl> {
        Some(self)
    }

    fn supports_initial_page_acceptance(
        &self,
    ) -> Option<&dyn virt::AcceptInitialPages<Error = Error>> {
        self.inner.isolation.snp().is_some().then_some(self)
    }

    fn supports_reset(&self) -> Option<&dyn virt::ResetPartition<Error = Error>> {
        // TODO: Support resetting SNP launch state and rebuilding the protected
        // guest before advertising reset support.
        (self.inner.isolation.snp().is_none() && self.inner.vtl_mask == 1).then_some(self)
    }

    fn doorbell_registration(
        self: &Arc<Self>,
        minimum_vtl: Vtl,
    ) -> Option<Arc<dyn DoorbellRegistration>> {
        // MSHV_IOEVENTFD does not carry a minimum-VTL filter.
        (minimum_vtl == Vtl::Vtl0).then(|| self.clone() as Arc<dyn DoorbellRegistration>)
    }

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.inner.caps
    }

    fn request_msi(&self, vtl: Vtl, request: MsiRequest) {
        self.inner.request_msi_vtl(vtl.into(), request)
    }

    fn as_signal_msi(&self, vtl: Vtl) -> Option<Arc<dyn SignalMsi>> {
        (self.inner.vtl_mask & (1 << vtl as u8) != 0).then(|| {
            Arc::new(VtlMsiTarget {
                partition: self.inner.clone(),
                vtl: vtl.into(),
            }) as Arc<dyn SignalMsi>
        })
    }

    fn irqfd(&self) -> Option<Arc<dyn virt::irqfd::IrqFd>> {
        Some(Arc::new(crate::irqfd::MshvIrqFd::new(self.inner.clone())))
    }

    fn request_yield(&self, vp_index: VpIndex) {
        let vp = self.inner.vp(vp_index);
        if vp.needs_yield.request_yield() {
            let thread = vp.thread.read();
            if let Some(thread) = *thread {
                if thread != Pthread::current() {
                    thread
                        .signal(libc::SIGRTMIN())
                        .expect("thread cancel signal failed");
                }
            }
        }
    }
}

impl virt::X86Partition for MshvPartition {
    fn ioapic_routing(&self) -> Arc<dyn virt::irqcon::IoApicRouting> {
        self.inner.clone()
    }

    fn pulse_lint(&self, vp_index: VpIndex, vtl: Vtl, lint: u8) {
        // TODO: Implement LINT injection for non-isolated MSHV partitions.
        //
        // The legacy PIC/PIT are temporarily attached for direct-boot TSC
        // calibration, but MSHV isolated VPs cannot receive PIC ExtINT through
        // LINT0. The guest must route runtime interrupts through the IOAPIC/MSI
        // path; PIC-dependent isolated guests are not supported.
        tracelimit::warn_ratelimited!(?vp_index, ?vtl, lint, "ignored lint pulse");
    }
}

impl MshvPartition {
    /// Accesses a native VTL register bank while the VP run threads are stopped.
    pub fn access_vtl_state(&self, vtl: VtlId) -> MshvVmStateAccess<'_> {
        MshvVmStateAccess::new(self, vtl)
    }

    /// Queries tracked native VTL state. Stop all VP run threads first.
    pub fn vtl_state(&self) -> Result<crate::vtl::PartitionVtlState, Error> {
        self.inner
            .vmfd
            .vtl_state()
            .map_err(|error| ErrorInner::Vtl(error).into())
    }

    /// Enables an allowed native VTL, quiescing VP runs during the ioctl.
    pub fn enable_vtl(
        &self,
        vtl: VtlId,
        flags: hvdef::hypercall::EnablePartitionVtlFlags,
    ) -> Result<(), Error> {
        self.inner
            .enable_guest_vtl(vtl, flags)
            .map_err(|error| ErrorInner::Vtl(VtlError::Hypervisor(error)).into())
    }

    /// Updates lower-VTL permissions. Stop all VPs first; failures report the
    /// committed prefix and must not be retried as if no pages were changed.
    pub fn modify_vtl_protection(
        &self,
        vtl: VtlId,
        pages: &[u64],
        flags: hvdef::HvMapGpaFlags,
    ) -> Result<(), crate::vtl::ProtectionError> {
        self.inner.vmfd.modify_vtl_protection(vtl, pages, flags)
    }

    pub(super) fn reset_arch_state(&self, scrubbed: bool) -> Result<(), Error> {
        use virt::x86::vm::AccessVmState;

        let bsp_vp_info = &self.inner.vps[0].vp_info;
        if scrubbed {
            if cfg!(debug_assertions) {
                self.access_state(Vtl::Vtl0).check_reset_all(bsp_vp_info);
            }
        } else {
            self.access_state(Vtl::Vtl0)
                .reset_all(bsp_vp_info)
                .map_err(|e| ErrorInner::ResetState(Box::new(e)))?;
        }

        Ok(())
    }
}

impl Hv1 for MshvPartition {
    type Error = Error;
    type Device = ApicSoftwareDevice;

    fn reference_time_source(&self) -> Option<ReferenceTimeSource> {
        Some(ReferenceTimeSource::from(self.inner.clone() as Arc<_>))
    }

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn virt::DeviceBuilder<Device = Self::Device, Error = Self::Error>> {
        Some(self)
    }

    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>> {
        if self.inner.caps.nested_virt {
            anyhow::bail!("synic ports are not supported with nested virtualization on MSHV");
        }
        Ok(self.synic_ports.clone())
    }
}

impl virt::DeviceBuilder for MshvPartition {
    fn build(&self, vtl: Vtl, device_id: u64) -> Result<Self::Device, Self::Error> {
        if self.inner.vtl_mask & (1 << vtl as u8) == 0 {
            return Err(ErrorInner::NotSupported.into());
        }
        Ok(self.inner.software_devices[vtl as usize]
            .new_device(
                Arc::new(VtlMsiTarget {
                    partition: self.inner.clone(),
                    vtl: vtl.into(),
                }),
                device_id,
            )
            .map_err(ErrorInner::NewDevice)?)
    }
}

impl MshvPartitionInner {
    fn request_msi_vtl(&self, vtl: u8, request: MsiRequest) {
        if self.vtl_mask & (1 << vtl) == 0 {
            tracelimit::error_ratelimited!(vtl, "MSI targets an unsupported VTL");
            return;
        }
        if vtl == 0 {
            return self.request_msi(request);
        }
        let (address, data) = request.as_x86();
        let input = hvdef::hypercall::AssertVirtualInterrupt {
            partition_id: 0,
            interrupt_control: request.hv_x86_interrupt_control(),
            destination_address: address.virt_destination().into(),
            requested_vector: data.vector().into(),
            target_vtl: vtl,
            rsvd0: 0,
            rsvd1: 0,
        };
        let mut args = mshv_bindings::mshv_root_hvcall {
            code: hvdef::HypercallCode::HvCallAssertVirtualInterrupt.0,
            in_sz: size_of_val(&input) as u16,
            in_ptr: std::ptr::from_ref(&input) as u64,
            ..Default::default()
        };
        if let Err(error) = self.vmfd.hvcall(&mut args) {
            tracelimit::warn_ratelimited!(
                vtl,
                error = &error as &dyn std::error::Error,
                "failed to request MSI"
            );
        }
    }

    fn request_msi(&self, request: MsiRequest) {
        let (address, data) = request.as_x86();
        let control = request.hv_x86_interrupt_control();
        let mshv_req = InterruptRequest {
            interrupt_type: control.interrupt_type().0,
            apic_id: address.virt_destination().into(),
            vector: data.vector().into(),
            level_triggered: control.x86_level_triggered(),
            logical_destination_mode: control.x86_logical_destination_mode(),
            long_mode: false,
        };

        if let Err(err) = self.vmfd.request_virtual_interrupt(&mshv_req) {
            tracelimit::warn_ratelimited!(
                address = request.address,
                data = request.data,
                error = &err as &dyn std::error::Error,
                "failed to request msi"
            );
        }
    }
}

struct VtlMsiTarget {
    partition: Arc<MshvPartitionInner>,
    vtl: u8,
}

impl SignalMsi for VtlMsiTarget {
    fn signal_msi(&self, _devid: Option<u32>, address: u64, data: u32) {
        self.partition
            .request_msi_vtl(self.vtl, MsiRequest { address, data });
    }
}

impl SignalMsi for MshvPartitionInner {
    fn signal_msi(&self, _devid: Option<u32>, address: u64, data: u32) {
        self.request_msi(MsiRequest { address, data });
    }
}

impl virt::irqcon::IoApicRouting for MshvPartitionInner {
    fn set_irq_route(&self, irq: u8, request: Option<MsiRequest>) {
        self.irq_routes.set_irq_route(irq, request)
    }

    fn assert_irq(&self, irq: u8) {
        self.irq_routes
            .assert_irq(irq, |request| self.request_msi(request))
    }
}

// ---------------------------------------------------------------------------
// Processor binding and run loop
// ---------------------------------------------------------------------------

impl virt::BindProcessor for MshvProcessorBinder {
    type Processor<'a>
        = MshvProcessor<'a>
    where
        Self: 'a;
    type Error = Error;

    fn bind(&mut self) -> Result<Self::Processor<'_>, Self::Error> {
        let inner = &self.partition.vps[self.vpindex.index() as usize];

        let vcpufd = if self.vpindex.is_bsp() {
            &self.partition.bsp_vcpufd
        } else {
            if self.vcpufd.is_none() {
                let vcpufd = self
                    .partition
                    .vmfd
                    .create_vcpu(u8::try_from(self.vpindex.index()).expect("validated above"))
                    .map_err(|e| ErrorInner::CreateVcpu(e.into()))?;
                self.vcpufd = Some(vcpufd);
            }
            self.vcpufd.as_ref().unwrap()
        };

        let reg_page_ptr = if self.partition.isolation.snp().is_some() {
            None
        } else {
            Some(
                vcpufd
                    .get_vp_reg_page()
                    .ok_or(ErrorInner::MissingRegisterPage)?
                    .0
                    .cast::<HvX64RegisterPage>(),
            )
        };

        let runner = MshvVpRunner {
            vcpufd,
            reg_page: reg_page_ptr,
            ghcb_page: if self.partition.isolation.snp().is_some() {
                if self.snp.is_none() {
                    self.snp = Some(SnpVpState::new(vcpufd)?);
                }
                self.snp.as_mut().map(SnpVpState::page_ptr)
            } else {
                None
            },
            native_registers: None,
        };

        let this = MshvProcessor {
            partition: &self.partition,
            inner,
            vpindex: self.vpindex,
            runner,
            deliverability_notifications: vec![
                HvDeliverabilityNotificationsRegister::new();
                inner.message_queues.len()
            ],
        };

        if this.partition.isolation.snp().is_none() {
            this.finish_reset()?;
        }

        Ok(this)
    }
}

impl MshvProcessor<'_> {
    /// Accesses a native VTL register bank without changing execution VTL.
    pub fn access_vtl_state(&mut self, vtl: VtlId) -> MshvVpStateAccess<'_> {
        MshvVpStateAccess::new(self, vtl)
    }

    /// Queries this stopped VP's authoritative native VTL sets.
    pub fn vtl_state(&self) -> Result<crate::vtl::VpVtlState, Error> {
        self.runner
            .vcpufd
            .vtl_state()
            .map_err(|error| ErrorInner::Vtl(error).into())
    }

    /// Creates a native secure VTL context on this stopped VP.
    pub fn enable_vtl(
        &mut self,
        vtl: VtlId,
        context: &hvdef::hypercall::InitialVpContextX64,
    ) -> Result<(), Error> {
        self.runner
            .flush_native_registers(self.vpindex)
            .map_err(ErrorInner::Register)?;
        self.runner
            .vcpufd
            .enable_vtl(vtl, context)
            .map_err(ErrorInner::Vtl)?;
        Ok(())
    }

    /// Starts an enabled VTL with the supplied initial context.
    pub fn start_vtl(
        &mut self,
        vtl: VtlId,
        context: &hvdef::hypercall::InitialVpContextX64,
    ) -> Result<(), Error> {
        self.runner
            .flush_native_registers(self.vpindex)
            .map_err(ErrorInner::Register)?;
        self.runner
            .vcpufd
            .start_vtl(vtl, context)
            .map_err(ErrorInner::Vtl)?;
        self.runner.native_registers = None;
        Ok(())
    }

    /// Discards a secure VP VTL while retaining its partition-level enablement.
    pub fn disable_vtl(&mut self, vtl: VtlId) -> Result<(), Error> {
        self.runner
            .flush_native_registers(self.vpindex)
            .map_err(ErrorInner::Register)?;
        self.runner
            .vcpufd
            .disable_vtl(vtl)
            .map_err(ErrorInner::Vtl)?;
        self.runner.native_registers = None;
        Ok(())
    }

    /// Selects an enabled native VTL for the next resume. The caller must own
    /// the stopped VP; guest VTL call/return remains hypervisor-managed.
    pub fn switch_vtl(&mut self, vtl: VtlId) -> Result<(), Error> {
        self.runner
            .flush_native_registers(self.vpindex)
            .map_err(ErrorInner::Register)?;
        self.runner
            .vcpufd
            .switch_vtl(vtl)
            .map_err(ErrorInner::Vtl)?;
        Ok(())
    }

    fn reset_apic(&self) -> Result<(), Error> {
        let apic_base =
            virt::vp::Apic::at_reset(&self.partition.caps, &self.inner.vp_info).apic_base;
        let regs = &[
            HvRegisterAssoc::from((
                HvX64RegisterName::InitialApicId,
                u64::from(self.inner.vp_info.apic_id),
            )),
            HvRegisterAssoc::from((HvX64RegisterName::ApicBase, apic_base)),
            HvRegisterAssoc::from((
                HvX64RegisterName::ApicId,
                u64::from(self.inner.vp_info.apic_id),
            )),
        ];
        let reg_count = if self.partition.caps.x2apic { 2 } else { 3 };
        self.runner
            .vcpufd
            .set_hvdef_regs(&regs[..reg_count])
            .map_err(ErrorInner::Register)?;
        Ok(())
    }

    pub(super) fn finish_reset(&self) -> Result<(), Error> {
        // Like WHP, fix up architectural CS and TSC at creation and after scrub.
        let registers = virt::vp::Registers::at_reset(&self.partition.caps, &self.inner.vp_info);
        let tsc = virt::vp::Tsc::at_reset(&self.partition.caps, &self.inner.vp_info);
        self.runner
            .vcpufd
            .set_hvdef_regs(&[
                HvRegisterAssoc::from((
                    HvX64RegisterName::Cs,
                    hvdef::HvX64SegmentRegister::from(registers.cs),
                )),
                HvRegisterAssoc::from((HvX64RegisterName::Tsc, tsc.value)),
            ])
            .map_err(ErrorInner::Register)?;
        self.reset_apic()
    }

    async fn emulate(
        &mut self,
        message: &HvMessage,
        devices: &impl CpuIo,
        interruption_pending: bool,
    ) -> Result<(), VpHaltReason> {
        let emu_mem = virt_support_x86emu::emulate::EmulatorMemoryAccess {
            gm: &self.partition.gm,
            kx_gm: &self.partition.gm,
            ux_gm: &self.partition.gm,
        };

        let vtl = self.runner.active_vtl();
        let vcpufd = self.runner.vcpufd;
        let (reg_page, extra_registers) = self.runner.emulation_registers();
        let mut support = MshvEmulationState {
            partition: self.partition,
            vcpufd,
            reg_page,
            extra_registers,
            vtl,
            vp_index: self.vpindex,
            message,
            interruption_pending,
        };
        virt_support_x86emu::emulate::emulate(&mut support, &emu_mem, devices).await
    }

    pub(crate) async fn handle_exit(
        &mut self,
        exit: &HvMessage,
        dev: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        if self.partition.isolation.snp().is_some() {
            return self.handle_snp_exit(exit, dev).await;
        }

        if self.partition.vtl_mask != 1
            && matches!(
                exit.header.typ,
                HvMessageType::HvMessageTypeUnrecoverableException
                    | HvMessageType::HvMessageTypeX64IoPortIntercept
                    | HvMessageType::HvMessageTypeUnmappedGpa
                    | HvMessageType::HvMessageTypeGpaIntercept
                    | HvMessageType::HvMessageTypeSynicSintDeliverable
                    | HvMessageType::HvMessageTypeHypercallIntercept
            )
        {
            let header = exit.as_message::<hvdef::HvX64InterceptMessageHeader>();
            let vtl = VtlId::try_from(header.execution_state.vtl())
                .map_err(|error| dev.fatal_error(Box::new(error)))?;
            if self.partition.vtl_mask & vtl.mask() == 0 {
                return Err(dev.fatal_error(Box::new(Error::from(
                    ErrorInner::InvalidConfiguration(
                        "exit reported a VTL outside the creation mask",
                    ),
                ))));
            }
            self.runner.native_registers = Some(
                crate::vtl::RegisterCache::read(self.runner.vcpufd, self.vpindex.index(), vtl)
                    .map_err(|error| dev.fatal_error(Box::new(error)))?,
            );
        }

        match exit.header.typ {
            HvMessageType::HvMessageTypeUnrecoverableException => {
                let vtl = Vtl::try_from(self.runner.active_vtl().value())
                    .map_err(|error| dev.fatal_error(Box::new(error)))?;
                return Err(VpHaltReason::TripleFault { vtl });
            }
            HvMessageType::HvMessageTypeX64IoPortIntercept => {
                self.handle_io_port_intercept(exit, dev).await?;
            }
            HvMessageType::HvMessageTypeUnmappedGpa | HvMessageType::HvMessageTypeGpaIntercept => {
                self.handle_mmio_intercept(exit, dev).await?;
            }
            HvMessageType::HvMessageTypeSynicSintDeliverable => {
                tracing::trace!("SYNIC_SINT_DELIVERABLE");
                let info = exit.as_message::<hvdef::HvX64SynicSintDeliverableMessage>();
                self.handle_sint_deliverable(
                    self.runner.active_vtl().value(),
                    info.deliverable_sints,
                )
                .map_err(|error| dev.fatal_error(Box::new(error)))?;
            }
            HvMessageType::HvMessageTypeHypercallIntercept => {
                tracing::trace!("HYPERCALL_INTERCEPT");
                self.handle_hypercall_intercept(exit)?;
            }
            HvMessageType::HvMessageTypeX64ApicEoi => {
                let msg = exit.as_message::<hvdef::HvX64ApicEoiMessage>();
                dev.handle_eoi(msg.interrupt_vector);
            }
            exit_type => {
                return Err(
                    dev.fatal_error(anyhow::anyhow!("unhandled MSHV exit {exit_type:?}").into())
                );
            }
        }
        Ok(())
    }

    async fn handle_io_port_intercept(
        &mut self,
        message: &HvMessage,
        devices: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64IoPortInterceptMessage>();
        let access_info = info.access_info;

        if access_info.string_op() || access_info.rep_prefix() {
            let interruption_pending = info.header.execution_state.interruption_pending();
            self.emulate(message, devices, interruption_pending).await?
        } else {
            let mut ret_rax = info.rax;
            virt_support_x86emu::emulate::emulate_io(
                self.vpindex,
                info.header.intercept_access_type == hvdef::HvInterceptAccessType::WRITE,
                info.port_number,
                &mut ret_rax,
                access_info.access_size(),
                devices,
            )
            .await;

            let insn_len = info.header.instruction_len() as u64;

            let rp = self.runner.reg_page();
            rp.gp_registers[x86emu::Gp::RAX as usize] = ret_rax;
            rp.rip = info.header.rip + insn_len;
            rp.dirty.set_general_purpose(true);
            rp.dirty.set_instruction_pointer(true);
        }

        Ok(())
    }

    async fn handle_mmio_intercept(
        &mut self,
        message: &HvMessage,
        devices: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64MemoryInterceptMessage>();
        let interruption_pending = info.header.execution_state.interruption_pending();
        self.emulate(message, devices, interruption_pending).await
    }

    fn handle_hypercall_intercept(&mut self, message: &HvMessage) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64HypercallInterceptMessage>();
        let is_64bit =
            info.header.execution_state.cr0_pe() && info.header.execution_state.efer_lma();
        let mut handler = MshvHypercallHandler {
            partition: self.partition,
            vcpufd: self.runner.vcpufd,
            vtl: self.runner.active_vtl(),
            reg_page: self.runner.reg_page(),
            caller_vp: self.vpindex,
            isolated: false,
            modified_gp: 0,
            modified_xmm: 0,
        };

        MshvHypercallHandler::DISPATCHER.dispatch(
            &self.partition.gm,
            X64RegisterIo::new(&mut handler, is_64bit, true),
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// x86 emulation support
// ---------------------------------------------------------------------------

struct MshvEmulationState<'a> {
    partition: &'a MshvPartitionInner,
    vcpufd: &'a VcpuFd,
    reg_page: &'a mut HvX64RegisterPage,
    extra_registers: Option<&'a mut crate::vtl::ExtraRegisters>,
    vtl: VtlId,
    vp_index: VpIndex,
    message: &'a HvMessage,
    interruption_pending: bool,
}

impl EmulatorSupport for MshvEmulationState<'_> {
    fn vp_index(&self) -> VpIndex {
        self.vp_index
    }

    fn vendor(&self) -> x86defs::cpuid::Vendor {
        self.partition.caps.vendor
    }

    fn gp(&mut self, reg: x86emu::Gp) -> u64 {
        self.reg_page.gp_registers[reg as usize]
    }

    fn set_gp(&mut self, reg: x86emu::Gp, v: u64) {
        self.reg_page.gp_registers[reg as usize] = v;
        self.reg_page.dirty.set_general_purpose(true);
    }

    fn rip(&mut self) -> u64 {
        self.reg_page.rip
    }

    fn set_rip(&mut self, v: u64) {
        self.reg_page.rip = v;
        self.reg_page.dirty.set_instruction_pointer(true);
    }

    fn segment(&mut self, reg: x86emu::Segment) -> SegmentRegister {
        virt::x86::SegmentRegister::from(self.reg_page.segment[reg as usize]).into()
    }

    fn efer(&mut self) -> u64 {
        self.reg_page.efer
    }

    fn cr0(&mut self) -> u64 {
        self.reg_page.cr0
    }

    fn rflags(&mut self) -> RFlags {
        RFlags::from(self.reg_page.rflags)
    }

    fn set_rflags(&mut self, v: RFlags) {
        self.reg_page.rflags = v.into();
        self.reg_page.dirty.set_flags(true);
    }

    fn xmm(&mut self, reg: usize) -> u128 {
        assert!(reg < 16);
        if reg < 6 {
            self.reg_page.xmm[reg]
        } else if let Some(extra) = &self.extra_registers {
            extra.xmm[reg - 6]
        } else {
            let name = HvX64RegisterName(HvX64RegisterName::Xmm0.0 + reg as u32);
            let mut assoc = [HvRegisterAssoc::from((name, 0u128))];
            let _ = self.vcpufd.get_hvdef_regs(&mut assoc);
            assoc[0].value.as_u128()
        }
    }

    fn set_xmm(&mut self, reg: usize, value: u128) {
        assert!(reg < 16);
        if reg < 6 {
            self.reg_page.xmm[reg] = value;
            self.reg_page.dirty.set_xmm(true);
        } else if let Some(extra) = &mut self.extra_registers {
            extra.xmm[reg - 6] = value;
            extra.xmm_dirty = true;
        } else {
            let name = HvX64RegisterName(HvX64RegisterName::Xmm0.0 + reg as u32);
            let assoc = [HvRegisterAssoc::from((name, value))];
            self.vcpufd.set_hvdef_regs(&assoc).unwrap();
        }
    }

    fn flush(&mut self) {}

    fn instruction_bytes(&self) -> &[u8] {
        match self.message.header.typ {
            HvMessageType::HvMessageTypeGpaIntercept
            | HvMessageType::HvMessageTypeUnmappedGpa
            | HvMessageType::HvMessageTypeUnacceptedGpa => {
                let info = self
                    .message
                    .as_message::<hvdef::HvX64MemoryInterceptMessage>();
                &info.instruction_bytes[..info.instruction_byte_count as usize]
            }
            HvMessageType::HvMessageTypeX64IoPortIntercept => {
                let info = self
                    .message
                    .as_message::<hvdef::HvX64IoPortInterceptMessage>();
                &info.instruction_bytes[..info.instruction_byte_count as usize]
            }
            _ => unreachable!(),
        }
    }

    fn physical_address(&self) -> Option<u64> {
        match self.message.header.typ {
            HvMessageType::HvMessageTypeGpaIntercept
            | HvMessageType::HvMessageTypeUnmappedGpa
            | HvMessageType::HvMessageTypeUnacceptedGpa => {
                let info = self
                    .message
                    .as_message::<hvdef::HvX64MemoryInterceptMessage>();
                Some(info.guest_physical_address)
            }
            _ => None,
        }
    }

    fn initial_gva_translation(
        &mut self,
    ) -> Option<virt_support_x86emu::emulate::InitialTranslation> {
        match self.message.header.typ {
            HvMessageType::HvMessageTypeGpaIntercept
            | HvMessageType::HvMessageTypeUnmappedGpa
            | HvMessageType::HvMessageTypeUnacceptedGpa => {}
            _ => return None,
        }

        let message = self
            .message
            .as_message::<hvdef::HvX64MemoryInterceptMessage>();

        if !message.memory_access_info.gva_gpa_valid() {
            return None;
        }

        if let Ok(translate_mode) = TranslateMode::try_from(message.header.intercept_access_type) {
            Some(virt_support_x86emu::emulate::InitialTranslation {
                gva: message.guest_virtual_address,
                gpa: message.guest_physical_address,
                translate_mode,
            })
        } else {
            None
        }
    }

    fn interruption_pending(&self) -> bool {
        self.interruption_pending
    }

    fn check_vtl_access(
        &mut self,
        gpa: u64,
        mode: TranslateMode,
    ) -> Result<(), virt_support_x86emu::emulate::EmuCheckVtlAccessError> {
        use virt_support_x86emu::emulate::EmuCheckVtlAccessError;

        if self.partition.vtl_mask != 1 && self.is_gpa_mapped(gpa, false) {
            // Translation (including an initial intercept translation) holds
            // the target VP's TLB lock until its next resume.
            let flags = match mode {
                TranslateMode::Read => hvdef::HvMapGpaFlags::new().with_readable(true),
                TranslateMode::Write => hvdef::HvMapGpaFlags::new()
                    .with_readable(true)
                    .with_writable(true),
                TranslateMode::Execute => {
                    if self
                        .reg_page
                        .instruction_emulation_hints
                        .mbec_user_execute_control()
                    {
                        hvdef::HvMapGpaFlags::new().with_user_executable(true)
                    } else {
                        hvdef::HvMapGpaFlags::new().with_kernel_executable(true)
                    }
                }
            };
            if let Some((vtl, denied_flags)) =
                crate::vtl::check_access(self.vcpufd, self.vtl, gpa, flags)
                    .map_err(|error| EmuCheckVtlAccessError::Failed(Box::new(error)))?
            {
                return Err(EmuCheckVtlAccessError::Intercept {
                    target_vtl: vtl.value(),
                    denied_flags,
                });
            }
        }
        Ok(())
    }

    fn translate_gva(
        &mut self,
        gva: u64,
        mode: TranslateMode,
    ) -> Result<EmuTranslateResult, EmuTranslateError> {
        if self.partition.caps.nested_virt || self.partition.vtl_mask != 1 {
            let mut flags =
                hvdef::hypercall::TranslateGvaControlFlagsX64::new().with_set_page_table_bits(true);
            if self.partition.vtl_mask != 1 {
                flags.set_input_vtl(self.vtl.input());
                flags.set_tlb_flush_inhibit(true);
            }
            match mode {
                TranslateMode::Read => flags.set_validate_read(true),
                TranslateMode::Write => {
                    flags.set_validate_read(true);
                    flags.set_validate_write(true);
                }
                TranslateMode::Execute => flags.set_validate_execute(true),
            }

            match self.vcpufd.translate_gva(gva, flags.into()) {
                Ok((gpa, result)) => {
                    // SAFETY: The kernel initialized the u64 view of this union.
                    let result =
                        hvdef::hypercall::TranslateGvaResult::from(unsafe { result.as_uint64 });
                    let code = hvdef::hypercall::TranslateGvaResultCode(result.result_code());
                    if code == hvdef::hypercall::TranslateGvaResultCode::SUCCESS {
                        Ok(EmuTranslateResult {
                            gpa,
                            overlay_page: Some(result.overlay_page()),
                        })
                    } else {
                        // TODO: Use HvCallTranslateVirtualAddressEx when Kernel supports it
                        Err(EmuTranslateError {
                            code,
                            event_info: None,
                        })
                    }
                }
                Err(err) => {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        gva,
                        "failed to translate nested guest virtual address"
                    );
                    Err(EmuTranslateError {
                        code: hvdef::hypercall::TranslateGvaResultCode::INTERCEPT,
                        event_info: None,
                    })
                }
            }
        } else {
            emulate_translate_gva(self, gva, mode)
        }
    }

    fn inject_pending_event(&mut self, event_info: hvdef::HvX64PendingEvent) {
        if let Some(extra) = &mut self.extra_registers {
            extra.pending_event = Some(event_info);
            return;
        }
        self.vcpufd
            .set_hvdef_regs(&[
                HvRegisterAssoc::from((
                    HvX64RegisterName::PendingEvent0,
                    u128::from(event_info.reg_0),
                )),
                HvRegisterAssoc::from((
                    HvX64RegisterName::PendingEvent1,
                    u128::from(event_info.reg_1),
                )),
            ])
            .unwrap();
    }

    fn is_gpa_mapped(&self, gpa: u64, _write: bool) -> bool {
        self.partition
            .mem_layout
            .ram()
            .iter()
            .any(|r| r.range.contains_addr(gpa))
    }

    fn lapic_base_address(&self) -> Option<u64> {
        None
    }

    fn lapic_read(&mut self, _address: u64, _data: &mut [u8]) {
        unreachable!()
    }

    fn lapic_write(&mut self, _address: u64, _data: &[u8]) {
        unreachable!()
    }
}

impl TranslateGvaSupport for MshvEmulationState<'_> {
    fn guest_memory(&self) -> &GuestMemory {
        &self.partition.gm
    }

    fn acquire_tlb_lock(&mut self) {}

    fn registers(&mut self) -> TranslationRegisters {
        TranslationRegisters {
            cr0: self.reg_page.cr0,
            cr4: self.reg_page.cr4,
            efer: self.reg_page.efer,
            cr3: self.reg_page.cr3,
            rflags: self.reg_page.rflags,
            ss: virt::x86::SegmentRegister::from(
                self.reg_page.segment[x86emu::Segment::SS as usize],
            )
            .into(),
            encryption_mode: virt_support_x86emu::translate::EncryptionMode::None,
        }
    }
}

// ---------------------------------------------------------------------------
// Hypercall handler
// ---------------------------------------------------------------------------

impl hv1_hypercall::X64RegisterState for MshvHypercallHandler<'_> {
    fn rip(&mut self) -> u64 {
        self.reg_page.rip
    }

    fn set_rip(&mut self, rip: u64) {
        self.reg_page.rip = rip;
        self.reg_page.dirty.set_instruction_pointer(true);
    }

    fn gp(&mut self, n: hv1_hypercall::X64HypercallRegister) -> u64 {
        self.reg_page.gp_registers[n as usize]
    }

    fn set_gp(&mut self, n: hv1_hypercall::X64HypercallRegister, value: u64) {
        let index = n as usize;
        self.reg_page.gp_registers[index] = value;
        if self.isolated {
            self.modified_gp |= 1 << index;
        } else {
            self.reg_page.dirty.set_general_purpose(true);
        }
    }

    fn xmm(&mut self, n: usize) -> u128 {
        self.reg_page.xmm[n]
    }

    fn set_xmm(&mut self, n: usize, value: u128) {
        self.reg_page.xmm[n] = value;
        if self.isolated {
            self.modified_xmm |= 1 << n;
        } else {
            self.reg_page.dirty.set_xmm(true);
        }
    }
}

pub(crate) struct MshvHypercallHandler<'a> {
    pub(crate) partition: &'a MshvPartitionInner,
    vcpufd: &'a VcpuFd,
    vtl: VtlId,
    pub(crate) reg_page: &'a mut HvX64RegisterPage,
    pub(crate) caller_vp: VpIndex,
    isolated: bool,
    modified_gp: u16,
    modified_xmm: u8,
}

impl MshvHypercallHandler<'_> {
    pub(crate) fn caller_vtl(&self) -> hvdef::HvResult<Vtl> {
        self.vtl.value().try_into()
    }

    const DISPATCHER: hv1_hypercall::Dispatcher<Self> = hv1_hypercall::dispatcher!(
        Self,
        [
            hv1_hypercall::HvPostMessage,
            hv1_hypercall::HvSignalEvent,
            hv1_hypercall::HvRetargetDeviceInterrupt,
            hv1_hypercall::HvGetVpIndexFromApicId,
            hv1_hypercall::HvX64StartVirtualProcessor,
            hv1_hypercall::HvEnablePartitionVtl,
            hv1_hypercall::HvSetVpRegisters,
            hv1_hypercall::HvModifyVtlProtectionMask,
            hv1_hypercall::HvX64TranslateVirtualAddress,
            hv1_hypercall::HvX64TranslateVirtualAddressEx,
        ],
    );
}

impl hv1_hypercall::TranslateVirtualAddressX64 for MshvHypercallHandler<'_> {
    fn translate_virtual_address(
        &mut self,
        partition_id: u64,
        vp_index: u32,
        flags: hvdef::hypercall::TranslateGvaControlFlagsX64,
        gva_page: u64,
    ) -> hvdef::HvResult<hvdef::hypercall::TranslateVirtualAddressOutput> {
        let output =
            self.translate_guest_virtual_address(partition_id, vp_index, flags, gva_page)?;
        let result = output.translation_result.result;
        if result.result_code() == hvdef::hypercall::TranslateGvaResultCode::SUCCESS.0 {
            Ok(hvdef::hypercall::TranslateVirtualAddressOutput {
                translation_result: result,
                gpa_page: output.gpa_page,
            })
        } else {
            Ok(hvdef::hypercall::TranslateVirtualAddressOutput {
                translation_result: hvdef::hypercall::TranslateGvaResult::new()
                    .with_result_code(result.result_code()),
                gpa_page: 0,
            })
        }
    }
}

impl hv1_hypercall::TranslateVirtualAddressExX64 for MshvHypercallHandler<'_> {
    fn translate_virtual_address_ex(
        &mut self,
        partition_id: u64,
        vp_index: u32,
        flags: hvdef::hypercall::TranslateGvaControlFlagsX64,
        gva_page: u64,
    ) -> hvdef::HvResult<hvdef::hypercall::TranslateVirtualAddressExOutputX64> {
        self.translate_guest_virtual_address(partition_id, vp_index, flags, gva_page)
    }
}

impl MshvHypercallHandler<'_> {
    fn translate_guest_virtual_address(
        &mut self,
        partition_id: u64,
        vp_index: u32,
        flags: hvdef::hypercall::TranslateGvaControlFlagsX64,
        gva_page: u64,
    ) -> hvdef::HvResult<hvdef::hypercall::TranslateVirtualAddressExOutputX64> {
        if self.isolated || self.partition.vtl_mask == 1 {
            return Err(hvdef::HvError::InvalidHypercallCode);
        }
        let target = crate::vtl::translation_target(
            partition_id,
            vp_index,
            self.caller_vp.index(),
            self.vtl,
            flags,
            gva_page,
            self.partition.vtl_mask,
        )?;
        self.partition
            .with_quiesced_vtls(|| {
                let mut restore_tlb = None;
                if flags.tlb_flush_inhibit() {
                    // Acquire in the caller's bank before walking the lower VTL.
                    // This lock survives resume and is released by the guest.
                    let name = HvX64RegisterName(
                        HvX64RegisterName::VsmVpSecureConfigVtl0.0 + u32::from(target.value()),
                    );
                    let mut registers = [HvRegisterAssoc::from((name, 0u64))];
                    crate::vtl::get_registers(
                        self.vcpufd,
                        self.caller_vp.index(),
                        self.vtl,
                        &mut registers,
                    )?;
                    let config =
                        hvdef::HvRegisterVsmVpSecureVtlConfig::from(registers[0].value.as_u64());
                    if !config.tlb_locked() {
                        registers[0].value = u64::from(config.with_tlb_locked(true)).into();
                        if let Err(error) = crate::vtl::set_registers(
                            self.vcpufd,
                            self.caller_vp.index(),
                            self.vtl,
                            &registers,
                        ) {
                            if matches!(&error, crate::KernelError::Kernel(_)) {
                                self.partition
                                    .vtl_configuration_failed
                                    .store(true, std::sync::atomic::Ordering::Release);
                            }
                            return Err(error.into());
                        }
                        restore_tlb = Some((name, u64::from(config)));
                    }
                }
                let mut output = match crate::vtl::translate_gva(
                    self.vcpufd,
                    self.caller_vp.index(),
                    target,
                    flags,
                    gva_page,
                ) {
                    Ok(output) => output,
                    Err(error) => {
                        if let Some((name, old_config)) = restore_tlb {
                            let registers = [HvRegisterAssoc::from((name, old_config))];
                            if let Err(restore_error) = crate::vtl::set_registers(
                                self.vcpufd,
                                self.caller_vp.index(),
                                self.vtl,
                                &registers,
                            ) {
                                tracelimit::error_ratelimited!(
                                    ?error, ?restore_error,
                                    "failed to restore native guest TLB lock after translation error"
                                );
                                self.partition.vtl_configuration_failed
                                    .store(true, std::sync::atomic::Ordering::Release);
                                return Err(restore_error.into());
                            }
                        }
                        return Err(match error {
                            crate::KernelError::Hypercall {
                                error: hvdef::HvError::OperationFailed,
                                ..
                            } => VtlError::Hypervisor(hvdef::HvError::Timeout),
                            error => error.into(),
                        });
                    }
                };
                let event = crate::vtl::guest_translation_intercept(
                    self.vtl,
                    self.partition.vtl_mask,
                    &mut output,
                ).inspect_err(|_| {
                    self.partition.vtl_configuration_failed
                        .store(true, std::sync::atomic::Ordering::Release);
                })?;
                if let Some(event) = event {
                    let registers = [
                        HvRegisterAssoc::from((
                            HvX64RegisterName::PendingEvent0,
                            u128::from(event.reg_0),
                        )),
                        HvRegisterAssoc::from((
                            HvX64RegisterName::PendingEvent1,
                            u128::from(event.reg_1),
                        )),
                    ];
                    if let Err(error) = crate::vtl::set_registers(
                        self.vcpufd,
                        self.caller_vp.index(),
                        self.vtl,
                        &registers,
                    ) {
                        // A partial event write cannot safely be resumed.
                        self.partition
                            .vtl_configuration_failed
                            .store(true, std::sync::atomic::Ordering::Release);
                        return Err(error.into());
                    }
                    return Err(hvdef::HvError::Timeout.into());
                }
                Ok(output)
            })
            .map_err(|error| {
                tracelimit::warn_ratelimited!(
                    caller_vtl = ?self.vtl, ?target, gva_page,
                    error = &error as &dyn std::error::Error,
                    "native guest virtual-address translation failed"
                );
                error.guest_error()
            })
    }
}

impl hv1_hypercall::SetVpRegisters for MshvHypercallHandler<'_> {
    fn set_vp_registers(
        &mut self,
        partition_id: u64,
        vp_index: u32,
        vtl: Option<Vtl>,
        registers: &[HvRegisterAssoc],
    ) -> hv1_hypercall::HvRepResult {
        self.set_vp_registers_raw(partition_id, vp_index, vtl.into(), registers)
    }

    fn set_vp_registers_raw(
        &mut self,
        partition_id: u64,
        vp_index: u32,
        vtl: hvdef::hypercall::HvInputVtl,
        registers: &[HvRegisterAssoc],
    ) -> hv1_hypercall::HvRepResult {
        if self.isolated || self.partition.vtl_mask == 1 {
            return Err((hvdef::HvError::InvalidHypercallCode, 0));
        }
        let target = crate::vtl::vsm_config_target(
            partition_id,
            vp_index,
            self.caller_vp.index(),
            self.vtl,
            vtl,
            self.partition.vtl_mask,
        )
        .map_err(|error| {
            tracelimit::warn_ratelimited!(
                partition_id,
                vp_index,
                caller_vp = self.caller_vp.index(),
                caller_vtl = ?self.vtl,
                input_vtl = u8::from(vtl),
                ?error,
                "invalid native VSM register target"
            );
            (error, 0)
        })?;
        for (index, register) in registers.iter().enumerate() {
            if register.name != HvX64RegisterName::VsmPartitionConfig.into() {
                tracelimit::warn_ratelimited!(
                    ?target,
                    name = ?register.name,
                    "unsupported native register hypercall"
                );
                return Err((hvdef::HvError::InvalidParameter, index));
            }
            self.partition
                .configure_guest_vtl(self.vcpufd, self.caller_vp, target, register)
                .map_err(|error| {
                    tracelimit::warn_ratelimited!(
                        ?target,
                        error = &error as &dyn std::error::Error,
                        "guest VSM partition configuration failed"
                    );
                    (error.guest_error(), index)
                })?;
        }
        Ok(())
    }
}

impl hv1_hypercall::ModifyVtlProtectionMask for MshvHypercallHandler<'_> {
    fn modify_vtl_protection_mask(
        &mut self,
        partition_id: u64,
        map_flags: hvdef::HvMapGpaFlags,
        target_vtl: Option<Vtl>,
        gpa_pages: &[u64],
    ) -> hv1_hypercall::HvRepResult {
        self.modify_vtl_protection_mask_raw(partition_id, map_flags, target_vtl.into(), gpa_pages)
    }

    fn modify_vtl_protection_mask_raw(
        &mut self,
        partition_id: u64,
        map_flags: hvdef::HvMapGpaFlags,
        target_vtl: hvdef::hypercall::HvInputVtl,
        gpa_pages: &[u64],
    ) -> hv1_hypercall::HvRepResult {
        if self.isolated || self.partition.vtl_mask == 1 {
            return Err((hvdef::HvError::InvalidHypercallCode, 0));
        }
        let target = crate::vtl::vsm_config_target(
            partition_id,
            hvdef::HV_VP_INDEX_SELF,
            self.caller_vp.index(),
            self.vtl,
            target_vtl,
            self.partition.vtl_mask,
        )
        .map_err(|error| (error, 0))?;
        for page in gpa_pages {
            let is_ram = page.checked_mul(hvdef::HV_PAGE_SIZE).is_some_and(|gpa| {
                self.partition
                    .mem_layout
                    .ram()
                    .iter()
                    .any(|ram| ram.range.start() <= gpa && gpa < ram.range.end())
            });
            if !is_ram {
                tracelimit::warn_ratelimited!(
                    gpa_page = page,
                    "native VTL protection request references unmapped RAM"
                );
                return Err((hvdef::HvError::OperationDenied, 0));
            }
        }
        self.partition
            .with_quiesced_vtls(|| {
                let state = self
                    .partition
                    .retry_vtl_operation(|| self.partition.vmfd.vtl_state())?;
                if state.enabled_vtls & target.mask() == 0 {
                    return Err(hvdef::HvError::InvalidVtlState.into());
                }
                crate::vtl::release_host_access(&self.partition.vmfd, gpa_pages).map_err(Into::into)
            })
            .map_err(|error| {
                tracelimit::warn_ratelimited!(
                    ?target,
                    flags = u32::from(map_flags),
                    error = &error as &dyn std::error::Error,
                    "native VTL host-access release failed"
                );
                (error.guest_error(), 0)
            })?;
        // Retry at the original REP position. Releasing parent access is not a
        // guest permission update; Hyper-V must still validate and execute it.
        Err((hvdef::HvError::Timeout, 0))
    }
}

impl hv1_hypercall::EnablePartitionVtl for MshvHypercallHandler<'_> {
    fn enable_partition_vtl(
        &mut self,
        partition_id: u64,
        target_vtl: Vtl,
        flags: hvdef::hypercall::EnablePartitionVtlFlags,
    ) -> hvdef::HvResult<()> {
        self.enable_partition_vtl_by_id(partition_id, target_vtl.into(), flags)
    }

    fn enable_partition_vtl_by_id(
        &mut self,
        partition_id: u64,
        target_vtl: u8,
        flags: hvdef::hypercall::EnablePartitionVtlFlags,
    ) -> hvdef::HvResult<()> {
        if partition_id != hvdef::HV_PARTITION_ID_SELF {
            return Err(hvdef::HvError::InvalidPartitionId);
        }
        let vtl = VtlId::try_from(target_vtl).map_err(|_| hvdef::HvError::InvalidParameter)?;
        if vtl == VtlId::BASE || self.partition.vtl_mask & vtl.mask() == 0 {
            return Err(hvdef::HvError::AccessDenied);
        }
        self.partition.enable_guest_vtl(vtl, flags)
    }
}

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
    fn retry_vtl_operation<T>(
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

    fn with_quiesced_vtls<T>(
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

    fn enable_guest_vtl(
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

    fn configure_guest_vtl(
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

impl hv1_hypercall::GetVpIndexFromApicId for MshvHypercallHandler<'_> {
    fn get_vp_index_from_apic_id(
        &mut self,
        partition_id: u64,
        target_vtl: Vtl,
        apic_ids: &[u32],
        vp_indices: &mut [u32],
    ) -> hv1_hypercall::HvRepResult {
        get_vp_indices_from_apic_ids(partition_id, target_vtl, apic_ids, vp_indices, |apic_id| {
            self.partition
                .vps
                .iter()
                .find(|vp| vp.vp_info.apic_id == apic_id)
                .map(|vp| vp.vp_info.base.vp_index)
        })
    }
}

fn get_vp_indices_from_apic_ids(
    partition_id: u64,
    target_vtl: Vtl,
    apic_ids: &[u32],
    vp_indices: &mut [u32],
    mut lookup: impl FnMut(u32) -> Option<VpIndex>,
) -> hv1_hypercall::HvRepResult {
    if partition_id != hvdef::HV_PARTITION_ID_SELF {
        return Err((hvdef::HvError::InvalidPartitionId, 0));
    }
    if target_vtl != Vtl::Vtl0 {
        return Err((hvdef::HvError::InvalidParameter, 0));
    }

    for (i, (&apic_id, vp_index)) in apic_ids.iter().zip(vp_indices).enumerate() {
        *vp_index = lookup(apic_id)
            .ok_or((hvdef::HvError::InvalidParameter, i))?
            .index();
    }
    Ok(())
}

impl hv1_hypercall::StartVirtualProcessor<hvdef::hypercall::InitialVpContextX64>
    for MshvHypercallHandler<'_>
{
    fn start_virtual_processor(
        &mut self,
        partition_id: u64,
        target_vp: u32,
        target_vtl: Vtl,
        vp_context: &hvdef::hypercall::InitialVpContextX64,
    ) -> hvdef::HvResult<()> {
        if self.partition.isolation.snp().is_none() || partition_id != hvdef::HV_PARTITION_ID_SELF {
            return Err(hvdef::HvError::InvalidPartitionId);
        }
        if target_vtl != Vtl::Vtl0 {
            return Err(hvdef::HvError::InvalidParameter);
        }

        let target_vp = VpIndex::new(target_vp);
        if target_vp.is_bsp()
            || target_vp == self.caller_vp
            || target_vp.index() as usize >= self.partition.vps.len()
        {
            return Err(hvdef::HvError::InvalidVpIndex);
        }

        let vmsa_gpa = snp_start_vp_vmsa_gpa(vp_context).ok_or(hvdef::HvError::InvalidParameter)?;
        let vmsa_end = vmsa_gpa
            .checked_add(hvdef::HV_PAGE_SIZE)
            .ok_or(hvdef::HvError::InvalidParameter)?;
        if !self
            .partition
            .mem_layout
            .ram()
            .iter()
            .any(|range| range.range.contains(&MemoryRange::new(vmsa_gpa..vmsa_end)))
        {
            return Err(hvdef::HvError::InvalidParameter);
        }

        let request = mshv_bindings::mshv_sev_snp_ap_create {
            vp_id: u64::from(target_vp.index()),
            vmsa_gpa,
        };
        self.partition
            .vmfd
            .sev_snp_ap_create(&request)
            .map_err(|err| {
                tracelimit::error_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    target_vp = target_vp.index(),
                    vmsa_gpa,
                    "failed to handle SNP StartVirtualProcessor"
                );
                hvdef::HvError::InvalidVpState
            })
    }
}

impl hv1_hypercall::RetargetDeviceInterrupt for MshvHypercallHandler<'_> {
    fn retarget_interrupt(
        &mut self,
        device_id: u64,
        address: u64,
        data: u32,
        params: hv1_hypercall::HvInterruptParameters<'_>,
    ) -> hvdef::HvResult<()> {
        let target_processors = Vec::from_iter(params.target_processors);
        let vpci_params = vmcore::vpci_msi::VpciInterruptParameters {
            vector: params.vector,
            multicast: params.multicast,
            target_processors: &target_processors,
        };

        self.partition
            .software_devices
            .get(usize::from(self.vtl.value()))
            .ok_or(hvdef::HvError::InvalidParameter)?
            .retarget_interrupt(device_id, address, data, &vpci_params)
    }
}

// ---------------------------------------------------------------------------
// CPU feature lists
// ---------------------------------------------------------------------------

/// Processor features (bank 0) that we support exposing to guests.
fn supported_processor_features() -> hvdef::HvX64PartitionProcessorFeatures {
    hvdef::HvX64PartitionProcessorFeatures::new()
        .with_sse3_support(true)
        .with_lahf_sahf_support(true)
        .with_ssse3_support(true)
        .with_sse4_1_support(true)
        .with_sse4_2_support(true)
        .with_sse4a_support(true)
        .with_xop_support(true)
        .with_pop_cnt_support(true)
        .with_cmpxchg16b_support(true)
        .with_altmovcr8_support(true)
        .with_lzcnt_support(true)
        .with_mis_align_sse_support(true)
        .with_mmx_ext_support(true)
        .with_amd3d_now_support(true)
        .with_extended_amd3d_now_support(true)
        .with_page_1gb_support(true)
        .with_aes_support(true)
        .with_pclmulqdq_support(true)
        .with_pcid_support(true)
        .with_fma4_support(true)
        .with_f16c_support(true)
        .with_rd_rand_support(true)
        .with_rd_wr_fs_gs_support(true)
        .with_smep_support(true)
        .with_enhanced_fast_string_support(true)
        .with_bmi1_support(true)
        .with_bmi2_support(true)
        .with_movbe_support(true)
        .with_npiep1_support(true)
        .with_dep_x87_fpu_save_support(true)
        .with_rd_seed_support(true)
        .with_adx_support(true)
        .with_intel_prefetch_support(true)
        .with_smap_support(true)
        .with_hle_support(true)
        .with_rtm_support(true)
        .with_rdtscp_support(true)
        .with_clflushopt_support(true)
        .with_clwb_support(true)
        .with_sha_support(true)
        .with_x87_pointers_saved_support(true)
        .with_invpcid_support(true)
        .with_ibrs_support(true)
        .with_stibp_support(true)
        .with_ibpb_support(true)
        .with_unrestricted_guest_support(true)
        .with_mdd_support(true)
        .with_fast_short_rep_mov_support(true)
        .with_rdcl_no_support(true)
        .with_ibrs_all_support(true)
        .with_ssb_no_support(true)
        .with_rsb_a_no_support(true)
        .with_rd_pid_support(true)
        .with_umip_support(true)
        .with_mbs_no_support(true)
        .with_mb_clear_support(true)
        .with_taa_no_support(true)
        .with_tsx_ctrl_support(true)
}

/// Processor features (bank 1) that we support exposing to guests.
fn supported_processor_features1() -> hvdef::HvX64PartitionProcessorFeatures1 {
    hvdef::HvX64PartitionProcessorFeatures1::new()
        .with_a_count_m_count_support(true)
        .with_tsc_invariant_support(true)
        .with_cl_zero_support(true)
        .with_rdpru_support(true)
        .with_la57_support(true)
        .with_mbec_support(true)
        .with_nested_virt_support(true)
        .with_psfd_support(true)
        .with_cet_ss_support(true)
        .with_cet_ibt_support(true)
        .with_vmx_exception_inject_support(true)
        .with_umwait_tpause_support(true)
        .with_movdiri_support(true)
        .with_movdir64b_support(true)
        .with_cldemote_support(true)
        .with_serialize_support(true)
        .with_tsc_deadline_tmr_support(true)
        .with_tsc_adjust_support(true)
        .with_fz_l_rep_movsb(true)
        .with_fs_rep_stosb(true)
        .with_fs_rep_cmpsb(true)
        .with_tsx_ld_trk_support(true)
        .with_vmx_ins_outs_exit_info_support(true)
        .with_sbdr_ssdp_no_support(true)
        .with_fbsdp_no_support(true)
        .with_psdp_no_support(true)
        .with_fb_clear_support(true)
        .with_btc_no_support(true)
        .with_ibpb_rsb_flush_support(true)
        .with_stibp_always_on_support(true)
        .with_perf_global_ctrl_support(true)
        .with_npt_execute_only_support(true)
        .with_npt_ad_flags_support(true)
        .with_npt_1gb_page_support(true)
        .with_cmpccxadd_support(true)
        .with_prefetch_i_support(true)
        .with_sha512_support(true)
        .with_rfds_no_support(true)
        .with_rfds_clear_support(true)
        .with_sm3_support(true)
        .with_sm4_support(true)
}

/// XSAVE features that we support exposing to guests.
fn supported_xsave_features() -> hvdef::HvX64PartitionProcessorXsaveFeatures {
    hvdef::HvX64PartitionProcessorXsaveFeatures::new()
        .with_xsave_support(true)
        .with_xsaveopt_support(true)
        .with_avx_support(true)
        .with_avx2_support(true)
        .with_fma_support(true)
        .with_mpx_support(true)
        .with_avx512_support(true)
        .with_avx512_dq_support(true)
        .with_avx512_cd_support(true)
        .with_avx512_bw_support(true)
        .with_avx512_vl_support(true)
        .with_xsave_comp_support(true)
        .with_xsave_supervisor_support(true)
        .with_xcr1_support(true)
        .with_avx512_bitalg_support(true)
        .with_avx512_ifma_support(true)
        .with_avx512_vbmi_support(true)
        .with_avx512_vbmi2_support(true)
        .with_avx512_vnni_support(true)
        .with_gfni_support(true)
        .with_vaes_support(true)
        .with_avx512_vpopcntdq_support(true)
        .with_vpclmulqdq_support(true)
        .with_avx512_bf16_support(true)
        .with_avx512_vp2_intersect_support(true)
        .with_avx512_fp16_support(true)
        .with_xfd_support(true)
        .with_amx_tile_support(true)
        .with_amx_bf16_support(true)
        .with_amx_int8_support(true)
        .with_avx_vnni_support(true)
        .with_avx_ifma_support(true)
        .with_avx_ne_convert_support(true)
        .with_avx_vnni_int8_support(true)
        .with_avx_vnni_int16_support(true)
        .with_avx10_1_256_support(true)
        .with_avx10_1_512_support(true)
        .with_amx_fp16_support(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn native_vtl_configuration_advertises_required_privileges() {
        let legacy = nonisolated_synthetic_features(1);
        assert!(!legacy.access_vsm());
        assert!(!legacy.start_virtual_processor());

        let guest_vsm = nonisolated_synthetic_features(3);
        assert!(guest_vsm.access_vsm());
        assert!(guest_vsm.start_virtual_processor());

        let parent_managed = nonisolated_synthetic_features(0x8001);
        assert!(!parent_managed.access_vsm());
        assert!(parent_managed.start_virtual_processor());
    }

    #[test]
    fn can_disable_snp_cpuid_offloads() {
        let enabled = snp_vmgexit_offloads(false);
        let disabled = snp_vmgexit_offloads(true);
        assert!(SnpPartitionState::new(false).cpuid_offloads_enabled);
        assert!(!SnpPartitionState::new(true).cpuid_offloads_enabled);

        // SAFETY: These generated C unions contain the bitfield member used by
        // get_default_vmgexit_offload_features() and snp_vmgexit_offloads().
        unsafe {
            assert_eq!(enabled.__bindgen_anon_1.nae_cpuid(), 1);
            assert_eq!(enabled.__bindgen_anon_1.msr_cpuid(), 1);
            assert_eq!(disabled.__bindgen_anon_1.nae_cpuid(), 0);
            assert_eq!(disabled.__bindgen_anon_1.msr_cpuid(), 0);
            assert_eq!(
                disabled.__bindgen_anon_1.nae_rdmsr(),
                enabled.__bindgen_anon_1.nae_rdmsr()
            );
        }
    }

    #[test]
    fn disabling_snp_cpuid_offloads_requires_snp_isolation() {
        validate_snp_cpuid_offload_config(virt::IsolationType::Snp, true).unwrap();
        validate_snp_cpuid_offload_config(virt::IsolationType::None, false).unwrap();
        assert_eq!(
            validate_snp_cpuid_offload_config(virt::IsolationType::None, true)
                .unwrap_err()
                .to_string(),
            "invalid MSHV configuration: snp_disable_cpuid_offload requires SNP isolation"
        );
    }

    #[test]
    fn nested_virtualization_requires_hv_config() {
        validate_nested_virt_config(false, None).unwrap();
        validate_nested_virt_config(
            true,
            Some(&virt::HvConfig {
                allow_device_assignment: false,
                vtl2: None,
            }),
        )
        .unwrap();
        assert_eq!(
            validate_nested_virt_config(true, None)
                .unwrap_err()
                .to_string(),
            "invalid MSHV configuration: nested_virt requires hv_config"
        );
    }

    #[test]
    fn snp_does_not_report_reference_tsc_page_support() {
        assert!(!hv1_reference_tsc_page_supported(
            true,
            virt::IsolationType::Snp,
            true
        ));
        assert!(hv1_reference_tsc_page_supported(
            true,
            virt::IsolationType::None,
            true
        ));
        assert!(!hv1_reference_tsc_page_supported(
            false,
            virt::IsolationType::None,
            true
        ));
        assert!(!hv1_reference_tsc_page_supported(
            true,
            virt::IsolationType::None,
            false
        ));
    }

    #[test]
    fn apic_id_lookup_uses_vp_indices_and_reports_partial_completion() {
        let lookup = |apic_id| match apic_id {
            8 => Some(VpIndex::new(0)),
            12 => Some(VpIndex::new(1)),
            _ => None,
        };
        let mut output = [u32::MAX; 3];
        get_vp_indices_from_apic_ids(
            hvdef::HV_PARTITION_ID_SELF,
            Vtl::Vtl0,
            &[12, 8, 12],
            &mut output,
            lookup,
        )
        .unwrap();
        assert_eq!(output, [1, 0, 1]);

        output.fill(u32::MAX);
        assert_eq!(
            get_vp_indices_from_apic_ids(
                hvdef::HV_PARTITION_ID_SELF,
                Vtl::Vtl0,
                &[8, 9, 12],
                &mut output,
                lookup,
            ),
            Err((hvdef::HvError::InvalidParameter, 1)),
        );
        assert_eq!(output, [0, u32::MAX, u32::MAX]);
    }

    #[test]
    fn apic_id_lookup_rejects_other_partitions_and_vtls() {
        for (partition_id, vtl, error) in [
            (0, Vtl::Vtl0, hvdef::HvError::InvalidPartitionId),
            (
                hvdef::HV_PARTITION_ID_SELF,
                Vtl::Vtl1,
                hvdef::HvError::InvalidParameter,
            ),
            (
                hvdef::HV_PARTITION_ID_SELF,
                Vtl::Vtl2,
                hvdef::HvError::InvalidParameter,
            ),
        ] {
            let mut output = [u32::MAX];
            assert_eq!(
                get_vp_indices_from_apic_ids(partition_id, vtl, &[0], &mut output, |_| {
                    panic!("invalid target must not perform a lookup")
                }),
                Err((error, 0)),
            );
            assert_eq!(output, [u32::MAX]);
        }
    }

    #[test]
    fn snp_partition_creation_uses_isolation_flags() {
        let args = partition_create_args(
            &virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
                restricted_injection: true,
            }),
            Default::default(),
        )
        .unwrap();
        let pt_isolation = args.pt_isolation;
        let pt_num_cpu_fbanks = args.pt_num_cpu_fbanks;
        let pt_cpu_fbanks = args.pt_cpu_fbanks;
        let pt_disabled_xsave = args.pt_disabled_xsave;

        assert_eq!(pt_isolation, mshv_bindings::MSHV_PT_ISOLATION_SNP as u64);
        assert_ne!(args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_LAPIC, 0);
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_GPA_SUPER_PAGES,
            0
        );
        assert_ne!(args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_X2APIC, 0);
        assert_eq!(args.pt_flags & (3 << MSHV_PT_SNP_INJECTION_POLICY_SHIFT), 0);
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
            0
        );
        assert_eq!(
            pt_num_cpu_fbanks,
            mshv_bindings::MSHV_NUM_CPU_FEATURES_BANKS as u16
        );
        assert_eq!(
            pt_cpu_fbanks,
            [
                !u64::from(supported_processor_features()),
                !u64::from(supported_processor_features1()),
            ]
        );
        assert_eq!(pt_disabled_xsave, !u64::from(supported_xsave_features()));
    }

    #[test]
    fn ordinary_partition_creation_keeps_feature_banks() {
        let args = partition_create_args(
            &virt::ProtoPartitionIsolation::None,
            PartitionCreateOptions {
                smt: true,
                ..Default::default()
            },
        )
        .unwrap();
        let pt_isolation = args.pt_isolation;
        let pt_num_cpu_fbanks = args.pt_num_cpu_fbanks;

        assert_eq!(pt_isolation, mshv_bindings::MSHV_PT_ISOLATION_NONE as u64);
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
            0
        );
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_SMT_ENABLED_GUEST,
            0
        );
        assert_eq!(args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_X2APIC, 0);
        assert_eq!(args.pt_flags & (3 << MSHV_PT_SNP_INJECTION_POLICY_SHIFT), 0);
        assert_eq!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_NESTED_VIRTUALIZATION,
            0
        );
        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_GPA_SUPER_PAGES,
            0
        );
        assert_eq!(
            pt_num_cpu_fbanks,
            mshv_bindings::MSHV_NUM_CPU_FEATURES_BANKS as u16
        );
    }

    #[test]
    fn nested_partition_creation_sets_nested_virtualization_flag() {
        let args = partition_create_args(
            &virt::ProtoPartitionIsolation::None,
            PartitionCreateOptions {
                nested: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_ne!(
            args.pt_flags & 1 << mshv_bindings::MSHV_PT_BIT_NESTED_VIRTUALIZATION,
            0
        );
    }
}
