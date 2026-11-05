// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VM-level state access for mshv.
//!
//! VM-level HV registers (GuestOsId, Hypercall, ReferenceTsc) are accessed
//! via the VP register interface using the BSP's VcpuFd, which is retained
//! in `MshvPartitionInner`. These accessors must only be called while VPs
//! are stopped (e.g., during reset or save/restore).

use crate::Error;
use crate::ErrorInner;
use crate::MshvPartition;
use crate::VcpuFdExt;
use crate::vtl::VtlId;
use hvdef::HvPartitionPropertyCode;
use hvdef::HvX64RegisterName;
use hvdef::hypercall::HvRegisterAssoc;
use virt::state::HvRegisterState;
use virt::x86::vm;
use virt::x86::vm::AccessVmState;
use zerocopy::FromZeros;

/// Partition register state for a selected VTL.
pub struct MshvVmStateAccess<'a> {
    partition: &'a MshvPartition,
    vtl: VtlId,
}

impl<'a> MshvVmStateAccess<'a> {
    pub(crate) fn new(partition: &'a MshvPartition, vtl: VtlId) -> Self {
        Self { partition, vtl }
    }

    fn validate_vtl(&self) -> Result<(), Error> {
        if self.partition.inner.vtl_mask & self.vtl.mask() == 0 {
            return Err(ErrorInner::NotSupported.into());
        }
        Ok(())
    }

    fn get_vm_register_state<T, const N: usize>(&self) -> Result<T, Error>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        let mut regs = T::default();
        let mut assoc = regs.names().map(|name| HvRegisterAssoc {
            name: name.into(),
            pad: [0; 3],
            value: FromZeros::new_zeroed(),
        });

        self.validate_vtl()?;
        let inner = &self.partition.inner;
        if inner.vtl_mask == 1 {
            inner.bsp_vcpufd.get_hvdef_regs(&mut assoc)
        } else {
            crate::vtl::get_registers(&inner.bsp_vcpufd, 0, self.vtl, &mut assoc)
        }
        .map_err(ErrorInner::Register)?;

        regs.set_values(assoc.iter().map(|assoc| assoc.value));
        Ok(regs)
    }

    fn set_vm_register_state<T, const N: usize>(&self, regs: &T) -> Result<(), Error>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        let mut assoc = regs.names().map(|name| HvRegisterAssoc {
            name: name.into(),
            pad: [0; 3],
            value: FromZeros::new_zeroed(),
        });

        regs.get_values(assoc.iter_mut().map(|assoc| &mut assoc.value));

        self.validate_vtl()?;
        let inner = &self.partition.inner;
        if inner.vtl_mask == 1 {
            inner.bsp_vcpufd.set_hvdef_regs(&assoc)
        } else {
            crate::vtl::set_registers(&inner.bsp_vcpufd, 0, self.vtl, &assoc)
        }
        .map_err(ErrorInner::Register)?;
        Ok(())
    }
}

impl AccessVmState for MshvVmStateAccess<'_> {
    type Error = Error;

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.partition.inner.caps
    }

    fn commit(&mut self) -> Result<(), Self::Error> {
        self.validate_vtl()
    }

    fn check_save_restore(&self) -> Result<(), Self::Error> {
        if self.partition.inner.vtl_mask != 1 {
            return Err(ErrorInner::VtlStateSaveRestoreUnsupported.into());
        }
        Ok(())
    }

    fn hypercall(&mut self) -> Result<vm::HypercallMsrs, Self::Error> {
        self.get_vm_register_state()
    }

    fn set_hypercall(&mut self, value: &vm::HypercallMsrs) -> Result<(), Self::Error> {
        self.set_vm_register_state(value)
    }

    fn reftime(&mut self) -> Result<vm::ReferenceTime, Self::Error> {
        self.validate_vtl()?;
        let ref_time = self
            .partition
            .inner
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::ReferenceTime.0)
            .map_err(|e| ErrorInner::GetPartitionProperty(e.into()))?;
        Ok(vm::ReferenceTime { value: ref_time })
    }

    fn set_reftime(&mut self, value: &vm::ReferenceTime) -> Result<(), Self::Error> {
        self.validate_vtl()?;
        self.partition
            .inner
            .vmfd
            .set_partition_property(HvPartitionPropertyCode::ReferenceTime.0, value.value)
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
        Ok(())
    }

    fn reference_tsc_page(&mut self) -> Result<vm::ReferenceTscPage, Self::Error> {
        self.get_vm_register_state()
    }

    fn set_reference_tsc_page(&mut self, value: &vm::ReferenceTscPage) -> Result<(), Self::Error> {
        self.set_vm_register_state(value)
    }
}
