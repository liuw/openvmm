// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Native EXO VTL contracts through the real MSHV backend and kernel.
//!
//! OS.2020 references below are to
//! `onecore/hv/test/core/vsm2/GuestVsmTests.cpp`. They identify adapted
//! behavior, not execution of its TMK/STMK harness.

use super::fixture::Fixture;
use super::native;
use hvdef::HvX64SegmentRegister;
use hvdef::hypercall::EnablePartitionVtlFlags;
use hvdef::hypercall::InitialVpContextX64;
use pal_async::DefaultDriver;
use virt::BindProcessor as _;
use virt::vp::AccessVpState as _;
use virt_mshv::LinuxMshv;
use virt_mshv::vtl::VtlId;
use zerocopy::FromZeros as _;

fn native_vtl_test(
    name: &'static str,
    run: impl 'static + Send + AsyncFn(DefaultDriver, LinuxMshv) -> anyhow::Result<()>,
) -> petri::TestCase {
    native::mshv::test(
        name,
        true,
        || {
            native::mshv::capabilities(true)
                .as_ref()
                .map_or(true, |caps| caps.hv1)
        },
        async move |driver, hv| run(driver, hv.with_vtl_mask(3)).await,
    )
}

fn context(rip: u64, cr3: u64) -> InitialVpContextX64 {
    let data = HvX64SegmentRegister {
        base: 0,
        limit: u32::MAX,
        selector: 0x10,
        attributes: 0xc093,
    };
    InitialVpContextX64 {
        rip,
        rsp: 0x1ff0,
        rflags: 2,
        cs: HvX64SegmentRegister {
            selector: 8,
            attributes: 0xa09b,
            ..data
        },
        ds: data,
        es: data,
        fs: data,
        gs: data,
        ss: data,
        tr: HvX64SegmentRegister {
            limit: 0x67,
            selector: 0x18,
            attributes: 0x8b,
            ..data
        },
        ldtr: HvX64SegmentRegister {
            limit: 0xffff,
            selector: 0,
            attributes: 0x82,
            ..data
        },
        efer: 0x500,
        cr0: 0x80010033,
        cr3,
        cr4: 0x20,
        msr_cr_pat: 0x0007040600070406,
        ..InitialVpContextX64::new_zeroed()
    }
}

petri::multitest!(vec![
    // Parent enable ordering follows GuestVsmTests.cpp::EnablePartitionVtl.
    // VP duplicate/disable/re-enable and deferred-switch bookkeeping are new
    // native-MSHV coverage, not that case's guest intercept/backchannel flow.
    native_vtl_test("mshv::native_vtl_lifecycle", async |driver, mut hv| {
        let fixture = Fixture::new(driver).await?;
        let (partition, mut binder) = fixture.build(&mut hv, true)?;
        let mut processor = binder.bind()?;
        let secure = VtlId::try_from(1)?;
        let state = partition.vtl_state()?;
        anyhow::ensure!(
            (state.supported_vtls, state.enabled_vtls) == (3, 1),
            "unexpected initial partition state: {state:?}"
        );
        partition.enable_vtl(secure, EnablePartitionVtlFlags::new())?;
        processor.enable_vtl(secure, &context(0x1000, 0x3000))?;
        anyhow::ensure!(
            processor
                .enable_vtl(secure, &context(0x2000, 0x4000))
                .is_err(),
            "duplicate VP VTL enable succeeded"
        );
        for target in [VtlId::BASE, secure, VtlId::BASE] {
            processor.switch_vtl(target)?;
            let state = processor.vtl_state()?;
            anyhow::ensure!(
                (state.enabled_vtls, state.runnable_vtls) == (3, 1)
                    && state.pending_vtl()? == Some(target),
                "queued switch changed the runnable set or lost its target: {state:?}"
            );
        }
        processor.switch_vtl(secure)?;
        processor.disable_vtl(secure)?;
        let state = processor.vtl_state()?;
        anyhow::ensure!(
            (state.enabled_vtls, state.runnable_vtls) == (1, 1) && state.pending_vtl()?.is_none(),
            "disabled VP VTL remains enabled, runnable, or queued: {state:?}"
        );
        anyhow::ensure!(
            partition.vtl_state()?.enabled_vtls == 3,
            "VP disable incorrectly disabled the partition VTL"
        );
        anyhow::ensure!(
            processor.switch_vtl(secure).is_err(),
            "disabled VTL became runnable"
        );
        processor.enable_vtl(secure, &context(0x2000, 0x4000))?;
        anyhow::ensure!(
            processor.vtl_state()?.enabled_vtls == 3,
            "VTL re-enable was lost"
        );
        Ok(())
    }),
    // New native-MSHV bank/cache regression for queued selection and re-enable;
    // this is not a port of an OS.2020 register-page test.
    native_vtl_test("mshv::native_vtl_register_state", async |driver, mut hv| {
        let fixture = Fixture::new(driver).await?;
        let (partition, mut binder) = fixture.build(&mut hv, true)?;
        let mut processor = binder.bind()?;
        let secure = VtlId::try_from(1)?;
        partition.enable_vtl(secure, EnablePartitionVtlFlags::new())?;
        processor.enable_vtl(secure, &context(0x1000, 0x3000))?;
        {
            let mut state = processor.access_vtl_state(VtlId::BASE);
            let mut regs = state.registers()?;
            regs.rip = 0x1100;
            regs.cr3 = 0x6000;
            state.set_registers(&regs)?;
            state.commit()?;
        }
        let regs = processor.access_vtl_state(secure).registers()?;
        anyhow::ensure!(
            (regs.rip, regs.cr3) == (0x1000, 0x3000),
            "VTL0 write changed VTL1's banked registers: {regs:?}"
        );
        processor.switch_vtl(secure)?;
        let state = processor.vtl_state()?;
        anyhow::ensure!(state.pending_vtl()? == Some(secure), "missing pending VTL");
        let regs = processor.access_vtl_state(secure).registers()?;
        anyhow::ensure!(
            (regs.rip, regs.cr3) == (0x1000, 0x3000),
            "queued switch returned the previous VTL's register-page cache: {regs:?}"
        );
        {
            let mut state = processor.access_vtl_state(secure);
            let mut regs = state.registers()?;
            regs.rip = 0x1200;
            regs.cr3 = 0x7000;
            state.set_registers(&regs)?;
            state.commit()?;
        }
        processor.switch_vtl(VtlId::BASE)?;
        let regs = processor.access_vtl_state(VtlId::BASE).registers()?;
        anyhow::ensure!(
            (regs.rip, regs.cr3) == (0x1100, 0x6000),
            "VTL1 write changed VTL0's banked registers: {regs:?}"
        );
        processor.disable_vtl(secure)?;
        processor.enable_vtl(secure, &context(0x2000, 0x9000))?;
        let regs = processor.access_vtl_state(secure).registers()?;
        anyhow::ensure!(
            (regs.rip, regs.cr3) == (0x2000, 0x9000),
            "re-enabled VTL returned stale register cache: {regs:?}"
        );
        Ok(())
    }),
    // New native-MSHV rejected-operation/state-preservation coverage.
    native_vtl_test(
        "mshv::native_vtl_rejected_operations",
        async |driver, mut hv| {
            let fixture = Fixture::new(driver).await?;
            let (partition, mut binder) = fixture.build(&mut hv, true)?;
            let mut processor = binder.bind()?;
            let secure = VtlId::try_from(1)?;
            let unavailable = VtlId::try_from(2)?;
            anyhow::ensure!(
                partition
                    .enable_vtl(unavailable, EnablePartitionVtlFlags::new())
                    .is_err(),
                "partition accepted a VTL outside its creation mask"
            );
            anyhow::ensure!(
                processor
                    .enable_vtl(secure, &context(0x1000, 0x3000))
                    .is_err(),
                "VP VTL enabled before its partition VTL"
            );
            anyhow::ensure!(
                processor.disable_vtl(VtlId::BASE).is_err(),
                "base VTL was disabled"
            );
            anyhow::ensure!(
                processor.switch_vtl(secure).is_err(),
                "disabled VTL was selected"
            );
            anyhow::ensure!(
                processor.access_vtl_state(secure).registers().is_err(),
                "disabled VTL register read returned a valid-looking state"
            );
            let state = processor.vtl_state()?;
            anyhow::ensure!(
                (state.enabled_vtls, state.runnable_vtls) == (1, 1)
                    && state.pending_vtl()?.is_none(),
                "rejected requests changed VP VTL state: {state:?}"
            );
            anyhow::ensure!(
                partition.vtl_state()?.enabled_vtls == 1,
                "partition state changed"
            );
            Ok(())
        }
    ),
]);
