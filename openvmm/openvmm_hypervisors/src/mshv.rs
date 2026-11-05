// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MSHV hypervisor backend.

#![cfg(all(target_os = "linux", feature = "virt_mshv", guest_is_native))]

use crate::parse_bool_param;
use hypervisor_resources::HypervisorKind;
use hypervisor_resources::MshvHandle;
use vm_resource::IntoResource;
use vm_resource::Resource;

#[derive(Debug)]
struct MshvParams {
    snp_disable_cpuid_offload: bool,
    vtl_mask: u16,
}

fn parse_mshv_params(params: &[(&str, &str)]) -> anyhow::Result<MshvParams> {
    let mut parsed = MshvParams {
        snp_disable_cpuid_offload: false,
        vtl_mask: 1,
    };
    for &(key, value) in params {
        match key {
            "snp_disable_cpuid_offload" => {
                parsed.snp_disable_cpuid_offload = parse_bool_param(key, value)?;
            }
            "vtl_mask" => {
                parsed.vtl_mask = match value.strip_prefix("0x") {
                    Some(hex) => u16::from_str_radix(hex, 16),
                    None => value.parse(),
                }
                .map_err(|error| anyhow::anyhow!("invalid mshv VTL mask {value}: {error}"))?;
                anyhow::ensure!(parsed.vtl_mask & 1 != 0, "MSHV VTL mask must include VTL0");
            }
            _ => anyhow::bail!("unknown mshv parameter: {key}"),
        }
    }
    Ok(parsed)
}

/// MSHV probe for auto-detection.
pub struct MshvProbe;

impl hypervisor_resources::HypervisorProbe for MshvProbe {
    fn name(&self) -> &str {
        "mshv"
    }

    fn try_new_resource(&self) -> anyhow::Result<Option<Resource<HypervisorKind>>> {
        let mshv = match fs_err::File::open("/dev/mshv") {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        Ok(Some(
            MshvHandle {
                mshv: mshv.into(),
                snp_disable_cpuid_offload: false,
                vtl_mask: 1,
            }
            .into_resource(),
        ))
    }

    fn new_resource(&self, params: &[(&str, &str)]) -> anyhow::Result<Resource<HypervisorKind>> {
        let params = parse_mshv_params(params)?;
        anyhow::ensure!(virt_mshv::is_available()?, "MSHV is not available");
        Ok(Resource::new(MshvHandle {
            mshv: fs_err::File::open("/dev/mshv")?.into(),
            snp_disable_cpuid_offload: params.snp_disable_cpuid_offload,
            vtl_mask: params.vtl_mask,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn parses_snp_cpuid_offload_parameter() {
        assert!(!parse_mshv_params(&[]).unwrap().snp_disable_cpuid_offload);
        assert!(
            parse_mshv_params(&[("snp_disable_cpuid_offload", "true")])
                .unwrap()
                .snp_disable_cpuid_offload
        );
        assert!(parse_mshv_params(&[("unknown", "true")]).is_err());
    }

    #[test]
    fn parses_full_width_vtl_masks() {
        assert_eq!(parse_mshv_params(&[]).unwrap().vtl_mask, 1);
        for (input, expected) in [("3", 3), ("0x8001", 0x8001), ("65535", 0xffff)] {
            assert_eq!(
                parse_mshv_params(&[("vtl_mask", input)]).unwrap().vtl_mask,
                expected
            );
        }
        for invalid in ["0", "2", "65536", "0x10001", "true", "-1"] {
            assert!(parse_mshv_params(&[("vtl_mask", invalid)]).is_err());
        }
    }
}
