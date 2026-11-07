#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -euo pipefail
trap 'status=$?; printf "LVBS_CHECK_FAILED status=%s\n" "$status"; dmesg | tail -n 120; exit "$status"' ERR
printf '=== Linux VBS sanity ===\n'
uname -a
cat /proc/cmdline
dmesg > /tmp/lvbs-dmesg.log
printf 'Secure Boot is informational, not an acceptance requirement.\n'
if ! grep -i 'secure boot' /tmp/lvbs-dmesg.log; then
    printf 'No Secure Boot log line present.\n'
fi
grep -i 'vsm:' /tmp/lvbs-dmesg.log
grep -q 'Ringbuffer initialized in VTL1' /tmp/lvbs-dmesg.log
modprobe optee
printf 'OPTEE_MODPROBE_PASS\n'
run_and_check() {
    local output
    printf '==> Running: %s\n' "$*"
    if ! output="$("$@" 2>&1)"; then
        printf '%s\nFAILED: %s\n' "$output" "$*"
        return 1
    fi
    printf '%s\n' "$output"
    if grep -qi error <<< "$output"; then
        printf 'ERROR detected in output of: %s\n' "$*"
        return 1
    fi
}
# The supplied Shielded Secrets test exercises RSA-PSS inside the VTL1 TA.
run_and_check kmpptest selfSignPfx -enableGdbusRpc -f0x10000 rsa_pss_padding /tmp/tz.id
printf 'KMPP_VTL1_RSA_PSS_PASS\n'
run_and_check kmpptest importTrusted -enableGdbusRpc -cpem /usr/share/kmpp/test_keys/eccplayroot.pem
run_and_check kmpptest importTrusted -enableGdbusRpc -cpem /usr/share/kmpp/test_keys/eccplayca.pem
# These supplied ECC cases use VTL0 process isolation, not VTL1.
run_and_check kmpptest importPfx -f0x8000 -enableGdbusRpc -popenssl /usr/share/kmpp/test_keys/eccplayclient.pfx /tmp/ecc.id
run_and_check kmpptest loadProvider -enableGdbusRpc /tmp/ecc.id
printf 'KMPP_VTL0_ECC_PROVIDER_PASS\nALL_REQUESTED_LVBS_CHECKS_PASS\n'
