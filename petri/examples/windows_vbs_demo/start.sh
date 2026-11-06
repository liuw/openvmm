#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set +x
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if test "$#" -gt 1; then
    printf 'Usage: %s [--password-stdin]\n' "$0" >&2
    exit 2
fi
case "${1-}" in
    '') mode=interactive ;;
    --password-stdin) mode=stdin ;;
    *) printf 'Usage: %s [--password-stdin]\n' "$0" >&2; exit 2 ;;
esac
cd "$root"
test -r /dev/kvm && test -w /dev/kvm || {
    printf 'Read/write access to /dev/kvm is required.\n' >&2
    exit 1
}
available=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)
test "$available" -ge 41943040 || {
    printf 'At least 40 GiB of available host RAM is required.\n' >&2
    exit 1
}
mkdir -p runtime
exec 9>runtime/lock
flock -n 9 || { printf 'This demo is already running.\n' >&2; exit 1; }
printf 'Checking the copied demo artifacts...\n'
sha256sum --quiet --check SHA256SUMS
run=$(mktemp -d "$root/runtime/run-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
mkdir "$run/logs"
name=${run##*/}
printf '%s\n' "$name" > runtime/current.next
mv runtime/current.next runtime/current
trap 'exit_code=$?; unset password confirmation; printf "%s\n" "$exit_code" > "$run/exit-code"' EXIT
printf 'Windows: 4 vCPUs, 8 GiB RAM. Outer MSHV host: 8 vCPUs, 32 GiB.\n'
printf 'This is a disposable session: all Windows changes and the account disappear at shutdown.\n'
printf 'The session powers off after three hours of readiness. Logs: %s\n' "$run"
if test "$mode" = stdin; then
    IFS= read -r password
else
    IFS= read -r -s -p 'Temporary password for vbsdemo (12+ characters): ' password </dev/tty
    printf '\n' >/dev/tty
    IFS= read -r -s -p 'Confirm password: ' confirmation </dev/tty
    printf '\n' >/dev/tty
    test "$password" = "$confirmation" || { printf 'Passwords differ.\n' >&2; exit 1; }
    unset confirmation
fi
test "${#password}" -ge 12 || { printf 'The password must contain at least 12 characters.\n' >&2; exit 1; }
python3 - "$root" "$run/profile.toml" <<'PROFILE'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
def quoted(path):
    return json.dumps(str(root / path))
profile = f"""[incubator]
type = "openvmm"
arch = "x86-64"
binary = {quoted("bin/openvmm")}
memory = "32G"
processors = 8
nested-virt = true

[[incubator.tcp-forwards]]
host = "127.0.0.1:33890"
guest-port = 3389

[boot]
type = "mshv"
host-boot = {quoted("artifacts/mshv_host_boot.efi")}
firmware = {quoted("artifacts/MSVM.fd")}
boot-artifacts = {quoted("artifacts/hypervisor")}
kernel-cmdline = "console=hvc0 panic=-1 8250.nr_uarts=0"
hypervisor-cmdline = 'MSHV_ROOT=\\Windows MSHV_ENABLE=TRUE MSHV_SCHEDULER_TYPE=ROOT MSHV_X2APIC_POLICY=ENABLE MSHV_VSM_ENABLE=TRUE'
"""
with open(sys.argv[2], "x") as output:
    output.write(profile)
PROFILE
printf 'Waiting for WINDOWS_VBS_RDP_READY. RDP listens only on host loopback 127.0.0.1:33890.\n'
printf '%s\n' "$password" |
    "$root/bin/incubator" --profile "$run/profile.toml" \
        --kernel "$root/artifacts/bzImage" --initrd "$root/artifacts/initrd" \
        --share "$root" --guest-pipette /share/bin/pipette \
        --output-dir "$run/logs" --timeout 11700 --no-pty \
        /bin/sh /share/scripts/run-windows.sh "$name" 2>&1 |
    tee "$run/launcher.log"
