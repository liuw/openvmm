#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
verify=false
no_auto_shutdown=false
for arg in "$@"; do
    case "$arg" in
        --verify) verify=true ;;
        --no-auto-shutdown) no_auto_shutdown=true ;;
        *) printf 'Usage: %s [--verify] [--no-auto-shutdown]\n' "$0" >&2; exit 2 ;;
    esac
done
cd "$root"
test -r /dev/kvm && test -w /dev/kvm
test "$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)" -ge 41943040 || {
    printf 'At least 40 GiB of available host RAM is required.\n' >&2; exit 1;
}
mkdir -p runtime
exec 9>runtime/lock
flock -n 9 || { printf 'LVBS demo is already running.\n' >&2; exit 1; }
if "$verify"; then
    sha256sum --quiet --check SHA256SUMS
else
    python3 - <<'CHECK'
import hashlib
import os
from pathlib import Path
for line in Path("SHA256SUMS").read_text().splitlines():
    digest, name = line.split("  ", 1)
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or not path.is_file() or not os.access(path, os.R_OK):
        raise SystemExit("Missing or unreadable bundle file: " + name)
    if path.stat().st_size <= 1024**2 and hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise SystemExit("Checksum mismatch: " + name)
CHECK
fi
run=$(mktemp -d "$root/runtime/run-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
mkdir "$run/logs"
name=${run##*/}
printf '%s\n' "$name" > runtime/current.next
mv runtime/current.next runtime/current
trap 'status=$?; printf "%s\n" "$status" > "$run/exit-code"' EXIT
python3 - "$root" "$run/profile.toml" <<'PROFILE'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
def quoted(path):
    return json.dumps(str(root / path))
Path(sys.argv[2]).write_text(f"""[incubator]
type = "openvmm"
arch = "x86-64"
binary = {quoted("bin/openvmm")}
memory = "32G"
processors = 8
nested-virt = true

[[incubator.tcp-forwards]]
host = "127.0.0.1:22220"
guest-port = 2222

[boot]
type = "mshv"
host-boot = {quoted("artifacts/mshv_host_boot.efi")}
firmware = {quoted("artifacts/MSVM.fd")}
boot-artifacts = {quoted("artifacts/hypervisor")}
kernel-cmdline = "console=hvc0 panic=-1 8250.nr_uarts=0"
hypervisor-cmdline = 'MSHV_ROOT=\\Windows MSHV_ENABLE=TRUE MSHV_SCHEDULER_TYPE=ROOT MSHV_X2APIC_POLICY=ENABLE MSHV_VSM_ENABLE=TRUE'
""")
PROFILE
printf 'LVBS: 4 CPUs, 8 GiB. Waiting for LINUX_VBS_READY; SSH is host-loopback port 22220.\n'
printf 'Login: lvbsdemo. Password is in the private adjacent .password file; startup never reads it.\n'
timeout_args=(--timeout 18000)
hold=--hold
if "$no_auto_shutdown"; then
    timeout_args+=(--no-command-timeout)
    hold=--hold-forever
    printf 'Session writes are discarded. No automatic shutdown; stop explicitly with stop.sh.\n'
else
    printf 'Session writes are discarded. Maximum session: three hours after readiness.\n'
fi
if ! grep -qw sha_ni /proc/cpuinfo; then
    printf 'Do not run KMPP crypto on this host: the image requires unavailable SHA-NI instructions.\n'
fi
"$root/bin/incubator" --profile "$run/profile.toml" \
    --kernel "$root/artifacts/bzImage" --initrd "$root/artifacts/initrd" \
    --share "$root" --guest-pipette /share/bin/pipette \
    --output-dir "$run/logs" "${timeout_args[@]}" --no-pty \
    /bin/sh /share/scripts/run-linux.sh "$name" "$hold" </dev/null 2>&1 | tee "$run/launcher.log"
