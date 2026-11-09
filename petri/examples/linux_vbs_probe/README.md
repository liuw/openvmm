# Interactive LVBS demo

The assembled bundle boots a four-CPU, 8-GiB Azure Linux / LVBS guest through
native MSHV guest-VTL support. Its outer MSHV root has eight CPUs and 32 GiB.
Secure Boot is deliberately off. The gallery image is
`lvbs-ss-prod/2610.08.184843657`, with kernel `6.6.157.1-lvbs-1.azl3`.

**This is a manual login / VTL1-initialization demo, not a KMPP acceptance test
or an attestation demonstration.** On a host without SHA-NI, KMPP crypto with
this image executes an unsupported instruction in LiteBox and can panic the
guest. On such hosts, do not run `kmpptest` or open a KMPP TA session. Loading the OP-TEE
driver and inspecting the TEE device nodes are the validated sanity checks.
KMPP also requires a TPM during VSM platform-root-key initialization. The launcher
provides a private software TPM; Secure Boot remains off. A boot reporting
`No TPM chip found` is not ready for KMPP, even if OP-TEE loads. This configuration
does not establish hardware-backed attestation.

## Start

On `lsg2104-11`:

```bash
cd /home/wei/mshv-lvbs-demo-20261107
./start.sh
```

Leave that terminal open and wait for `LINUX_VBS_READY`. This marker means
the guest account and SSH listener are ready; it does not substitute for the
live VTL1 checks below. Startup is noninteractive and does not read the password.
Additional virtualization layers on Azure can make boot substantially slower;
allow up to one hour for the guest agent, followed by up to ten minutes for SSH
readiness. The outer watchdog allows five hours, including the three-hour hold.
Normal starts check file availability and small-file hashes, not the large
image/binaries. Full integrity verification is optional: `./start.sh --verify`.

To leave the guest running until explicitly stopped, use
`./start.sh --no-auto-shutdown` (combinable with `--verify`). This disables the
three-hour guest hold deadline and the outer command deadline, but preserves
bounded startup and cleanup. Also disable any host-level systemd runtime limit
and Azure auto-shutdown schedule; the script does not change host/cloud policy.
The host continues consuming resources until you stop it.

In another terminal on the same host:

```bash
cat /home/wei/mshv-lvbs-demo-20261107.password
cat /home/wei/mshv-lvbs-demo-20261107/SSH-HOST-KEY.txt
ssh -p 22220 lvbsdemo@127.0.0.1
```

Compare the SSH host-key fingerprint with `SSH-HOST-KEY.txt` before accepting
the first connection, then enter the saved password at the prompt.
The Ed25519 host key and password remain the same across cold boots.
The password is two short words and two digits separated by hyphens; its
owner-only file is outside the directory shared with the VM. Do not put it
in command arguments, environment variables, logs, or recordings.

The listener is bound only to host loopback. The short demo credential,
passwordless guest sudo, and preinstalled diagnostic agent are for this private,
disposable lab only. Do not expose this port or use this image for production.

### Optional: log in directly from the workstation

Keep this tunnel open:

```powershell
ssh -J t630 -N -L 127.0.0.1:12220:127.0.0.1:22220 lsg2104-11
```

In another workstation terminal:

```powershell
ssh -p 12220 lvbsdemo@127.0.0.1
```

Use the same fingerprint and password. No physical-host firewall changes
or public guest listener are needed.

## Verify VTL1 by hand

Inside the guest:

```bash
uname -r
nproc
sudo dmesg | grep 'vsm:'
```

Expect the 128-MiB secure-kernel region, CPU1/CPU2/CPU3 entering their VTL1
boot threads, and:

```text
vsm: Ringbuffer initialized in VTL1
```

These are live boot messages from this VM, not a saved success report. Then:

```bash
sudo modprobe optee
echo $?
ls -l /dev/tee0 /dev/teepriv0
ls -l /dev/tpm0
```

Expect exit status `0`, both TEE character devices, and the TPM device. This
demonstrates driver
bring-up and VTL1 initialization, not successful TA cryptographic operations.

## Optional KMPP acceptance checks

Only on a SHA-NI-capable host, with TPM 2.0 present during VSM initialization,
copy `scripts/verify-lvbs.sh` from the assembled bundle into the guest and run
it as root. The helper refuses the known missing-TPM and missing-SHA cases.
It starts the image's existing KMPP D-Bus services and waits up to five minutes
per endpoint for their version methods before running the supplied commands.
Cold autoactivation otherwise produced a first `GetVersion` warning containing
`error` even though RSA generation/signing completed. A warm-service run passed
the original strict checks; readiness avoids depending on that previous run.
Neither the crypto commands nor their nonzero-exit / `error` rejection change.

`KMPP_VTL1_RSA_PSS_PASS` covers RSA-PSS inside the VTL1 TA. The supplied ECC
import/provider checks use `-f0x8000` process isolation in VTL0; their marker
is `KMPP_VTL0_ECC_PROVIDER_PASS`, not evidence of ECC inside VTL1.
The software TPM and disk writes are disposable; this demo has no persistent
VMGS backing. Do not retain generated key IDs across cold boots or treat
this configuration as hardware-backed attestation.

## Stop and session behavior

From another physical-host terminal:

```bash
cd /home/wei/mshv-lvbs-demo-20261107
./stop.sh
```

Alternatively, run `sudo poweroff` inside the LVBS guest. Both paths shut
down the outer VM as well. Use power-off / cold boot, not guest reboot.
To cancel before readiness, use Ctrl-C in the start terminal.

Guest disk writes use a memory overlay and are discarded on shutdown.
This includes guest password changes, installed packages, and saved files.
The fixed prepared login remains available at every fresh start.
By default, sessions power off three hours after readiness.
With `--no-auto-shutdown`, use `./stop.sh` or guest `sudo poweroff` instead.
The separate Windows demo is unchanged and uses a different port.

Each start creates a fresh `runtime/run-*` directory; `runtime/current`
contains its basename. Inspect `launcher.log`, `linux/serial.log`,
`linux/openvmm-stderr.log`, and `linux/guest-stderr.log` there if boot fails.
`SSH-HOST-KEY.txt`, `IMAGE-SOURCE.json`, `SOURCE-VERSIONS.txt`,
`VALIDATION.txt`, and `SHA256SUMS` record the packaged image and evidence.
Keep the bundle and its internal artifacts on the authorized test host.

## Launcher and prepared-image contract

These source scripts expect an assembled bundle, not a source checkout:

```text
start.sh, stop.sh, SHA256SUMS
bin/incubator, bin/openvmm, bin/pipette, bin/linux_vbs_probe
artifacts/bzImage, artifacts/initrd, artifacts/MSVM.fd
artifacts/mshv_host_boot.efi, artifacts/hypervisor/...
images/lvbs.raw
scripts/run-linux.sh, scripts/ready.sh, scripts/setup-account.sh, scripts/verify-lvbs.sh
```

The host needs x86-64 Linux, nested KVM, read/write access to `/dev/kvm`,
at least 40 GiB of available RAM, Bash, Python 3, and `flock`.
The copied artifacts make the assembled demo independent of the development
worktree and earlier validation directories.

The VMM must include both native MSHV and TPM support. The `--tpm` CLI option
alone does not link the optional device implementation:

```bash
cargo build --locked -p openvmm --target x86_64-unknown-linux-musl \
    --features openvmm/virt_mshv,openvmm/tpm
```

The private image contains Pipette's VSock service and a fixed Ed25519 SSH
host key. A oneshot `lvbs-demo-setup.service` invokes `/lvbs-demo-setup.sh`
(the bundled `setup-account.sh`) before SSH starts. An `sshd.service` drop-in
both requires and orders that setup unit. The script consumes the root-only
`/etc/lvbs-demo.password-hash` through `chpasswd --encrypted`, creates the
non-expiring `lvbsdemo` account and its sudo rule, and enables password login
only for that account. The SHA-512 password hash is generated remotely from
stdin; neither it nor the plaintext credential belongs in source control.

For this non-Azure boot, `/etc/cloud/cloud-init.disabled` disables Azure
provisioning. `/etc/systemd/network/00-lvbs-demo.network` enables IPv4 DHCP
on `eth0`; setup enables `systemd-networkd`. All injected image files are
read back before publishing the private disk. The downloaded original VHD
is untouched.

For additional virtualization layers, complete one-time initialization on a
faster host first. Run `prepare-cache.sh` as root inside a **private writable
copy**, not a memory overlay, and shut down cleanly before publishing that disk.
The script completes the normal hardware-database, dynamic-linker and machine-ID
updates, verifies the required EFI mount and SSH service, and writes
`/var/lib/lvbs-demo/prepared`. It also reduces console output through GRUB's
existing `kernelopts` hook; live `dmesg` and journal evidence are retained.
Check the stopped disk's filesystem and preparation marker before using it as
the immutable base. This avoids repeating expensive first-boot work on every
disposable boot; it neither bypasses mount failures nor exercises KMPP.

The generic probe retains its original check-and-power-off behavior without
`--hold`. With `--hold`, it closes the script-result logs before publishing
`OUTPUT_DIR/ready`, then waits for `OUTPUT_DIR/stop.request`, guest power-off,
or the three-hour limit. `--hold-forever` omits only that session limit.
Closing the reports before creating the marker avoids
rename operations unsupported by the shared 9p filesystem.
