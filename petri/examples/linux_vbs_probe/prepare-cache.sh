#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -euo pipefail
if test "$(id -u)" -ne 0 || test ! -f /etc/lvbs-demo.password-hash; then
    printf 'Run as root inside the private, prepared LVBS guest.\n' >&2
    exit 1
fi
systemctl start systemd-hwdb-update.service ldconfig.service
udevadm settle --timeout=120
systemctl start boot-efi.mount
systemctl is-active --quiet boot-efi.mount
systemctl start sshd.service
systemctl is-active --quiet sshd.service
id lvbsdemo
systemctl start systemd-machine-id-commit.service systemd-update-done.service
test -s /etc/machine-id
test -e /etc/.updated
test -e /var/.updated
systemctl show systemd-hwdb-update.service ldconfig.service systemd-update-done.service \
    -p Id -p Result -p ConditionResult
if test -f /etc/udev/hwdb.bin; then
    stat -c 'Prepared hwdb: %n %s bytes' /etc/udev/hwdb.bin
elif test -f /usr/lib/udev/hwdb.bin; then
    stat -c 'Prepared hwdb: %n %s bytes' /usr/lib/udev/hwdb.bin
else
    printf 'No compiled hardware database found.\n' >&2
    exit 1
fi
if command -v grub2-editenv >/dev/null; then
    edit_env=grub2-editenv
elif command -v grub-editenv >/dev/null; then
    edit_env=grub-editenv
else
    printf 'A GRUB environment editor is required for the prepared demo.\n' >&2
    exit 1
fi
env_file=/boot/grub2/grubenv
if test ! -f "$env_file"; then
    "$edit_env" "$env_file" create
fi
options=$("$edit_env" "$env_file" list | sed -n 's/^kernelopts=//p')
"$edit_env" "$env_file" set \
    "kernelopts=$options quiet loglevel=3 systemd.show_status=false rd.systemd.show_status=false"
printf 'Reduced console output through the existing kernelopts hook; dmesg/journal retained.\n'
modprobe optee
dmesg > /tmp/lvbs-prep-dmesg.log
grep 'vsm:' /tmp/lvbs-prep-dmesg.log
grep -q 'Ringbuffer initialized in VTL1' /tmp/lvbs-prep-dmesg.log
mkdir -p /var/lib/lvbs-demo
date -u +%FT%TZ > /var/lib/lvbs-demo/prepared
sync
printf 'LVBS_FIRST_BOOT_CACHE_PREPARED\n'
