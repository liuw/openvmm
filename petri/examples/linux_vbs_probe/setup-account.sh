#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set +x
set -euo pipefail
test -r /etc/lvbs-demo.password-hash
if ! id -u lvbsdemo >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash --groups wheel lvbsdemo
fi
IFS= read -r hash < /etc/lvbs-demo.password-hash
printf 'lvbsdemo:%s\n' "$hash" | chpasswd --encrypted
unset hash
chage --maxdays -1 lvbsdemo
systemctl enable --now systemd-networkd.service
printf 'lvbsdemo ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/lvbs-demo
chmod 440 /etc/sudoers.d/lvbs-demo
visudo -c -f /etc/sudoers.d/lvbs-demo
cat > /etc/ssh/sshd_config <<'SSH'
Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin no
PasswordAuthentication yes
PermitEmptyPasswords no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
UseDNS no
LoginGraceTime 60
MaxAuthTries 3
AllowUsers lvbsdemo
Subsystem sftp internal-sftp
SSH
sshd -t
