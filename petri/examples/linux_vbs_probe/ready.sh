#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -euo pipefail
deadline=$((SECONDS + 120))
while ! systemctl is-active --quiet sshd.service; do
    test "$SECONDS" -lt "$deadline" || {
        systemctl status lvbs-demo-setup.service sshd.service --no-pager
        exit 1
    }
    sleep 1
done
id lvbsdemo
ss -H -ltn 'sport = :22' | grep -q .
printf 'LVBS_SSH_ACCOUNT_READY\n'
uname -r
