#!/bin/sh
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -eu
if test ! -f /incubator-init.sh || test ! -c /dev/mshv; then
    printf 'Run this helper only inside the demo MSHV root VM.\n' >&2
    exit 1
fi
if test "$#" -ne 1; then
    printf 'Expected one demo run name.\n' >&2
    exit 2
fi
name=$1
case "$name" in
    *..*|*/*|'') printf 'Invalid run name\n' >&2; exit 1 ;;
    run-*) ;;
    *) printf 'Invalid run name\n' >&2; exit 1 ;;
esac
exec /share/bin/windows_vbs_demo --reuse-rdp-account "/share/runtime/$name/windows" /share/scripts \
    /share/bin/openvmm \
    --hypervisor mshv:vtl_mask=3 --hv --memory 8G --processors 4 \
    --uefi firmware=/share/artifacts/MSVM.fd \
    --secure-boot --secure-boot-template windows \
    --vmbus-scsi id=windows \
    --disk memdiff:file:/share/images/windows-vbs.raw,on=windows,lun=0 \
    --disk memdiff:file:/share/images/windows-agent.raw,on=windows,lun=1 \
    --imc /share/images/imc-system-agent.hiv \
    --com1 "file=/share/runtime/$name/windows/serial.log" --com2 none \
    --net consomme:10.79.0.0/24,hostfwd=tcp:10.0.0.2:3389-:3389
