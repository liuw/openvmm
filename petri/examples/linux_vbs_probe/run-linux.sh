#!/bin/sh
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -eu
test -f /incubator-init.sh
test -c /dev/mshv
test "$#" -ge 1 && test "$#" -le 2
hold=${2:-"--hold"}
case "$hold" in
    --hold|--hold-forever) ;;
    *) printf 'Invalid hold mode\n' >&2; exit 1 ;;
esac
case "$1" in
    *..*|*/*|'') printf 'Invalid run name\n' >&2; exit 1 ;;
    run-*) ;;
    *) printf 'Invalid run name\n' >&2; exit 1 ;;
esac
exec /share/bin/linux_vbs_probe "$hold" "/share/runtime/$1/linux" /share/scripts/ready.sh \
    /share/bin/openvmm --hypervisor mshv:vtl_mask=3 --hv --tpm --processors 4 --memory 8G \
    --uefi firmware=/share/artifacts/MSVM.fd \
    --vmbus-scsi id=os --disk memdiff:file:/share/images/lvbs.raw,on=os,lun=0 \
    --com1 "file=/share/runtime/$1/linux/serial.log" --com2 none \
    --net consomme:10.79.1.0/24,hostfwd=tcp:10.0.0.2:2222-:22
