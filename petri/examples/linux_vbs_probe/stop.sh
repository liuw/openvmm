#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if test ! -f "$root/runtime/lock"; then
    printf 'LVBS demo is not running.\n'; exit 0
fi
exec 9>"$root/runtime/lock"
if flock -n 9; then
    printf 'LVBS demo is not running.\n'; exit 0
fi
IFS= read -r name < "$root/runtime/current"
case "$name" in
    *..*|*/*|'') printf 'Invalid run name\n' >&2; exit 1 ;;
    run-*) ;;
    *) printf 'Invalid run name\n' >&2; exit 1 ;;
esac
guest="$root/runtime/$name/linux"
test -f "$guest/ready" || { printf 'Not ready; use Ctrl-C in the start terminal to cancel boot.\n' >&2; exit 1; }
: > "$guest/stop.request"
flock -w 210 9 || { printf 'Shutdown timed out; inspect %s/launcher.log\n' "$root/runtime/$name" >&2; exit 1; }
IFS= read -r status < "$root/runtime/$name/exit-code"
test "$status" = 0 || { printf 'Launcher failed: %s\n' "$status" >&2; exit 1; }
printf 'LVBS and outer VM shut down successfully.\n'
