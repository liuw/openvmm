#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if test ! -f "$root/runtime/lock"; then
    printf 'The demo is not running.\n'
    exit 0
fi
exec 9>"$root/runtime/lock"
if flock -n 9; then
    printf 'The demo is not running.\n'
    exit 0
fi
IFS= read -r name < "$root/runtime/current"
case "$name" in
    *..*|*/*|'') printf 'Invalid current-run metadata.\n' >&2; exit 1 ;;
    run-*) ;;
    *) printf 'Invalid current-run metadata.\n' >&2; exit 1 ;;
esac
windows="$root/runtime/$name/windows"
if test ! -f "$windows/ready.json"; then
    printf 'Windows is not ready yet. Use Ctrl-C in the start terminal to cancel boot.\n' >&2
    exit 1
fi
: > "$windows/stop.request"
printf 'Requesting Windows power-off and outer VM teardown...\n'
flock -w 210 9 || {
    printf 'Shutdown did not finish in time; inspect %s/runtime/%s/launcher.log.\n' "$root" "$name" >&2
    exit 1
}
IFS= read -r exit_code < "$root/runtime/$name/exit-code"
if test "$exit_code" != 0; then
    printf 'The demo launcher failed with exit code %s; inspect its log.\n' "$exit_code" >&2
    exit 1
fi
printf 'Windows and the outer VM have shut down successfully.\n'
