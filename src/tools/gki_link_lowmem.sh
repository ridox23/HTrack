#!/bin/bash
# Reduce memory on the whole-kernel preliminary LTO link only. No change to
# the selected configuration, module link flags or security instrumentation.
set -euo pipefail
root=$(realpath -e -- "$(dirname -- "$0")/../..")
if [[ ! $root =~ ^/opt/hong/[A-Za-z0-9_.-]+$ ]]; then
    printf '%s\n' 'Unexpected GKI workspace for low-memory linker.' >&2
    exit 2
fi
lld="$root/clang/bin/ld.lld"
relocatable=0
output=''
previous=''
for arg in "$@"; do
    if [[ $previous == -o ]]; then
        output=$arg
    elif [[ $arg == -r ]]; then
        relocatable=1
    fi
    previous=$arg
done
if [[ $relocatable == 1 && $output == vmlinux.o ]]; then
    case $PWD in
        "$root/kernel-out")
            printf '%s\n' 'link_profile=serial-o0 (vmlinux.o only)' >&2
            exec "$lld" "$@" --threads=1 --lto-O0 ;;
        "$root/kernel-out-thin")
            # Limit virtual memory for this linker, not for the machine.
            ulimit -v 7000000
            printf '%s\n' 'link_profile=serial-thin (vmlinux.o, VM limit 7000000 KiB)' >&2
            exec "$lld" "$@" --threads=1 --thinlto-jobs=1 ;;
    esac
fi
exec "$lld" "$@"
