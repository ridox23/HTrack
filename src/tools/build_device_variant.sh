#!/usr/bin/env bash
# Build a module variant whose vermagic matches one specific device kernel.
#
# The reference tree is configured with LOCALVERSION="-android12-9-hongtrace-thin-ref",
# and UTS_RELEASE (the first field of vermagic, which the loader compares
# byte-for-byte) is generated at configure time. So a device with its own
# vendor localversion can only be satisfied by a build in an output tree
# configured for that release. This script clones the already-built reference
# output tree, rewrites only the two generated release files, and rebuilds the
# module. The reference tree itself is never modified.
#
# usage: build_device_variant.sh /opt/hong/REFERENCE_DIR DEVICE_RELEASE
set -Eeuo pipefail
umask 027

if [[ $# != 2 ]]; then
    printf 'usage: %s /opt/hong/REFERENCE_DIR RELEASE\n' "$0" >&2
    printf 'example: %s /opt/hong/android12-5.10-2025-06_r1 5.10.237-Fuutao-Qn_miao-source-gc28e50058\n' "$0" >&2
    exit 2
fi
root=$(realpath -e -- "$1")
# Tolerate CRLF from a Windows-side invocation pipe.
release=$(printf '%s' "$2" | tr -d '\r\n')
if [[ ! $root =~ ^/opt/hong/[A-Za-z0-9_.-]+$ ]]; then
    printf '%s\n' 'Use a dedicated workspace directly under /opt/hong.' >&2
    exit 2
fi
if [[ ! $release =~ ^5\.10\.[0-9]+(-[A-Za-z0-9_.+-]+)?$ ]]; then
    printf 'Unexpected release string: %s\n' "$release" >&2
    exit 2
fi

src="$root/common"
base_out="$root/kernel-out-thin"
out="$root/kernel-out-dev"
module_src="$root/module-src-thin"
module="$root/module-src-dev"          # own copy: never share objects with the reference build
bin="$root/clang/bin"
artifacts="$root/artifacts-dev"
jobs=${JOBS:-3}

[[ -d $src && -d $base_out && -d $module_src ]] || {
    printf '%s\n' 'Reference tree incomplete.' >&2; exit 2; }
mkdir -p "$artifacts" "$root/tmp" "$module/driver" "$module/include"
export TMPDIR="$root/tmp"

printf 'stage=clone_module_sources\n'
install -m 0644 "$module_src"/driver/*.c "$module_src"/driver/*.h "$module_src"/driver/Makefile \
    "$module/driver/" 2>/dev/null || true
install -m 0644 "$module_src"/include/*.h "$module/include/"
rm -f "$module/driver"/*.o "$module/driver"/*.ko "$module/driver"/*.mod* "$module/driver"/.*.cmd

if [[ ! -d $out ]]; then
    printf 'stage=clone_output_tree (%s)\n' "$(du -sh "$base_out" | cut -f1)"
    cp -a --reflink=auto "$base_out" "$out"
fi

printf 'stage=set_release %s\n' "$release"
rm -f "$out/include/config/kernel.release"
printf '%s\n' "$release" > "$out/include/config/kernel.release"
if [[ -f $out/include/generated/utsrelease.h ]]; then
    sed -i -E "s|^#define UTS_RELEASE \".*\"|#define UTS_RELEASE \"$release\"|" \
        "$out/include/generated/utsrelease.h"
    grep -q "UTS_RELEASE \"$release\"" "$out/include/generated/utsrelease.h" || {
        printf '%s\n' 'Could not rewrite UTS_RELEASE.' >&2; exit 1; }
else
    printf '%s\n' 'Missing include/generated/utsrelease.h in the cloned tree.' >&2
    exit 1
fi

printf 'stage=build_module\n'
make -C "$src" O="$out" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu- \
    KBUILD_BUILD_USER=hongtrace KBUILD_BUILD_HOST=device \
    CC="$bin/clang" LD="$bin/ld.lld" AR="$bin/llvm-ar" NM="$bin/llvm-nm" \
    STRIP="$bin/llvm-strip" OBJCOPY="$bin/llvm-objcopy" OBJDUMP="$bin/llvm-objdump" \
    READELF="$bin/llvm-readelf" HOSTCC="$bin/clang" HOSTCXX="$bin/clang++" \
    HOSTLD="$bin/ld.lld" HOSTAR="$bin/llvm-ar" PYTHON=/usr/bin/python3 PYTHON3=/usr/bin/python3 \
    -j"$jobs" M="$module/driver" modules 2>&1 | tail -n 6

ko="$module/driver/hongtrace.ko"
[[ -s $ko ]] || { printf '%s\n' 'No module produced.' >&2; exit 1; }
verm=$("$bin/llvm-readelf" --string-dump=.modinfo "$ko" | grep -o 'vermagic=[^"]*' | head -n 1)
printf '%s\n' "$verm"
[[ $verm == "vermagic=$release "?* ]] || {
    printf 'Vermagic does not start with the requested release.\n' >&2; exit 1; }

name="hongtrace-$(printf '%s' "$release" | sed 's/[^A-Za-z0-9._-]/_/g')-arm64.ko"
install -m 0640 -- "$ko" "$artifacts/$name"
"$bin/llvm-nm" --undefined-only "$ko" > "$artifacts/imports.txt"
( cd "$artifacts" && sha256sum "$name" > SHA256SUMS )
printf 'device_variant_built %s\n' "$artifacts/$name"