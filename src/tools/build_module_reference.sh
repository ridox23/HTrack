#!/usr/bin/env bash
# Rebuild only the HongTrace module against an already configured and already
# built 5.10 reference tree (kernel-out-<variant>/Module.symvers exists).
#
# The tree comes from tools/build_a12_gki_reference.sh, which paid the cost of
# configuring gki_defconfig, TRIM_UNUSED_KSYMS and the full vmlinux build. This
# script is the fast iteration loop: edit module-src-<variant>/, recompile, re-check.
#
# usage: build_module_reference.sh /opt/hong/<REFERENCE_DIR>
# env:   REFERENCE_VARIANT=thin|full  JOBS=1..4
set -Eeuo pipefail
umask 027

if [[ $# != 1 ]]; then
    printf 'usage: %s /opt/hong/REFERENCE_DIR\n' "$0" >&2
    exit 2
fi
root=$(realpath -e -- "$1")
if [[ ! $root =~ ^/opt/hong/[A-Za-z0-9_.-]+$ ]]; then
    printf '%s\n' 'Use a dedicated workspace directly under /opt/hong.' >&2
    exit 2
fi
variant=${REFERENCE_VARIANT:-thin}
case $variant in
    full) suffix='' ; localversion=-android12-9-hongtrace-ref ;;
    thin) suffix=-thin ; localversion=-android12-9-hongtrace-thin-ref ;;
    *) printf 'Unknown reference variant: %s\n' "$variant" >&2; exit 2 ;;
esac
src="$root/common"
out="$root/kernel-out$suffix"
module="$root/module-src$suffix"
bin="$root/clang/bin"
logs="$root/logs$suffix"
artifacts="$root/artifacts$suffix"
jobs=${JOBS:-3}
if [[ ! $jobs =~ ^[1-4]$ ]]; then
    printf '%s\n' 'Set JOBS to 1..4.' >&2
    exit 2
fi

for d in "$src" "$bin" "$out" "$module" "$logs" "$artifacts"; do
    [[ -d $d && ! -L $d ]] || { printf 'Missing or invalid %s\n' "$d" >&2; exit 2; }
done
[[ -s $out/Module.symvers ]] || { printf '%s\n' 'Build the reference kernel first.' >&2; exit 2; }
[[ -r $module/driver/hongtrace_main.c && -r $module/include/hongtrace_uapi.h ]] || {
    printf '%s\n' 'module-src is missing driver/hongtrace_main.c or include/hongtrace_uapi.h' >&2
    exit 2
}

export TMPDIR="$root/tmp"
export PYTHONDONTWRITEBYTECODE=1
export LC_ALL=C
mkdir -p "$root/tmp"

kargs=(ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu-
       LOCALVERSION="$localversion" KBUILD_BUILD_USER=hongtrace KBUILD_BUILD_HOST=reference
       CC="$bin/clang" LD="$bin/ld.lld" AR="$bin/llvm-ar" NM="$bin/llvm-nm"
       STRIP="$bin/llvm-strip" OBJCOPY="$bin/llvm-objcopy" OBJDUMP="$bin/llvm-objdump"
       READELF="$bin/llvm-readelf" HOSTCC="$bin/clang" HOSTCXX="$bin/clang++"
       HOSTLD="$bin/ld.lld" HOSTAR="$bin/llvm-ar" PYTHON=/usr/bin/python3 PYTHON3=/usr/bin/python3)

printf 'stage=build_module variant=%s\n' "$variant"
# Each output tree must own its object files: the same module-src directory is
# reused by the device variant, and a stale .mod.o carries the other vermagic.
make -C "$src" O="$out" "${kargs[@]}" M="$module/driver" clean >/dev/null 2>&1 || true
rm -f "$module/driver/hongtrace.ko" "$module/driver"/*.o "$module/driver"/*.mod*
make -C "$src" O="$out" "${kargs[@]}" -j"$jobs" M="$module/driver" modules

ko="$module/driver/hongtrace.ko"
[[ -s $ko ]] || { printf '%s\n' 'No hongtrace.ko produced.' >&2; exit 1; }

printf 'stage=inspect\n'
"$bin/llvm-readelf" -h "$ko" > "$logs/module-elf.txt"
"$bin/llvm-readelf" -SW "$ko" > "$logs/module-sections.txt"
"$bin/llvm-readelf" --string-dump=.modinfo "$ko" > "$logs/module-info.txt"
"$bin/llvm-nm" --undefined-only "$ko" > "$logs/module-imports.txt"
grep -Eq 'Machine:[[:space:]]+AArch64' "$logs/module-elf.txt" ||
    { printf '%s\n' 'Not an AArch64 object.' >&2; exit 1; }
grep -Eq '[[:space:]]__versions[[:space:]]' "$logs/module-sections.txt" ||
    { printf '%s\n' 'Module lacks __versions (CONFIG_MODVERSIONS).' >&2; exit 1; }
"$bin/llvm-nm" --defined-only "$ko" | awk '$NF == "__cfi_check" { print $NF; found=1 } END { exit !found }' \
    > "$logs/module-cfi.txt" || { printf '%s\n' 'Module lacks __cfi_check.' >&2; exit 1; }
release=$(make -s -C "$src" O="$out" "${kargs[@]}" kernelrelease)
grep -Fq "vermagic=$release " "$logs/module-info.txt" ||
    { printf 'vermagic mismatch: expected %s\n' "$release" >&2; exit 1; }

printf 'stage=abi_check\n'
python3 -B "$module/tools/check_arm64_module.py" "$ko" "$out/Module.symvers" \
    | tee "$logs/abi-check.json"
grep -q '"match": true' "$logs/abi-check.json" || {
    printf '%s\n' 'Imported symbols do not match Module.symvers.' >&2
    exit 1
}

printf 'stage=collect\n'
name="hongtrace-android12-5.10-arm64${suffix}-reference.ko"
install -m 0640 -- "$ko" "$artifacts/$name"
install -m 0640 -- "$out/Module.symvers" "$artifacts/Module.symvers"
( cd "$artifacts" && sha256sum "$name" Module.symvers > SHA256SUMS )
printf 'module_build_complete not_loaded_on_device\n'