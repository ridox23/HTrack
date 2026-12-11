set -Eeuo pipefail
ROOT=/opt/hong/android12-5.10-2025-06_r1
MOD=/opt/hong/o6
BIN=$ROOT/clang/bin
export TMPDIR=$ROOT/tmp LC_ALL=C PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
kargs=(ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu-
       LOCALVERSION=-android12-9-hongtrace-thin-ref
       KBUILD_BUILD_USER=hongtrace KBUILD_BUILD_HOST=reference
       CC=$BIN/clang LD=$BIN/ld.lld AR=$BIN/llvm-ar NM=$BIN/llvm-nm
       STRIP=$BIN/llvm-strip OBJCOPY=$BIN/llvm-objcopy OBJDUMP=$BIN/llvm-objdump
       READELF=$BIN/llvm-readelf HOSTCC=$BIN/clang HOSTCXX=$BIN/clang++
       HOSTLD=$BIN/ld.lld HOSTAR=$BIN/llvm-ar
       PYTHON=/usr/bin/python3 PYTHON3=/usr/bin/python3)

build_variant() {
    local ring=$1 tag=$2
    printf 'stage=build variant=%s RING_MAP=%s\n' "$tag" "$ring"
    make -C "$ROOT/common" O="$ROOT/kernel-out-thin" "${kargs[@]}" M="$MOD/driver" clean >/dev/null 2>&1 || true
    rm -f "$MOD/driver"/*.o "$MOD/driver"/*.mod "$MOD/driver"/*.mod.c "$MOD/driver"/.*.cmd \
          "$MOD/driver/hongtrace.ko" "$MOD/driver/Module.symvers" "$MOD/driver/modules.order"
    make -C "$ROOT/common" O="$ROOT/kernel-out-thin" "${kargs[@]}" -j3 M="$MOD/driver" \
         RING_MAP="$ring" modules 2>&1 | tail -12
    ls -l "$MOD/driver/hongtrace.ko"
    mkdir -p "$MOD/artifacts"
    cp "$MOD/driver/hongtrace.ko" "$MOD/artifacts/hongtrace-2.4-$tag.ko"
}

build_variant 1 ringmap
printf 'stage=modinfo\n'
$BIN/llvm-readelf --string-dump=.modinfo "$MOD/artifacts/hongtrace-2.4-ringmap.ko" | sed -n '1,20p'
printf 'stage=imports\n'
$BIN/llvm-nm --undefined-only "$MOD/artifacts/hongtrace-2.4-ringmap.ko" | wc -l
printf 'stage=abi_check\n'
python3 -B "$MOD/tools/check_arm64_module.py" "$MOD/artifacts/hongtrace-2.4-ringmap.ko" \
        "$ROOT/kernel-out-thin/Module.symvers" | tee "$MOD/artifacts/abi-check.json"

build_variant 0 norignmap
printf 'stage=abi_check_nomap\n'
python3 -B "$MOD/tools/check_arm64_module.py" "$MOD/artifacts/norignmap.ko" \
        "$ROOT/kernel-out-thin/Module.symvers" | tee "$MOD/artifacts/abi-check-nomap.json" || true
printf 'stage=compare\n'
if $BIN/llvm-nm --undefined-only "$MOD/artifacts/norignmap.ko" | grep -q remap_pfn_range; then
    echo "UNEXPECTED: RING_MAP=0 still imports remap_pfn_range"
else
    echo "OK: RING_MAP=0 does not import remap_pfn_range"
fi
printf 'stage=restore\n'
build_variant 1 ringmap
sha256sum "$MOD/artifacts/hongtrace-2.4-ringmap.ko" "$MOD/artifacts/norignmap.ko"
printf 'done\n'