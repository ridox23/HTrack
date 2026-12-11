set -Eeuo pipefail
ROOT=/opt/hong/android12-5.10-2025-06_r1
MOD=/opt/hong/o6
BIN=$ROOT/clang/bin
OUT=$ROOT/kernel-out-dev
export TMPDIR=$ROOT/tmp LC_ALL=C PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR" "$MOD/artifacts"

kargs=(ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu-
       KBUILD_BUILD_USER=hongtrace KBUILD_BUILD_HOST=device
       CC=$BIN/clang LD=$BIN/ld.lld AR=$BIN/llvm-ar NM=$BIN/llvm-nm
       STRIP=$BIN/llvm-strip OBJCOPY=$BIN/llvm-objcopy OBJDUMP=$BIN/llvm-objdump
       READELF=$BIN/llvm-readelf HOSTCC=$BIN/clang HOSTCXX=$BIN/clang++
       HOSTLD=$BIN/ld.lld HOSTAR=$BIN/llvm-ar
       PYTHON=/usr/bin/python3 PYTHON3=/usr/bin/python3)

printf 'stage=device_module\n'
make -C "$ROOT/common" O="$OUT" "${kargs[@]}" M="$MOD/driver" clean >/dev/null 2>&1 || true
rm -f "$MOD/driver"/*.o "$MOD/driver"/*.mod "$MOD/driver"/*.mod.c "$MOD/driver"/.*.cmd \
      "$MOD/driver/hongtrace.ko" "$MOD/driver/Module.symvers" "$MOD/driver/modules.order"
make -C "$ROOT/common" O="$OUT" "${kargs[@]}" -j3 M="$MOD/driver" RING_MAP=1 modules 2>&1 | tail -8
KO=$MOD/driver/hongtrace.ko
ls -l "$KO"
$BIN/llvm-readelf --string-dump=.modinfo "$KO" | grep -E 'vermagic|description|ring_mmap'
$BIN/llvm-nm --defined-only "$KO" | awk '$NF=="__cfi_check"{print "cfi_ok"}'
cp "$KO" "$MOD/artifacts/hongtrace-2.4-device.ko"

printf 'stage=userspace\n'
cd "$MOD"
NDK=/opt/hong/ndk/android-ndk-r28c ABI=arm64-v8a API=29 bash tools/build_android.sh
ls -l out/android-arm64-v8a/
printf 'done\n'