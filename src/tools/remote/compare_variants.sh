set -Eeuo pipefail
ROOT=/opt/hong/android12-5.10-2025-06_r1
MOD=/opt/hong/o6
BIN=$ROOT/clang/bin
A=$MOD/artifacts/hongtrace-2.4-ringmap.ko
B=$MOD/artifacts/hongtrace-2.4-norignmap.ko
printf 'stage=norignmap_abi\n'
python3 -B "$MOD/tools/check_arm64_module.py" "$B" "$ROOT/kernel-out-thin/Module.symvers" \
    | tee "$MOD/artifacts/abi-check-nomap.json"
printf 'stage=compare\n'
for sym in remap_pfn_range alloc_pages_exact kvmalloc_node memdup_user; do
    a=$($BIN/llvm-nm --undefined-only "$A" | grep -cw "$sym" || true)
    b=$($BIN/llvm-nm --undefined-only "$B" | grep -cw "$sym" || true)
    printf '  %-18s ringmap=%s norignmap=%s\n' "$sym" "$a" "$b"
done
printf 'stage=abi_feature_bits\n'
$BIN/llvm-nm --undefined-only "$A" | awk '{print $NF}' | sort > /tmp/a.syms
$BIN/llvm-nm --undefined-only "$B" | awk '{print $NF}' | sort > /tmp/b.syms
printf 'only-in-ringmap:\n'; comm -23 /tmp/a.syms /tmp/b.syms
printf 'only-in-norignmap:\n'; comm -13 /tmp/a.syms /tmp/b.syms
printf 'stage=sha\n'
sha256sum "$A" "$B"
printf 'done\n'