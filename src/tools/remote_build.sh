#!/usr/bin/env bash
# Runs on the Ubuntu build host (fed to `ssh ... bash -s`).
#   $1 = uploaded tree tarball (default /opt/hong/hong.tgz)
#   $2 = reference root (default /opt/hong/android12-5.10-2025-06_r1)
# Unpacks the tree, refreshes module-src-<variant>, builds userspace, runs the
# local tests and then the ARM64 module build + symbol check.
set -Eeuo pipefail
tarball=${1:-/opt/hong/hong.tgz}
ref=${2:-/opt/hong/android12-5.10-2025-06_r1}
variant=${REFERENCE_VARIANT:-thin}
suffix=
[[ $variant == thin ]] && suffix=-thin
dest=${HONG_SRC:-/opt/hong/hongsrc}

mkdir -p "$dest"
tar xzf "$tarball" -C "$dest"
printf 'stage=sync\n'
install -m 0644 "$dest/driver/hongtrace_main.c" "$dest/driver/hongtrace_queue.h" \
    "$dest/driver/hongtrace_stealth.c" "$dest/driver/hongtrace_stealth.h" \
    "$dest/driver/Makefile" "$ref/module-src$suffix/driver/"
install -m 0644 "$dest/include/hongtrace_uapi.h" "$ref/module-src$suffix/include/"
install -m 0755 "$dest/tools/check_arm64_module.py" "$dest/tools/build_module_reference.sh" \
    "$ref/module-src$suffix/tools/"

printf 'stage=userspace_build\n'
cd "$dest"
rm -rf out
make out/hongctl out/hong-agent out/queue_test out/tracer_selftest

printf 'stage=queue_test\n'
./out/queue_test

printf 'stage=tracer_selftest\n'
./out/tracer_selftest

printf 'stage=module_build\n'
JOBS=${JOBS:-3} REFERENCE_VARIANT="$variant" \
    bash "$ref/module-src$suffix/tools/build_module_reference.sh" "$ref"
printf 'stage=done\n'