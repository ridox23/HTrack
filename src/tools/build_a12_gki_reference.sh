#!/usr/bin/env bash
# Build an upstream Android 12 GKI reference and a HongTrace test module.
# Requires trusted 5.10.237 common/ and r416183b clang/ already unpacked.
# This does not install or load anything, and does not change PATH.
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
variant=${REFERENCE_VARIANT:-full}
case $variant in
    full)
        suffix=''
        localversion=-android12-9-hongtrace-ref
        lto_setting=CONFIG_LTO_CLANG_FULL
        default_profile=default ;;
    thin)
        suffix=-thin
        localversion=-android12-9-hongtrace-thin-ref
        lto_setting=CONFIG_LTO_CLANG_THIN
        default_profile=serial-thin ;;
    *) printf 'Unknown reference variant: %s\n' "$variant" >&2; exit 2 ;;
esac
for d in common clang "kernel-out$suffix" "module-src$suffix" "logs$suffix" tmp "artifacts$suffix"; do
    [[ -d "$root/$d" && ! -L "$root/$d" ]] || { printf 'Missing or invalid %s\n' "$root/$d" >&2; exit 2; }
done
src="$root/common"
out="$root/kernel-out$suffix"
module="$root/module-src$suffix/driver"
bin="$root/clang/bin"
logs="$root/logs$suffix"
artifacts="$root/artifacts$suffix"
artifact_name="hongtrace-android12-5.10-arm64${suffix}-reference.ko"
export TMPDIR="$root/tmp"
export PYTHONDONTWRITEBYTECODE=1
export LC_ALL=C
jobs=${JOBS:-3}
if [[ ! $jobs =~ ^[1-4]$ ]]; then
    printf '%s\n' 'Set JOBS to 1..4.' >&2
    exit 2
fi

exec 9>"$root/.reference-build.lock"
flock -n 9 || { printf '%s\n' 'Reference build already running.' >&2; exit 2; }
rm -f -- "$logs/build.exit"
trap 'rc=$?; printf "%d\n" "$rc" > "$logs/build.exit"; exit "$rc"' EXIT

[[ -r "$module/hongtrace.c" && -r "$module/../include/hongtrace_uapi.h" ]]
version=$(make -s -C "$src" kernelversion)
[[ $version == 5.10.237 ]] || { printf 'Unexpected source version: %s\n' "$version" >&2; exit 1; }
clang_version=$("$bin/clang" --version)
[[ $clang_version == *r416183b* && $clang_version == *'clang version 12.0.5'* ]] || {
    printf '%s\n' 'Expected the matching Android Clang r416183b.' >&2
    exit 1
}

link_profile=${LINK_PROFILE:-$default_profile}
linker="$bin/ld.lld"
case $variant:$link_profile in
    full:default) ;;
    full:serial-o0|thin:serial-thin)
        linker="$root/module-src$suffix/tools/gki_link_lowmem.sh"
        [[ -x $linker ]] || { printf 'Missing executable %s\n' "$linker" >&2; exit 1; }
        ;;
    *) printf 'Incompatible build variant and link profile: %s:%s\n' "$variant" "$link_profile" >&2; exit 2 ;;
esac
printf 'reference_variant=%s\nbuild_link_profile=%s\n' "$variant" "$link_profile"

kargs=(ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu-
       LOCALVERSION="$localversion" KBUILD_BUILD_USER=hongtrace KBUILD_BUILD_HOST=reference
       CC="$bin/clang" LD="$linker" AR="$bin/llvm-ar" NM="$bin/llvm-nm"
       STRIP="$bin/llvm-strip" OBJCOPY="$bin/llvm-objcopy" OBJDUMP="$bin/llvm-objdump"
       READELF="$bin/llvm-readelf" HOSTCC="$bin/clang" HOSTCXX="$bin/clang++"
       HOSTLD="$bin/ld.lld" HOSTAR="$bin/llvm-ar" PYTHON=/usr/bin/python3 PYTHON3=/usr/bin/python3)
kmake() {
    make -C "$src" O="$out" "${kargs[@]}" -j"$jobs" "$@"
}

# Derive the trim whitelist from the release's published GKI and partner lists.
# Keep CFI, CONFIG_MODVERSIONS and the normal exported-symbol checks enabled.
if [[ ${RESUME:-0} == 1 ]]; then
    printf '%s\n' 'stage=resume_configured_reference'
    [[ -s "$out/.config" && -s "$out/abi_symbollist.raw" ]]
else
    printf '%s\n' 'stage=configure_reference'
    python3 -B - "$src" "$out/abi_symbollist.raw" <<'PY'
import pathlib
import re
import sys

root, output = map(pathlib.Path, sys.argv[1:])
config = (root / 'build.config.gki.aarch64').read_text(encoding='utf-8')
base = re.search(r'^KMI_SYMBOL_LIST=(android/abi_gki_aarch64)\s*$', config, re.M)
extras = re.search(r'^ADDITIONAL_KMI_SYMBOL_LISTS="([^"]*)"', config, re.M)
if not base or not extras:
    raise SystemExit('Cannot locate the published reference KMI lists')
paths = [base[1], *extras[1].split()]
if 'android/abi_gki_aarch64_qcom' not in paths:
    raise SystemExit('The reference build must include the Qualcomm KMI list')
symbols = set()
for path in paths:
    if not re.fullmatch(r'android/abi_gki_aarch64(?:_[a-zA-Z0-9_.-]+)?', path):
        raise SystemExit(f'Expected a release-local KMI list, got {path!r}')
    for line in (root / path).read_text(encoding='utf-8').splitlines():
        symbol = line.partition('#')[0].strip()
        if not symbol or re.fullmatch(r'\[[a-zA-Z0-9_]+\]', symbol):
            continue
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]*', symbol):
            raise SystemExit(f'Unexpected symbol list item in {path}: {symbol!r}')
        symbols.add(symbol)
if not symbols or not {'misc_register', 'misc_deregister'} <= symbols:
    raise SystemExit('Unexpected reference KMI symbol list')
output.write_text(''.join(symbol + '\n' for symbol in sorted(symbols)), encoding='ascii')
print(f'{len(symbols)} symbols in {len(paths)} published lists')
PY
    kmake gki_defconfig
    if [[ $variant == thin ]]; then
        "$src/scripts/config" --file "$out/.config" -d LTO_CLANG_FULL -e LTO_CLANG_THIN
    fi
    "$src/scripts/config" --file "$out/.config" -d UNUSED_SYMBOLS -e TRIM_UNUSED_KSYMS \
        --set-str UNUSED_KSYMS_WHITELIST "$out/abi_symbollist.raw"
    kmake olddefconfig
fi
for setting in CONFIG_MODULES CONFIG_MODVERSIONS "$lto_setting" CONFIG_CFI_CLANG CONFIG_CFI_CLANG_SHADOW CONFIG_TRIM_UNUSED_KSYMS; do
    grep -Fxq "$setting=y" "$out/.config" || { printf 'Missing %s=y\n' "$setting" >&2; exit 1; }
done
grep -Fxq '# CONFIG_CFI_PERMISSIVE is not set' "$out/.config"
grep -Fxq "CONFIG_UNUSED_KSYMS_WHITELIST=\"$out/abi_symbollist.raw\"" "$out/.config"
config_hash=$(sha256sum < "$out/.config")

# modules_prepare alone does not produce the symbol version CRCs.
printf '%s\n' 'stage=build_kernel_and_exports'
kmake vmlinux modules
[[ -s "$out/Module.symvers" ]]
[[ $(sha256sum < "$out/.config") == "$config_hash" ]] || {
    printf '%s\n' 'The saved reference configuration changed during the build.' >&2
    exit 1
}
printf 'reference_config_sha256=%s\n' "${config_hash%% *}"

printf '%s\n' 'stage=build_hongtrace'
kmake M="$module" modules
ko="$module/hongtrace.ko"
[[ -s $ko ]]
"$bin/llvm-readelf" -h "$ko" > "$logs/module-elf.txt"
"$bin/llvm-readelf" -SW "$ko" > "$logs/module-sections.txt"
"$bin/llvm-readelf" --string-dump=.modinfo "$ko" > "$logs/module-info.txt"
grep -Eq 'Machine:[[:space:]]+AArch64' "$logs/module-elf.txt"
grep -Eq '[[:space:]]__versions[[:space:]]' "$logs/module-sections.txt"
release=$(kmake -s kernelrelease)
[[ $release == "$version$localversion" || $release == "$version$localversion+" ]]
grep -Fq "vermagic=$release " "$logs/module-info.txt"
"$bin/llvm-nm" --defined-only "$ko" | awk '$NF == "__cfi_check" { print $NF; found=1 } END { exit !found }' > "$logs/module-cfi.txt"
"$bin/llvm-nm" --undefined-only "$ko" > "$logs/module-imports.txt"
install -m 0640 -- "$ko" "$artifacts/$artifact_name"
install -m 0640 -- "$out/Module.symvers" "$artifacts/Module.symvers"
(
    cd "$artifacts"
    sha256sum "$artifact_name" Module.symvers > SHA256SUMS
)
printf '%s\n' 'stage=reference_build_complete (not tested on a device)'
