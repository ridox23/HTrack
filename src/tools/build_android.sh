#!/usr/bin/env bash
# Build SDK consumers only. An Android NDK does not build the kernel module.
# The agent links hong_tracer.c: it needs pthread and, at runtime, ptrace.
set -euo pipefail
cd "$(dirname "$0")/.."

ndk=${NDK:-${ANDROID_NDK_HOME:-}}
: "${ndk:?Set NDK to the path of an installed Android NDK}"
abi=${ABI:-arm64-v8a}
api=${API:-29}
case "$abi" in
    arm64-v8a)   triple=aarch64-linux-android ;;
    armeabi-v7a) triple=armv7a-linux-androideabi ;;
    x86_64)      triple=x86_64-linux-android ;;
    *) echo "Unsupported ABI: $abi" >&2; exit 2 ;;
esac
if [[ ! "$api" =~ ^[0-9]{2}$ ]] || (( 10#$api < 21 )); then
    echo 'API must be two digits and at least 21' >&2
    exit 2
fi
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) host=windows-x86_64; ext=.exe ;;
    Linux) host=linux-x86_64; ext= ;;
    Darwin) host=darwin-x86_64; ext= ;;
    *) echo 'Unsupported NDK host' >&2; exit 2 ;;
esac
clang="$ndk/toolchains/llvm/prebuilt/$host/bin/clang$ext"
if [[ ! -f "$clang" ]]; then
    echo "NDK clang not found: $clang" >&2
    exit 2
fi
out="out/android-$abi"
mkdir -p "$out"
flags=("--target=$triple$api" -std=c11 -D_POSIX_C_SOURCE=200809L
       -O2 -fPIE -pie -Wall -Wextra -Werror -Iinclude)
"$clang" "${flags[@]}" cli/hongctl.c -o "$out/hongctl"
"$clang" "${flags[@]}" -Iagent -pthread \
    agent/hong_agent.c agent/hong_backend.c agent/hong_tracer.c \
    agent/hong_elf.c agent/hong_sniff.c -o "$out/hong-agent"
"$clang" "${flags[@]}" tests/device_smoke.c -o "$out/device_smoke"
"$clang" "${flags[@]}" tests/hook_target.c -o "$out/hook_target"
# ABI 2.2 acceptance test: two sessions, one device, no tracer needed.
"$clang" "${flags[@]}" tests/two_sessions.c -o "$out/two_sessions"
# ABI 2.4 acceptance test: batch emit, ring mapping, small-transfer fast path.
"$clang" "${flags[@]}" tests/opt6_device_test.c -o "$out/opt6_device_test"
# Inline hook engine: the in-process runtime (a shared object, so its own flag
# set: -shared cannot be combined with -pie) and the injector that installs it.
so_flags=("--target=$triple$api" -std=c11 -O2 -fPIC -fvisibility=hidden
          -shared -Wall -Wextra -Werror)
"$clang" "${so_flags[@]}" l3_rt/hongrt.c -o "$out/libhongrt.so"
"$clang" "${flags[@]}" -Irt -Il4_inject -Iagent -Il3_rt \
    l4_inject/main.c l4_inject/hong_inject.c rt/a64.c rt/hook_plan.c agent/hong_elf.c \
    -o "$out/hong-inject"
printf '%s\n' "$out/hongctl" "$out/hong-agent" "$out/device_smoke" "$out/hook_target" \
    "$out/two_sessions" "$out/opt6_device_test" "$out/libhongrt.so" "$out/hong-inject"