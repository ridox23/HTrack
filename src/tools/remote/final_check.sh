set -Eeuo pipefail
cd /opt/hong/o6
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
printf 'stage=host_build_all\n'
make -j3 CC=gcc PYTHON=python3 out/hongctl out/hong-agent out/device_smoke \
     out/opt6_device_test out/ht_core_test out/rt_test out/tracer_selftest out/hook_target 2>&1 | tail -6
printf 'stage=c_tests\n'
./out/ht_core_test && ./out/rt_test
printf 'stage=tracer\n'
./out/tracer_selftest 2>&1 | tail -3
printf 'stage=python\n'
python3 -B -m unittest discover -s tests 2>&1 | tail -4
printf 'stage=android_build\n'
NDK=/opt/hong/ndk/android-ndk-r28c bash tools/build_android.sh >/dev/null && echo "arm64 userspace OK"
printf 'done\n'