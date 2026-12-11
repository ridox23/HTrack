set -Eeuo pipefail
cd /opt/hong/o6
export LC_ALL=C
NDK=/opt/hong/ndk/android-ndk-r28c ABI=arm64-v8a API=29 bash tools/build_android.sh
ls -l out/android-arm64-v8a/opt6_device_test
sha256sum out/android-arm64-v8a/opt6_device_test