#!/system/bin/sh
# ABI 2.4 acceptance on a real device: batch emit, ring mapping, small transfers.
# Requires: hongtrace.ko for this device's vermagic, opt6_device_test, hongctl.
# usage: su -c 'sh device_abi24_test.sh /data/local/tmp/hong6'
DIR=${1:-/data/local/tmp/hong6}
cd "$DIR" || exit 1
insmod ./hongtrace.ko 2>/dev/null
echo "=== hongctl info ==="
./hongctl info
echo "=== opt6_device_test ==="
./opt6_device_test
echo "rc=$?"
echo "=== regression (2.3 semantics on the 2.4 driver) ==="
./device_smoke
./two_sessions | tail -3
./hongctl selftest
echo "=== teardown ==="
rmmod hongtrace && echo "RMMOD_OK"
dmesg | grep -ic hongtrace