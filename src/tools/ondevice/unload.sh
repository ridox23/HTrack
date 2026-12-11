#!/system/bin/sh
# opt6 device teardown: unload and show whether anything was left behind.
dmesg -c > /dev/null 2>&1
rmmod hongtrace && echo "RMMOD_OK"
sleep 1
echo "lsmod_count=$(lsmod | grep -c hongtrace)"
echo "dev_node=$(ls /dev/hongtrace 2>&1)"
echo "--- dmesg (hongtrace/warn/bug) ---"
dmesg | grep -i -E 'hongtrace|sysfs group|WARNING|Call trace|BUG' | head -20
echo "--- dmesg_end ---"
echo "proc_misc=$(grep -c hongtrace /proc/misc)"