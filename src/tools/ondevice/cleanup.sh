#!/system/bin/sh
pkill -f hook_target 2>/dev/null
rm -f /data/local/tmp/hong6/t.log
echo "before: $(lsmod | grep -c hongtrace)"
rmmod hongtrace 2>/dev/null
echo "rmmod_rc=$?"
sleep 0.3
echo "after: $(lsmod | grep -c hongtrace)"
echo "dev_node=$(ls /dev/hongtrace 2>&1)"
echo "proc_misc=$(grep -c hongtrace /proc/misc)"
echo "dmesg_hongtrace=$(dmesg | grep -ci hongtrace)"