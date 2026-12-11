#!/system/bin/sh
# Restore the device to its pre-test state: restore stealth knobs, unload the
# module, remove every artifact we pushed.
echo "--- before ---"
lsmod | grep -E "hongtrace|zram_helper"
PRIV=/dev/.hongtrace
B=/data/local/tmp/hong
if [ -x $B/hongctl ]; then
    if [ -e $PRIV ]; then
        $B/hongctl -d $PRIV stealth 0 node,sysfs 2>/dev/null
        $B/hongctl -d $PRIV stealth 2>/dev/null
    fi
fi
sleep 0.5
for name in zram_helper hongtrace; do
    if lsmod | grep -q "^$name "; then
        rmmod $name && echo "rmmod $name ok"
    fi
done
pkill -f hook_target 2>/dev/null
rm -rf $B
rm -f $PRIV /dev/hongtrace /data/local/tmp/dev.config /data/local/tmp/dev_audit.sh /data/local/tmp/df.sh
echo "--- after ---"
echo -n "modules: "; lsmod | grep -cE "hongtrace|zram_helper"
echo -n "/dev/hongtrace: "; ls /dev/hongtrace 2>&1 | head -n 1
echo -n "/sys/module/hongtrace: "; ls -d /sys/module/hongtrace 2>&1 | head -n 1
echo -n "/data/local/tmp: "; ls /data/local/tmp | tr '\n' ' '
echo
echo -n "selinux: "; getenforce
echo -n "hook_target procs: "; pgrep -c -f hook_target 2>/dev/null || echo 0