#!/system/bin/sh
# Full ABI 2.1 acceptance run: every knob enabled and observed from userspace.
B=/data/local/tmp/hong
PRIV=/dev/.hongtrace
cd $B || exit 1
step() { echo "--- $* ---"; }

step 0 clean slate
lsmod | grep -q hongtrace && rmmod hongtrace
rm -f /dev/hongtrace $PRIV

step 1 insmod and ABI
insmod hongtrace.ko || { echo "insmod FAILED"; dmesg | tail -n 6; exit 1; }
./hongctl info
MINOR=$(./hongctl info | sed -E 's/.*misc_minor=([0-9]+).*/\1/')
mknod $PRIV c 10 "$MINOR" && chmod 600 $PRIV && restorecon $PRIV
echo "private node: $(ls -lZ $PRIV)"

step 2 stealth caps
./hongctl -d $PRIV stealth

step "3 tracerpid (verify under a live hook)"
./hongctl -d $PRIV stealth tracerpid
sh start_target.sh >/dev/null 2>&1
L=$(cat banner.txt); A=$(echo $L | sed 's/target=\(0x[0-9a-f]*\).*/\1/'); P=$(echo $L | sed 's/.*pid=\([0-9]*\).*/\1/')
(printf "hook %s %s log\nhits 1 1500\n" "$P" "$A" | ./hong-agent >/tmp/ao 2>&1 &)
sleep 2
echo "TracerPid while traced: $(grep TracerPid /proc/$P/status)"
echo "probe hits (tracer really attached): $(grep -c '"probe":' /tmp/ao)"

step 4 maps hiding
./hongctl -d $PRIV stealth maps
./hongctl -d $PRIV hidemap hook_target
echo "maps lines for hook_target: $(grep -c hook_target /proc/$P/maps)"
echo "hook still works: $(printf "hook %s %s log\nhits 1 1500\n" "$P" "$A" | ./hong-agent 2>/dev/null | grep -c '"probe":')"
pkill -f hook_target

step 5 rename
./hongctl -d $PRIV rename zram_helper
echo "lsmod row: $(lsmod | grep -E 'zram_helper|hongtrace' | cut -d' ' -f1)"

step 6 sysfs and node hiding
./hongctl -d $PRIV stealth sysfs
./hongctl -d $PRIV stealth node
echo "/sys/module/hongtrace: $(ls -d /sys/module/hongtrace 2>&1 | head -n 1)"
echo "/sys/module/zram_helper: $(ls -d /sys/module/zram_helper 2>&1 | head -n 1)"
echo "/dev/hongtrace: $(ls /dev/hongtrace 2>&1 | head -n 1)"
echo "private node still works: $(./hongctl -d $PRIV info | cut -d' ' -f1)"
echo "lsmod row now: $(lsmod | grep -E 'zram_helper|hongtrace' | cut -d' ' -f1)"

step 7 restore
./hongctl -d $PRIV stealth 0 node,sysfs
sleep 0.5
echo "/dev/hongtrace back: $(ls /dev/hongtrace 2>&1 | head -n 1)"
echo "/sys/module/zram_helper back: $(ls -d /sys/module/zram_helper 2>&1 | head -n 1)"

step 8 unload under the new name
rmmod zram_helper && echo "rmmod zram_helper ok"
echo "leftover: $(lsmod | grep -cE 'zram_helper|hongtrace')"
rm -f $PRIV
dmesg | tail -n 5