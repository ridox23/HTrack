#!/system/bin/sh
# 2.2 checks: journal accounting (traced) and kretprobe return values.
B=/data/local/tmp/hong
cd $B || exit 1
rmmod hongtrace 2>/dev/null
insmod ./hongtrace.ko trace=1 || exit 1
dmesg -C

pkill -f hook_target 2>/dev/null
setsid ./hook_target > t.log 2>&1 &
sleep 1
PID=$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' t.log | head -n 1)
ADDR=$(sed -n 's/target=\(0x[0-9a-f]*\).*/\1/p' t.log | head -n 1)
echo "--- journal: write + undo in one session (pid $PID) ---"
./hongctl wmem $PID $ADDR 1f040171 --code --undo
echo "--- driver trace ---"
dmesg | grep -E "journal" | tail -n 6

echo "--- kretprobe on vfs_read (3s) ---"
timeout 3 ./hongctl -d /dev/hongtrace kprobe vfs_read --ret 2>&1 | head -n 6
echo "--- entry kprobe for comparison (3s) ---"
timeout 3 ./hongctl -d /dev/hongtrace kprobe vfs_read 2>&1 | head -n 4
pkill -f hook_target
