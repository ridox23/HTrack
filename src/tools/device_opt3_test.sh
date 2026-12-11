#!/system/bin/sh
# opt3 acceptance: the six kernel/SDK issues from the field report.
B=/data/local/tmp/hong
cd $B || exit 1
step() { echo "--- $* ---"; }

step "K-5 dmesg silence"
rmmod hongtrace 2>/dev/null
dmesg -C
insmod ./hongtrace.ko || { echo INS_FAIL; exit 1; }
sleep 0.3
echo "driver lines in dmesg after insmod: $(dmesg | grep -c hongtrace)"
./hongctl info

step "K-1 scan is bounded (no range, 1s budget)"
pkill -f hook_target 2>/dev/null
setsid ./hook_target > t.log 2>&1 &
sleep 1
PID=$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' t.log | head -n 1)
ADDR=$(sed -n 's/target=\(0x[0-9a-f]*\).*/\1/p' t.log | head -n 1)
echo "target pid=$PID va=$ADDR"
T0=$(date +%s%N)
./hongctl scan $PID 1f040171 --ms 1000
T1=$(date +%s%N)
echo "scan wall time: $(( (T1-T0)/1000000 )) ms"

step "K-1b scan with an explicit range around the function"
./hongctl scan $PID 1f040171 --range "$ADDR-$((4096))" --ms 2000

step "K-2 dumpfile vs chunked read (1 MiB code range)"
./hongctl mem $PID $ADDR 64 >/dev/null 2>&1
T0=$(date +%s%N)
printf 'dumpfile %s 0x%x 0x100000 /data/local/tmp/hong/big.bin\nquit\n' "$PID" "$ADDR" | ./hong-agent
T1=$(date +%s%N)
echo "dumpfile wall time: $(( (T1-T0)/1000000 )) ms, size=$(wc -c < /data/local/tmp/hong/big.bin)"

step "SDK predicate: only emit when x2==0x9"
printf 'hook %s %s log --pred 2:ffffffff:9 --max 5\nhits 5 1500\nhooks\nquit\n' "$PID" "$ADDR" | ./hong-agent | tail -n 3

step "K-4 auto-disarm after the hit budget"
printf 'hook %s %s log --max 3\nhits 3 2000\nhooks\nquit\n' "$PID" "$ADDR" | ./hong-agent | tail -n 2
pkill -f hook_target
step done