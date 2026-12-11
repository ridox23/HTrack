#!/system/bin/sh
# ABI 2.2 primitive smoke: sessions, ENUM_VMA, SCAN, CLOCKS, SELFTEST, journal.
B=/data/local/tmp/hong
cd $B || exit 1
step() { echo "--- $* ---"; }

step "0 insmod"
rmmod hongtrace 2>/dev/null
insmod ./hongtrace.ko || { echo "insmod FAILED"; dmesg | tail -n 6; exit 1; }
./hongctl info

step "1 selftest"
./hongctl selftest

step "2 clocks"
./hongctl clocks

step "3 vma (first 3 of self)"
./hongctl vma $$ 0 2>/dev/null | head -n 3

step "4 start a target and scan it in the kernel"
pkill -f hook_target 2>/dev/null
setsid ./hook_target > t.log 2>&1 &
sleep 1
PID=$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' t.log | head -n 1)
ADDR=$(sed -n 's/target=\(0x[0-9a-f]*\).*/\1/p' t.log | head -n 1)
echo "target pid=$PID va=$ADDR"
# 1f040171 = the first instruction of hong_target_check, captured earlier by a hook
./hongctl scan $PID 1f040171 4

step "5 journal + revert (write the same bytes back through the driver)"
# read the word, write it back unchanged, and revert in the SAME session: the
# journal is dropped when the session is closed, so a second hongctl cannot undo it.
WORD=$(./hongctl mem $PID $ADDR 4 2>/dev/null | tail -n 1 | awk '{print $2$3$4$5}')
echo "word=$WORD"
./hongctl wmem $PID $ADDR "$WORD" --code --undo 2>&1 | tail -n 3
./hongctl mem $PID $ADDR 4 | tail -n 1

pkill -f hook_target
step "6 done"