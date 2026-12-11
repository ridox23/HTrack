#!/system/bin/sh
# What does the inline hook cost per call, measured on the device?
#   1) baseline: the target calls its own function as fast as it can, no hook
#   2) hooked:   same loop, with the engine installed, hits counted by hongrt
# The ratio is the per-call cost of the engine (no syscall involved on the hot
# path, so this is the honest number to compare against the ptrace design).
cd /data/local/tmp/hong6 || exit 1
insmod ./hongtrace.ko 2>/dev/null

echo "=== baseline (no hook) ==="
./hook_target --bench 3000

echo "=== hooked (window 3000 ms) ==="
rm -f b.log
./hook_target --bench 6000 > b.log 2>&1 &
sleep 0.8
PID=$(pidof hook_target)
echo "target pid=$PID"
./hong-inject --pid "$PID" --module hook_target --symbol hong_target_check \
    --ret 1 --hits 1 --window 3000
echo "hook_rc=$?"
sleep 3
echo "=== target's own numbers ==="
cat b.log
echo "=== done ==="