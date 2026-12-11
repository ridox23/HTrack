#!/system/bin/sh
# Inline-hook acceptance on a real device.
# Stage 1 proves injection (dlopen + dlsym inside the target); stage 2 proves the
# hook (hits collected, and the target's own output changes to result=1).
# usage: su -c 'sh device_inject_test.sh /data/local/tmp/hong6'
DIR=${1:-/data/local/tmp/hong6}
cd "$DIR" || exit 1
insmod ./hongtrace.ko 2>/dev/null
rm -f t.log
./hook_target > t.log 2>&1 &
sleep 1
PID=$(pidof hook_target)
echo "target pid=$PID"
if [ -z "$PID" ]; then echo "TARGET DID NOT START"; exit 1; fi

echo "=== stage 1: --probe (injection only) ==="
./hong-inject --pid "$PID" --probe
echo "probe_rc=$?"

echo "=== stage 2: hook hong_target_check with ret=1 ==="
./hong-inject --pid "$PID" --module hook_target --symbol hong_target_check \
    --ret 1 --hits 3 --window 2000
echo "hook_rc=$?"

echo "=== target output ==="
head -2 t.log
echo "..."
tail -3 t.log
R0=$(grep -c 'result=0' t.log)
R1=$(grep -c 'result=1' t.log)
echo "result_0=$R0 result_1=$R1"
echo "target_alive=$(pidof hook_target | wc -w)"
if [ "$R1" -gt 0 ]; then
    echo "HOOK EFFECT VERIFIED: the target's own calls returned 1"
else
    echo "HOOK EFFECT MISSING: no result=1 in the target log"
fi

kill "$PID" 2>/dev/null
wait 2>/dev/null
echo "=== done ==="