#!/system/bin/sh
# Optimized-build verification: scanner address math, maps parity, busy errors.
B=/data/local/tmp/hong
cd $B || exit 1

pkill -f hook_target 2>/dev/null
sleep 0.3
setsid ./hook_target > t.log 2>&1 &
sleep 1
LINE=$(head -n 1 t.log)
ADDR=$(echo "$LINE" | sed 's/target=\(0x[0-9a-f]*\).*/\1/')
PID=$(echo "$LINE" | sed 's/.*pid=\([0-9]*\).*/\1/')
echo "target va=$ADDR pid=$PID"

echo "--- maps parity (agent vs kernel) ---"
echo "kernel: $(wc -l < /proc/$PID/maps)"
echo "anon entries in kernel maps: $(grep -c '^\S* \S* \S* \S* \S* *$' /proc/$PID/maps)"

echo "--- scanner finds the known first instruction of hong_target_check ---"
# 0x7101041f little-endian -> 1f 04 01 71
printf 'scan %s 1f040171 8 --mb 8\nquit\n' "$PID" | ./hong-agent

echo "--- scanner on a 1-byte-unique ASCII string ---"
printf 'scan %s 686f6e675f7461726765745f636865636b 4 --mb 8\nquit\n' "$PID" | ./hong-agent

echo "--- dumpmapping of the code page around the function ---"
printf 'dumpmapping %s %s 0x1000 /data/local/tmp/hong/code.bin\nquit\n' "$PID" "$ADDR" | ./hong-agent
ls -l /data/local/tmp/hong/code.bin
echo -n "first bytes of the dumped page: "
od -An -tx1 -N4 /data/local/tmp/hong/code.bin | tr -d ' \n'; echo

echo "--- busy driver classification ---"
( printf 'info\n'; sleep 6 ) | ./hong-agent > /tmp/holder.log 2>&1 &
sleep 1.5
printf 'stealth\nquit\n' | ./hong-agent
wait
echo "--- after the holder exits ---"
printf 'stealth\nquit\n' | ./hong-agent
pkill -f hook_target 2>/dev/null