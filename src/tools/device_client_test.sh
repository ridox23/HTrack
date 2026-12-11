#!/system/bin/sh
# Verify the ABI 2.1 client-side features on the device:
#   symbols (逆向) -> hook by symbol name (破解) -> capture (抓包) -> module dump (脱壳).
B=/data/local/tmp/hong
cd $B || exit 1
step() { echo "--- $* ---"; }

step 0 module + target
lsmod | grep -qE "hongtrace|zram_helper" || insmod hongtrace.ko
ls -l /dev/hongtrace 2>/dev/null || { MINOR=$(./hongctl -d /dev/.hongtrace info | sed -E 's/.*misc_minor=([0-9]+).*/\1/'); echo "using private node, minor=$MINOR"; }
sh start_target.sh >/dev/null 2>&1
L=$(cat banner.txt); A=$(echo $L | sed 's/target=\(0x[0-9a-f]*\).*/\1/'); P=$(echo $L | sed 's/.*pid=\([0-9]*\).*/\1/')
echo "target=$A pid=$P"

step "1 symbols (ELF .symtab on device)"
printf 'symbols %s hook_target hong_target\n' "$P" | ./hong-agent | head -c 400; echo
printf 'sym %s hook_target hong_target_check\n' "$P" | ./hong-agent

step "2 hook by symbol name (offset from ELF + base from maps)"
OFF=$(printf 'sym %s hook_target hong_target_check\n' "$P" | ./hong-agent | sed -E 's/.*"offset":"(0x[0-9a-f]+)".*/\1/')
# The agent wants an absolute VA; the ELF symbol gives a module-relative offset.
BASE=$(awk '/hook_target/ && $3 == "00000000" { split($1, a, "-"); print a[1]; exit }' /proc/$P/maps)
if [ -z "$BASE" ]; then
    echo "cannot find load base for hook_target in /proc/$P/maps"
    exit 1
fi
ADDR=$(printf '0x%x' $((BASE + OFF)))
echo "symbol offset=$OFF base=$BASE va=$ADDR"
printf 'hook %s %s log\nhits 1 1500\n' "$P" "$ADDR" | ./hong-agent | tail -n 1

step "3 capture (AF_PACKET -> pcap, loopback traffic)"
( ping -c 3 -i 1 127.0.0.1 >/dev/null 2>&1 & )
printf 'sniff lo 4 /data/local/tmp/hong/lo.pcap 200\n' | ./hong-agent
ls -l /data/local/tmp/hong/lo.pcap
pkill -f hook_target

step "4 dump (脱壳): read the executable mapping of a module"
MAP=$(grep hook_target /proc/$P/maps 2>/dev/null | head -n 1)
echo "map line: $MAP"
echo "done"