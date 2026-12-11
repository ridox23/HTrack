#!/system/bin/sh
# What is actually left behind after insmod + tests + rmmod?
echo "== module =="
echo "lsmod_hongtrace=$(lsmod | grep -c hongtrace)"
echo "proc_misc=$(grep -c hongtrace /proc/misc)"
echo "sys_module=$(ls -d /sys/module/hongtrace 2>&1)"
echo "dev_node=$(ls /dev/hongtrace 2>&1)"
echo "== taint =="
T=$(cat /proc/sys/kernel/tainted)
echo "tainted=$T"
echo "-- decoded bits (bit0=proprietary, bit12=OOT, bit9=staging...) --"
echo "raw_hex=$(printf 0x%x $T)"
echo "== other modules already O-tainted =="
lsmod | awk 'NR>1 && $3 ~ /\(O\)/ {print $1}' | head -5
echo "count_O_modules=$(lsmod | grep -c '(O)')"
echo "== dmesg residue =="
echo "unsafe_hongtrace_lines=$(dmesg | grep -c 'Unloading hongtrace')"
echo "last_unloaded_markers=$(dmesg | grep -c 'last unloaded: hongtrace')"
echo "driver_symbol_in_traces=$(dmesg | grep -c -E 'hongtrace_(mem|main|ring|stealth|bp)_')"
echo "== leftover target processes =="
echo "hook_target=$(pidof hook_target | wc -w)"
echo "== sample marker line =="
dmesg | grep -o '\[last unloaded: hongtrace\]' | head -1