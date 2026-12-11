#!/system/bin/sh
echo "=== warn/bug/calltrace lines ==="
dmesg | grep -n -E 'WARNING:|BUG:|Call trace|Internal error|Unable to handle|kernel NULL|Oops' | head -20
echo "=== first 40 lines of the first dump ==="
dmesg | grep -n -m1 -E 'WARNING:|BUG:|Call trace|Internal error' 
echo "=== context around 5424 ==="
dmesg | awk '/\[ *5424\./{print}' | head -3
echo "=== does any dump name the driver functions? ==="
dmesg | grep -c -E 'hongtrace_(mem|main|ring|bp|kprobe)'