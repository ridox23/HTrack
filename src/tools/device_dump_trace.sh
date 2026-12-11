#!/system/bin/sh
# Dump the last kernel warning trace (the device prints it with a marker line).
dmesg | grep -n -E "WARNING|BUG|Call trace|end trace|hongtrace|zram_helper" | tail -n 40
echo "=== tail ==="
dmesg | tail -n 45