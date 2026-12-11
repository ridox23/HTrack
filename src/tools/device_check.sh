#!/system/bin/sh
# Inspect module state and the tail of dmesg for a kernel warning.
echo "modules=$(lsmod | grep -c hongtrace)"
ls -l /dev/hongtrace 2>&1 | head -n 1
echo "--- suspicious dmesg lines ---"
dmesg | grep -nE 'Oops|BUG|WARNING|Unable to handle|Call trace|hongtrace' | tail -n 25