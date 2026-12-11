#!/system/bin/sh
cd /data/local/tmp/hong6 || exit 1
./hook_target > /dev/null 2>&1 &
sleep 1
P=$(pidof hook_target)
echo "pid=$P"
if [ -z "$P" ]; then exit 1; fi
echo "--- mapped loaders ---"
grep -E 'ld-android|libdl|libc\.so' /proc/$P/maps | awk '{print $6}' | sort -u
echo "--- libdl lines ---"
grep -c 'libdl' /proc/$P/maps
kill "$P" 2>/dev/null