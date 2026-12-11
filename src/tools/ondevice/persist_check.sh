#!/system/bin/sh
# Is anything we did persistent? (answer: only files under /data)
echo "== leftovers on disk =="
ls -la /data/local/tmp/hong6 2>/dev/null | tail -n +2 | awk '{print $5, $9}'
echo "== any auto-load hook outside that directory? =="
for d in /data/adb/modules /data/adb/service.d /data/adb/post-fs-data.d /data/adb/ksu; do
    [ -d "$d" ] && echo "scanning $d: $(grep -rls hongtrace "$d" 2>/dev/null | wc -l) file(s) mentioning hongtrace"
done
echo "== current state =="
echo "lsmod_hongtrace=$(lsmod | grep -c hongtrace)"
echo "uptime=$(cut -d' ' -f1 /proc/uptime)s"
echo "tainted=$(cat /proc/sys/kernel/tainted)"