#!/system/bin/sh
# Verify the client features *through hongfrida* (the tool the user will drive):
# symbol hook, dump, capture. Uses the private node when the public one is hidden.
B=/data/local/tmp/hong
cd $B || exit 1
lsmod | grep -qE "hongtrace|zram_helper" || insmod hongtrace.ko
sh start_target.sh >/dev/null 2>&1
L=$(cat banner.txt); P=$(echo $L | sed 's/.*pid=\([0-9]*\).*/\1/')
echo "target pid=$P"
echo "$P" > /data/local/tmp/hong/target.pid