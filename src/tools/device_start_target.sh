#!/system/bin/sh
# Start the hongfrida demo target on a rooted device and publish its banner.
cd /data/local/tmp/hong || exit 1
pkill -f hook_target 2>/dev/null
sleep 0.3
rm -f t.log banner.txt
setsid ./hook_target > t.log 2>&1 &
sleep 1.0
head -n 1 t.log > banner.txt
cat banner.txt
echo "alive=$(pidof hook_target)"