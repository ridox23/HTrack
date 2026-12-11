#!/system/bin/sh
# Show one complete vendor WARN stack so the claim "not our code" is checkable.
L=$(dmesg | grep -n -m1 'WARNING: CPU' | cut -d: -f1)
echo "first WARNING at line $L"
dmesg | sed -n "$((L-2)),$((L+22))p"