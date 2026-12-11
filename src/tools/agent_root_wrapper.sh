#!/system/bin/sh
# HongTrace agent launcher for a rooted device (KernelSU / Magisk).
#
# /dev/hongtrace needs CAP_SYS_ADMIN and the tracer needs CAP_SYS_PTRACE, so the
# agent must run as root while its stdio stays attached to the adb shell:
#
#   adb push tools/agent_root_wrapper.sh /data/local/tmp/hong/agent-root.sh
#   adb shell chmod 0755 /data/local/tmp/hong/agent-root.sh
#   python3 tools/hongfrida.py -U --remote-binary /data/local/tmp/hong/agent-root.sh info
#
# Adjust AGENT if the binary lives somewhere else.
AGENT=${HONG_AGENT:-/data/local/tmp/hong/hong-agent}
exec su -c "$AGENT"