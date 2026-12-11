#!/usr/bin/env python
"""Pull the opt6 device build (module + arm64 userspace) to the local tree."""
import os
import posixpath
import sys

import paramiko

HOST = os.environ.get("RS_HOST")
PORT = int(os.environ.get("RS_PORT", "22"))
USER = os.environ.get("RS_USER")
PASS = os.environ.get("RS_PASS")

DEST = r"E:\agent work\hongcp-opt6\.tmp\device"
FILES = [
    "/opt/hong/o6/artifacts/hongtrace-2.4-device.ko",
    "/opt/hong/o6/out/android-arm64-v8a/opt6_device_test",
    "/opt/hong/o6/out/android-arm64-v8a/hongctl",
    "/opt/hong/o6/out/android-arm64-v8a/device_smoke",
    "/opt/hong/o6/out/android-arm64-v8a/two_sessions",
    "/opt/hong/o6/out/android-arm64-v8a/hook_target",
]


def main():
    os.makedirs(DEST, exist_ok=True)
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, port=PORT, username=USER, password=PASS, timeout=30,
              look_for_keys=False, allow_agent=False)
    sftp = c.open_sftp()
    try:
        for remote in FILES:
            local = os.path.join(DEST, posixpath.basename(remote))
            if posixpath.basename(remote).endswith(".ko"):
                local += ".ko"
            sftp.get(remote, local)
            print("%10d  %s" % (os.path.getsize(local), posixpath.basename(local)))
    finally:
        sftp.close()
        c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())