#!/usr/bin/env python
"""Pull the opt6 build artifacts back into the local tree."""
import os
import posixpath
import sys

import paramiko

HOST = os.environ.get("RS_HOST")
PORT = int(os.environ.get("RS_PORT", "22"))
USER = os.environ.get("RS_USER")
PASS = os.environ.get("RS_PASS")

DEST = r"E:\agent work\hongcp-opt6\成品\opt6-abi2.4"
FILES = [
    "/opt/hong/o6/artifacts/hongtrace-2.4-ringmap.ko",
    "/opt/hong/o6/artifacts/hongtrace-2.4-norignmap.ko",
    "/opt/hong/o6/artifacts/abi-check.json",
    "/opt/hong/o6/artifacts/abi-check-nomap.json",
    "/opt/hong/android12-5.10-2025-06_r1/kernel-out-thin/Module.symvers",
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
            sftp.get(remote, local)
            print("%10d  %s" % (os.path.getsize(local), local))
    finally:
        sftp.close()
        c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())