#!/usr/bin/env python
"""get_one.py REMOTE_LOCAL_PAIR [REMOTE LOCAL]...  — minimal sftp fetch."""
import os
import sys

import paramiko

HOST = os.environ.get("RS_HOST")
PORT = int(os.environ.get("RS_PORT", "22"))
USER = os.environ.get("RS_USER")
PASS = os.environ.get("RS_PASS")


def main(argv):
    if len(argv) < 2 or len(argv) % 2:
        print(__doc__)
        return 2
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, port=PORT, username=USER, password=PASS, timeout=30,
              look_for_keys=False, allow_agent=False)
    sftp = c.open_sftp()
    try:
        for i in range(0, len(argv), 2):
            remote, local = argv[i], argv[i + 1]
            os.makedirs(os.path.dirname(local) or ".", exist_ok=True)
            sftp.get(remote, local)
            print("%10d  %s" % (os.path.getsize(local), local))
    finally:
        sftp.close()
        c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))