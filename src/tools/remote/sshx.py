#!/usr/bin/env python
"""Run one shell command on the build server and print its output.

Usage:  python sshx.py '<command>'
        python sshx.py -f script.sh         # upload+run a local script
        echo '<command>' | python sshx.py   # command from stdin
Env: RS_TIMEOUT (seconds, default 300)
"""
import os
import shlex
import sys
import paramiko

HOST = os.environ.get("RS_HOST")
PORT = int(os.environ.get("RS_PORT", "22"))
USER = os.environ.get("RS_USER")
PASS = os.environ.get("RS_PASS")
TIMEOUT = int(os.environ.get("RS_TIMEOUT", "300"))


_missing = [name for name in ("RS_HOST", "RS_USER", "RS_PASS") if not os.environ.get(name)]
if _missing:
    raise SystemExit("missing environment: " + ", ".join(_missing)
                     + " (see tools/remote/README.md)")


def connect():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, port=PORT, username=USER, password=PASS, timeout=30,
              look_for_keys=False, allow_agent=False, banner_timeout=30)
    return c


def run(c, cmd, timeout=None):
    stdin, stdout, stderr = c.exec_command(cmd, timeout=timeout or TIMEOUT)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    return rc, out, err


def main():
    args = sys.argv[1:]
    c = connect()
    try:
        if args and args[0] == "-f":
            local = args[1]
            sftp = c.open_sftp()
            remote = "/tmp/_sshx_%d.sh" % os.getpid()
            sftp.put(local, remote)
            sftp.close()
            cmd = "bash -l %s" % shlex.quote(remote)
            rc, out, err = run(c, cmd)
            run(c, "rm -f %s" % shlex.quote(remote))
        else:
            cmd = " ".join(args) if args else sys.stdin.read()
            rc, out, err = run(c, cmd)
        sys.stdout.write(out)
        if err:
            sys.stdout.write("\n[stderr]\n" + err)
        sys.stdout.write("\n[rc] %d\n" % rc)
        return 0 if rc == 0 else 1
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main())