#!/usr/bin/env python
"""Sync the opt6 source tree to the build server and compile the kernel module.

Usage:
    python sync_build.py            # sync + build module + ABI check
    python sync_build.py --sync     # sync only
"""
import os
import sys
import tarfile
import time

import paramiko

HOST = os.environ.get("RS_HOST")
PORT = int(os.environ.get("RS_PORT", "22"))
USER = os.environ.get("RS_USER")
PASS = os.environ.get("RS_PASS")

LOCAL = r"E:\agent work\hongcp-opt6\源码"
REMOTE_ROOT = "/opt/hong/o6"
EXCLUDE_DIRS = {"out", "__pycache__", ".git"}

BUILD = r"""
set -Eeuo pipefail
ROOT=/opt/hong/android12-5.10-2025-06_r1
MOD=/opt/hong/o6
BIN=$ROOT/clang/bin
export TMPDIR=$ROOT/tmp LC_ALL=C PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
kargs=(ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu-
       LOCALVERSION=-android12-9-hongtrace-thin-ref
       KBUILD_BUILD_USER=hongtrace KBUILD_BUILD_HOST=reference
       CC=$BIN/clang LD=$BIN/ld.lld AR=$BIN/llvm-ar NM=$BIN/llvm-nm
       STRIP=$BIN/llvm-strip OBJCOPY=$BIN/llvm-objcopy OBJDUMP=$BIN/llvm-objdump
       READELF=$BIN/llvm-readelf HOSTCC=$BIN/clang HOSTCXX=$BIN/clang++
       HOSTLD=$BIN/ld.lld HOSTAR=$BIN/llvm-ar
       PYTHON=/usr/bin/python3 PYTHON3=/usr/bin/python3)
make -C "$ROOT/common" O="$ROOT/kernel-out-thin" "${kargs[@]}" M="$MOD/driver" clean >/dev/null 2>&1 || true
rm -f "$MOD/driver"/*.o "$MOD/driver"/*.mod "$MOD/driver"/*.mod.c "$MOD/driver"/.*.cmd \
      "$MOD/driver/hongtrace.ko" "$MOD/driver/Module.symvers" "$MOD/driver/modules.order"
printf 'stage=build\n'
make -C "$ROOT/common" O="$ROOT/kernel-out-thin" "${kargs[@]}" -j3 M="$MOD/driver" modules
printf 'stage=inspect\n'
ls -l "$MOD/driver/hongtrace.ko"
$BIN/llvm-readelf --string-dump=.modinfo "$MOD/driver/hongtrace.ko" | sed -n '1,25p'
$BIN/llvm-nm --defined-only "$MOD/driver/hongtrace.ko" | awk '$NF=="__cfi_check"{print "cfi_check:",$0}'
printf 'stage=abi_check\n'
python3 -B "$MOD/tools/check_arm64_module.py" "$MOD/driver/hongtrace.ko" \
        "$ROOT/kernel-out-thin/Module.symvers"
"""


def sync(c, excluded_dirs=EXCLUDE_DIRS):
    tmp = os.path.join(os.environ.get("TEMP", "/tmp"), "opt6src.tgz")
    n = 0
    with tarfile.open(tmp, "w:gz") as tf:
        for root, dirs, files in os.walk(LOCAL):
            dirs[:] = [d for d in dirs if d not in excluded_dirs]
            for f in files:
                full = os.path.join(root, f)
                rel = os.path.relpath(full, LOCAL).replace("\\", "/")
                tf.add(full, arcname=rel)
                n += 1
    size = os.path.getsize(tmp)
    sftp = c.open_sftp()
    sftp.put(tmp, "/tmp/opt6src.tgz")
    sftp.close()
    cmd = ("mkdir -p %s && rm -rf %s/* && tar -xzf /tmp/opt6src.tgz -C %s && "
           "echo synced && find %s -type f | wc -l" % (REMOTE_ROOT, REMOTE_ROOT,
                                                       REMOTE_ROOT, REMOTE_ROOT))
    _, out, err = exec_cmd(c, cmd)
    print("[sync] local files=%d tarball=%.1f KiB" % (n, size / 1024.0))
    print(out.strip())
    if err.strip():
        print("[sync stderr]", err.strip())


def exec_cmd(c, cmd, timeout=1800):
    stdin, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    return rc, out, err


def main():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, port=PORT, username=USER, password=PASS, timeout=30,
              look_for_keys=False, allow_agent=False, banner_timeout=30)
    try:
        t0 = time.time()
        sync(c)
        if "--sync" in sys.argv:
            return 0
        sftp = c.open_sftp()
        with sftp.open("/tmp/_build_o6.sh", "w") as fh:
            fh.write(BUILD)
        sftp.close()
        rc, out, err = exec_cmd(c, "bash -l /tmp/_build_o6.sh 2>&1")
        print(out)
        if err.strip():
            print("[stderr]\n" + err)
        print("[rc=%d, %.1fs]" % (rc, time.time() - t0))
        return 0 if rc == 0 else 1
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main())