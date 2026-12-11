#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refresh the userland files in prebuilt/ after a rebuild.

What it touches:
  prebuilt/android-arm64-v8a/<binary>   from out/android-arm64-v8a/
  sdk/include/<header>                  from include/
  prebuilt/pc/<tool>.py                 from tools/ and host/ (byte-identical copies)
  prebuilt/SHA256SUMS                   recomputed

What it deliberately does not touch: the archived .ko files and their abi-check
records (a new module needs package_release.py plus a real device validation).
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from package_release import ANDROID_BINS, PC_TOOLS, SDK_HEADERS, write_sha256sums

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
PKG = REPO / "prebuilt"
ANDROID = ROOT / "out" / "android-arm64-v8a"
# Not built by `make`: these come from the ABI 2.4 build and are refreshed only when present.
EXTRA_BINS = ("hong-inject", "libhongrt.so", "opt6_device_test")


def copy(src: Path, dst: Path) -> bool:
    if not src.is_file():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)          # copy2 keeps the executable bit on Linux
    return True


def main() -> int:
    if not PKG.is_dir():
        print(f"missing prebuilt tree: {PKG}", file=sys.stderr)
        return 2
    missing = [name for name in ANDROID_BINS if not (ANDROID / name).is_file()]
    if missing:
        print(f"missing build outputs in {ANDROID}: {', '.join(missing)}", file=sys.stderr)
        print(f"run `make cli agent smoke` in {ROOT} first", file=sys.stderr)
        return 2
    count = 0
    for name in ANDROID_BINS + EXTRA_BINS:
        count += copy(ANDROID / name, PKG / "android-arm64-v8a" / name)
    for name in SDK_HEADERS:
        count += copy(ROOT / "include" / name, REPO / "sdk" / "include" / name)
    for name in PC_TOOLS:
        src = ROOT / ("tools" if (ROOT / "tools" / name).is_file() else "host") / name
        count += copy(src, PKG / "pc" / name)
    hashed = write_sha256sums(PKG, [p for p in PKG.rglob("*") if p.is_file()])
    print(f"refreshed {count} files, {hashed} entries hashed in {PKG}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())