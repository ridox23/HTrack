#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check a built module's imports against the CRCs a *real device* ships.

A phone never ships Module.symvers, but every vendor module carries a
``__versions`` section: the (symbol, crc) pairs it needs from the kernel. That
is the same table the loader checks at insmod time, so it is the authoritative
answer to "does this device export the symbol I import, and with which CRC".

usage:
    device_crc_check.py MODULE.ko DEVICE_MODULES_DIR [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_arm64_module import AbiError, imports  # noqa: E402


def harvest(directory: Path) -> tuple[dict[str, int], dict[str, str], list[str], int]:
    """Map symbol -> crc from every readable device module, plus each module's vermagic."""
    crcs: dict[str, int] = {}
    sources: dict[str, str] = {}
    vermagics: dict[str, str] = {}
    skipped: list[str] = []
    read = 0
    for path in sorted(directory.glob("*.ko")):
        try:
            vermagic, required = imports(path.read_bytes())
        except (AbiError, OSError) as exc:
            skipped.append(f"{path.name}: {exc}")
            continue
        read += 1
        vermagics[path.name] = vermagic
        for symbol, crc in required.items():
            known = crcs.get(symbol)
            if known is None:
                crcs[symbol] = crc
                sources[symbol] = path.name
            elif known != crc:
                skipped.append(f"{path.name}: {symbol} crc differs from {sources[symbol]}")
    return crcs, vermagics, skipped, read


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path, help="module built for the reference tree")
    parser.add_argument("device_dir", type=Path, help="directory of .ko files pulled from the device")
    parser.add_argument("--json", action="store_true", help="machine readable report")
    args = parser.parse_args(argv)

    try:
        vermagic, required = imports(args.module.read_bytes())
    except (AbiError, OSError) as exc:
        print(f"module: {exc}", file=sys.stderr)
        return 2
    if not args.device_dir.is_dir():
        print(f"not a directory: {args.device_dir}", file=sys.stderr)
        return 2

    crcs, vermagics, skipped, read = harvest(args.device_dir)
    if not read:
        print("no device module could be parsed", file=sys.stderr)
        return 2

    matched = {s: c for s, c in required.items() if crcs.get(s) == c}
    mismatched = {s: (c, crcs[s]) for s, c in required.items()
                  if s in crcs and crcs[s] != c}
    unknown = sorted(s for s in required if s not in crcs)
    vermagic_matches = [name for name, value in vermagics.items() if value == vermagic]

    if mismatched:
        verdict = "crc-mismatch"
    elif vermagics and not vermagic_matches:
        verdict = "vermagic-mismatch"
    elif unknown:
        verdict = "unproven"
    else:
        verdict = "compatible"

    report = {
        "module": args.module.name,
        "module_vermagic": vermagic,
        "device_vermagic_matches": vermagic_matches[:8],
        "device_modules_read": read,
        "device_modules_skipped": len(skipped),
        "imports": len(required),
        "crc_matched": len(matched),
        "crc_mismatched": {s: {"module": f"0x{a:08x}", "device": f"0x{b:08x}"}
                           for s, (a, b) in sorted(mismatched.items())},
        "crc_unknown": unknown,
        "verdict": verdict,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"module        : {report['module']}")
        print(f"vermagic      : {vermagic}")
        print(f"device modules: {read} parsed, {len(skipped)} skipped")
        print(f"imports       : {len(required)}")
        print(f"crc matched   : {len(matched)}")
        if mismatched:
            print("crc MISMATCH  :")
            for symbol, (ours, theirs) in sorted(mismatched.items()):
                print(f"  {symbol}: module 0x{ours:08x} != device 0x{theirs:08x}")
        if unknown:
            print("crc unknown   : " + ", ".join(unknown)
                  + "  (no vendor module imports these; verify exports another way)")
        if vermagics and not vermagic_matches:
            print("vermagic MISMATCH: no device module matches " + vermagic)
        elif vermagic_matches:
            print("vermagic match : " + ", ".join(vermagic_matches[:3]))
        if skipped:
            print(f"skipped       : {len(skipped)} file(s)")
            for line in skipped[:5]:
                print(f"  {line}")
        print(f"verdict       : {report['verdict']}")
    return 0 if verdict == "compatible" else 1


if __name__ == "__main__":
    sys.exit(main())