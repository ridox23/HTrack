#!/usr/bin/env python3
"""Read-only check of an uncompressed Linux 5.10 ARM64 module against Module.symvers."""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path

_ELF = struct.Struct("<16sHHIQQQIHHHHHH")
_SH = struct.Struct("<IIQQQQIIQQ")
_VERSION = struct.Struct("<Q56s")
_SYMBOL = re.compile(rb"[A-Za-z_][A-Za-z0-9_.$]*\Z")


class AbiError(ValueError):
    """Unsupported or malformed ABI input."""


def _slice(data: bytes, offset: int, size: int) -> bytes:
    if offset > len(data) or size > len(data) - offset:
        raise AbiError("ELF section extends beyond the file")
    return data[offset:offset + size]


def imports(module: bytes) -> tuple[str, dict[str, int]]:
    if len(module) < _ELF.size:
        raise AbiError("truncated ELF header")
    eh = _ELF.unpack_from(module)
    if not eh[0].startswith(b"\x7fELF\x02\x01\x01") or eh[1:4] != (1, 183, 1):
        raise AbiError("expected a little-endian AArch64 ELF64 relocatable module")
    shoff, stride, count, names_idx = eh[6], eh[11], eh[12], eh[13]
    if (eh[8] != _ELF.size or shoff < _ELF.size or stride != _SH.size or
            not 0 < names_idx < count <= 8192):
        raise AbiError("invalid or unsupported ELF section table")
    table = _slice(module, shoff, stride * count)
    sections = list(_SH.iter_unpack(table))
    string_section = sections[names_idx]
    if string_section[1] != 3 or string_section[5] > 1024 * 1024:
        raise AbiError("invalid ELF section name table")
    names = _slice(module, string_section[4], string_section[5])
    selected: dict[bytes, bytes] = {}
    for section in sections:
        at = section[0]
        if at >= len(names):
            raise AbiError("invalid section name offset")
        for key in (b".modinfo", b"__versions"):
            if names.startswith(key + b"\0", at):
                if key in selected or section[1] != 1 or not 0 < section[5] <= 1024 * 1024:
                    raise AbiError("invalid ABI section type, size or duplicate")
                selected[key] = _slice(module, section[4], section[5])
    if b".modinfo" not in selected or b"__versions" not in selected:
        raise AbiError("module lacks .modinfo or __versions")

    tags = [item[9:] for item in selected[b".modinfo"].split(b"\0") if item.startswith(b"vermagic=")]
    if (len(tags) != 1 or len(tags[0]) > 256 or
            any(b < 32 or b > 126 for b in tags[0]) or b"modversions" not in tags[0].split()):
        raise AbiError("invalid or missing modversions vermagic")
    records = selected[b"__versions"]
    if len(records) % _VERSION.size:
        raise AbiError("invalid __versions record size")
    required: dict[str, int] = {}
    for crc, field in _VERSION.iter_unpack(records):
        name, sep, _ = field.partition(b"\0")
        if crc > 0xFFFFFFFF or not sep or not _SYMBOL.fullmatch(name):
            raise AbiError("invalid __versions entry")
        symbol = name.decode("ascii")
        if symbol in required:
            raise AbiError("duplicate __versions entry")
        required[symbol] = crc
    if "module_layout" not in required:
        raise AbiError("missing module_layout version")
    return tags[0].decode("ascii"), required


def exports(symvers: bytes) -> dict[str, int]:
    available: dict[str, int] = {}
    for n, line in enumerate(symvers.splitlines(), 1):
        fields = line.split()
        if not fields:
            continue
        if (len(fields) < 4 or not re.fullmatch(rb"0x[0-9A-Fa-f]{8}", fields[0]) or
                not _SYMBOL.fullmatch(fields[1]) or not fields[3].startswith(b"EXPORT_SYMBOL")):
            raise AbiError(f"malformed Module.symvers line {n}")
        name, crc = fields[1].decode("ascii"), int(fields[0], 16)
        if name in available and available[name] != crc:
            raise AbiError(f"conflicting Module.symvers entries for {name}")
        available[name] = crc
    if not available:
        raise AbiError("empty Module.symvers")
    return available


def compare(module: bytes, symvers: bytes) -> dict:
    vermagic, required = imports(module)
    available = exports(symvers)
    missing = sorted(required.keys() - available.keys())
    mismatched = sorted(name for name, crc in required.items()
                        if name in available and available[name] != crc)
    return {"arch": "arm64", "vermagic": vermagic, "versioned_imports": len(required),
            "missing": missing, "crc_mismatch": mismatched,
            "match": not (missing or mismatched), "scope": "supplied Module.symvers only"}


def _bounded(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as fp:
        data = fp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise AbiError(f"input exceeds size limit: {path}")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path)
    parser.add_argument("symvers", type=Path)
    args = parser.parse_args(argv)
    try:
        report = compare(_bounded(args.module, 128 * 1024 * 1024),
                         _bounded(args.symvers, 32 * 1024 * 1024))
    except (AbiError, OSError) as exc:
        print(f"module ABI: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["match"] else 1


if __name__ == "__main__":
    sys.exit(main())
