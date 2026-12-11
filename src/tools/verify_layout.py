#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Repository self-check for the open-source tree.

    python3 src/tools/verify_layout.py           # run everything
    python3 src/tools/verify_layout.py --sdk     # only one group

Checks:
  sdk       sdk/include/*.h must be byte-identical to src/include/*.h
  pc        prebuilt/pc/*.py must be byte-identical to src/tools|src/host copies
  prebuilt  prebuilt/SHA256SUMS must match the files on disk (and list all of them)
  eol       every *.sh / Makefile must be pure LF (a CRLF shell script dies on device)
  links     every relative Markdown link must resolve to an existing file or directory

Exit: 0 clean, 1 problems found, 2 tree not found.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SDK_HEADERS = ("hongtrace.h", "hongtrace_uapi.h", "hongtrace_profile.h")
# prebuilt/pc/<name> must stay byte-identical to its canonical copy in src/
PC_TOOLS = {
    "hongfrida.py": "src/tools",
    "hongd.py": "src/tools",
    "hongstudio.py": "src/host",
    "hongnet.py": "src/host",
    "hongpcap.py": "src/host",
    "hongproto.py": "src/host",
}
LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def check_sdk() -> list[str]:
    problems = []
    for name in SDK_HEADERS:
        canonical = REPO / "src" / "include" / name
        shipped = REPO / "sdk" / "include" / name
        if not shipped.is_file():
            problems.append(f"sdk/include/{name} is missing")
        elif not canonical.is_file():
            problems.append(f"src/include/{name} is missing")
        elif canonical.read_bytes() != shipped.read_bytes():
            problems.append(f"sdk/include/{name} drifted from src/include/{name} "
                            f"({sha256(canonical)[:16]} vs {sha256(shipped)[:16]})")
    return problems


def check_pc() -> list[str]:
    """prebuilt/pc/ is a drop-in copy: it must not drift from src/."""
    problems = []
    shipped_dir = REPO / "prebuilt" / "pc"
    if not shipped_dir.is_dir():
        return ["prebuilt/pc/ is missing"]
    for name, srcdir in PC_TOOLS.items():
        canonical = REPO / srcdir / name
        shipped = shipped_dir / name
        if not shipped.is_file():
            problems.append(f"prebuilt/pc/{name} is missing")
        elif not canonical.is_file():
            problems.append(f"{srcdir}/{name} is missing")
        elif canonical.read_bytes() != shipped.read_bytes():
            problems.append(f"prebuilt/pc/{name} drifted from {srcdir}/{name} "
                            f"({sha256(canonical)[:16]} vs {sha256(shipped)[:16]})")
    allowed = set(PC_TOOLS)
    for extra in sorted(p.name for p in shipped_dir.iterdir() if p.is_file()):
        if extra not in allowed:
            problems.append(f"unexpected file in prebuilt/pc/: {extra}")
    return problems


def check_prebuilt() -> list[str]:
    pkg = REPO / "prebuilt"
    sums = pkg / "SHA256SUMS"
    if not sums.is_file():
        return ["prebuilt/SHA256SUMS is missing"]
    problems = []
    listed: set[Path] = set()
    raw = sums.read_bytes()
    if b"\r" in raw:
        problems.append("prebuilt/SHA256SUMS contains CR (must be LF)")
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            problems.append(f"malformed SHA256SUMS line: {line!r}")
            continue
        digest, rel = parts
        path = pkg / rel
        listed.add(path.resolve())
        if not path.is_file():
            problems.append(f"SHA256SUMS lists missing file: {rel}")
        elif sha256(path) != digest:
            problems.append(f"sha256 mismatch: {rel}")
    on_disk = {p.resolve() for p in pkg.rglob("*") if p.is_file()} - {sums.resolve()}
    for extra in sorted(on_disk - listed):
        problems.append(f"not covered by SHA256SUMS: {extra.relative_to(pkg.resolve()).as_posix()}")
    return problems


def check_eol() -> list[str]:
    problems = []
    targets = [p for p in REPO.rglob("*.sh") if ".git" not in p.parts]
    targets += [p for p in REPO.rglob("Makefile") if ".git" not in p.parts]
    for path in targets:
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            problems.append(f"UTF-8 BOM in {path.relative_to(REPO).as_posix()}")
        if b"\r\n" in raw:
            problems.append(f"CRLF in {path.relative_to(REPO).as_posix()}")
    return problems


def check_links() -> list[str]:
    problems = []
    for doc in sorted(REPO.rglob("*.md")):
        if ".git" in doc.parts:
            continue
        text = doc.read_text(encoding="utf-8", errors="replace")
        for target in LINK.findall(text):
            target = target.strip()
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            if "<" in target or ">" in target:
                continue  # placeholder, not a real path
            rel = target.split("#", 1)[0]
            if not rel:
                continue
            resolved = (doc.parent / rel).resolve()
            if not resolved.exists():
                problems.append(f"{doc.relative_to(REPO).as_posix()} -> {target} (missing)")
    return problems


CHECKS = {"sdk": check_sdk, "pc": check_pc, "prebuilt": check_prebuilt,
          "eol": check_eol, "links": check_links}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sdk", action="store_true", help="only check the SDK copy")
    parser.add_argument("--pc", action="store_true", help="only check prebuilt/pc copies")
    parser.add_argument("--prebuilt", action="store_true", help="only check prebuilt/SHA256SUMS")
    parser.add_argument("--eol", action="store_true", help="only check line endings")
    parser.add_argument("--links", action="store_true", help="only check Markdown links")
    args = parser.parse_args(argv)

    if not (REPO / "src").is_dir():
        print(f"not a HongTrace source tree: {REPO}", file=sys.stderr)
        return 2
    flags = {"sdk": args.sdk, "pc": args.pc, "prebuilt": args.prebuilt,
             "eol": args.eol, "links": args.links}
    selected = [name for name in CHECKS if flags[name]] or list(CHECKS)

    failures = 0
    for name in selected:
        problems = CHECKS[name]()
        status = "ok" if not problems else f"{len(problems)} problem(s)"
        print(f"[{name}] {status}")
        for problem in problems:
            print(f"  - {problem}")
        failures += len(problems)
    print("clean" if not failures else f"failed: {failures} problem(s)")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())