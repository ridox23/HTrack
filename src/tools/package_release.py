#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package existing build artifacts; this does not build or validate them on a device.

Use a new output directory and inputs from the same rebuild:
    package_release.py --artifacts <module-artifacts> --android <android-build> --out <release>

Run it from anywhere; paths are resolved against this file. Documentation files are
looked up in the source tree first and then at the repository root, so it works
whatever the layout around this tool looks like.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import sys
from pathlib import Path

ANDROID_BINS = ("hongctl", "hong-agent", "device_smoke", "hook_target", "two_sessions")
SDK_HEADERS = ("hongtrace.h", "hongtrace_uapi.h", "hongtrace_profile.h")
PC_TOOLS = ("hongfrida.py", "hongstudio.py", "hongnet.py", "hongpcap.py", "hongproto.py")
VERIFY_TOOLS = ("check_arm64_module.py", "device_crc_check.py")
# Relative to the source tree, then to the repository root. The repository documents
# live in README.md and docs/; only the entry point is packaged with a release.
DOCS = ("README.md", "docs/README.md")
LOG_FILES = ("abi-check.json", "module-imports.txt", "module-info.txt", "module-cfi.txt",
             "device-crc.json")


def abi_label(root: Path) -> str:
    header = (root / "include" / "hongtrace_uapi.h").read_text(encoding="utf-8")
    version = []
    for key in ("MAJOR", "MINOR"):
        match = re.search(rf"^#define\s+HT_ABI_{key}\s+(\d+)u?\b", header, re.M)
        if not match:
            raise ValueError(f"missing HT_ABI_{key} in hongtrace_uapi.h")
        version.append(match[1])
    return f"abi{'.'.join(version)}"


def doc_path(root: Path, rel: str) -> Path:
    """Resolve a documentation path against the source tree, then the repo root."""
    for base in (root, root.parent):
        candidate = base / rel
        if candidate.is_file():
            return candidate
    return root / rel  # keep the copy step's error message explicit


def common_files(root: Path, android: Path) -> list[tuple[Path, Path]]:
    paths = [(root / "include" / name, Path("sdk") / name) for name in SDK_HEADERS]
    paths.extend((android / name, Path("android-arm64-v8a") / name) for name in ANDROID_BINS)
    paths.extend((root / ("tools" if name == "hongfrida.py" else "host") / name, Path("pc") / name)
                 for name in PC_TOOLS)
    paths.extend((root / "tools" / name, Path("verify") / name) for name in VERIFY_TOOLS)
    return paths


def copy_files(layout: list[tuple[Path, Path]], out: Path) -> list[Path]:
    missing = [src for src, _ in layout if not src.is_file()]
    if missing:
        raise FileNotFoundError("missing required inputs: " + ", ".join(str(p) for p in missing))
    paths = []
    for src, rel in layout:
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.resolve() != dst.resolve():
            shutil.copy2(src, dst)
        paths.append(dst)
    return paths


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def write_sha256sums(root: Path, files: list[Path]) -> int:
    lines = [f"{sha256(p)}  {p.relative_to(root).as_posix()}\n"
             for p in sorted(set(files)) if p != root / "SHA256SUMS"]
    (root / "SHA256SUMS").write_text("".join(lines), encoding="utf-8", newline="\n")
    return len(lines)


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", help="release label (defaults to the source ABI)")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--android", type=Path, default=root / "out" / "android-arm64-v8a")
    parser.add_argument("--logs", type=Path)
    args = parser.parse_args(argv)

    try:
        expected = abi_label(root)
        label = args.label or expected
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", label):
            raise ValueError("invalid release label")
        out = args.out or (root / "out" / label)
        modules = sorted(args.artifacts.glob("*.ko"))
        if not modules:
            raise FileNotFoundError(f"no .ko inputs in {args.artifacts}")
        required = common_files(root, args.android)
        required.extend((doc_path(root, name), Path(Path(name).name)) for name in DOCS)
        artifacts = modules + [args.artifacts / "Module.symvers"] + sorted(args.artifacts.glob("*.txt"))
        required.extend((p, Path("artifacts") / p.name) for p in artifacts)
        if args.logs:
            required.extend((p, Path("logs") / p.name) for name in LOG_FILES
                            if (p := args.logs / name).is_file())
        written = copy_files(required, out)
        manifest = out / "MANIFEST.txt"
        manifest.write_text(
            f"HongTrace {label} (headers: {expected})\n\n"
            "Only assembled from supplied artifacts; no device validation performed.\n"
            "Integrity: sha256sum -c SHA256SUMS\n"
            "Reference CRCs: python3 verify/check_arm64_module.py artifacts/<name>.ko artifacts/Module.symvers\n",
            encoding="utf-8", newline="\n",
        )
        count = write_sha256sums(out, [*written, manifest])
    except (OSError, ValueError) as exc:
        print(f"package_release: {exc}", file=sys.stderr)
        return 2
    print(f"packaged {count} files into {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())