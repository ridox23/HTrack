#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""hongfrida - native instrumentation built on the HongTrace SDK.

Frida-shaped on purpose: attach to a process, resolve ``module!offset``, hook a
function, read the argument registers, force a return value, patch memory.

What happens underneath is different from Frida and that is the point:

    kernel driver  arms BRK #id at the resolved VA, moves the bytes
                   (access_process_vm + FOLL_FORCE, the file is never touched)
    device agent   ptrace-seizes the threads, catches the SIGTRAP, captures
                   NT_PRSTATUS, single-steps the original instruction and
                   re-arms, and pushes every hit into the event ring
    this client    speaks the line protocol over stdio/adb and never needs
                   to be on the device

Usage:
    python3 tools/hongfrida.py --demo run examples/hongfrida_script.json
    python3 tools/hongfrida.py --local ./out/hong-agent hook 1234 libc.so!0x1234 --ret 0x1
    python3 tools/hongfrida.py -U ps
    python3 tools/hongfrida.py --local ./out/hong-agent attach target --repl
"""
from __future__ import annotations

import argparse
import json
import math
import os
import queue
import re
import shlex
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Sequence

PROTOCOL = 2
REQUEST_MAX = 512
REPLY_MAX = 4 * 1024 * 1024
_AGENT_PATH = re.compile(r"/data/local/tmp(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){1,3}\Z")
_SERIAL = re.compile(r"[A-Za-z0-9_.:-]{1,96}\Z")


class HongFridaError(RuntimeError):
    """An error raised either by the agent or by this client."""


# --------------------------------------------------------------- transports


class AgentProc:
    """Serialized, bounded line RPC. A failed exchange invalidates the connection."""

    def __init__(self, argv: Sequence[str], name: str = "agent", *, timeout: float = 10) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("agent timeout must be positive and finite")
        self.argv = list(argv)
        self.name = name
        self._timeout = timeout
        self._lock = threading.Lock()
        self._broken = self._closed = False
        self._stop = threading.Event()
        self._requests: queue.Queue[tuple[bytes, queue.Queue[bytes | Exception]] | None] = queue.Queue(1)
        try:
            # Inherit stderr: do not leave a second, undrained child pipe.
            self.proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        except OSError as exc:
            raise HongFridaError(f"cannot start {self.argv[0]}: {exc}") from exc
        self._worker = threading.Thread(target=self._pump, daemon=True)
        self._worker.start()

    def _pump(self) -> None:
        stdin, stdout = self.proc.stdin, self.proc.stdout
        assert stdin is not None and stdout is not None
        try:
            while True:
                item = self._requests.get()
                if item is None or self._stop.is_set():
                    return
                wire, result = item
                try:
                    stdin.write(wire)
                    stdin.flush()
                    result.put_nowait(stdout.readline(REPLY_MAX + 1))
                except (OSError, ValueError) as exc:
                    result.put_nowait(exc)
                    return
        finally:
            for stream in (stdin, stdout):
                try:
                    stream.close()
                except OSError:
                    pass

    def _exchange(self, command: str, timeout: float) -> dict:
        if self._broken or self._closed:
            raise HongFridaError(f"{self.name} connection is closed or out of sync")
        if self.proc.poll() is not None:
            raise HongFridaError(f"{self.name} exited with {self.proc.returncode}")
        try:
            wire = command.encode("ascii")
        except UnicodeError as exc:
            raise HongFridaError("agent request must be ASCII") from exc
        if not wire.strip() or len(wire) > REQUEST_MAX or any(c < 32 or c > 126 for c in wire):
            raise HongFridaError("invalid agent request frame")

        result: queue.Queue[bytes | Exception] = queue.Queue(1)
        self._requests.put_nowait((wire + b"\n", result))
        try:
            line = result.get(timeout=timeout)
        except queue.Empty as exc:
            self._broken = True
            raise HongFridaError(f"{self.name} reply timeout ({command.split()[0]})") from exc
        except KeyboardInterrupt:
            self._broken = True
            raise
        if isinstance(line, Exception):
            self._broken = True
            raise HongFridaError(f"{self.name} connection error: {line}") from line
        if not line or len(line) > REPLY_MAX or not line.endswith(b"\n"):
            self._broken = True
            raise HongFridaError(f"{self.name} closed the pipe or sent an invalid reply frame")
        try:
            reply = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            self._broken = True
            raise HongFridaError(f"invalid JSON reply from {self.name}") from exc
        if type(reply) is not dict or type(reply.get("ok")) is not bool:
            self._broken = True
            raise HongFridaError(f"invalid reply object from {self.name}")
        if not reply["ok"]:
            detail = reply.get("detail")
            raise HongFridaError(
                f"{reply.get('error', 'error')} (errno {reply.get('errno')})"
                + (f": {detail}" if detail else "")
            )
        return reply

    def call(self, command: str) -> dict:
        with self._lock:
            return self._exchange(command, self._timeout)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                if not self._broken and self.proc.poll() is None:
                    self._exchange("quit", min(self._timeout, 0.8))
            except HongFridaError:
                pass
            finally:
                self._closed = True
                self._stop.set()
                try:
                    self._requests.put_nowait(None)
                except queue.Full:
                    pass  # The worker will see _stop before processing that request.
                try:
                    self.proc.wait(timeout=0.8)
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=0.8)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=2)
                finally:
                    # The worker owns the pipes; a close() from here could block on its read.
                    self._worker.join(timeout=0.3)


class DemoAgent:
    """Deterministic stand-in for the device, so the client is testable anywhere."""

    name = "demo"
    BASE = 0x7F3A00000000
    MODULES = {
        "libtarget.so": (BASE + 0x100000, 0x8000),
        "libc.so": (BASE + 0x400000, 0x40000),
        "/system/bin/app_process64": (0x5A00000000, 0x20000),
    }

    def __init__(self) -> None:
        self.hooks: dict[int, dict] = {}
        self.counter = 0
        self.calls = 0
        self.memory: dict[int, int] = {}

    def _addr(self, spec: str) -> int:
        if "!" in spec:
            module, _, off = spec.partition("!")
            base = self.MODULES[module][0]
            return base + int(off, 16) if off.startswith("0x") else base + int(off)
        return int(spec, 16) if spec.startswith("0x") else int(spec)

    def call(self, command: str) -> dict:  # noqa: C901 - mirrors the wire protocol
        parts = command.split()
        head = parts[0] if parts else ""
        if head == "info":
            return {
                "ok": True,
                "protocol": PROTOCOL,
                "source": "demo",
                "abi_major": 2,
                "abi_minor": 3,
                "features": 0xFF,
                "capacity": 8192,
                "max_batch": 64,
                "event_size": 152,
                "backend": "demo",
                "arch": "aarch64",
                "hooks": len(self.hooks),
                "driver_bp": 0,
            }
        if head == "ps":
            needle = parts[1] if len(parts) > 1 else None
            rows = [{"pid": 4242, "name": "demo-target", "cmdline": "demo-target --loop"}]
            if needle:
                rows = [r for r in rows if needle in r["name"]]
            return {"ok": True, "processes": rows}
        if head == "maps":
            return {
                "ok": True,
                "pid": int(parts[1]),
                "maps": [
                    {
                        "start": hex(base),
                        "end": hex(base + size),
                        "off": "0x0",
                        "perms": "r-xp",
                        "path": name,
                    }
                    for name, (base, size) in self.MODULES.items()
                ],
            }
        if head == "hook":
            pid = int(parts[1])
            addr = self._addr(parts[2])
            probe = 1
            while probe in self.hooks:
                probe += 1
            action, retval = "log", 0
            for extra in parts[3:]:
                if extra.startswith("ret="):
                    action, retval = "ret", int(extra[4:], 16)
            self.hooks[probe] = {"pid": pid, "addr": addr, "action": action,
                                 "retval": retval, "hits": 0}
            return {"ok": True, "probe": probe, "pid": pid, "addr": hex(addr),
                    "orig": "0xd503201f", "action": action, "retval": hex(retval),
                    "backend": "demo"}
        if head == "unhook":
            probe = int(parts[1])
            if probe not in self.hooks:
                raise HongFridaError(f"probe {probe} is not armed")
            dead = self.hooks.pop(probe)
            return {"ok": True, "probe": probe, "addr": hex(dead["addr"]),
                    "hits": str(dead["hits"]), "restored": "0xd503201f"}
        if head == "hooks":
            return {
                "ok": True,
                "hooks": [
                    {"probe": p, "pid": h["pid"], "addr": hex(h["addr"]),
                     "orig": "0xd503201f", "action": h["action"], "hits": str(h["hits"])}
                    for p, h in sorted(self.hooks.items())
                ],
            }
        if head == "hits":
            limit = int(parts[1]) if len(parts) > 1 else 256
            wait_ms = int(parts[2]) if len(parts) > 2 else 0
            if wait_ms:
                time.sleep(min(wait_ms, 50) / 1000.0)
            out = []
            for probe, hook in sorted(self.hooks.items()):
                if len(out) >= limit:
                    break
                self.calls += 1
                hook["hits"] += 1
                out.append({
                    "probe": probe,
                    "pid": hook["pid"],
                    "tid": hook["pid"],
                    "mono_ns": str(int(time.monotonic() * 1e9)),
                    "action": hook["action"],
                    "retval": hex(hook["retval"]),
                    "pc": hex(hook["addr"]),
                    "lr": hex(hook["addr"] + 0x40),
                    "sp": hex(0x7FF000000000),
                    "skipped": hook["action"] == "ret",
                    **{f"x{i}": hex(self.calls + i) for i in range(8)},
                })
            if not out and not self.hooks:
                out = []
            return {"ok": True, "hits": out}
        if head == "mem":
            pid, addr, length = int(parts[1]), self._addr(parts[2]), int(parts[3])
            data = bytes(self.memory.get(addr + i, (addr + i) & 0xFF) for i in range(length))
            return {"ok": True, "pid": pid, "addr": hex(addr), "len": length,
                    "hex": data.hex()}
        if head == "wmem":
            pid, addr, blob = int(parts[1]), self._addr(parts[2]), parts[3]
            data = bytes.fromhex(blob[2:] if blob.startswith("0x") else blob)
            for i, byte in enumerate(data):
                self.memory[addr + i] = byte
            return {"ok": True, "pid": pid, "addr": hex(addr),
                    "requested": len(data), "written": len(data)}
        if head == "sym":
            pid, module, name = int(parts[1]), parts[2], parts[3]
            table = {"hong_target_check": 0x4920, "is_vip": 0x4f60, "license_check": 0x1234}
            if name not in table:
                raise HongFridaError(f"symbol {name!r} not found")
            return {"ok": True, "module": f"/system/lib64/{module}", "symbol": name,
                    "offset": hex(table[name]), "size": 12, "type": 2}
        if head == "symbols":
            pid, module = int(parts[1]), parts[2]
            needle = parts[3] if len(parts) > 3 else ""
            table = {"hong_target_check": 0x4920, "is_vip": 0x4f60,
                     "license_check": 0x1234, "main": 0x492c}
            rows = [{"name": name, "offset": hex(off), "size": 12, "type": 2}
                    for name, off in table.items() if needle in name]
            return {"ok": True, "module": f"/system/lib64/{module}", "symbols": rows}
        if head == "sniff":
            iface, seconds, path = parts[1], int(parts[2]), parts[3]
            maxp = int(parts[4]) if len(parts) > 4 else 0
            packets = min(maxp or 8, 8)
            return {"ok": True, "iface": iface, "path": path, "packets": packets,
                    "bytes": packets * 98}
        if head == "attach":
            return {"ok": True, "attached": int(parts[1])}
        if head == "scan":
            pid, pat = int(parts[1]), parts[2]
            limit = int(parts[3]) if len(parts) > 3 else 8
            hits = [{"addr": hex(self.BASE + 0x1000 * (i + 1)),
                     "region": f"0x{self.BASE:x}-0x{self.BASE + 0x10000:x}",
                     "perms": "rw-p", "path": ""} for i in range(min(limit, 2))]
            return {"ok": True, "hits": hits, "scanned": "1048576"}
        if head == "dumpmapping":
            pid, addr, length = int(parts[1]), self._addr(parts[2]), int(parts[3], 0)
            written = min(length, 4096)
            return {"ok": True, "pid": pid, "addr": hex(addr), "requested": length,
                    "written": written, "path": parts[4]}
        if head == "quit":
            return {"ok": True}
        raise HongFridaError(f"demo agent does not implement {command!r}")

    def close(self) -> None:
        return None


# ------------------------------------------------------------------- model


@dataclass
class MapEntry:
    start: int
    end: int
    offset: int
    perms: str
    path: str

    @property
    def executable(self) -> bool:
        return "x" in self.perms


@dataclass
class Hook:
    probe_id: int
    pid: int
    addr: int
    orig: int
    action: str
    retval: int
    name: str = ""
    dump_arg: int | None = None
    dump_len: int = 0
    hits: int = 0


@dataclass
class Hit:
    probe_id: int
    pid: int
    tid: int
    mono_ns: int
    action: str
    retval: int
    pc: int
    lr: int
    sp: int
    skipped: bool
    args: dict[str, int] = field(default_factory=dict)
    hook: Hook | None = None

    def __getitem__(self, key: int | str) -> int:
        """hit[0] or hit["x0"] both return the argument register."""
        if isinstance(key, int):
            return self.args.get(f"x{key}", 0)
        return self.args.get(str(key), 0)


def _int(value: object, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    text = str(value)
    return int(text, 16) if text.startswith("0x") else int(text)


def parse_hit(raw: dict) -> Hit:
    args = {k: _int(v) for k, v in raw.items() if k.startswith("x") and k[1:].isdigit()}
    return Hit(
        probe_id=_int(raw.get("probe")),
        pid=_int(raw.get("pid")),
        tid=_int(raw.get("tid")),
        mono_ns=_int(raw.get("mono_ns")),
        action=str(raw.get("action", "log")),
        retval=_int(raw.get("retval")),
        pc=_int(raw.get("pc")),
        lr=_int(raw.get("lr")),
        sp=_int(raw.get("sp")),
        skipped=bool(raw.get("skipped")),
        args=args,
    )


class Session:
    """One attached process: module resolution, hooks, memory, hit stream."""

    def __init__(self, agent, pid: int, name: str = "") -> None:
        self.agent = agent
        self.pid = pid
        self.name = name
        self._hooks: dict[int, Hook] = {}

    # -- modules
    def maps(self, module: str | None = None) -> list[MapEntry]:
        reply = self.agent.call(f"maps {self.pid}" + (f" {module}" if module else ""))
        out = []
        for row in reply["maps"]:
            out.append(MapEntry(_int(row["start"]), _int(row["end"]), _int(row["off"]),
                                row["perms"], row["path"]))
        return out

    def module_base(self, name: str) -> int:
        """Load base of a module.

        The base is the lowest mapping whose file offset is 0. With 16 KB page
        alignment every segment of a small library can report offset 0, so take
        the minimum of those instead of the first one seen.

        APKs built with extractNativeLibs=false map lib/*.so straight out of
        base.apk, so no mapping carries the .so name. If the module is not
        mapped by name, fall back to the APK central directory when the caller
        gave an ``apk!libname`` spec (see Session.modules_in_apk).
        """
        entries = [m for m in self.maps(name) if m.path.endswith(name)]
        if not entries:
            apk, sep, lib = name.partition("!")
            if sep and lib:
                return self.apk_module_base(apk, lib)
            raise HongFridaError(f"module {name!r} is not mapped in pid {self.pid}")
        at_zero = [m.start for m in entries if m.offset == 0]
        return min(at_zero) if at_zero else min(m.start for m in entries)

    def apk_module_base(self, apk: str, lib: str) -> int:
        return self.apk_module(apk, lib)["base"]

    def resolve(self, spec: str | int | tuple) -> int:
        if isinstance(spec, int):
            return spec
        if isinstance(spec, tuple):
            module, offset = spec
            return self.module_base(module) + int(offset)
        if isinstance(spec, str) and "!" in spec:
            module, _, tail = spec.partition("!")
            if "!" in tail:
                # apk!libfoo.so!0x1234 for a library mapped out of an APK
                lib, _, offset = tail.partition("!")
                base = self.module_base(f"{module}!{lib}")
                value = int(offset, 16) if offset.startswith("0x") else int(offset)
                return base + value
            if tail.startswith("0x") or tail.isdigit():
                value = int(tail, 16) if tail.startswith("0x") else int(tail)
                return self.module_base(module) + value
            # module!symbol: ask the agent to read the ELF symbol table
            sym = self.symbol(module, tail)
            return self.module_base(module) + sym["offset"]
        if isinstance(spec, str):
            return int(spec, 16) if spec.startswith("0x") else int(spec)
        raise HongFridaError(f"cannot resolve {spec!r}")

    # -- symbols (ELF on the device)
    def symbol(self, module: str, name: str) -> dict:
        apk, sep, lib = module.partition("!")
        if sep and lib and not any(m.path.endswith(module) for m in self.maps()):
            for sym in self.symbols(module, name):
                if sym["name"] == name:
                    return {"name": name, "offset": sym["offset"], "size": sym["size"],
                            "type": sym["type"], "file": f"{apk}!{lib}"}
            raise HongFridaError(f"symbol {name!r} not found in {module!r}")
        reply = self.agent.call(f"sym {self.pid} {module} {name}")
        return {
            "name": reply["symbol"],
            "offset": _int(reply["offset"]),
            "size": _int(reply.get("size")),
            "type": _int(reply.get("type")),
            "file": reply.get("module", ""),
        }

    def symbols(self, module: str, needle: str | None = None) -> list[dict]:
        apk, sep, lib = module.partition("!")
        if sep and lib and not any(m.path.endswith(module) for m in self.maps()):
            info = self.apk_module(apk, lib)
            image = self.read(info["base"], info["size"])
            return elf64_symbols(image, needle)
        cmd = f"symbols {self.pid} {module}" + (f" {needle}" if needle else "")
        reply = self.agent.call(cmd)
        return [{"name": row["name"], "offset": _int(row["offset"]),
                 "size": _int(row.get("size")), "type": _int(row.get("type"))}
                for row in reply["symbols"]]

    def hook_symbol(self, module: str, name: str, **kwargs) -> "Hook":
        sym = self.symbol(module, name)
        kwargs.setdefault("name", f"{module}!{name}")
        return self.hook(self.module_base(module) + sym["offset"], **kwargs)

    # -- pointer scan (runs on the device: only hits cross adb)
    def scan(self, pattern: bytes | str, max_hits: int = 64, max_region_mb: int = 64,
             anon_only: bool = False) -> dict:
        if isinstance(pattern, bytes):
            hexpat = pattern.hex()
        else:
            hexpat = pattern[2:] if pattern.startswith("0x") else pattern
        if not hexpat or len(hexpat) % 2:
            raise HongFridaError("pattern must be an even-length hex string")
        cmd = f"scan {self.pid} {hexpat} {int(max_hits)} --mb {int(max_region_mb)}"
        if anon_only:
            cmd += " --anon"
        reply = self.agent.call(cmd)
        return {
            "hits": [{"addr": _int(row["addr"]), "region": row["region"],
                      "perms": row.get("perms", ""), "path": row.get("path", "")}
                     for row in reply["hits"]],
            "scanned": _int(reply.get("scanned")),
        }

    # -- raw mapping dump (unpacking): bytes on disk, no ELF reconstruction
    def dump_mapping(self, addr: int, length: int, out_path: str,
                     local_path: str | None = None, pull: bool = True) -> dict:
        device_path = out_path
        reply = self.agent.call(f"dumpmapping {self.pid} 0x{addr:x} 0x{length:x} {device_path}")
        local = local_path
        if pull and self.agent.name.startswith("adb"):
            local = local or os.path.basename(device_path)
            run = subprocess.run(["adb"]
                                 + (["-s", self.serial] if getattr(self, "serial", None) else [])
                                 + ["pull", device_path, local],
                                 capture_output=True, text=True)
            if run.returncode != 0:
                raise HongFridaError(f"adb pull failed: {run.stderr.strip()}")
        reply["local_path"] = local
        reply["written"] = _int(reply.get("written"))
        return reply

    # -- mappings for dump(), including libs mapped straight out of an APK
    def dump_entries(self, module: str) -> list["MapEntry"]:
        entries = [m for m in self.maps(module) if m.path.endswith(module)]
        if entries:
            return entries
        apk, sep, lib = module.partition("!")
        if sep and lib:
            info = self.apk_module(apk, lib)
            span = info["span"]
            return [MapEntry(info["base"] + off, info["base"] + off + size, 0, perms, module)
                    for off, size, perms in span]
        raise HongFridaError(f"module {module!r} is not mapped in pid {self.pid}")

    # -- APK-embedded libraries (extractNativeLibs=false)
    def _read_file_range(self, entries: list["MapEntry"], offset: int, length: int) -> bytes:
        """Read a range of a file through the process' own file mapping."""
        out = bytearray()
        while length > 0:
            entry = None
            for cand in entries:
                size = cand.end - cand.start
                if cand.offset <= offset < cand.offset + size:
                    entry = cand
                    break
            if entry is None:
                break
            avail = min(entry.offset + (entry.end - entry.start) - offset, length)
            data = self.read(entry.start + (offset - entry.offset), avail)
            if len(data) != avail:
                raise HongFridaError(
                    f"short read while reading {entry.path or 'mapping'} at file "
                    f"offset 0x{offset:x}: {len(data)}/{avail} bytes")
            out.extend(data)
            offset += avail
            length -= avail
        return bytes(out)

    def apk_modules(self, apk: str = "base.apk") -> dict[str, dict]:
        """Parse the ZIP central directory of a mapped APK and locate lib/*.so.

        APKs with extractNativeLibs=false mmap the .so directly from base.apk, so
        no mapping carries its name and module_base() has nothing to match. The
        central directory gives the stored data offset; aligning it with the
        mapping's file offset yields the load base.
        """
        entries = [m for m in self.maps() if m.path.endswith(apk)]
        if not entries:
            raise HongFridaError(f"{apk!r} is not mapped in pid {self.pid}")
        entries.sort(key=lambda m: m.start)
        file_size = max(m.offset + (m.end - m.start) for m in entries)
        modules = zip_lib_entries(lambda off, ln: self._read_file_range(entries, off, ln),
                                  file_size)
        for info in modules.values():
            base = None
            for entry in entries:
                size = entry.end - entry.start
                if entry.offset <= info["data_offset"] < entry.offset + size:
                    # VA(apk offset x) = entry.start + (x - entry.offset)
                    base = entry.start + (info["data_offset"] - entry.offset)
                    break
            info["base"] = base
        return modules

    def apk_module(self, apk: str, lib: str) -> dict:
        modules = self.apk_modules(apk)
        key = lib if lib.startswith("lib/") else None
        if key is None:
            matches = [name for name in modules if name.endswith("/" + lib) or name.endswith("/" + lib + ".so")]
            if not matches and not lib.endswith(".so"):
                matches = [name for name in modules if name.endswith("/" + lib + ".so")]
            if not matches:
                names = ", ".join(sorted(modules)) or "none"
                raise HongFridaError(f"{lib!r} is not an uncompressed entry in {apk!r} ({names})")
            key = matches[0]
        info = dict(modules[key])
        if info.get("base") is None:
            raise HongFridaError(f"{key} data offset {hex(info['data_offset'])} is not inside "
                                 f"any mapping of {apk!r}")
        if info["method"] != 0:
            raise HongFridaError(f"{key} is deflated (method {info['method']}); it cannot be "
                                 f"mmapped, so there is no memory image to hook")
        # Segment boundaries come from the ELF program headers at the load base.
        span = []
        header = self.read(info["base"], 64)
        if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] != 2:
            raise HongFridaError(
                f"{key}: no ELF64 header at derived base 0x{info['base']:x}; "
                f"the APK entry is not page-aligned and cannot be mmapped")
        e_phoff, = struct.unpack_from("<Q", header, 32)
        e_phentsize, e_phnum = struct.unpack_from("<HH", header, 54)
        for index in range(e_phnum):
            ph = self.read(info["base"] + e_phoff + index * e_phentsize, 56)
            if len(ph) < 56:
                break
            p_type, p_flags = struct.unpack_from("<II", ph, 0)
            p_offset, p_vaddr, p_filesz = struct.unpack_from("<QQQ", ph, 8)
            if p_type != 1 or p_filesz == 0:
                continue
            perms = ("r" if p_flags & 4 else "-") + ("w" if p_flags & 2 else "-") + \
                    ("x" if p_flags & 1 else "-") + "p"
            span.append((p_vaddr, p_filesz, perms))
        if not span:
            raise HongFridaError(f"{key}: ELF header has no PT_LOAD segments")
        info["span"] = span
        return info

    # -- dump (脱壳): read every mapping and rebuild a loadable ELF image
    def dump(self, module: str, out_path: str, include_data: bool = True) -> dict:
        entries = self.dump_entries(module)
        base = min(m.start for m in entries)
        chunks = []
        for entry in entries:
            if not entry.executable and not include_data:
                continue
            blob = self.read(entry.start, max(0, entry.end - entry.start))
            if blob:
                chunks.append((entry, blob))
        image = rebuild_elf(chunks, base)
        with open(out_path, "wb") as handle:
            handle.write(image)
        sidecar = out_path + ".json"
        with open(sidecar, "w", encoding="utf-8") as handle:
            json.dump({
                "pid": self.pid,
                "module": module,
                "base": hex(base),
                "bytes": len(image),
                "mappings": [{"start": hex(m.start), "end": hex(m.end), "offset": hex(m.offset),
                              "perms": m.perms, "path": m.path, "bytes": len(blob)}
                             for m, blob in chunks],
            }, handle, indent=2)
        return {"path": out_path, "sidecar": sidecar, "base": base, "bytes": len(image),
                "mappings": len(chunks)}

    # -- hooks
    def hook(self, spec, action: str = "log", retval: int | None = None,
             name: str = "", probe_id: int = 0, dump_arg: int | None = None,
             dump_len: int = 0) -> Hook:
        addr = self.resolve(spec)
        if action not in ("log", "ret"):
            raise HongFridaError(f"unknown hook action {action!r} (expected log or ret)")
        args = [f"hook {self.pid} 0x{addr:x}"]
        if probe_id:
            args.append(str(probe_id))
        if action == "ret":
            args.append(f"ret=0x{(retval or 0) & 0xFFFFFFFFFFFFFFFF:x}")
        else:
            args.append("log")
        reply = self.agent.call(" ".join(args))
        hook = Hook(
            probe_id=_int(reply["probe"]),
            pid=_int(reply["pid"]),
            addr=_int(reply["addr"]),
            orig=_int(reply["orig"]),
            action=str(reply.get("action", action)),
            retval=_int(reply.get("retval", 0)),
            name=name or str(spec),
            dump_arg=dump_arg,
            dump_len=dump_len,
        )
        self._hooks[hook.probe_id] = hook
        return hook

    def unhook(self, hook: Hook | int) -> None:
        probe = hook.probe_id if isinstance(hook, Hook) else int(hook)
        self.agent.call(f"unhook {probe}")
        self._hooks.pop(probe, None)

    def hooks(self) -> list[Hook]:
        reply = self.agent.call("hooks")
        out = []
        for row in reply["hooks"]:
            probe = _int(row["probe"])
            known = self._hooks.get(probe)
            out.append(Hook(
                probe_id=probe,
                pid=_int(row["pid"]),
                addr=_int(row["addr"]),
                orig=_int(row["orig"]),
                action=str(row["action"]),
                retval=known.retval if known else 0,
                name=known.name if known else "",
                hits=_int(row["hits"]),
            ))
        return out

    # -- memory
    def read(self, addr: int, length: int) -> bytes:
        """Read arbitrary length. Chunking is this function's job, so a 146 MB
        library mapping is as readable as a 4 KiB page: the driver caps a single
        transfer at HT_MEM_XFER_MAX (1 MiB), and 64 KiB keeps every reply small."""
        if length <= 0:
            raise HongFridaError("length must be > 0")
        out = bytearray()
        while len(out) < length:
            chunk = min(length - len(out), 65536)
            reply = self.agent.call(f"mem {self.pid} 0x{addr + len(out):x} {chunk}")
            data = bytes.fromhex(reply["hex"])
            out.extend(data)
            if len(data) < chunk:
                break  # hole or unmapped page: report the short read, do not hide it
        return bytes(out)

    def write(self, addr: int, data: bytes) -> int:
        if not data:
            return 0
        total = 0
        # REQUEST_MAX bounds the whole line; the hex payload is twice the byte
        # count, so a 4096-byte chunk could never fit. 200 bytes keeps the line
        # well under 512 with room for the pid/address prefix.
        chunk = 200
        for start in range(0, len(data), chunk):
            piece = data[start:start + chunk]
            reply = self.agent.call(
                f"wmem {self.pid} 0x{addr + start:x} {piece.hex()}")
            total += _int(reply.get("written"))
        return total

    def read_cstring(self, addr: int, limit: int = 256) -> str:
        data = self.read(addr, limit)
        end = data.find(b"\x00")
        raw = data if end < 0 else data[:end]
        return raw.decode("utf-8", "replace")

    # -- hits
    def hits(self, limit: int = 256, wait_ms: int = 0) -> list[Hit]:
        reply = self.agent.call(f"hits {limit} {wait_ms}")
        out = []
        for raw in reply["hits"]:
            hit = parse_hit(raw)
            hit.hook = self._hooks.get(hit.probe_id)
            if hit.hook:
                hit.hook.hits += 1
            out.append(hit)
        return out

    def watch(self, timeout: float = 10.0, count: int | None = None,
              on_hit: Callable[[Hit, Session], None] | None = None) -> Iterator[Hit]:
        """Yield hits until the timeout expires.

        count=None and count=0 both mean "no limit"; only a positive value stops
        early. (count=0 used to return after the very first hit, which reads as
        "the hook fired once" in a log and is impossible to notice.)
        """
        deadline = time.monotonic() + timeout
        produced = 0
        while time.monotonic() < deadline:
            batch = self.hits(256, 100)
            for hit in batch:
                produced += 1
                if on_hit:
                    on_hit(hit, self)
                yield hit
                if count and produced >= count:
                    return

    def close(self) -> None:
        for probe in list(self._hooks):
            try:
                self.unhook(probe)
            except HongFridaError:
                pass


class Device:
    """Owns one agent process; hands out sessions."""

    def __init__(self, agent, label: str) -> None:
        self.agent = agent
        self.label = label

    @classmethod
    def local(cls, agent_path: str) -> "Device":
        path = os.path.abspath(agent_path)
        if not os.path.exists(path):
            raise HongFridaError(f"agent binary not found: {path}")
        return cls(AgentProc([path], "hong-agent"), f"local:{path}")

    @classmethod
    def adb(cls, binary: str = "/data/local/tmp/hong-agent",
            serial: str | None = None) -> "Device":
        if not _AGENT_PATH.fullmatch(binary) or (serial is not None and not _SERIAL.fullmatch(serial)):
            raise HongFridaError("invalid ADB agent path or serial")
        prefix = ["adb"] + (["-s", serial] if serial else [])
        device = cls(AgentProc(prefix + ["shell", "-T", binary], "adb hong-agent"),
                     f"usb:{binary}")
        device.serial = serial
        return device

    @classmethod
    def demo(cls) -> "Device":
        return cls(DemoAgent(), "demo")

    def info(self) -> dict:
        return self.agent.call("info")

    def processes(self, needle: str | None = None) -> list[dict]:
        reply = self.agent.call("ps" + (f" {needle}" if needle else ""))
        return reply["processes"]

    def find_pid(self, target: str) -> int:
        rows = self.processes(target)
        exact = [r for r in rows if r["name"] == target]
        if exact:
            return int(exact[0]["pid"])
        if len(rows) == 1:
            return int(rows[0]["pid"])
        if not rows:
            raise HongFridaError(f"no process matches {target!r}")
        names = ", ".join(f"{r['name']}({r['pid']})" for r in rows[:8])
        raise HongFridaError(f"{target!r} is ambiguous: {names}")

    def attach(self, target: str | int) -> Session:
        if isinstance(target, int) or str(target).isdigit():
            pid = int(target)
            name = ""
            for row in self.processes():
                if int(row["pid"]) == pid:
                    name = row["name"]
                    break
        else:
            pid = self.find_pid(str(target))
            name = str(target)
        try:
            self.agent.call(f"attach {pid}")
        except HongFridaError as exc:
            # Hooking seizes the target anyway; a pre-attach failure is not fatal.
            if "tracer" not in str(exc):
                raise
        return Session(self.agent, pid, name)

    def close(self) -> None:
        self.agent.close()

    # -- capture (抓包): the agent writes a real pcap on the device
    def sniff(self, iface: str, seconds: int, device_path: str, max_packets: int = 0,
              local_path: str | None = None, pull: bool = True) -> dict:
        cmd = f"sniff {iface} {int(seconds)} {device_path}"
        if max_packets:
            cmd += f" {int(max_packets)}"
        reply = self.agent.call(cmd)
        local = local_path or os.path.basename(device_path)
        if pull and self.agent.name.startswith("adb"):
            run = subprocess.run(["adb"]
                                 + (["-s", self.serial] if getattr(self, "serial", None) else [])
                                 + ["pull", device_path, local],
                                 capture_output=True, text=True)
            if run.returncode != 0:
                raise HongFridaError(f"adb pull failed: {run.stderr.strip()}")
            reply["local_path"] = local
        elif not pull:
            reply["local_path"] = None
        return reply


# ------------------------------------------------------------------ script


PT_LOAD = 1
EM_AARCH64 = 183
PF_X, PF_W, PF_R = 1, 2, 4


def rebuild_elf(chunks, base: int, machine: int = EM_AARCH64) -> bytes:
    """Assemble a dumped module image back into a valid ELF64.

    Each mapping becomes one PT_LOAD at (start - base) with its own permissions,
    so a disassembler sees the same virtual layout the process had. This is the
    standard "dump a decrypted .so out of memory" shape: no section headers, no
    symbol table, but a loadable, analyzable image.
    """
    if not chunks:
        raise HongFridaError("nothing to dump")
    page = 0x1000
    headers_size = 64 + 56 * len(chunks)
    offset = (headers_size + page - 1) // page * page
    phdrs = []
    body = bytearray()
    for entry, blob in chunks:
        data = bytearray(blob)
        if offset % page:
            pad = page - offset % page
            body.extend(b"\x00" * pad)
            offset += pad
        flags = 0
        if "r" in entry.perms:
            flags |= PF_R
        if "w" in entry.perms:
            flags |= PF_W
        if "x" in entry.perms:
            flags |= PF_X
        phdrs.append((flags, offset, entry.start - base, len(data)))
        body.extend(data)
        offset += len(data)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # little endian
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", ehdr, 16, 3, machine, 1)  # ET_DYN
    struct.pack_into("<QQQ", ehdr, 24, 0, 64, 0)  # e_entry, e_phoff, e_shoff
    # e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
    struct.pack_into("<IHHHHHH", ehdr, 48, 0, 64, 56, len(phdrs), 64, 0, 0)
    out = bytearray(ehdr)
    for flags, p_offset, vaddr, size in phdrs:
        ph = struct.pack("<IIQQQQQQ", PT_LOAD, flags, p_offset, vaddr, vaddr, size, size, page)
        out.extend(ph)
    if len(out) % page:
        out.extend(b"\x00" * (page - len(out) % page))
    out.extend(body)
    return bytes(out)


def zip_lib_entries(get, file_size: int) -> dict[str, dict]:
    """Walk a ZIP/APK central directory and return lib/* entries with data offsets.

    ``get(offset, length) -> bytes`` abstracts the byte source so the same code
    parses a local file, an APK blob in a test, or an APK read through a live
    process mapping.
    """
    tail_len = min(file_size, 1 << 20)
    tail_off = file_size - tail_len
    tail = get(tail_off, tail_len)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise HongFridaError("no ZIP end-of-central-directory record")
    if eocd + 22 > len(tail):
        raise HongFridaError("truncated ZIP end-of-central-directory record")
    cd_size, cd_off = struct.unpack_from("<II", tail, eocd + 12)
    if cd_size < 46 or cd_off > file_size or cd_size > file_size - cd_off:
        raise HongFridaError("ZIP central directory is outside the file")
    cd = get(cd_off, cd_size)
    if len(cd) != cd_size:
        raise HongFridaError("ZIP central directory is truncated")
    out: dict[str, dict] = {}
    pos = 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        method, = struct.unpack_from("<H", cd, pos + 10)
        comp_size, = struct.unpack_from("<I", cd, pos + 20)
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", cd, pos + 28)
        local_off, = struct.unpack_from("<I", cd, pos + 42)
        if pos + 46 + name_len + extra_len + comment_len > len(cd):
            raise HongFridaError("ZIP central directory entry is truncated")
        name = cd[pos + 46:pos + 46 + name_len].decode("utf-8", "replace")
        pos += 46 + name_len + extra_len + comment_len
        if not name.startswith("lib/"):
            continue
        local = get(local_off, 30)
        if len(local) < 30 or local[:4] != b"PK\x03\x04":
            continue
        l_name, l_extra = struct.unpack_from("<HH", local, 26)
        out[name] = {"name": name, "method": method, "size": comp_size,
                     "data_offset": local_off + 30 + l_name + l_extra}
    return out


def elf64_symbols(blob: bytes, needle: str | None = None) -> list[dict]:
    """Read .symtab/.dynsym from an ELF64 image (used for APK-embedded libs).

    The agent resolves symbols for files it can see; a library mapped out of
    base.apk has no path, so the client extracts the bytes and parses them here.
    """
    if len(blob) < 64 or blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1:
        raise HongFridaError("not an ELF64 little-endian image")
    e_shoff, = struct.unpack_from("<Q", blob, 40)
    e_shentsize, e_shnum = struct.unpack_from("<HH", blob, 58)
    if not e_shoff or not e_shnum or e_shentsize != 64:
        raise HongFridaError("ELF image has no usable section table (stripped?)")
    if e_shoff > len(blob) or e_shnum * e_shentsize > len(blob) - e_shoff:
        raise HongFridaError("ELF section table is outside the image")
    out: list[dict] = []
    for index in range(e_shnum):
        base = e_shoff + index * e_shentsize
        if base + 64 > len(blob):
            break
        sh_type, = struct.unpack_from("<I", blob, base + 4)
        if sh_type not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        sh_offset, sh_size = struct.unpack_from("<QQ", blob, base + 24)
        sh_link, = struct.unpack_from("<I", blob, base + 40)
        sh_entsize, = struct.unpack_from("<Q", blob, base + 56)
        if sh_link >= e_shnum or not sh_entsize or sh_entsize < 24:
            continue
        str_base = e_shoff + sh_link * e_shentsize
        if str_base + 64 > len(blob):
            continue
        str_off, str_size = struct.unpack_from("<QQ", blob, str_base + 24)
        if sh_offset > len(blob) or sh_size > len(blob) - sh_offset:
            continue
        if str_off > len(blob) or str_size > len(blob) - str_off:
            continue
        strings = blob[str_off:str_off + str_size]
        for pos in range(sh_offset, sh_offset + sh_size, sh_entsize):
            if pos + 24 > len(blob):
                break
            st_name, st_info, _other, st_shndx = struct.unpack_from("<IBBH", blob, pos)
            st_value, st_size = struct.unpack_from("<QQ", blob, pos + 8)
            if not st_name or st_name >= len(strings):
                continue
            end = strings.find(b"\x00", st_name)
            name = strings[st_name:end if end > 0 else len(strings)].decode("utf-8", "replace")
            if not name or st_value == 0:
                continue
            if needle and needle not in name:
                continue
            out.append({"name": name, "offset": st_value, "size": st_size,
                        "type": st_info & 0xF})
    return out


def hexdump(data: bytes, base: int = 0) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + offset:016x}  {hexpart:<47}  {text}")
    return "\n".join(lines)


def load_script(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise HongFridaError(f"{path}: {exc}") from exc
    hooks = data.get("hooks") if isinstance(data, dict) else data
    if not isinstance(hooks, list) or not hooks:
        raise HongFridaError(f"{path}: expected a non-empty 'hooks' list")
    for index, rule in enumerate(hooks):
        if not isinstance(rule, dict) or "module" not in rule:
            raise HongFridaError(f"{path}: hook #{index} needs a 'module'")
        if "offset" not in rule and "address" not in rule and "symbol" not in rule:
            raise HongFridaError(f"{path}: hook #{index} needs offset/address/symbol")
        rule.setdefault("action", "log")
        rule.setdefault("name", rule.get("symbol") or f"{rule['module']}+{rule.get('offset')}")
    return hooks


def install_rules(session: Session, rules: Iterable[dict]) -> list[Hook]:
    installed = []
    for rule in rules:
        module = rule["module"]
        offset = rule.get("offset")
        if offset is not None and not isinstance(offset, int):
            offset = int(str(offset), 16) if str(offset).startswith("0x") else int(offset)
        if "address" in rule:
            spec: str | int = _int(rule["address"])
        elif rule.get("symbol"):
            spec = f"{module}!{rule['symbol']}"
        else:
            spec = f"{module}!0x{offset:x}"
        dump = rule.get("dump") or {}
        hook = session.hook(
            spec,
            action=str(rule.get("action", "log")),
            retval=_int(rule.get("retval"), 0),
            name=str(rule.get("name", spec)),
            probe_id=int(rule.get("probe_id", 0)),
            dump_arg=(int(dump["arg"]) if "arg" in dump else None),
            dump_len=int(dump.get("len", 0)),
        )
        installed.append(hook)
        print(f"[+] hooked {hook.name} @ 0x{hook.addr:x} (probe {hook.probe_id}, "
              f"orig 0x{hook.orig:08x}, action {hook.action})", flush=True)
    return installed


def report_hit(hit: Hit, session: Session, args_shown: int = 4) -> None:
    name = hit.hook.name if hit.hook else f"probe{hit.probe_id}"
    stamp = hit.mono_ns / 1e9
    regs = " ".join(f"x{i}=0x{hit[i]:x}" for i in range(args_shown))
    tail = f" -> 0x{hit.retval:x}" if hit.skipped else ""
    print(f"[hit] {stamp:12.6f} {name} tid={hit.tid} {regs}{tail}", flush=True)
    if hit.hook and hit.hook.dump_arg is not None and hit.hook.dump_len:
        try:
            data = session.read(hit[hit.hook.dump_arg], hit.hook.dump_len)
        except HongFridaError as exc:
            print(f"      <dump failed: {exc}>", flush=True)
            return
        print(hexdump(data, hit[hit.hook.dump_arg]), flush=True)


# --------------------------------------------------------------------- cli


def cmd_ps(device: Device, args: argparse.Namespace) -> int:
    rows = device.processes(args.filter)
    width = max([len(r["name"]) for r in rows] + [4])
    for row in rows:
        print(f"{row['pid']:>8}  {row['name']:<{width}}  {row['cmdline']}")
    print(f"{len(rows)} process(es)", file=sys.stderr)
    return 0


def cmd_info(device: Device, args: argparse.Namespace) -> int:
    info = device.info()
    print(json.dumps({"transport": device.label, **info}, indent=2))
    return 0


def cmd_maps(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.pid)
    for entry in session.maps(args.module):
        print(f"{entry.start:016x}-{entry.end:016x} {entry.perms} "
              f"off=0x{entry.offset:x} {entry.path}")
    return 0


def cmd_mem(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.pid)
    addr = session.resolve(args.addr)
    data = session.read(addr, int(args.len, 0))
    print(hexdump(data, addr))
    return 0


def cmd_wmem(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.pid)
    addr = session.resolve(args.addr)
    blob = args.hexbytes[2:] if args.hexbytes.startswith("0x") else args.hexbytes
    data = bytes.fromhex(blob)
    written = session.write(addr, data)
    print(f"patched {written}/{len(data)} bytes at 0x{addr:x}")
    return 0 if written == len(data) else 1


def _run_hooks(device: Device, session: Session, args: argparse.Namespace) -> int:
    if args.ret is not None:
        hook = session.hook(args.spec, action="ret", retval=int(args.ret, 16),
                            name=args.spec, dump_arg=args.dump_arg, dump_len=args.dump_len)
    else:
        hook = session.hook(args.spec, action="log", name=args.spec,
                            dump_arg=args.dump_arg, dump_len=args.dump_len)
    print(f"[+] hooked {hook.name} @ 0x{hook.addr:x} (probe {hook.probe_id}, "
          f"orig 0x{hook.orig:08x}, action {hook.action})")
    seen = 0
    try:
        for hit in session.watch(timeout=float(args.seconds), count=args.count or None):
            report_hit(hit, session, args.args)
            seen += 1
    except KeyboardInterrupt:
        pass
    finally:
        session.unhook(hook)
    print(f"[*] {seen} hit(s), hook removed")
    return 0


def cmd_hook(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    return _run_hooks(device, session, args)


def cmd_run(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    rules = load_script(args.script)
    hooks = install_rules(session, rules)
    seen = 0
    try:
        for hit in session.watch(timeout=float(args.seconds), count=args.count or None):
            report_hit(hit, session, args.args)
            seen += 1
    except KeyboardInterrupt:
        pass
    finally:
        for hook in hooks:
            try:
                session.unhook(hook)
            except HongFridaError:
                pass
    print(f"[*] {seen} hit(s), {len(hooks)} hook(s) removed")
    return 0


def cmd_symbols(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    syms = session.symbols(args.module, args.filter)
    base = session.module_base(args.module)
    for sym in syms:
        print(f"0x{sym['offset']:016x}  size={sym['size']:<6} type={sym['type']:<2} "
              f"va=0x{base + sym['offset']:x}  {sym['name']}")
    print(f"{len(syms)} symbol(s) in {args.module}", file=sys.stderr)
    return 0


def cmd_dump(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    result = session.dump(args.module, args.out, include_data=not args.code_only)
    print(f"dumped {result['mappings']} mapping(s), {result['bytes']} bytes, "
          f"base=0x{result['base']:x} -> {result['path']}")
    print(f"sidecar: {result['sidecar']}")
    with open(result["path"], "rb") as handle:
        head = handle.read(64)
    if head[:4] == b"\x7fELF" and len(head) == 64:
        e_type, e_machine, _ = struct.unpack_from("<HHI", head, 16)
        e_phnum = struct.unpack_from("<H", head, 56)[0]
        print(f"rebuild check: ELF ok, type={e_type} machine={e_machine} phnum={e_phnum}")
    else:
        print("rebuild check: FAILED (not an ELF header)", file=sys.stderr)
        return 1
    return 0


def cmd_sniff(device: Device, args: argparse.Namespace) -> int:
    reply = device.sniff(args.iface, args.seconds, args.device_path, args.max_packets,
                         local_path=args.out, pull=not args.no_pull)
    print(json.dumps(reply, indent=2))
    return 0


def cmd_stealth(device: Device, args: argparse.Namespace) -> int:
    cmd = "stealth"
    if args.set:
        cmd += f" {args.set}"
    if args.clear:
        # The agent's syntax is "stealth SET [CLEAR]"; an explicit 0 set is
        # required to express "clear only".
        if not args.set:
            cmd += " 0"
        cmd += f" {args.clear}"
    reply = device.agent.call(cmd)
    print(json.dumps(reply, indent=2))
    return 0


def cmd_scan(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    pattern = args.pattern
    if args.ascii:
        pattern = pattern.encode().hex()
    result = session.scan(pattern, args.max_hits, args.max_region_mb, args.anon)
    for hit in result["hits"]:
        print(f"0x{hit['addr']:016x}  {hit['region']}  {hit['perms']}  {hit['path']}")
    mib = result["scanned"] / (1024 * 1024)
    print(f"{len(result['hits'])} hit(s), scanned {mib:.1f} MiB on the device", file=sys.stderr)
    return 0


def cmd_dumpmapping(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    addr = session.resolve(args.addr)
    length = int(args.len, 0)
    reply = session.dump_mapping(addr, length, args.device_path, local_path=args.out,
                                pull=not args.no_pull)
    print(json.dumps(reply, indent=2))
    if reply["written"] < length:
        print(f"short dump: {reply['written']}/{length} bytes (unmapped hole)", file=sys.stderr)
        return 1
    return 0


def cmd_apkmodules(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    modules = session.apk_modules(args.apk)
    for name, info in sorted(modules.items()):
        base = info.get("base")
        base_text = f"0x{base:x}" if base is not None else "-"
        flag = "" if info["method"] == 0 else f"  deflated(method={info['method']})"
        print(f"{name:<48} base={base_text:<18} off=0x{info['data_offset']:x} "
              f"size={info['size']}{flag}")
    print(f"{len(modules)} APK-embedded library entries", file=sys.stderr)
    return 0


def cmd_repl(device: Device, args: argparse.Namespace) -> int:
    session = device.attach(args.target)
    print(f"attached to pid {session.pid} ({session.name or 'unknown'}); "
          f"backend={device.info().get('backend')}")
    print("commands: hook SPEC [ret=HEX] | unhook ID | hooks | hits [N] | "
          "mem ADDR LEN | wmem ADDR HEX | modules | quit")
    while True:
        try:
            line = input("hongfrida> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        try:
            parts = shlex.split(line)
            verb = parts[0]
            if verb in ("quit", "exit", "q"):
                break
            if verb == "hook" and len(parts) >= 2:
                action = "log"
                retval = 0
                for extra in parts[2:]:
                    if extra.startswith("ret="):
                        action, retval = "ret", int(extra[4:], 16)
                hook = session.hook(parts[1], action=action, retval=retval, name=parts[1])
                print(f"[+] probe {hook.probe_id} @ 0x{hook.addr:x}")
            elif verb == "unhook" and len(parts) == 2:
                session.unhook(int(parts[1], 0))
                print("[-] removed")
            elif verb == "hooks":
                for hook in session.hooks():
                    print(f"  {hook.probe_id}: {hook.name} @ 0x{hook.addr:x} "
                          f"hits={hook.hits} action={hook.action}")
            elif verb == "hits":
                limit = int(parts[1]) if len(parts) > 1 else 64
                batch = session.hits(limit, 200)
                for hit in batch:
                    report_hit(hit, session)
                if not batch:
                    print("  (no hits)")
            elif verb == "mem" and len(parts) == 3:
                addr = session.resolve(parts[1])
                print(hexdump(session.read(addr, int(parts[2], 0)), addr))
            elif verb == "wmem" and len(parts) == 3:
                addr = session.resolve(parts[1])
                blob = parts[2][2:] if parts[2].startswith("0x") else parts[2]
                print(f"wrote {session.write(addr, bytes.fromhex(blob))} bytes")
            elif verb == "modules":
                for entry in session.maps():
                    print(f"  {entry.start:016x} {entry.perms} {entry.path}")
            else:
                print(__doc__ or "unknown command")
        except HongFridaError as exc:
            print(f"[!] {exc}")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"[!] {exc}")
    session.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hongfrida",
        description="Native instrumentation built on the HongTrace SDK",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--local", metavar="AGENT", help="run this hong-agent binary")
    source.add_argument("-U", "--usb", action="store_true", help="use adb to reach the device agent")
    source.add_argument("--demo", action="store_true", help="synthetic device, no target needed")
    parser.add_argument("--serial", help="adb serial when several devices are attached")
    parser.add_argument("--remote-binary", default="/data/local/tmp/hong-agent",
                        help="agent path on the device (default: %(default)s)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ps", help="list processes")
    p.add_argument("filter", nargs="?", help="substring of the process name")
    p.set_defaults(func=cmd_ps)

    p = sub.add_parser("info", help="driver/agent capabilities")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("maps", help="list mappings of a process")
    p.add_argument("pid", type=int)
    p.add_argument("module", nargs="?")
    p.set_defaults(func=cmd_maps)

    p = sub.add_parser("mem", help="hexdump process memory")
    p.add_argument("pid", type=int)
    p.add_argument("addr", help="module!offset or 0xADDR")
    p.add_argument("len", type=lambda v: int(v, 0))
    p.set_defaults(func=cmd_mem)

    p = sub.add_parser("wmem", help="patch process memory")
    p.add_argument("pid", type=int)
    p.add_argument("addr", help="module!offset or 0xADDR")
    p.add_argument("hexbytes")
    p.set_defaults(func=cmd_wmem)

    p = sub.add_parser("symbols", help="list ELF symbols of a module in the target")
    p.add_argument("target", help="pid or process name")
    p.add_argument("module")
    p.add_argument("filter", nargs="?")
    p.set_defaults(func=cmd_symbols)

    p = sub.add_parser("dump", help="dump a module image out of the process (脱壳)")
    p.add_argument("target", help="pid or process name")
    p.add_argument("module")
    p.add_argument("out")
    p.add_argument("--code-only", action="store_true", help="skip non-executable mappings")
    p.set_defaults(func=cmd_dump)

    p = sub.add_parser("sniff", help="capture packets on the device into a pcap")
    p.add_argument("iface")
    p.add_argument("device_path", help="pcap path on the device")
    p.add_argument("--out", help="local copy (default: basename in the current directory)")
    p.add_argument("--seconds", type=int, default=5)
    p.add_argument("--max-packets", type=int, default=0)
    p.add_argument("--no-pull", action="store_true", help="leave the pcap on the device")
    p.set_defaults(func=cmd_sniff)

    p = sub.add_parser("stealth", help="query or change the driver stealth knobs")
    p.add_argument("set", nargs="?")
    p.add_argument("clear", nargs="?")
    p.set_defaults(func=cmd_stealth)

    p = sub.add_parser("scan", help="pattern-scan the target's memory on the device")
    p.add_argument("target", help="pid or process name")
    p.add_argument("pattern", help="hex bytes, or ASCII text with --ascii")
    p.add_argument("--ascii", action="store_true", help="treat pattern as ASCII text")
    p.add_argument("--max-hits", type=int, default=64)
    p.add_argument("--max-region-mb", type=int, default=64)
    p.add_argument("--anon", action="store_true", help="only anonymous mappings")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("dumpmapping", help="dump raw bytes of one mapping to a file")
    p.add_argument("target", help="pid or process name")
    p.add_argument("addr", help="module!offset, 0xADDR or apk!lib!offset")
    p.add_argument("len", help="byte count (0x.. accepted)")
    p.add_argument("device_path", help="output path on the device")
    p.add_argument("--out", help="local copy (default: basename in the current directory)")
    p.add_argument("--no-pull", action="store_true")
    p.set_defaults(func=cmd_dumpmapping)

    p = sub.add_parser("apkmodules", help="list lib/*.so mapped straight out of an APK")
    p.add_argument("target", help="pid or process name")
    p.add_argument("--apk", default="base.apk", help="APK basename as it appears in maps")
    p.set_defaults(func=cmd_apkmodules)

    for name, func in (("hook", cmd_hook), ("run", cmd_run), ("attach", cmd_repl)):
        p = sub.add_parser(name, help={"hook": "hook one address and stream hits",
                                       "run": "apply a JSON hook script",
                                       "attach": "interactive session"}[name])
        p.add_argument("target", help="pid or process name")
        if name == "hook":
            p.add_argument("spec", help="module!offset or 0xADDR")
            p.add_argument("--ret", help="force this return value instead of running it")
        if name == "run":
            p.add_argument("script", help="JSON script (see examples/hongfrida_script.json)")
            p.set_defaults(func=func)
        else:
            p.set_defaults(func=func)
        p.add_argument("--args", type=int, default=4, help="argument registers to print")
        p.add_argument("--dump-arg", type=int, dest="dump_arg",
                       help="hexdump N bytes at this argument index")
        p.add_argument("--dump-len", type=int, dest="dump_len", default=32)
        p.add_argument("--count", type=int, default=0, help="stop after N hits")
        p.add_argument("--seconds", type=float, default=5.0, help="watch window")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.demo:
        device = Device.demo()
    elif args.usb:
        device = Device.adb(args.remote_binary, args.serial)
    elif args.local:
        device = Device.local(args.local)
    else:
        parser.error("choose a transport: --local AGENT, -U, or --demo")
        return 2
    try:
        return args.func(device, args)
    except HongFridaError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    finally:
        device.close()


if __name__ == "__main__":
    sys.exit(main())