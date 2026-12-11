#!/usr/bin/env python3
"""HongTrace PC controller: ADB/stdio capture and offline NDJSON summary."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time

FRAME_MAX = 32768
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
MAX_CAPTURE = 50000
_AGENT_PATH = re.compile(r"/data/local/tmp(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){1,3}\Z")
_SERIAL = re.compile(r"[A-Za-z0-9_.:-]{1,96}\Z")
_DEC64 = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")
_HEX64 = re.compile(r"0x[0-9a-f]{16}\Z")
_PROBE_KINDS = ("probe_hit", "kprobe_hit")


class StudioError(ValueError):
    """Bad agent protocol, capture input, or session state."""


class AgentLink:
    def __init__(self, argv: list[str]):
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, shell=False)
        self.frames: queue.Queue[bytes | None] = queue.Queue(maxsize=2)
        self.overrun = threading.Event()
        self.broken = False
        self.reader = threading.Thread(target=self._receive, daemon=True)
        self.reader.start()

    def _receive(self) -> None:
        try:
            while True:
                line = self.proc.stdout.readline(FRAME_MAX + 1)
                self.frames.put_nowait(line if line else None)
                if not line or len(line) > FRAME_MAX or not line.endswith(b"\n"):
                    return
        except queue.Full:
            self.overrun.set()
        except OSError:
            try:
                self.frames.put_nowait(None)
            except queue.Full:
                self.overrun.set()

    def call(self, command: str, timeout: float = 6) -> dict:
        if self.broken:
            raise StudioError("agent connection is out of sync; reconnect")
        wire = command.encode("ascii")
        if len(wire) > 192 or not wire or any(c < 32 or c > 126 for c in wire):
            raise StudioError("invalid request frame")
        if self.overrun.is_set():
            raise StudioError("unexpected unsolicited agent output")
        try:
            self.proc.stdin.write(wire + b"\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise StudioError("agent connection closed while writing") from exc
        try:
            line = self.frames.get(timeout=timeout)
        except queue.Empty as exc:
            self.broken = True
            raise StudioError(f"agent reply timeout ({command.split()[0]})") from exc
        if line is None:
            self.broken = True
            raise StudioError("agent closed without a reply; check ADB and the agent executable")
        if len(line) > FRAME_MAX or not line.endswith(b"\n"):
            self.broken = True
            raise StudioError("oversized or incomplete agent reply")
        data = decode_json(line)
        if type(data) is not dict or type(data.get("ok")) is not bool:
            raise StudioError("invalid agent reply")
        if not data["ok"]:
            kind = data.get("error")
            code = data.get("errno")
            if isinstance(kind, str) and re.fullmatch(r"[a-z_]{1,40}", kind) and type(code) is int:
                suffix = " (check /dev/hongtrace and access rights)" if kind in ("driver_query", "start_task") else ""
                raise StudioError(f"agent {kind}: errno={code}{suffix}")
            raise StudioError("agent rejected request")
        return data

    def __enter__(self) -> AgentLink:
        return self

    def __exit__(self, *_exc) -> None:
        try:
            self.proc.stdin.close()  # EOF releases the reader even on a failed task.
        except OSError:
            pass
        try:
            self.proc.wait(timeout=0.8)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=0.8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
        self.reader.join(timeout=0.3)
        if not self.reader.is_alive():
            self.proc.stdout.close()


def decode_json(line: bytes):
    try:
        return json.loads(line.decode("ascii"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise StudioError("invalid JSON frame") from exc


def int64(value: object) -> int:
    if not isinstance(value, str) or not _DEC64.fullmatch(value) or int(value) > U64_MAX:
        raise StudioError("invalid 64-bit event field")
    return int(value)


def hex64(value: object) -> int:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise StudioError("invalid 64-bit hex register field")
    return int(value, 16)


def event_row(value: object) -> dict:
    if type(value) is not dict or value.get("kind") not in (
            "marker", "heartbeat", "probe_hit", "kprobe_hit", "lost"):
        raise StudioError("invalid event kind")
    # Normalize only the documented scalar fields, not arbitrary agent JSON.
    fields = {key: int64(value.get(key)) for key in ("seq", "monotonic_ns", "value")}
    if not fields["seq"]:
        raise StudioError("event sequence must be nonzero")
    row = {key: str(number) for key, number in fields.items()}
    row["kind"] = value["kind"]
    for key in ("tag", "pid", "tid"):
        item = value.get(key)
        if type(item) is not int or not 0 <= item <= U32_MAX:
            raise StudioError("invalid 32-bit event field")
        row[key] = item
    if row["kind"] == "heartbeat" and (row["tag"] or row["pid"] or row["tid"] or
                                      not 50 <= fields["value"] <= 60000):
        raise StudioError("invalid heartbeat metadata")
    if row["kind"] == "lost" and (row["tag"] or row["pid"] or not row["tid"] or
                                not fields["value"]):
        raise StudioError("invalid loss notice")
    if row["kind"] in _PROBE_KINDS:
        # Probe hits carry the AArch64 register snapshot; markers never do.
        probe = value.get("probe")
        if type(probe) is not int or not 0 < probe <= 64:
            raise StudioError("invalid probe id")
        row["probe"] = probe
        for key in ("pc", "lr", "sp"):
            if key in value:
                hex64(value[key])
                row[key] = value[key]
        for index in range(8):
            key = f"x{index}"
            if key in value:
                hex64(value[key])
                row[key] = value[key]
    return row


def _print_json(value: dict) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=True))


def _agent_argv(args: argparse.Namespace) -> list[str]:
    if args.local_demo:
        return [str(args.local_demo.resolve(strict=True)), "--demo"]
    base = ["adb"] + (["-s", args.serial] if args.serial else [])
    # adb joins remote arguments through a shell: the parser forbids quoting
    # characters and shell metacharacters in this explicitly chosen path.
    return base + ["shell", "-T", args.agent_path]


def _hello(link: AgentLink, demo: bool, need_capture: bool = False) -> dict:
    info = link.call("info")
    if (type(info.get("protocol")) is not int or info["protocol"] != 2 or
            info.get("abi_major") != 2 or
            type(info.get("max_batch")) is not int or not 1 <= info["max_batch"] <= 64):
        raise StudioError("incompatible agent protocol or ABI")
    source = info.get("source")
    if not isinstance(source, str):
        raise StudioError("agent did not report a backend")
    if need_capture and not demo and source != "driver":
        raise StudioError(
            f"capture needs the kernel driver; agent backend is {source!r} "
            "(load /dev/hongtrace or use --local-demo)")
    return info


def _private_create(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def capture(args: argparse.Namespace) -> None:
    with AgentLink(_agent_argv(args)) as link:
        info = _hello(link, args.local_demo is not None, need_capture=True)
        # Refuse overwrite before starting a capture task.
        with open(args.output, "xb", opener=_private_create) as fp:
            start = link.call(f"start {args.tag if args.tag is not None else '*'} {args.heartbeat_ms}")
            print(f"capture started ({info['source']})", file=sys.stderr, flush=True)
            deadline = time.monotonic() + args.seconds
            count = seq = stamp = lost = 0
            while count < args.max_events:
                remaining = int((deadline - time.monotonic()) * 1000)
                if remaining <= 0:
                    break
                limit = min(info["max_batch"], args.max_events - count)
                items = link.call(f"read {limit} {min(remaining, 500)}").get("events")
                if not isinstance(items, list) or len(items) > limit:
                    raise StudioError("invalid event batch")
                for item in items:
                    event = event_row(item)
                    next_seq, next_stamp = int64(event["seq"]), int64(event["monotonic_ns"])
                    if next_seq <= seq or next_stamp < stamp:
                        raise StudioError("event stream is out of order")
                    seq, stamp = next_seq, next_stamp
                    if event["kind"] == "lost":
                        lost += int64(event["value"])
                    fp.write((json.dumps(event, separators=(",", ":")) + "\n").encode("ascii"))
                    count += 1
                # EOF leaves a valid prefix of complete NDJSON lines.
                fp.flush()
            stats = link.call("stats")
            stop = link.call("stop")
    _print_json({"recorded": count, "output": str(args.output), "source": info["source"],
                 "reported_lost_records": str(lost), "start": start,
                 "driver_lifetime": stats.get("driver"), "session": stop.get("session")})


def summarize(path: Path) -> dict:
    kinds: Counter = Counter()
    tags: Counter = Counter()
    first_seq = last_seq = first_ns = last_ns = count = lost = 0
    with path.open("rb") as stream:
        while line := stream.readline(2049):
            count += 1
            if count > MAX_CAPTURE or len(line) > 2048 or not line.endswith(b"\n"):
                raise StudioError(f"invalid or oversized capture at line {count}")
            try:
                row = event_row(decode_json(line))
                seq, ns = int64(row["seq"]), int64(row["monotonic_ns"])
                if seq <= last_seq or ns < last_ns:
                    raise StudioError("event stream is out of order")
            except StudioError as exc:
                raise StudioError(f"line {count}: {exc}") from exc
            if count == 1:
                first_seq, first_ns = seq, ns
            last_seq, last_ns = seq, ns
            kinds[row["kind"]] += 1
            if row["kind"] == "marker":
                tags[row["tag"]] += 1
            elif row["kind"] == "lost":
                lost += int64(row["value"])
    return {"events": count, "by_kind": dict(kinds), "top_marker_tags": tags.most_common(16),
            "span_ns": str(last_ns - first_ns), "reported_lost_records": str(lost),
            "sequence_gaps_not_necessarily_loss": last_seq - first_seq + 1 - count if count else 0}


def _bounded(low: int, high: int):
    def parse(text: str) -> int:
        if not re.fullmatch(r"[0-9]{1,10}", text) or not low <= int(text) <= high:
            raise argparse.ArgumentTypeError(f"expected a decimal integer in {low}..{high}")
        return int(text)
    return parse


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", help="explicit adb device serial")
    parser.add_argument("--agent-path", default="/data/local/tmp/hong-agent")
    parser.add_argument("--local-demo", type=Path, help="explicit local Linux hong-agent binary (synthetic data)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("info", help="query agent protocol and driver capabilities")
    rec = commands.add_parser("capture", help="record a bounded trace session to a new NDJSON file")
    rec.add_argument("output", type=Path)
    rec.add_argument("--seconds", type=_bounded(1, 600), default=5)
    rec.add_argument("--tag", type=_bounded(0, U32_MAX))
    rec.add_argument("--heartbeat-ms", type=_bounded(0, 60000), default=0)
    rec.add_argument("--max-events", type=_bounded(1, MAX_CAPTURE), default=10000)
    summary = commands.add_parser("summary", help="summarize a local NDJSON trace (no device)")
    summary.add_argument("capture_file", type=Path)
    args = parser.parse_args(argv)
    if not _AGENT_PATH.fullmatch(args.agent_path) or (args.serial is not None and not _SERIAL.fullmatch(args.serial)):
        parser.error("invalid agent path or adb serial")
    if args.command == "capture" and 0 < args.heartbeat_ms < 50:
        parser.error("heartbeat must be 0 or 50..60000 ms")
    try:
        if args.command == "capture":
            capture(args)
        elif args.command == "summary":
            _print_json(summarize(args.capture_file))
        else:
            with AgentLink(_agent_argv(args)) as link:
                _print_json(_hello(link, args.local_demo is not None))
    except KeyboardInterrupt:
        return 130
    except (OSError, StudioError) as exc:
        print(f"hongstudio: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
