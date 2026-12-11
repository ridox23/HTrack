#!/usr/bin/env python3
"""HongTrace network tools: local UDP opt-in recording and offline decoding."""
from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

# Works both as part of the tree and as a single copied file: look next to this
# script first so hongpcap.py / hongproto.py are found when present.
sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from hongpcap import LINKTYPE_IPV4, PcapWriter, inspect_packet, ipv4_udp, read_packets
    from hongproto import load_protocol
except ImportError as exc:  # pragma: no cover - packaging guard
    print(f"hongnet: missing helper module ({exc}); copy hongpcap.py and hongproto.py "
          f"next to hongnet.py (they live in 源码/host/)", file=sys.stderr)
    raise SystemExit(2)

_DEMO_PORT = 42420
_RECORD_BUDGET = 16 * 1024 * 1024


def demo_payload() -> bytes:
    body = b"demo"
    return b"HG" + struct.pack("!BBIH", 1, 2, 42, len(body)) + body


def _inspect(args: argparse.Namespace) -> None:
    protocol = load_protocol(args.schema) if args.schema else None
    displayed = 0
    with args.capture.open("rb") as fp:
        for index, packet in enumerate(read_packets(fp), 1):
            row, datagram = inspect_packet(packet)
            if args.port is not None and args.port not in (row.get("src_port"), row.get("dst_port")):
                continue
            if protocol is not None and datagram is not None:
                decoded = protocol.decode(datagram)
                if decoded is not None:
                    row["private_protocol"] = decoded
            print(json.dumps({"packet": index, **row}, separators=(",", ":")))
            displayed += 1
            if args.limit and displayed == args.limit:
                break


def _private_create(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def _make_demo(args: argparse.Namespace) -> None:
    frame = ipv4_udp("127.0.0.1", "127.0.0.1", 40000, _DEMO_PORT, demo_payload())
    with open(args.output, "xb", opener=_private_create) as fp:
        PcapWriter(fp, LINKTYPE_IPV4).write(frame, 1_700_000_000_123_456_789)


def _record_udp(args: argparse.Namespace) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", args.port))
        local_ip, local_port = sock.getsockname()
        with open(args.output, "xb", opener=_private_create) as fp:
            writer = PcapWriter(fp, LINKTYPE_IPV4)
            print(f"listening on {local_ip}:{local_port} (own UDP socket only)",
                  file=sys.stderr, flush=True)
            deadline = time.monotonic() + args.seconds
            captured, total = 0, 24
            while captured < args.count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    payload, (peer, peer_port) = sock.recvfrom(65535)
                except socket.timeout:
                    break
                stamp = time.time_ns()
                if not peer.startswith("127."):
                    continue
                data = ipv4_udp(peer, local_ip, peer_port, local_port, payload)
                if total + 16 + len(data) > _RECORD_BUDGET:
                    print("capture reached the 16 MiB file limit", file=sys.stderr)
                    break
                writer.write(data, stamp)
                captured += 1
                total += 16 + len(data)
        print(f"recorded {captured} UDP datagram(s) to {args.output}", file=sys.stderr)


def _send_demo(args: argparse.Namespace) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(demo_payload(), ("127.0.0.1", args.port))


def _bounded(minimum: int, maximum: int):
    def parse(text: str) -> int:
        try:
            value = int(text, 10)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("expected an integer") from exc
        if not minimum <= value <= maximum:
            raise argparse.ArgumentTypeError(f"expected {minimum}..{maximum}")
        return value
    return parse


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    inspect = commands.add_parser("inspect", help="decode a local PCAP or PCAPNG to JSON Lines")
    inspect.add_argument("capture", type=Path)
    inspect.add_argument("--schema", type=Path, help="JSON schema for a private UDP protocol")
    inspect.add_argument("--port", type=_bounded(1, 65535), help="match either TCP/UDP port")
    inspect.add_argument("--limit", type=_bounded(0, 2**31 - 1), default=100,
                         help="output at most N matching packets (0: all)")
    inspect.set_defaults(run=_inspect)

    demo = commands.add_parser("make-demo", help="write a deterministic sample PCAP, no network I/O")
    demo.add_argument("output", type=Path)
    demo.set_defaults(run=_make_demo)

    record = commands.add_parser("record-udp", help="record UDP sent to this tool's own loopback socket")
    record.add_argument("output", type=Path, help="new output path; never overwrites files")
    record.add_argument("--port", type=_bounded(0, 65535), default=0, help="listen on 127.0.0.1 (0: auto)")
    record.add_argument("--count", type=_bounded(1, 10_000), default=10)
    record.add_argument("--seconds", type=_bounded(1, 600), default=30)
    record.set_defaults(run=_record_udp)

    sender = commands.add_parser("send-demo", help="send one sample UDP datagram to a local receiver")
    sender.add_argument("--port", type=_bounded(1, 65535), default=_DEMO_PORT)
    sender.set_defaults(run=_send_demo)

    args = parser.parse_args(argv)
    try:
        args.run(args)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        print(f"hongnet: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
