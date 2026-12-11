from __future__ import annotations

import io
import ipaddress
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "host"))
from hongnet import demo_payload
from hongpcap import (CaptureError, LINKTYPE_IPV4, MAX_BLOCK_BYTES, MAX_PACKET_BYTES,
                      Packet, PcapWriter, UdpDatagram, inspect_packet, ipv4_udp, read_packets)
from hongproto import SchemaError, load_protocol, parse_protocol


def frame(payload: bytes | None = None) -> bytes:
    if payload is None:
        payload = demo_payload()
    return ipv4_udp("127.0.0.1", "127.0.0.1", 40000, 42420, payload)


def padded(data: bytes) -> bytes:
    return data + b"\0" * (-len(data) % 4)


def block(order: str, kind: int, body: bytes) -> bytes:
    length = len(body) + 12
    return struct.pack(order + "II", kind, length) + body + struct.pack(order + "I", length)


def section(order: str) -> bytes:
    return block(order, 0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))


def idb(order: str, snaplen: int = 65535, options: bytes = b"") -> bytes:
    return block(order, 1, struct.pack(order + "HHI", LINKTYPE_IPV4, 0, snaplen) + options)


def epb(order: str, idx: int, ticks: int, data: bytes) -> bytes:
    head = struct.pack(order + "IIIII", idx, ticks >> 32, ticks & 0xFFFFFFFF,
                       len(data), len(data))
    return block(order, 6, head + padded(data))


def classic(order: str = "<", *, snaplen: int = 65535, linktype: int = LINKTYPE_IPV4) -> bytes:
    return struct.pack(order + "IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype)


class CaptureTests(unittest.TestCase):
    def test_pcap_ns_round_trip_and_schema(self):
        stream = io.BytesIO()
        PcapWriter(stream, LINKTYPE_IPV4).write(frame(), 1_700_000_000_123_456_789)
        stream.seek(0)
        packet, = read_packets(stream)
        self.assertEqual(packet.timestamp_ns, 1_700_000_000_123_456_789)
        row, datagram = inspect_packet(packet)
        self.assertEqual((row["src"], row["dst_port"], row["transport"]),
                         ("127.0.0.1", 42420, "udp"))
        self.assertFalse(row["truncated"])
        protocol = load_protocol(ROOT / "examples" / "hong-demo.json")
        self.assertEqual(protocol.decode(datagram), {
            "name": "hong-demo", "fields": {"version": 1, "kind": 2, "sequence": 42,
                                             "body_length": 4}, "body_len": 4})

    def test_big_endian_us_pcap_and_ethernet_vlan(self):
        eth = b"\xff" * 6 + b"\0" * 6 + struct.pack("!HHH", 0x8100, 321, 0x0800)
        f = eth + frame()
        raw = classic(">", linktype=1) + struct.pack(">IIII", 5, 123, len(f), len(f)) + f
        packet, = read_packets(io.BytesIO(raw))
        row, _ = inspect_packet(packet)
        self.assertEqual(packet.timestamp_ns, 5_000_123_000)
        self.assertEqual(row["vlan_ids"], [321])
        self.assertEqual(row["dst_port"], 42420)

    def test_pcapng_new_section_and_binary_clock(self):
        le = section("<") + idb("<") + epb("<", 0, 100, frame())
        opts = (struct.pack(">HHB", 9, 1, 0x80 | 10) + b"\0" * 3 +
                struct.pack(">HHqHH", 14, 8, -1, 0, 0))
        be = section(">") + idb(">", options=opts) + epb(">", 0, 1536, frame())
        a, b = read_packets(io.BytesIO(le + be))
        self.assertEqual((a.timestamp_ns, b.timestamp_ns), (100_000, 500_000_000))
        self.assertEqual(a.data, b.data)

    def test_pcapng_timestamp_decimal_resolution(self):
        opts = struct.pack("<HHB", 9, 1, 9) + b"\0" * 3
        ticks = 1_234_567_890_123
        raw = section("<") + idb("<", options=opts) + epb("<", 0, ticks, frame())
        packet, = read_packets(io.BytesIO(raw))
        self.assertEqual(packet.timestamp_ns, ticks)

    def test_pcapng_simple_packet_snaplen(self):
        f = frame()
        simple = block("<", 3, struct.pack("<I", len(f)) + padded(f[:32]))
        raw = section("<") + idb("<", snaplen=32) + simple
        packet, = read_packets(io.BytesIO(raw))
        self.assertIsNone(packet.timestamp_ns)
        self.assertEqual(packet.wire_len, len(f))
        self.assertEqual(packet.data, f[:32])

    def test_pcapng_bad_trailer(self):
        with self.assertRaisesRegex(CaptureError, "lengths disagree"):
            list(read_packets(io.BytesIO(section("<")[:-4] + bytes(4))))

    def test_pcapng_unknown_interface(self):
        with self.assertRaisesRegex(CaptureError, "unknown interface"):
            list(read_packets(io.BytesIO(section("<") + idb("<") + epb("<", 1, 0, frame()))))

    def test_pcapng_oversize_block(self):
        raw = section("<") + struct.pack("<II", 123, MAX_BLOCK_BYTES + 4)
        with self.assertRaisesRegex(CaptureError, "oversized PCAPNG block"):
            list(read_packets(io.BytesIO(raw)))

    def test_pcap_lengths_and_timestamp_guard(self):
        headers = ((0, 0, 30, 29), (0, 1_000_000, 0, 0),
                   (0, 0, MAX_PACKET_BYTES + 1, MAX_PACKET_BYTES + 1),
                   (0, 0, 100, 100))
        for fields in headers:
            with self.subTest(fields=fields), self.assertRaises(CaptureError):
                list(read_packets(io.BytesIO(classic(snaplen=MAX_PACKET_BYTES + 10) +
                                             struct.pack("<IIII", *fields))))

    def test_truncated_pcap_record_header(self):
        with self.assertRaisesRegex(CaptureError, "record header"):
            list(read_packets(io.BytesIO(classic() + b"\0")))

    def test_ipv6_and_linux_cooked(self):
        addr = ipaddress.IPv6Address("::1").packed
        udp = struct.pack("!HHHH", 9090, 42420, len(demo_payload()) + 8, 0) + demo_payload()
        ip = struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, addr, addr) + udp
        l2 = struct.pack("!HHIHBB8s", 0x86DD, 0, 1, 1, 0, 6, b"\0" * 8)
        row, datagram = inspect_packet(Packet(0, 276, len(l2 + ip), l2 + ip))
        self.assertEqual((row["ip_version"], row["dst"], row["src_port"]), (6, "::1", 9090))
        self.assertEqual(datagram.payload, demo_payload())

    def test_tcp_metadata_only(self):
        ip = bytearray(frame()[:20])
        ip[9] = 6
        tcp = struct.pack("!HHIIBBHHH", 41, 443, 0, 0, 0x50, 0x12, 512, 0, 0) + b"data"
        struct.pack_into("!H", ip, 2, 20 + len(tcp))
        f = bytes(ip) + tcp
        row, datagram = inspect_packet(Packet(0, 101, len(f), f))
        self.assertEqual((row["transport"], row["dst_port"], row["tcp_flags"], row["tcp_payload_len"]),
                         ("tcp", 443, 0x12, 4))
        self.assertIsNone(datagram)

    def test_truncated_and_fragmented_datagrams_not_decoded(self):
        f = frame()
        row, datagram = inspect_packet(Packet(0, LINKTYPE_IPV4, len(f), f[:-1]))
        self.assertTrue(row["truncated"])
        self.assertEqual(row["status"], "truncated UDP datagram")
        self.assertIsNone(datagram)
        fragmented = bytearray(f)
        fragmented[6] = 0x20
        row, datagram = inspect_packet(Packet(0, LINKTYPE_IPV4, len(f), bytes(fragmented)))
        self.assertTrue(row["fragmented"])
        self.assertIsNone(datagram)

    def test_unsupported_linktype_is_metadata_not_file_error(self):
        row, datagram = inspect_packet(Packet(0, 127, 0, b""))
        self.assertEqual(row["status"], "unsupported link type")
        self.assertIsNone(datagram)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.protocol = load_protocol(ROOT / "examples" / "hong-demo.json")

    def test_magic_and_port_must_match(self):
        for port, payload in ((42420, b"bad"), (12345, demo_payload())):
            self.assertIsNone(self.protocol.decode(UdpDatagram(9999, port, memoryview(payload))))

    def test_length_and_short_header_errors(self):
        for payload, error in ((demo_payload()[:-1], "declared body length does not match datagram"),
                               (b"HG\0", "truncated protocol header")):
            decoded = self.protocol.decode(UdpDatagram(42420, 9999, memoryview(payload)))
            self.assertEqual(decoded["error"], error)

    def test_little_endian_signed_and_no_magic(self):
        decoder = parse_protocol({"name": "local", "ports": [10], "byte_order": "little",
                                  "fields": [{"name": "counter", "type": "i16"}]})
        pkt = UdpDatagram(10, 99, memoryview(struct.pack("<h", -650)))
        self.assertEqual(decoder.decode(pkt)["fields"], {"counter": -650})

    def test_invalid_schema_values(self):
        base = {"name": "x", "ports": [10], "fields": []}
        for change in ({"ports": [True]}, {"magic": "zz"}, {"length_field": "unknown"},
                       {"fields": [{"name": "a", "type": "bad"}]}, {"transport": "tcp"},
                       {"fields": [{"name": "a", "type": "u8"}] * 2}, {"unknown": 1}):
            with self.subTest(change=change), self.assertRaises(SchemaError):
                parse_protocol({**base, **change})


if __name__ == "__main__":
    unittest.main()
