"""Bounded PCAP/PCAPNG readers and basic IP/transport metadata (no reassembly)."""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator

MAX_PACKET_BYTES = 4 * 1024 * 1024
MAX_BLOCK_BYTES = 8 * 1024 * 1024
MAX_INTERFACES = 256
LINKTYPE_IPV4 = 228
_NANOSECONDS = 1_000_000_000
_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_SECTION = b"\x0a\x0d\x0d\x0a"
_BOM = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}


class CaptureError(ValueError):
    """Invalid or unsupported capture container."""


@dataclass(frozen=True, slots=True)
class Packet:
    timestamp_ns: int | None
    linktype: int
    wire_len: int
    data: bytes


@dataclass(frozen=True, slots=True)
class UdpDatagram:
    src_port: int
    dst_port: int
    payload: memoryview


@dataclass(frozen=True, slots=True)
class _Interface:
    linktype: int
    snaplen: int
    ticks_per_second: int
    offset_seconds: int


def _fixed(stream: BinaryIO, length: int, what: str, *, eof: bool = False) -> bytes:
    data = stream.read(length)
    if len(data) != length and not (eof and not data):
        raise CaptureError(f"truncated {what}")
    return data


def _check_lengths(captured: int, wire: int, snaplen: int) -> None:
    if captured > wire or captured > MAX_PACKET_BYTES or (snaplen and captured > snaplen):
        raise CaptureError("invalid or oversized captured packet length")


def _classic(stream: BinaryIO, order: str, ns_per_tick: int) -> Iterator[Packet]:
    major, minor, _, _, snaplen, linktype = struct.unpack(
        order + "HHIIII", _fixed(stream, 20, "PCAP header"))
    if (major, minor) != (2, 4) or not snaplen:
        raise CaptureError("expected PCAP 2.4 with a nonzero snapshot length")
    header = struct.Struct(order + "IIII")
    while raw := _fixed(stream, header.size, "PCAP record header", eof=True):
        sec, tick, captured, wire = header.unpack(raw)
        _check_lengths(captured, wire, snaplen)
        if tick * ns_per_tick >= _NANOSECONDS:
            raise CaptureError("invalid PCAP timestamp fraction")
        yield Packet(sec * _NANOSECONDS + tick * ns_per_tick, linktype & 0xFFFF,
                     wire, _fixed(stream, captured, "PCAP packet"))


def _aligned(n: int) -> int:
    return (n + 3) & ~3


def _interface(order: str, data: bytes) -> _Interface:
    if len(data) < 8:
        raise CaptureError("short PCAPNG interface block")
    linktype, _, snaplen = struct.unpack_from(order + "HHI", data)
    ticks, seconds, at = 1_000_000, 0, 8
    while at < len(data):
        if len(data) - at < 4:
            raise CaptureError("truncated PCAPNG interface option")
        code, size = struct.unpack_from(order + "HH", data, at)
        at += 4
        if at + _aligned(size) > len(data):
            raise CaptureError("invalid PCAPNG interface option length")
        if code == 0:
            if size or at != len(data):
                raise CaptureError("invalid PCAPNG end-of-options")
            break
        if code == 9:  # if_tsresol
            if size != 1:
                raise CaptureError("invalid PCAPNG if_tsresol length")
            resolution = data[at]
            ticks = (2 if resolution & 0x80 else 10) ** (resolution & 0x7F)
        elif code == 14:  # if_tsoffset
            if size != 8:
                raise CaptureError("invalid PCAPNG if_tsoffset length")
            seconds, = struct.unpack_from(order + "q", data, at)
        at += _aligned(size)
    return _Interface(linktype, snaplen, ticks, seconds)


def _ng_body(stream: BinaryIO, length: bytes, order: str, *, section: bool) -> bytes:
    total, = struct.unpack(order + "I", length)
    if total < (28 if section else 12) or total > MAX_BLOCK_BYTES or total % 4:
        raise CaptureError("invalid or oversized PCAPNG block length")
    # The byte-order magic has already been consumed for a section header.
    body = _fixed(stream, total - (16 if section else 12), "PCAPNG block")
    if _fixed(stream, 4, "PCAPNG block trailer") != length:
        raise CaptureError("PCAPNG block lengths disagree")
    return body


def _pcapng(stream: BinaryIO) -> Iterator[Packet]:
    tag, order = _SECTION, None
    interfaces: list[_Interface] = []
    while tag:
        length = _fixed(stream, 4, "PCAPNG block length")
        if tag == _SECTION:
            order = _BOM.get(_fixed(stream, 4, "PCAPNG byte-order magic"))
            if order is None:
                raise CaptureError("invalid PCAPNG byte-order magic")
            body = _ng_body(stream, length, order, section=True)
            major, _, _ = struct.unpack_from(order + "HHq", body)
            if major != 1:
                raise CaptureError("unsupported PCAPNG section version")
            interfaces.clear()
        else:
            if order is None:
                raise CaptureError("PCAPNG block outside a section")
            kind, = struct.unpack(order + "I", tag)
            body = _ng_body(stream, length, order, section=False)
            if kind == 1:
                if len(interfaces) >= MAX_INTERFACES:
                    raise CaptureError("too many PCAPNG interfaces")
                interfaces.append(_interface(order, body))
            elif kind == 6:  # Enhanced Packet Block
                if len(body) < 20:
                    raise CaptureError("short PCAPNG enhanced packet block")
                idx, high, low, captured, wire = struct.unpack_from(order + "IIIII", body)
                if idx >= len(interfaces):
                    raise CaptureError("PCAPNG packet references an unknown interface")
                iface = interfaces[idx]
                _check_lengths(captured, wire, iface.snaplen)
                if len(body) < 20 + _aligned(captured):
                    raise CaptureError("truncated PCAPNG packet data")
                ticks = (high << 32) | low
                ns = (iface.offset_seconds * _NANOSECONDS +
                      ticks * _NANOSECONDS // iface.ticks_per_second)
                yield Packet(ns, iface.linktype, wire, body[20:20 + captured])
            elif kind == 3:  # Simple Packet Block, no timestamp
                if len(body) < 4 or not interfaces:
                    raise CaptureError("PCAPNG simple packet has no length or interface")
                wire, = struct.unpack_from(order + "I", body)
                iface = interfaces[0]
                captured = min(wire, iface.snaplen) if iface.snaplen else wire
                _check_lengths(captured, wire, iface.snaplen)
                if len(body) != 4 + _aligned(captured):
                    raise CaptureError("invalid PCAPNG simple packet length")
                yield Packet(None, iface.linktype, wire, body[4:4 + captured])
        tag = _fixed(stream, 4, "PCAPNG block type", eof=True)


def read_packets(stream: BinaryIO) -> Iterator[Packet]:
    magic = _fixed(stream, 4, "capture magic")
    if magic in _PCAP_MAGIC:
        yield from _classic(stream, *_PCAP_MAGIC[magic])
    elif magic == _SECTION:
        yield from _pcapng(stream)
    else:
        raise CaptureError("not a supported PCAP/PCAPNG capture")


class PcapWriter:
    """Write nanosecond PCAP 2.4 to a binary file owned by the caller."""

    def __init__(self, stream: BinaryIO, linktype: int, snaplen: int = 65535):
        if not (0 <= linktype <= 0xFFFF and 0 < snaplen <= MAX_PACKET_BYTES):
            raise ValueError("invalid PCAP linktype or snapshot length")
        self._stream, self._snaplen = stream, snaplen
        stream.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, snaplen, linktype))

    def write(self, data: bytes, timestamp_ns: int, *, wire_len: int | None = None) -> None:
        sec, ns = divmod(timestamp_ns, _NANOSECONDS)
        caplen = len(data)
        wire = caplen if wire_len is None else wire_len
        if not (0 <= sec <= 0xFFFFFFFF and 0 <= wire <= 0xFFFFFFFF):
            raise ValueError("timestamp or wire length out of PCAP range")
        _check_lengths(caplen, wire, self._snaplen)
        self._stream.write(struct.pack("<IIII", sec, ns, caplen, wire))
        self._stream.write(data)


def ipv4_udp(src: str, dst: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Reconstruct an IPv4/UDP packet from an explicitly supplied datagram."""
    if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535 and len(payload) <= 65507):
        raise ValueError("invalid IPv4 UDP datagram size or port")
    udp_len = 8 + len(payload)
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0, 0, 64, 17, 0,
                                   ipaddress.IPv4Address(src).packed,
                                   ipaddress.IPv4Address(dst).packed))
    total = sum(struct.unpack("!10H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    struct.pack_into("!H", header, 10, (~total) & 0xFFFF)
    return bytes(header) + struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload


def _ip_frame(linktype: int, data: memoryview, row: dict) -> tuple[int, memoryview] | None:
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            raise ValueError("short Ethernet header")
        etype, = struct.unpack_from("!H", data, 12)
        at, vlans = 14, []
        while etype in (0x8100, 0x88A8, 0x9100):
            if len(vlans) == 4 or len(data) < at + 4:
                raise ValueError("unsupported or truncated VLAN stack")
            tag, etype = struct.unpack_from("!HH", data, at)
            vlans.append(tag & 0xFFF)
            at += 4
        if vlans:
            row["vlan_ids"] = vlans
    elif linktype in (113, 276):  # Linux cooked v1/v2
        at = 16 if linktype == 113 else 20
        if len(data) < at:
            raise ValueError("short Linux cooked header")
        etype, = struct.unpack_from("!H", data, 14 if linktype == 113 else 0)
    elif linktype in (101, LINKTYPE_IPV4, 229):
        if not data:
            raise ValueError("empty raw IP packet")
        want = {101: data[0] >> 4, LINKTYPE_IPV4: 4, 229: 6}[linktype]
        return want, data
    else:
        row["status"] = "unsupported link type"
        return None
    if etype not in (0x0800, 0x86DD):
        row.update(ether_type=etype, status="not IP")
        return None
    return (4 if etype == 0x0800 else 6), data[at:]


def inspect_packet(packet: Packet) -> tuple[dict, UdpDatagram | None]:
    """Return JSON-safe metadata and (only when complete) a UDP payload view."""
    row = {"timestamp_ns": packet.timestamp_ns, "linktype": packet.linktype,
           "capture_len": len(packet.data), "wire_len": packet.wire_len,
           "truncated": len(packet.data) < packet.wire_len}
    try:
        network = _ip_frame(packet.linktype, memoryview(packet.data), row)
        if network is None:
            return row, None
        version, ip = network
        if version == 4:
            if len(ip) < 20 or ip[0] >> 4 != 4:
                raise ValueError("invalid or short IPv4 header")
            start = 4 * (ip[0] & 0xF)
            total, = struct.unpack_from("!H", ip, 2)
            if start < 20 or start > len(ip) or start > total:
                raise ValueError("invalid or truncated IPv4 header length")
            fragmented = bool(struct.unpack_from("!H", ip, 6)[0] & 0x3FFF)
            proto, src, dst = ip[9], ip[12:16], ip[16:20]
        elif version == 6:
            if len(ip) < 40 or ip[0] >> 4 != 6:
                raise ValueError("invalid or short IPv6 header")
            start = 40
            total = 40 + struct.unpack_from("!H", ip, 4)[0]
            proto, src, dst = ip[6], ip[8:24], ip[24:40]
            fragmented = proto == 44
        else:
            raise ValueError("unsupported IP version")
        row.update(ip_version=version, transport_number=proto,
                   src=str(ipaddress.ip_address(bytes(src))), dst=str(ipaddress.ip_address(bytes(dst))),
                   truncated=row["truncated"] or len(ip) < total)
        if fragmented:
            row.update(fragmented=True, status="IP fragments not reassembled")
            return row, None
        if version == 6 and proto in (0, 43, 50, 51, 60, 135, 139, 140):
            row["status"] = "IPv6 extension headers not decoded"
            return row, None

        body = ip[start:total]
        if proto == 17:
            row["transport"] = "udp"
            if len(body) < 8:
                raise ValueError("short UDP header")
            src_port, dst_port, length = struct.unpack_from("!HHH", body)
            row.update(src_port=src_port, dst_port=dst_port)
            if length < 8 or length > total - start:
                raise ValueError("invalid UDP length")
            row["udp_payload_len"] = length - 8
            if len(body) < length:
                raise ValueError("truncated UDP datagram")
            return row, UdpDatagram(src_port, dst_port, body[8:length])
        if proto == 6:
            row["transport"] = "tcp"
            if len(body) < 20:
                raise ValueError("short TCP header")
            src_port, dst_port = struct.unpack_from("!HH", body)
            row.update(src_port=src_port, dst_port=dst_port)
            header_len = 4 * (body[12] >> 4)
            if header_len < 20 or header_len > total - start or header_len > len(body):
                raise ValueError("invalid or truncated TCP header length")
            row.update(tcp_flags=((body[12] & 1) << 8) | body[13],
                       tcp_payload_len=total - start - header_len)
    except ValueError as exc:
        row["status"] = str(exc)
    return row, None
