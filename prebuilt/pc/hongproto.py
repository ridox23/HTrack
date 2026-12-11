"""Declarative decoder for complete UDP datagrams. No executable schema code."""
from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from hongpcap import UdpDatagram

_MAX_SCHEMA = 64 * 1024
_TYPES = {"u8": "B", "u16": "H", "u32": "I", "u64": "Q",
          "i8": "b", "i16": "h", "i32": "i", "i64": "q"}
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,47}\Z", re.ASCII)


class SchemaError(ValueError):
    """Invalid protocol schema."""


@dataclass(frozen=True, slots=True)
class Protocol:
    name: str
    ports: frozenset[int]
    magic: bytes
    field_names: tuple[str, ...]
    layout: struct.Struct
    length_field: str | None

    def decode(self, datagram: UdpDatagram) -> dict | None:
        if datagram.src_port not in self.ports and datagram.dst_port not in self.ports:
            return None
        payload = datagram.payload
        prefix = len(self.magic)
        if payload[:prefix] != self.magic:
            return None
        tail_size = len(payload) - prefix - self.layout.size
        if tail_size < 0:
            return {"name": self.name, "error": "truncated protocol header"}
        fields = dict(zip(self.field_names, self.layout.unpack_from(payload, prefix)))
        result = {"name": self.name, "fields": fields, "body_len": tail_size}
        if self.length_field is not None and fields[self.length_field] != tail_size:
            result["error"] = "declared body length does not match datagram"
        return result


def _valid_name(name: object) -> bool:
    return isinstance(name, str) and _NAME.fullmatch(name) is not None


def parse_protocol(obj: object) -> Protocol:
    allowed = {"name", "transport", "ports", "magic", "byte_order", "fields", "length_field"}
    if not isinstance(obj, dict) or obj.keys() - allowed:
        raise SchemaError("expected a schema object with known keys")
    name, order = obj.get("name"), obj.get("byte_order", "big")
    if not _valid_name(name) or order not in ("big", "little"):
        raise SchemaError("invalid protocol name or byte_order")
    if obj.get("transport", "udp") != "udp":
        raise SchemaError("this version accepts only UDP protocol schemas")
    ports = obj.get("ports")
    if (not isinstance(ports, list) or not 1 <= len(ports) <= 64 or
            any(type(port) is not int or not 1 <= port <= 65535 for port in ports)):
        raise SchemaError("ports must contain 1 to 64 UDP ports (1..65535)")
    magic_hex = obj.get("magic", "")
    if not isinstance(magic_hex, str) or len(magic_hex) > 256:
        raise SchemaError("invalid magic hex string")
    try:
        magic = bytes.fromhex(magic_hex)
    except ValueError as exc:
        raise SchemaError("invalid magic hex string") from exc
    if len(magic) > 64:
        raise SchemaError("magic exceeds 64 bytes")
    specs = obj.get("fields")
    if not isinstance(specs, list) or len(specs) > 32:
        raise SchemaError("fields must be a list of at most 32 entries")
    fields: dict[str, str] = {}
    for spec in specs:
        if not isinstance(spec, dict) or spec.keys() != {"name", "type"}:
            raise SchemaError("field must have exactly name and type")
        k, t = spec["name"], spec["type"]
        if not _valid_name(k) or k in fields or not isinstance(t, str) or t not in _TYPES:
            raise SchemaError("invalid, duplicate, or unsupported field")
        fields[k] = t
    lf = obj.get("length_field")
    if lf is not None and (not isinstance(lf, str) or not fields.get(lf, "").startswith("u")):
        raise SchemaError("length_field must identify an unsigned field")
    layout = struct.Struct((">" if order == "big" else "<") +
                           "".join(_TYPES[t] for t in fields.values()))
    return Protocol(name, frozenset(ports), magic, tuple(fields), layout, lf)


def load_protocol(path: Path) -> Protocol:
    with path.open("rb") as fp:
        raw = fp.read(_MAX_SCHEMA + 1)
    if len(raw) > _MAX_SCHEMA:
        raise SchemaError("schema exceeds 64 KiB")
    try:
        obj = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise SchemaError("invalid schema JSON") from exc
    return parse_protocol(obj)
