#!/usr/bin/env python3
"""hongd: the control-plane prototype for the opt6 architecture.

What this file is
-----------------
The transport and orchestration layer that the 2.3 agent never had. The 2.3
agent speaks line-delimited JSON over an adb pipe, one request at a time, and
dies with the adb session; anything that wants to run two analyses at once, or
stream events while patching, has to multiplex. This module defines:

  * a binary frame format (fixed 16-byte header, JSON body, hard size cap) that
    a real daemon can implement in C over an AF_UNIX socket;
  * a rule compiler that turns the JSON rule files used by hongfrida into a
    normalised, validated hook plan - the exact plan the C side would install;
  * session event accounting with the same lost/gap semantics as
    core/ht_ring.c, so the two cannot drift apart silently.

What this file is not
---------------------
It does not touch /dev/hongtrace, ptrace, or a device. The transport is
injected, so the tests drive the whole protocol with an in-process fake. That is
deliberate: the protocol is the part worth arguing about now, and it is the part
that used to be "whatever the shell quoting allowed".

Framing (little endian, all fields fixed):

    0  magic   4s  b"HTD1"
    4  version u8  1
    5  kind    u8  1 hello, 2 info, 3 req, 4 resp, 5 event, 6 err
    6  flags   u16 bit 0: more fragments follow, bit 1: body is JSON
    8  seq     u32 per-connection request id, echoed by the response
   12  length  u32 body length

A frame body larger than MAX_FRAME is refused before allocation. A response
always carries the request's seq so a multiplexed client can match it without
depending on ordering.
"""

import json
import struct

MAGIC = b"HTD1"
VERSION = 1
HEADER = struct.Struct("<4sBBHII")
HEADER_LEN = HEADER.size  # 16
MAX_FRAME = 64 * 1024

KIND_HELLO = 1
KIND_INFO = 2
KIND_REQ = 3
KIND_RESP = 4
KIND_EVENT = 5
KIND_ERR = 6

KIND_NAMES = {
    KIND_HELLO: "hello",
    KIND_INFO: "info",
    KIND_REQ: "req",
    KIND_RESP: "resp",
    KIND_EVENT: "event",
    KIND_ERR: "err",
}

FLAG_JSON = 0x0002

ACTIONS = ("log", "ret")


class FrameError(ValueError):
    """A frame that cannot be decoded. Always fatal for the connection."""


def encode(kind, payload=b"", seq=0, flags=FLAG_JSON):
    if kind not in KIND_NAMES:
        raise FrameError("unknown frame kind %r" % (kind,))
    if len(payload) > MAX_FRAME:
        raise FrameError("frame body %d exceeds %d bytes" % (len(payload), MAX_FRAME))
    return HEADER.pack(MAGIC, VERSION, kind, flags, seq & 0xFFFFFFFF, len(payload)) + payload


def encode_json(kind, obj, seq=0, flags=FLAG_JSON):
    return encode(kind, json.dumps(obj, separators=(",", ":"), sort_keys=True).encode(),
                  seq=seq, flags=flags)


class FrameParser:
    """Incremental parser: feed() returns whole frames, whatever the chunking."""

    def __init__(self):
        self._buf = bytearray()

    def feed(self, data):
        self._buf.extend(data)
        out = []
        while len(self._buf) >= HEADER_LEN:
            magic, version, kind, flags, seq, length = HEADER.unpack_from(self._buf, 0)
            if magic != MAGIC:
                raise FrameError("bad magic %r" % (magic,))
            if version != VERSION:
                raise FrameError("unsupported version %d" % version)
            if kind not in KIND_NAMES:
                raise FrameError("unknown kind %d" % kind)
            if length > MAX_FRAME:
                raise FrameError("declared length %d exceeds %d" % (length, MAX_FRAME))
            if len(self._buf) < HEADER_LEN + length:
                break
            body = bytes(self._buf[HEADER_LEN:HEADER_LEN + length])
            del self._buf[:HEADER_LEN + length]
            out.append({"kind": kind, "flags": flags, "seq": seq, "body": body})
        return out

    def pending(self):
        return len(self._buf)


# --------------------------------------------------------------------- rules --


class RuleError(ValueError):
    pass


def _parse_int(value, what):
    if isinstance(value, bool):
        raise RuleError("%s must be an integer, not a boolean" % what)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError:
            raise RuleError("%s is not a number: %r" % (what, value))
    raise RuleError("%s must be an integer or a numeric string" % what)


def _parse_pred(text):
    if text is None:
        return None
    if isinstance(text, dict):
        idx = _parse_int(text.get("idx"), "pred.idx")
        mask = _parse_int(text.get("mask"), "pred.mask")
        value = _parse_int(text.get("value"), "pred.value")
    else:
        parts = str(text).split(":")
        if len(parts) != 3:
            raise RuleError("pred must be IDX:MASK:VALUE, got %r" % (text,))
        idx = _parse_int(parts[0], "pred.idx")
        mask = _parse_int(parts[1], "pred.mask")
        value = _parse_int(parts[2], "pred.value")
    if not 0 <= idx <= 7:
        raise RuleError("pred.idx must be 0..7 (x0..x7), got %d" % idx)
    if not 0 <= mask <= 0xFFFFFFFF:
        raise RuleError("pred.mask does not fit in 32 bits")
    if value & ~mask & 0xFFFFFFFF:
        raise RuleError("pred.value has bits outside pred.mask: nothing would ever match")
    return {"idx": idx, "mask": mask, "value": value}


def compile_rule(rule, index=0):
    """Validate one rule and return the normalised plan the C side installs."""
    if not isinstance(rule, dict):
        raise RuleError("rule %d is not an object" % index)
    name = rule.get("name") or "rule%d" % index
    has_offset = rule.get("offset") is not None
    has_symbol = bool(rule.get("symbol"))
    if has_offset == has_symbol:
        raise RuleError("%s: exactly one of offset/symbol is required" % name)

    module = rule.get("module")
    if not module or not isinstance(module, str) or "/" in module:
        raise RuleError("%s: module must be a bare library name" % name)

    action = rule.get("action", "log")
    if action not in ACTIONS:
        raise RuleError("%s: action must be one of %s" % (name, ", ".join(ACTIONS)))

    plan = {"name": name, "module": module, "action": action}
    if has_offset:
        offset = _parse_int(rule["offset"], "%s.offset" % name)
        if offset < 0:
            raise RuleError("%s: offset must not be negative" % name)
        if offset & 3:
            raise RuleError("%s: offset 0x%x is not 4-byte aligned" % (name, offset))
        plan["offset"] = offset
    else:
        symbol = rule["symbol"]
        if not isinstance(symbol, str) or not symbol:
            raise RuleError("%s: symbol must be a non-empty string" % name)
        plan["symbol"] = symbol

    if action == "ret":
        if "retval" not in rule:
            raise RuleError("%s: action ret needs retval" % name)
        retval = _parse_int(rule["retval"], "%s.retval" % name)
        if not 0 <= retval <= 0xFFFFFFFFFFFFFFFF:
            raise RuleError("%s: retval does not fit in 64 bits" % name)
        plan["retval"] = retval
    elif "retval" in rule:
        raise RuleError("%s: retval is only meaningful with action ret" % name)

    pred = _parse_pred(rule.get("pred"))
    if pred:
        plan["pred"] = pred

    max_hits = _parse_int(rule.get("max_hits", 0), "%s.max_hits" % name)
    if max_hits < 0:
        raise RuleError("%s: max_hits must not be negative" % name)
    plan["max_hits"] = max_hits

    if "dump" in rule:
        dump = rule["dump"]
        if not isinstance(dump, dict) or "arg" not in dump:
            raise RuleError("%s: dump needs an arg index" % name)
        arg = _parse_int(dump["arg"], "%s.dump.arg" % name)
        length = _parse_int(dump.get("len", 32), "%s.dump.len" % name)
        if not 0 <= arg <= 7:
            raise RuleError("%s: dump.arg must be 0..7" % name)
        if not 1 <= length <= 4096:
            raise RuleError("%s: dump.len must be 1..4096" % name)
        plan["dump"] = {"arg": arg, "len": length}
    return plan


def compile_rules(document):
    """Compile a whole rule document. Rejects duplicates that would collide."""
    if not isinstance(document, dict):
        raise RuleError("rule document must be an object")
    rules = document.get("hooks")
    if not isinstance(rules, list) or not rules:
        raise RuleError("rule document needs a non-empty hooks list")
    plans = []
    seen = {}
    for i, rule in enumerate(rules):
        plan = compile_rule(rule, i)
        key = (plan["module"], plan.get("offset"), plan.get("symbol"))
        if key in seen:
            raise RuleError("%s and %s target the same address in %s"
                            % (seen[key], plan["name"], plan["module"]))
        seen[key] = plan["name"]
        plans.append(plan)
    return plans


# ------------------------------------------------------------------ sessions --


class Session:
    """Event accounting with the same semantics as core/ht_ring.c."""

    def __init__(self, name, capacity=2048):
        self.name = name
        self.capacity = capacity
        self.next_seq = 0
        self.last_seq = 0
        self.stats = {
            "peeked": 0, "committed": 0, "lost_records": 0, "lost_notices": 0,
            "sequence_gaps": 0, "duplicates": 0, "out_of_order": 0,
        }

    def account(self, events):
        for e in events:
            seq = int(e.get("sequence", 0))
            if e.get("type") == "lost":
                self.stats["lost_notices"] += 1
                self.stats["lost_records"] += int(e.get("value", 0))
            if not self.next_seq:
                self.next_seq = seq + 1
                self.last_seq = seq
                continue
            if seq == self.last_seq:
                self.stats["duplicates"] += 1
                continue
            if seq > self.next_seq:
                self.stats["sequence_gaps"] += seq - self.next_seq
            elif seq < self.next_seq:
                self.stats["out_of_order"] += 1
            self.last_seq = seq
            self.next_seq = seq + 1
        return self.stats

    def snapshot(self):
        snap = {"name": self.name, "capacity": self.capacity,
                "next_sequence": self.next_seq}
        snap.update(self.stats)
        # A gap that the driver explained is not a mystery; report both so a
        # reader never has to subtract them by hand.
        snap["unexplained_gaps"] = max(0, snap["sequence_gaps"] - snap["lost_records"])
        return snap


# -------------------------------------------------------------------- daemon --


class DaemonError(Exception):
    def __init__(self, message, code="bad_request"):
        super().__init__(message)
        self.code = code


class Daemon:
    """Connection handler with an injected transport.

    `transport` is a callable taking bytes and returning bytes (a fake in the
    tests, a socket in a real deployment). Handlers are pure functions of
    (session, request) so they can be tested without any I/O ordering.
    """

    def __init__(self, transport=None):
        self.transport = transport
        self.sessions = {}
        self.features = ["ring_map", "emit_batch", "inline_hook", "jvmti"]
        self._seq = 0
        self._warned = []

    # -- protocol ---------------------------------------------------------

    def next_seq(self):
        self._seq = (self._seq + 1) & 0xFFFFFFFF
        return self._seq

    def request(self, op, **kwargs):
        body = {"op": op}
        body.update(kwargs)
        frame = encode_json(KIND_REQ, body, seq=self.next_seq())
        if self.transport is None:
            return self.dispatch(frame)
        return self.dispatch(self.transport(frame))

    def dispatch(self, frame_bytes):
        """Parse one or more request frames and return the response bytes."""
        parser = FrameParser()
        responses = []
        for frame in parser.feed(frame_bytes):
            seq = frame["seq"]
            try:
                if frame["kind"] not in (KIND_REQ, KIND_HELLO, KIND_INFO):
                    raise DaemonError("unexpected frame kind %s" % KIND_NAMES[frame["kind"]])
                try:
                    body = json.loads(frame["body"] or b"{}")
                except ValueError as exc:
                    raise DaemonError("body is not JSON: %s" % exc)
                reply = self.handle(body)
                responses.append(encode_json(KIND_RESP, reply, seq=seq))
            except DaemonError as exc:
                responses.append(encode_json(KIND_ERR,
                                             {"error": str(exc), "code": exc.code}, seq=seq))
        return b"".join(responses)

    # -- handlers ---------------------------------------------------------

    def handle(self, body):
        op = body.get("op")
        if op == "hello":
            return {"ok": True, "daemon": "hongd", "version": VERSION,
                    "features": self.features, "sessions": sorted(self.sessions)}
        if op == "info":
            return {"ok": True, "features": self.features,
                    "max_frame": MAX_FRAME, "protocol": VERSION}
        if op == "plan":
            try:
                plans = compile_rules(body.get("rules") or {})
            except RuleError as exc:
                raise DaemonError(str(exc))
            return {"ok": True, "count": len(plans), "plans": plans}
        if op == "session_open":
            name = body.get("name")
            if not name or not isinstance(name, str):
                raise DaemonError("session_open needs a name")
            if name in self.sessions:
                raise DaemonError("session %s already open" % name, code="conflict")
            if len(self.sessions) >= 8:
                raise DaemonError("driver allows 8 sessions", code="exhausted")
            self.sessions[name] = Session(name, capacity=int(body.get("capacity", 2048)))
            return {"ok": True, "name": name}
        if op == "session_close":
            name = body.get("name")
            if name not in self.sessions:
                raise DaemonError("no such session: %s" % name, code="not_found")
            snap = self.sessions.pop(name).snapshot()
            return {"ok": True, "session": snap}
        if op == "ingest":
            name = body.get("name")
            session = self.sessions.get(name)
            if session is None:
                raise DaemonError("no such session: %s" % name, code="not_found")
            events = body.get("events")
            if not isinstance(events, list):
                raise DaemonError("ingest needs an events list")
            session.account(events)
            return {"ok": True, "session": session.snapshot()}
        if op == "status":
            return {"ok": True,
                    "sessions": [s.snapshot() for s in self.sessions.values()]}
        raise DaemonError("unknown op %r" % (op,), code="not_found")


def main(argv=None):
    import sys

    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] != "plan":
        print("usage: hongd.py plan RULES.json\n"
              "       (the daemon itself needs the device; this CLI only compiles rules)")
        return 2
    with open(argv[1], "r", encoding="utf-8") as fh:
        document = json.load(fh)
    plans = compile_rules(document)
    print(json.dumps({"count": len(plans), "plans": plans}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())