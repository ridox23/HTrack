"""Protocol and rule-compiler tests for tools/hongd.py.

These run without a device and without a driver: the point is that the control
plane is specified and tested separately from the thing it controls, which is
what the 2.3 line protocol never had.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))

import hongd  # noqa: E402


class FramingTests(unittest.TestCase):
    def test_round_trip(self):
        raw = hongd.encode_json(hongd.KIND_REQ, {"op": "info"}, seq=7)
        parser = hongd.FrameParser()
        frames = parser.feed(raw)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["seq"], 7)
        self.assertEqual(frames[0]["kind"], hongd.KIND_REQ)
        self.assertEqual(json.loads(frames[0]["body"]), {"op": "info"})
        self.assertEqual(parser.pending(), 0)

    def test_split_and_coalesced_feeds(self):
        a = hongd.encode_json(hongd.KIND_REQ, {"op": "hello"}, seq=1)
        b = hongd.encode_json(hongd.KIND_REQ, {"op": "info"}, seq=2)
        parser = hongd.FrameParser()
        got = []
        for byte in a + b:
            got.extend(parser.feed(bytes([byte])))
        self.assertEqual([f["seq"] for f in got], [1, 2])
        got = hongd.FrameParser().feed(a + b + a)
        self.assertEqual([f["seq"] for f in got], [1, 2, 1])

    def test_rejects_bad_magic_version_and_size(self):
        good = hongd.encode_json(hongd.KIND_REQ, {"op": "info"})
        with self.assertRaises(hongd.FrameError):
            hongd.FrameParser().feed(b"XXXX" + good[4:])
        broken = bytearray(good)
        broken[4] = 99
        with self.assertRaises(hongd.FrameError):
            hongd.FrameParser().feed(bytes(broken))
        with self.assertRaises(hongd.FrameError):
            hongd.encode(hongd.KIND_REQ, b"x" * (hongd.MAX_FRAME + 1))
        # A declared length beyond the cap is refused before allocating.
        header = hongd.HEADER.pack(hongd.MAGIC, hongd.VERSION, hongd.KIND_REQ, 0, 1,
                                   hongd.MAX_FRAME + 1)
        with self.assertRaises(hongd.FrameError):
            hongd.FrameParser().feed(header)

    def test_unknown_kind_is_rejected(self):
        header = hongd.HEADER.pack(hongd.MAGIC, hongd.VERSION, 42, 0, 0, 0)
        with self.assertRaises(hongd.FrameError):
            hongd.FrameParser().feed(header)

    def test_header_is_16_bytes(self):
        self.assertEqual(hongd.HEADER_LEN, 16)


class RuleCompilerTests(unittest.TestCase):
    def base(self, **kwargs):
        rule = {"name": "t", "module": "libfoo.so", "offset": "0x1234", "action": "log"}
        rule.update(kwargs)
        return rule

    def test_compiles_offset_rule(self):
        plan = hongd.compile_rule(self.base())
        self.assertEqual(plan["offset"], 0x1234)
        self.assertEqual(plan["action"], "log")
        self.assertEqual(plan["max_hits"], 0)

    def test_compiles_symbol_rule(self):
        plan = hongd.compile_rule({"name": "s", "module": "libc.so",
                                   "symbol": "open", "action": "log"})
        self.assertEqual(plan["symbol"], "open")
        self.assertNotIn("offset", plan)

    def test_ret_rule_needs_retval_and_rejects_it_otherwise(self):
        plan = hongd.compile_rule(self.base(action="ret", retval="0x1"))
        self.assertEqual(plan["retval"], 1)
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(action="ret"))
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(action="log", retval="0x1"))

    def test_offset_symbol_exclusivity_and_alignment(self):
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule({"name": "x", "module": "a.so", "offset": "0x10",
                                "symbol": "open"})
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule({"name": "x", "module": "a.so"})
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(offset="0x1235"))  # not 4-byte aligned
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(offset="-4"))

    def test_module_must_be_bare_name(self):
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(module="/data/app/libfoo.so"))

    def test_predicate_forms(self):
        plan = hongd.compile_rule(self.base(pred="2:0xffffffff:0x41"))
        self.assertEqual(plan["pred"], {"idx": 2, "mask": 0xFFFFFFFF, "value": 0x41})
        plan = hongd.compile_rule(self.base(pred={"idx": 0, "mask": 255, "value": 66}))
        self.assertEqual(plan["pred"]["value"], 66)
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(pred="0:0xFF:0x100"))  # bits outside mask
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(pred="9:1:1"))  # x0..x7 only
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(pred="1:2"))

    def test_dump_bounds(self):
        plan = hongd.compile_rule(self.base(dump={"arg": 0, "len": 64}))
        self.assertEqual(plan["dump"], {"arg": 0, "len": 64})
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(dump={"arg": 8}))
        with self.assertRaises(hongd.RuleError):
            hongd.compile_rule(self.base(dump={"arg": 0, "len": 0}))

    def test_duplicate_targets_rejected(self):
        doc = {"hooks": [self.base(name="a"), self.base(name="b")]}
        with self.assertRaises(hongd.RuleError) as ctx:
            hongd.compile_rules(doc)
        self.assertIn("same address", str(ctx.exception))

    def test_example_file_compiles(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "examples",
                            "hongfrida_script.json")
        with open(path, "r", encoding="utf-8") as fh:
            plans = hongd.compile_rules(json.load(fh))
        self.assertEqual([p["name"] for p in plans], ["license_check", "is_vip", "open"])
        self.assertEqual(plans[1]["retval"], 1)


class SessionTests(unittest.TestCase):
    def test_gap_and_lost_accounting_matches_c_consumer(self):
        s = hongd.Session("a")
        s.account([
            {"type": "marker", "sequence": 1},
            {"type": "marker", "sequence": 2},
            {"type": "marker", "sequence": 5},
            {"type": "lost", "sequence": 6, "value": 2},
        ])
        snap = s.snapshot()
        self.assertEqual(snap["sequence_gaps"], 2)
        self.assertEqual(snap["lost_records"], 2)
        self.assertEqual(snap["unexplained_gaps"], 0)

    def test_unexplained_gap_is_reported(self):
        s = hongd.Session("a")
        s.account([{"type": "marker", "sequence": 1},
                   {"type": "marker", "sequence": 4}])
        self.assertEqual(s.snapshot()["unexplained_gaps"], 2)

    def test_duplicates_and_out_of_order(self):
        s = hongd.Session("a")
        s.account([{"type": "marker", "sequence": 7},
                   {"type": "marker", "sequence": 7},
                   {"type": "marker", "sequence": 6}])
        snap = s.snapshot()
        self.assertEqual(snap["duplicates"], 1)
        self.assertEqual(snap["out_of_order"], 1)
        self.assertEqual(snap["sequence_gaps"], 0)


class DaemonTests(unittest.TestCase):
    def setUp(self):
        self.daemon = hongd.Daemon()

    def call(self, op, **kwargs):
        raw = self.daemon.request(op, **kwargs)
        parser = hongd.FrameParser()
        frames = parser.feed(raw)
        self.assertEqual(len(frames), 1)
        body = json.loads(frames[0]["body"])
        return frames[0]["kind"], body

    def test_hello_and_info(self):
        kind, body = self.call("hello")
        self.assertEqual(kind, hongd.KIND_RESP)
        self.assertTrue(body["ok"])
        self.assertIn("inline_hook", body["features"])
        kind, body = self.call("info")
        self.assertEqual(body["max_frame"], hongd.MAX_FRAME)

    def test_plan_endpoint_rejects_bad_rules_with_error_frame(self):
        kind, body = self.call("plan", rules={"hooks": []})
        self.assertEqual(kind, hongd.KIND_ERR)
        self.assertIn("hooks", body["error"])

    def test_plan_endpoint_accepts_example(self):
        doc = {"hooks": [{"name": "vip", "module": "libt.so", "offset": "0x4f60",
                          "action": "ret", "retval": "0x1"}]}
        kind, body = self.call("plan", rules=doc)
        self.assertEqual(kind, hongd.KIND_RESP)
        self.assertEqual(body["plans"][0]["retval"], 1)

    def test_session_lifecycle_and_isolation(self):
        self.call("session_open", name="one")
        self.call("session_open", name="two")
        self.call("ingest", name="one", events=[{"type": "marker", "sequence": 1},
                                                {"type": "marker", "sequence": 3}])
        _, body = self.call("status")
        by_name = {s["name"]: s for s in body["sessions"]}
        self.assertEqual(by_name["one"]["sequence_gaps"], 1)
        self.assertEqual(by_name["two"]["sequence_gaps"], 0)

    def test_session_cap_and_duplicate_name(self):
        for i in range(8):
            self.call("session_open", name="s%d" % i)
        kind, body = self.call("session_open", name="s8")
        self.assertEqual(kind, hongd.KIND_ERR)
        self.assertEqual(body["code"], "exhausted")
        kind, body = self.call("session_open", name="s0")
        self.assertEqual(kind, hongd.KIND_ERR)
        self.assertEqual(body["code"], "conflict")

    def test_unknown_op_and_missing_session(self):
        kind, body = self.call("nope")
        self.assertEqual(kind, hongd.KIND_ERR)
        kind, body = self.call("ingest", name="ghost", events=[])
        self.assertEqual(kind, hongd.KIND_ERR)
        self.assertEqual(body["code"], "not_found")

    def test_transport_is_injectable(self):
        seen = []

        def transport(payload):
            seen.append(len(payload))
            return payload  # loopback

        daemon = hongd.Daemon(transport=transport)
        raw = daemon.request("info")
        self.assertTrue(seen)
        frames = hongd.FrameParser().feed(raw)
        self.assertEqual(json.loads(frames[0]["body"])["protocol"], hongd.VERSION)


if __name__ == "__main__":
    unittest.main()