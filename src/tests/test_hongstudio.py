import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "host"))
from hongstudio import StudioError, _hello, event_row, main, summarize


def marker(seq="1", ns="100", tag=0):
    return {"seq": seq, "monotonic_ns": ns, "value": "18446744073709551615",
            "kind": "marker", "tag": tag, "pid": 2, "tid": 3}


class StudioTests(unittest.TestCase):
    def test_preserves_uint64_and_tag_zero(self):
        self.assertEqual(event_row(marker()), marker())

    def test_rejects_malformed_integer_fields(self):
        for row in (marker(seq="0"), marker(seq=1), marker(seq="18446744073709551616"),
                    marker(tag=-1), marker(tag=True)):
            with self.subTest(row=row), self.assertRaises(StudioError):
                event_row(row)

    def test_heartbeat_requires_zero_sender_metadata(self):
        row = {**marker(), "kind": "heartbeat", "pid": 0, "tid": 0, "value": "50"}
        self.assertEqual(event_row(row), row)
        with self.assertRaises(StudioError):
            event_row({**row, "pid": 100})

    def test_loss_notices_are_reported_separately_from_sequence_gaps(self):
        notice = {**marker("5", "300"), "kind": "lost", "pid": 0, "tid": 64, "value": "2"}
        self.assertEqual(event_row(notice), notice)
        for bad in ({**notice, "value": "0"}, {**notice, "tid": 0}, {**notice, "pid": 7}):
            with self.subTest(bad=bad), self.assertRaisesRegex(StudioError, "invalid loss notice"):
                event_row(bad)
        with tempfile.TemporaryDirectory() as scratch:
            trace = Path(scratch) / "trace.ndjson"
            trace.write_text("".join(json.dumps(row) + "\n" for row in (marker(), notice)), encoding="ascii")
            result = summarize(trace)
        self.assertEqual(result["by_kind"], {"marker": 1, "lost": 1})
        self.assertEqual(result["reported_lost_records"], "2")
        self.assertEqual(result["sequence_gaps_not_necessarily_loss"], 3)

    def test_offline_summary_and_order_validation(self):
        out = ROOT / "out"
        out.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=out) as scratch:
            trace = Path(scratch) / "trace.ndjson"
            trace.write_bytes((json.dumps(marker()) + "\n" + json.dumps(marker("3", "200")) + "\n").encode())
            result = summarize(trace)
            self.assertEqual(result["events"], 2)
            self.assertEqual(result["span_ns"], "100")
            self.assertEqual(result["sequence_gaps_not_necessarily_loss"], 1)
            with trace.open("ab") as fp:
                fp.write((json.dumps(marker("2")) + "\n").encode())
            with self.assertRaisesRegex(StudioError, "line 3: .*out of order"):
                summarize(trace)

    def test_rejects_shell_characters_in_agent_path(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            main(["--agent-path", "/data/local/tmp/a;echo", "info"])
        self.assertEqual(exc.exception.code, 2)

    def test_hello_allows_proc_mem_but_capture_requires_driver(self):
        class Link:
            def call(self, command):
                return {"ok": True, "protocol": 2, "abi_major": 2,
                        "max_batch": 64, "source": "proc-mem"}

        info = _hello(Link(), False)
        assert info["source"] == "proc-mem"
        with self.assertRaisesRegex(StudioError, "kernel driver"):
            _hello(Link(), False, need_capture=True)
