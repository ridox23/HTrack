"""hongfrida tests: demo backend (always), real agent (when the binaries exist)."""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hongfrida  # noqa: E402

AGENT = ROOT / "out" / "hong-agent"
TARGET = ROOT / "out" / "hook_target"


class DemoBackendTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dev = hongfrida.Device.demo()
        self.session = self.dev.attach(4242)

    def tearDown(self) -> None:
        self.session.close()
        self.dev.close()

    def test_info_reports_the_current_abi_contract(self) -> None:
        info = self.dev.info()
        assert info["protocol"] == hongfrida.PROTOCOL
        assert info["event_size"] == 152
        assert info["abi_major"] == 2
        assert info["abi_minor"] >= 3

    def test_process_lookup_by_name(self) -> None:
        assert self.dev.find_pid("demo-target") == 4242
        with self.assertRaises(hongfrida.HongFridaError):
            self.dev.find_pid("nothing-here")

    def test_module_resolution_uses_the_offset_zero_mapping(self) -> None:
        base = self.session.module_base("libtarget.so")
        assert self.session.resolve("libtarget.so!0x1234") == base + 0x1234
        assert self.session.resolve("0x1000") == 0x1000
        with self.assertRaises(hongfrida.HongFridaError):
            self.session.module_base("libmissing.so")

    def test_hook_ret_and_hits(self) -> None:
        hook = self.session.hook("libtarget.so!0x1234", action="ret", retval=1,
                                 name="is_vip")
        assert hook.probe_id == 1 and hook.action == "ret" and hook.retval == 1
        hits = self.session.hits(1, 0)
        assert len(hits) == 1
        hit = hits[0]
        assert hit.probe_id == hook.probe_id and hit.skipped is True
        assert hit.args["x0"] == 1  # the demo synthesises x0 as a call counter
        self.session.unhook(hook)
        assert self.session.hooks() == []

    def test_memory_roundtrip(self) -> None:
        self.session.write(0x1000, b"\x01\x02\x03\x04")
        assert self.session.read(0x1000, 4) == b"\x01\x02\x03\x04"

    def test_memory_write_large_payload_is_chunked(self) -> None:
        # 500 bytes do not fit one 512-byte request line; write() must chunk.
        data = bytes(range(256)) + bytes(range(244))
        assert self.session.write(0x2000, data) == len(data)
        assert self.session.read(0x2000, len(data)) == data

    def test_watch_stops_at_count(self) -> None:
        hook = self.session.hook("libc.so!0x10", action="log")
        seen = list(self.session.watch(timeout=5, count=2))
        assert len(seen) == 2
        assert seen[0].hook is hook

    def test_hexdump_layout(self) -> None:
        text = hongfrida.hexdump(b"ABCD" + b"\x00" * 12, 0x1000)
        assert text.startswith("0000000000001000  41 42 43 44")
        assert text.endswith("ABCD............")


class SymbolsAndDumpTest(unittest.TestCase):
    """ABI 2.1 client features, demo backend (no device needed)."""

    def setUp(self) -> None:
        self.dev = hongfrida.Device.demo()
        self.session = self.dev.attach(4242)

    def tearDown(self) -> None:
        self.dev.close()

    def test_symbol_lookup_and_resolution(self) -> None:
        sym = self.session.symbol("libtarget.so", "is_vip")
        assert sym["offset"] == 0x4f60 and sym["type"] == 2
        base = self.session.module_base("libtarget.so")
        assert self.session.resolve("libtarget.so!is_vip") == base + 0x4f60
        # numeric tails keep working
        assert self.session.resolve("libtarget.so!0x10") == base + 0x10
        with self.assertRaises(hongfrida.HongFridaError):
            self.session.symbol("libtarget.so", "nope")

    def test_symbols_filter(self) -> None:
        rows = self.session.symbols("libtarget.so", "vip")
        assert [row["name"] for row in rows] == ["is_vip"]
        assert len(self.session.symbols("libtarget.so")) >= 3

    def test_hook_by_symbol(self) -> None:
        hook = self.session.hook_symbol("libtarget.so", "is_vip", action="ret", retval=1)
        assert hook.name == "libtarget.so!is_vip"
        hits = self.session.hits(1, 0)
        assert hits and hits[0].skipped

    def test_sniff_demo(self) -> None:
        reply = self.dev.sniff("lo", 1, "/tmp/x.pcap", 4, pull=False)
        assert reply["packets"] == 4 and reply["iface"] == "lo"


class RegressionTest(unittest.TestCase):
    """The four defects found during real APK work (see CHANGELOG.md)."""

    def setUp(self) -> None:
        self.dev = hongfrida.Device.demo()
        self.session = self.dev.attach(4242)

    def tearDown(self) -> None:
        self.dev.close()

    def test_read_is_not_capped_at_one_mib(self) -> None:
        # P0-1: a 1 MiB cap made every dump of a >1 MiB library raise, and the
        # exception was often swallowed by the caller.
        data = self.session.read(0x100000, 300 * 1024)
        assert len(data) == 300 * 1024
        assert len(self.session.read(0x100000, 64)) == 64

    def test_watch_count_zero_means_unlimited(self) -> None:
        # P1-2: count=0 returned after the first hit, which reads as "one hit".
        self.session.hook("libtarget.so!0x100", action="log")
        hits = list(self.session.watch(timeout=0.5, count=0))
        assert len(hits) >= 2, f"count=0 stopped after {len(hits)} hit(s)"
        assert len(list(self.session.watch(timeout=0.3, count=1))) == 1

    def test_scan_demo_returns_hits(self) -> None:
        result = self.session.scan("7f454c46", max_hits=4, max_region_mb=8, anon_only=True)
        assert result["scanned"] > 0
        assert all(hit["addr"] > 0 for hit in result["hits"])

    def test_scan_rejects_odd_pattern(self) -> None:
        with self.assertRaises(hongfrida.HongFridaError):
            self.session.scan("abc")

    def test_zip_truncated_eocd_is_rejected(self) -> None:
        # An EOCD signature at the very end must not reach struct.unpack_from.
        data = b"x" * 8 + b"PK\x05\x06"
        with self.assertRaises(hongfrida.HongFridaError):
            hongfrida.zip_lib_entries(lambda off, ln: data[off:off + ln], len(data))

    def test_dumpmapping_reports_short_read(self) -> None:
        reply = self.session.dump_mapping(0x1000, 0x2000, "/tmp/x.bin", pull=False)
        assert reply["written"] == 4096 < 0x2000

    def test_zip_lib_entries_offsets_and_compression(self) -> None:
        import zipfile
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "base.apk"
            with zipfile.ZipFile(path, "w") as apk:
                apk.writestr(zipfile.ZipInfo("lib/arm64-v8a/libstored.so"),
                             b"\x7fELF" + b"\x00" * 60, compress_type=zipfile.ZIP_STORED)
                apk.writestr(zipfile.ZipInfo("lib/arm64-v8a/libdeflated.so"),
                             b"\x7fELF" + b"A" * 400, compress_type=zipfile.ZIP_DEFLATED)
                apk.writestr("classes.dex", b"dex\n035\x00", compress_type=zipfile.ZIP_DEFLATED)
            blob = path.read_bytes()
            entries = hongfrida.zip_lib_entries(lambda off, ln: blob[off:off + ln], len(blob))
            assert set(entries) == {"lib/arm64-v8a/libstored.so",
                                    "lib/arm64-v8a/libdeflated.so"}
            stored = entries["lib/arm64-v8a/libstored.so"]
            assert stored["method"] == 0
            assert blob[stored["data_offset"]:stored["data_offset"] + 4] == b"\x7fELF"
            assert entries["lib/arm64-v8a/libdeflated.so"]["method"] == 8

    def test_elf64_symbols_reads_the_built_binary(self) -> None:
        blob = (ROOT / "out" / "hook_target").read_bytes() if (ROOT / "out" / "hook_target").exists() else None
        if not blob:
            self.skipTest("build out/hook_target first")
        syms = hongfrida.elf64_symbols(blob, "hong_target_check")
        assert len(syms) == 1 and syms[0]["offset"] > 0 and syms[0]["type"] == 2
        with self.assertRaises(hongfrida.HongFridaError):
            hongfrida.elf64_symbols(b"not an elf")

    def test_apk_spec_resolution_uses_the_apk_path(self) -> None:
        # apk!lib!offset must route to the APK parser, not to module_base().
        calls = []

        def fake_apk_base(apk: str, lib: str) -> int:
            calls.append((apk, lib))
            return 0x7000000

        self.session.apk_module_base = fake_apk_base  # type: ignore[assignment]
        assert self.session.resolve("base.apk!libfoo.so!0x120") == 0x7000120
        assert calls == [("base.apk", "libfoo.so")]


class RebuildElfTest(unittest.TestCase):
    def _chunk(self, start: int, size: int, perms: str):
        entry = hongfrida.MapEntry(start, start + size, 0, perms, "/data/libx.so")
        return entry, bytes((i & 0xFF) for i in range(size))

    def test_rebuild_produces_a_loadable_elf(self) -> None:
        base = 0x100000
        chunks = [self._chunk(base, 0x1000, "r--p"),
                  self._chunk(base + 0x1000, 0x1000, "r-xp"),
                  self._chunk(base + 0x2000, 0x1000, "rw-p")]
        image = hongfrida.rebuild_elf(chunks, base)
        assert image[:4] == b"\x7fELF" and image[4] == 2 and image[5] == 1
        e_type, e_machine = __import__("struct").unpack_from("<HH", image, 16)
        assert (e_type, e_machine) == (3, hongfrida.EM_AARCH64)
        phnum = __import__("struct").unpack_from("<H", image, 56)[0]
        assert phnum == 3
        loads = [__import__("struct").unpack_from("<IIQQQQQQ", image, 64 + 56 * i)
                 for i in range(phnum)]
        assert [load[3] for load in loads] == [0x0, 0x1000, 0x2000]  # vaddrs
        assert [load[1] for load in loads] == [
            hongfrida.PF_R, hongfrida.PF_R | hongfrida.PF_X,
            hongfrida.PF_R | hongfrida.PF_W]


class ScriptTest(unittest.TestCase):
    def test_example_script_parses(self) -> None:
        rules = hongfrida.load_script(str(ROOT / "examples" / "hongfrida_script.json"))
        assert len(rules) == 3
        assert rules[1]["action"] == "ret" and int(rules[1]["retval"], 16) == 1

    def test_script_without_hooks_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "bad.json"
            path.write_text('{"hooks": []}', encoding="utf-8")
            with self.assertRaises(hongfrida.HongFridaError):
                hongfrida.load_script(str(path))
            path.write_text('{"hooks": [{"offset": 16}]}', encoding="utf-8")
            with self.assertRaises(hongfrida.HongFridaError):
                hongfrida.load_script(str(path))

    def test_demo_script_run(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "rules.json"
            path.write_text(json.dumps({"hooks": [
                {"name": "a", "module": "libtarget.so", "offset": "0x100",
                 "action": "log"},
                {"name": "b", "module": "libc.so", "offset": "0x200",
                 "action": "ret", "retval": "0x7"},
            ]}), encoding="utf-8")
            dev = hongfrida.Device.demo()
            try:
                session = dev.attach(4242)
                hooks = hongfrida.install_rules(session, hongfrida.load_script(str(path)))
                assert [h.probe_id for h in hooks] == [1, 2]
                hits = session.hits(16, 0)
                assert {h.probe_id for h in hits} == {1, 2}
                assert any(h.action == "ret" for h in hits)
            finally:
                dev.close()

    def test_symbol_only_rule_installs(self) -> None:
        # load_script accepts a rule with only "symbol"; install_rules used to
        # crash with TypeError on f"{offset:x}" when offset was None.
        dev = hongfrida.Device.demo()
        try:
            session = dev.attach(4242)
            hooks = hongfrida.install_rules(
                session, [{"module": "libtarget.so", "symbol": "is_vip",
                           "action": "ret", "retval": "0x1"}])
            assert hooks[0].name == "libtarget.so!is_vip"
        finally:
            dev.close()


class CliTest(unittest.TestCase):
    def test_demo_ps_and_info(self) -> None:
        run = subprocess.run([sys.executable, "-B", str(ROOT / "tools" / "hongfrida.py"),
                              "--demo", "ps"], capture_output=True, text=True, timeout=30)
        assert run.returncode == 0, run.stderr
        assert "demo-target" in run.stdout
        run = subprocess.run([sys.executable, "-B", str(ROOT / "tools" / "hongfrida.py"),
                              "--demo", "info"], capture_output=True, text=True, timeout=30)
        assert run.returncode == 0, run.stderr
        payload = json.loads(run.stdout)
        assert payload["backend"] == "demo" and payload["transport"] == "demo"

    def test_transport_required(self) -> None:
        run = subprocess.run([sys.executable, "-B", str(ROOT / "tools" / "hongfrida.py"),
                              "ps"], capture_output=True, text=True, timeout=30)
        assert run.returncode == 2


class _Lines:
    """Read a child's stdout in a thread so tests never block on a pipe."""

    def __init__(self, proc: subprocess.Popen) -> None:
        self.queue: queue.Queue[str] = queue.Queue()
        self.thread = threading.Thread(target=self._pump, args=(proc,), daemon=True)
        self.thread.start()

    def _pump(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            self.queue.put(line.rstrip("\n"))

    def until(self, predicate, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = self.queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if predicate(line):
                return line
        raise AssertionError("timed out waiting for target output")


@unittest.skipUnless(AGENT.exists() and TARGET.exists(),
                     "build out/hong-agent and out/hook_target first")
class RealAgentTest(unittest.TestCase):
    """Full loop: driver protocol + ptrace tracer + a real hooked process."""

    def _spawn(self, idle: bool = False):
        argv = [str(TARGET)] + (["--idle"] if idle else [])
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        lines = _Lines(proc)
        banner = lines.until(lambda line: line.startswith("target="), 10)
        fields = dict(item.split("=", 1) for item in banner.split())
        return proc, lines, int(fields["target"], 16), int(fields["pid"])

    def setUp(self) -> None:
        self.dev = hongfrida.Device.local(str(AGENT))
        self.info = self.dev.info()
        self.target, self.lines, self.addr, self.pid = self._spawn()
        self.session = self.dev.attach(self.pid)

    def tearDown(self) -> None:
        self.session.close()
        self.dev.close()
        for proc in getattr(self, "_extra", []):
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
        if self.target.poll() is None:
            self.target.kill()
        self.target.wait(timeout=5)

    def test_baseline_and_forced_return(self) -> None:
        assert self.info["protocol"] == hongfrida.PROTOCOL
        assert self.info["event_size"] == 152

        hook = self.session.hook(self.addr, action="log", name="hong_target_check")
        line = self.lines.until(lambda text: text.startswith("result="), 10)
        assert line == "result=0", line
        hits = self.session.hits(8, 1000)
        assert hits, "tracer produced no hit"
        assert hits[0].probe_id == hook.probe_id
        assert hits[0].pc == self.addr
        assert hits[0]["x0"] == 0x42, [(h.tid, h.pc == self.addr,
                                     {k: hex(v) for k, v in h.args.items()}) for h in hits]
        self.session.unhook(hook)
        assert self.session.hooks() == []

        hook = self.session.hook(self.addr, action="ret", retval=1, name="is_vip")
        assert self.lines.until(lambda text: text == "result=1", 10) == "result=1"
        hits = self.session.hits(8, 1000)
        assert any(hit.skipped for hit in hits)
        self.session.unhook(hook)

    def test_memory_write_is_disabled_in_live_agent(self) -> None:
        with self.assertRaisesRegex(hongfrida.HongFridaError, "wmem_disabled"):
            self.dev.agent.call("wmem 0 0x0 00")


if __name__ == "__main__":
    unittest.main(verbosity=2)