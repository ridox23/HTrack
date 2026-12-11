"""Run the actual Agent's synthetic backend through the PC controller, without a device."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "host"))
from hongstudio import AgentLink, StudioError, summarize


def main() -> None:
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    with AgentLink([binary, "--demo"]) as link:
        reply = link.call("info")
        assert reply["protocol"] == 2 and reply["source"] == "demo"
        assert reply["abi_major"] == 2 and reply["abi_minor"] >= 3
        assert reply["event_size"] == 152 and reply["backend"] == "demo"
        assert not link.call("backend")["tracing"]
        for invalid in ("   ", "read 1 0", "run ignored", "start * 49", "start 4294967296 0", "info extra"):
            try:
                link.call(invalid)
            except StudioError:
                pass
            else:
                raise AssertionError(invalid)
        try:
            link.call("ps")
        except StudioError as exc:
            assert "demo_only" in str(exc)
        else:
            raise AssertionError("demo allowed access to the live process list")
        start = link.call("start 9 100")
        assert start["boundary"] == "sequence" and not start["kernel_filter"]
        try:
            link.call("start * 0")
        except StudioError as exc:
            assert "task_active" in str(exc)
        else:
            raise AssertionError("second task accepted")
        events = link.call("read 4 0")["events"]
        assert [x["seq"] for x in events] == ["1", "2", "3", "4"]
        assert [x["tag"] for x in events] == [9, 9, 9, 0] and events[-1]["kind"] == "heartbeat"
        assert link.call("stats")["driver"]["delivered"] == "4"
        stop = link.call("stop")
        assert stop["active"] is False and stop["session"]["returned"] == "4"
        assert link.call("start 0 0")["first_sequence"] == "5"
        assert link.call("read 1 0")["events"][0]["tag"] == 0
        assert link.call("quit")["ok"]

    for wire in (b"a" * 513 + b"\n", b"inf\0o\n", b"sta\rrt * 0\n"):
        proc = subprocess.run([binary, "--demo"], input=wire, capture_output=True, timeout=4)
        assert proc.returncode == 2 and json.loads(proc.stdout)["error"] == "bad_frame"

    empty = subprocess.run([binary, "--demo"], input=b"\ninfo\nquit\n",
                           capture_output=True, check=True, timeout=4)
    error, info, quit_reply = map(json.loads, empty.stdout.splitlines())
    assert error["error"] == "invalid_command" and info["backend"] == "demo" and quit_reply["ok"]

    with tempfile.TemporaryDirectory(prefix="agent-test-", dir=ROOT / "out") as scratch:
        capture = Path(scratch) / "trace.ndjson"
        cmd = [sys.executable, "-B", str(ROOT / "host" / "hongstudio.py"), "--local-demo", binary,
               "capture", str(capture), "--seconds", "2", "--max-events", "8", "--tag", "9",
               "--heartbeat-ms", "100"]
        run = subprocess.run(cmd, capture_output=True, check=True, timeout=10)
        assert json.loads(run.stdout)["recorded"] == 8
        summary = summarize(capture)
        assert summary["by_kind"] == {"marker": 6, "heartbeat": 2}
        original = capture.read_bytes()
        repeat = subprocess.run(cmd, capture_output=True, timeout=10)
        assert repeat.returncode == 1 and capture.read_bytes() == original
    print("agent integration OK: protocol, frame limits, capture, offline summary, no overwrite")


if __name__ == "__main__":
    main()
