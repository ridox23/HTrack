import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hongfrida


class AgentProcTests(unittest.TestCase):
    def agent(self, code: str, timeout: float = 4) -> hongfrida.AgentProc:
        link = hongfrida.AgentProc([sys.executable, "-u", "-c", code], "test agent", timeout=timeout)
        self.addCleanup(link.close)
        return link

    def test_valid_reply_and_orderly_close(self):
        agent = self.agent(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    print(json.dumps({'ok': True, 'command': line.strip()}))\n"
            "    if line.strip() == 'quit': break\n"
        )
        for request in ("", "   ", "info\nstats", "a" * 513):
            with self.subTest(request=request), self.assertRaisesRegex(hongfrida.HongFridaError, "request frame"):
                agent.call(request)
        self.assertEqual(agent.call("info")["command"], "info")
        agent.close()
        self.assertEqual(agent.proc.returncode, 0)
        self.assertFalse(agent._worker.is_alive())

    def test_timeout_invalidates_connection_and_close_does_not_retry_quit(self):
        agent = self.agent("import sys, time; sys.stdin.readline(); time.sleep(20)", timeout=0.2)
        with self.assertRaisesRegex(hongfrida.HongFridaError, "reply timeout"):
            agent.call("info")
        with self.assertRaisesRegex(hongfrida.HongFridaError, "out of sync"):
            agent.call("stats")
        agent.close()
        self.assertIsNotNone(agent.proc.returncode)

    def test_rejects_non_object_reply(self):
        agent = self.agent("import sys; sys.stdin.readline(); print('[]')")
        with self.assertRaisesRegex(hongfrida.HongFridaError, "invalid reply object"):
            agent.call("info")

    def test_rejects_oversized_reply(self):
        agent = self.agent("import sys; sys.stdin.readline(); print('x' * 128)")
        with patch.object(hongfrida, "REPLY_MAX", 64):
            with self.assertRaisesRegex(hongfrida.HongFridaError, "invalid reply frame"):
                agent.call("info")

    def test_rejects_unsafe_adb_path_before_spawning(self):
        with patch.object(hongfrida, "AgentProc") as spawn:
            with self.assertRaisesRegex(hongfrida.HongFridaError, "invalid ADB agent path"):
                hongfrida.Device.adb("/data/local/tmp/has space")
            spawn.assert_not_called()
