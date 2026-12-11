import contextlib
import hashlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import package_release


class ReleaseTests(unittest.TestCase):
    def fixture(self, root: Path) -> tuple[Path, Path]:
        android = root / "android"
        android.mkdir()
        for name in package_release.ANDROID_BINS:
            (android / name).write_bytes(b"build fixture\n")
        artifacts = root / "artifacts"
        artifacts.mkdir()
        (artifacts / "fixture.ko").write_bytes(b"packaging fixture, not a kernel module\n")
        (artifacts / "Module.symvers").write_bytes(b"symbol table fixture\n")
        return android, artifacts

    def test_clean_package_has_dependencies_and_lf_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            android, artifacts = self.fixture(root)
            out = root / "release"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(package_release.main(["--artifacts", str(artifacts),
                                                       "--android", str(android), "--out", str(out)]), 0)
            for name in package_release.SDK_HEADERS:
                self.assertTrue((out / "sdk" / name).is_file())
            for name in package_release.VERIFY_TOOLS:
                self.assertTrue((out / "verify" / name).is_file())
            for name in ("hongnet.py", "hongstudio.py", "hongfrida.py"):
                proc = subprocess.run([sys.executable, "-I", "-B", str(out / "pc" / name), "--help"],
                                      cwd=root, capture_output=True, text=True, encoding="utf-8",
                                      errors="replace", timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            sums = (out / "SHA256SUMS").read_bytes()
            self.assertNotIn(b"\r", sums)
            listed = set()
            for line in sums.decode("utf-8").splitlines():
                digest, rel = line.split("  ", 1)
                path = out / rel
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
                listed.add(path)
            self.assertEqual(listed, {p for p in out.rglob("*") if p.is_file()} - {out / "SHA256SUMS"})

    def test_missing_required_input_fails_before_writing(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            android, artifacts = self.fixture(root)
            (android / "hong-agent").unlink()
            out = root / "release"
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                self.assertEqual(package_release.main(["--artifacts", str(artifacts),
                                                       "--android", str(android), "--out", str(out)]), 2)
            self.assertIn("hong-agent", errors.getvalue())
            self.assertFalse(out.exists())
