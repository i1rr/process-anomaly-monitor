"""Exercise a real per-user package without creating tasks, services or SSH connections."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "packaging/windows"


@unittest.skipUnless(sys.platform == "win32" and __name__ == "__main__", "requires a Windows package")
class UserInstall(unittest.TestCase):
    def test_run_refresh_and_pause(self):
        with tempfile.TemporaryDirectory(prefix="monitor personal ") as tmp:
            home = Path(tmp)
            runtime = home / "runtime"
            shutil.copytree(package, runtime)
            for name in ("state", "reports"):
                (home / name).mkdir(mode=0o700)
            for name in ("review_hosts.py", "user_monitor.py", "review_window.py", "ProcessReview.ps1"):
                shutil.copyfile(SOURCE / name, home / name)
            (home / "review.json").write_text("{}", encoding="utf-8")
            py = [str(runtime / "python/pythonw.exe"), "-I", "-B"]
            native = subprocess.Popen([*py, home / "user_monitor.py"], cwd=home)
            try:
                for _ in range(120):
                    if native.poll() is not None or (home / "state/report.html").is_file():
                        break
                    time.sleep(0.25)
                self.assertIsNone(native.poll())
                self.assertTrue((home / "state/report.html").is_file())
                subprocess.run([*py, home / "review_hosts.py", "--refresh"], cwd=home, check=True, timeout=35)
                summary = json.loads((home / "reports/summary.json").read_text("utf-8"))
                self.assertEqual(set(summary["hosts"]), {"Windows"})
                self.assertTrue(summary["hosts"]["Windows"]["running"])
                self.assertGreater(summary["hosts"]["Windows"]["visible"], 0)
                self.assertIn(b"Content-Security-Policy", (home / "reports/index.html").read_bytes())
                subprocess.run([*py, home / "review_hosts.py", "--test-inbox"], cwd=home, check=True, timeout=35)
            finally:
                (home / "state/pause").touch()
                native.wait(timeout=30)
            self.assertEqual(native.returncode, 0)
            result = subprocess.run([runtime / "python/python.exe", "-I", "-B", runtime / "scripts/agent.py",
                                     "status", "--state", home / "state"], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(json.loads(result.stdout)["running"])


if __name__ == "__main__":
    package = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
