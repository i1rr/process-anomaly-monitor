"""Exercise a real per-user package without creating tasks, services or SSH connections."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(sys.platform == "win32" and __name__ == "__main__", "requires a Windows package")
class UserInstall(unittest.TestCase):
    def test_packaged_repeat_preview_is_read_only(self):
        from contextlib import closing
        sys.path[:0] = [str(Path(__file__).resolve().parent), str(package / "scripts")]
        from ledger import Ledger, entries
        from detector import Detector, new_baseline
        from usage import Usage
        from reviews import annotate, decide, history
        from test_reviews import observation, verified_sample
        from test_robustness import snapshot
        with tempfile.TemporaryDirectory(prefix="monitor repeats ") as tmp:
            home = Path(tmp)
            runtime = home / "runtime"
            shutil.copytree(package, runtime)
            for filename in ("review_hosts.py", "review_window.py"):
                shutil.copyfile(runtime / "packaging/windows" / filename, home / filename)
            (home / "review.json").write_text("{}", encoding="ascii")
            state = home / "state"
            state.mkdir(mode=0o700)
            now = int(time.time())
            with closing(Ledger(state)) as log:
                health = dict(time=now, running=True, review_ready=True, review_policy="policy",
                              review_session="session", visible=1, limited=0, warnings=[])
                sample = verified_sample(state)
                detector = Detector(new_baseline("fixture", "linux"))
                detector.process(snapshot(0))
                detector.process(snapshot(1, cpu_us=500000))
                usage = Usage()
                usage.observe(detector, (now - 1) * 1000)
                log.record([observation(i, change=sample, parent_change=sample) for i in range(1, 5)],
                           {"health": health, "resources": usage}, now)
                first = annotate(log.db, list(entries(log.db)), now)[-1]
                decide(state, dict(id=first["id"], action="expected", reason="fixture",
                                   token=first["review"]["token"]), now)
                result = subprocess.run([runtime / "packaging/windows/ProcessReview.exe", "--self-test"],
                                        capture_output=True, check=True, timeout=35)
                self.assertIn(b"Repeat groups 1, ready for preview True", result.stdout)
                self.assertIn(b"Journal lookup and individual selection passed", result.stdout)
                self.assertIn(b"Resource ranks 2, hourly leaders 2", result.stdout)
                self.assertEqual(len(history(log.db)), 1)

    def test_run_refresh_and_pause(self):
        with tempfile.TemporaryDirectory(prefix="monitor personal ") as tmp:
            home = Path(tmp)
            runtime = home / "runtime"
            shutil.copytree(package, runtime)
            for name in ("state", "reports"):
                (home / name).mkdir(mode=0o700)
            for name in ("review_hosts.py", "user_monitor.py", "review_window.py"):
                shutil.copyfile(runtime / "packaging/windows" / name, home / name)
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
