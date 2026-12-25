import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from monitor import COOLDOWN, Watch, command, learn, snapshots
from test_detector import frame, init, learn as baseline, process


class ObserverTests(unittest.TestCase):
    def test_cooldown_log_loss_and_recovery(self):
        events = []
        observer = Watch(baseline(), events.append)
        for t in (0, 1, COOLDOWN):
            observer.accept(frame(t, init, process(path="/tmp/demo")), t)
        self.assertEqual(sum(e["event"] == "anomaly" for e in events), 2)
        observer.disconnect(EOFError())
        observer.disconnect(TimeoutError())
        observer.accept(frame(0, init), COOLDOWN + 1)
        self.assertEqual([e["event"] for e in events[-3:]], ["monitor_offline", "monitor_restored", "health"])

    def test_deadline_and_eof(self):
        with snapshots([sys.executable, "-c", "import time; time.sleep(10)"], 0.2) as frames:
            with self.assertRaises(TimeoutError):
                next(frames)
        with snapshots([sys.executable, "-c", "pass"], 5) as frames:
            with self.assertRaises(EOFError):
                next(frames)

    def test_invalid_output(self):
        with snapshots([sys.executable, "-c", "print('invalid')"], 5) as frames:
            with self.assertRaises(ValueError):
                next(frames)

    def test_ssh_uses_known_hosts_and_restricts_input(self):
        cmd = command("./collector", "my-server", 5)
        self.assertIn("StrictHostKeyChecking=yes", cmd)
        self.assertIn("BatchMode=yes", cmd)
        self.assertEqual(cmd[-4:], ["my-server", "./collector", "--interval", "5"])
        for executable, host in [("./collector", "-V"), ("app;echo", "host"), ("app", "host -p 22")]:
            with self.assertRaises(ValueError):
                command(executable, host, 5)

    def test_failed_learning_does_not_write_or_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base"
            with self.assertRaises(ValueError):
                learn(iter([frame(0, init), frame(0, init)]), "demo", 4, path, lambda _: None)
            self.assertFalse(path.exists())
            path.write_text("unchanged", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                learn(iter([]), "demo", 4, path, lambda _: None)
            self.assertEqual(path.read_text(encoding="utf-8"), "unchanged")

    def test_real_learn_and_watch(self):
        if not collector:
            self.skipTest("provide the collector executable or run CTest")
        script = Path(__file__).resolve().parents[1] / "scripts" / "monitor.py"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "demo.baseline.json"

            def run(mode, *extra):
                result = subprocess.run([sys.executable, str(script), mode, str(path), "--collector",
                                         collector, "--interval", "1", *extra], timeout=25,
                                        text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                return [json.loads(line) for line in result.stdout.splitlines()]

            self.assertEqual(run("learn", "--samples", "4")[-1]["samples"], 4)
            before = path.read_bytes()
            events = run("watch", "--once")
            self.assertEqual(events[0]["event"], "health")
            self.assertGreater(events[0]["visible"], 0)
            self.assertEqual(path.read_bytes(), before)
            lines = Path(str(path) + ".events.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(events, list(map(json.loads, lines)))


collector = None
if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        collector = sys.argv.pop(1)
    unittest.main()
