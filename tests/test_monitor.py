import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import tracemalloc
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from monitor import (COOLDOWN, MAX_EVENTS, EventLog, Watch, command, learn, load_baseline,
                     save_baseline, snapshots)
from test_detector import frame, init, learn as baseline, process


class ObserverTests(unittest.TestCase):
    def test_private_state_and_exclusive_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base"
            save_baseline(path, baseline())
            self.assertEqual(load_baseline(path, "demo"), baseline())
            with self.assertRaises(FileExistsError):
                save_baseline(path, {})
            self.assertEqual(list(path.parent.iterdir()), [path])
            self.assertEqual(load_baseline(path, "demo"), baseline())
            if os.name == "posix":
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    load_baseline(path, "demo")
                link = path.parent / "linked.log"
                link.symlink_to(path)
                with self.assertRaises(ValueError):
                    EventLog(link)

    def test_frame_size_and_truncation(self):
        with patch("monitor.MAX_FRAME", 32):
            for code in ("print('x'*40)", "print('{}', end='')"):
                with snapshots([sys.executable, "-c", code], 5) as frames:
                    with self.assertRaises(EOFError):
                        next(frames)

    def test_high_priority_first_and_overflow_explicit(self):
        log = []
        observer = Watch(baseline(), log.append)
        rows = [process(i+2, f"/bin/demo{i}") for i in range(MAX_EVENTS+5)]
        observer.accept(frame(0, init, *rows, process(1000, "/tmp/alert")), 0)
        self.assertEqual(log[1]["image"], "/tmp/alert")
        self.assertEqual(log[-1], {"event": "alert_overflow", "severity": "high", "omitted": 6})
        self.assertEqual(len(log), MAX_EVENTS+2)

    def test_repeated_churn_has_bounded_state(self):
        observer = Watch(baseline(), lambda event: None)
        with patch("monitor.MAX_RECENT", 128):
            tracemalloc.start()
            try:
                for t in range(2000):
                    observer.accept(frame(t, init, process(t + 2, f"/opt/demo{t}")), t / 10)
                    if t == 499:
                        warm = tracemalloc.get_traced_memory()[0]
                retained = tracemalloc.get_traced_memory()[0] - warm
                self.assertLess(retained, 512 * 1024)
                self.assertLessEqual(len(observer.last), 128)
                self.assertEqual(len(observer.detector.previous), 2)
            finally:
                tracemalloc.stop()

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
        before = threading.active_count()
        for text in ["invalid", '{"pid":1,"pid":2}', "[" * 2000]:
            with snapshots([sys.executable, "-c", f"print({text!r})"], 5) as frames:
                with self.assertRaises(ValueError):
                    next(frames)
        self.assertEqual(threading.active_count(), before)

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
            extra = Path(tmp) / ("fixture-worker" + Path(collector).suffix)
            shutil.copy2(collector, extra)
            with subprocess.Popen([str(extra), "--interval", "1"], stdout=subprocess.PIPE) as child:
                try:
                    self.assertTrue(child.stdout.readline())
                    events = run("watch", "--once")
                    matches = [e for e in events if e.get("pid") == child.pid]
                    self.assertEqual(len(matches), 1)
                    self.assertIn("new_image", matches[0]["reasons"])
                finally:
                    child.terminate()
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
