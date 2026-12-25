import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from detector import Detector, new_baseline, validate_baseline


def process(pid=2, path="/usr/bin/worker", parent=1, start=100, cpu=0, uid=1000):
    return {"pid": pid, "ppid": parent, "name": path.rsplit("/", 1)[-1] or "limited",
            "path": path, "start": start, "cpu_us": cpu, "euid": uid}


def frame(t, *rows, platform="linux"):
    return {"time_ms": t * 1000, "processes": list(rows), "platform": platform, "skipped": 0, "version": 1}


init = process(1, "/sbin/init", 0, 1, uid=0)


def learn(cpu_per_second=0):
    base = new_baseline("demo", "linux")
    learner = Detector(base, learning=True)
    for t in range(4):
        learner.process(frame(t, init, process(cpu=t * cpu_per_second)))
    return base


class DetectorTests(unittest.TestCase):
    def test_same_path_different_namespaces_and_temp_detection(self):
        d = Detector(new_baseline("demo", "linux"))
        rows = [dict(process(2, "/tmp/worker"), isolation="docker pid:[2] mnt:[2] net:[2]"),
                dict(process(3, "/tmp/worker"), isolation="docker pid:[3] mnt:[3] net:[3]"),
                dict(process(4, "/tmp/worker"), isolation="host")]
        events = [e for e in d.process(frame(1, *rows)) if e["event"] == "anomaly"]
        self.assertEqual(len({e["image"] for e in events}), 3)
        self.assertTrue(all("temporary_image" in e["reasons"] for e in events))

    def test_learning_capacity_is_bounded(self):
        detector = Detector(new_baseline("demo", "linux"), learning=True)
        with patch("detector.MAX_PROFILES", 2):
            with self.assertRaises(ValueError):
                detector.process(frame(0, init, process(), process(5, "/opt/new")))

    def test_baseline_is_frozen_and_path_matters(self):
        base = learn()
        before = copy.deepcopy(base)
        detector = Detector(base)
        self.assertEqual(detector.process(frame(0, init, process())), [])
        for t in (1, 2):
            alert, = detector.process(frame(t, init, process(path="/tmp/worker")))
            self.assertEqual(alert["reasons"], ["new_image", "temporary_image"])
            self.assertEqual(alert["severity"], "high")
        self.assertEqual(base, before)

    def test_unknown_parent_and_pid_reuse(self):
        detector = Detector(learn())
        self.assertEqual(detector.process(frame(1, process(parent=3))), [])
        events = detector.process(frame(2, process(parent=3), process(3, "/bin/editor", start=101)))
        self.assertEqual([e["pid"] for e in events], [3])
        events = detector.process(frame(3, process(parent=3), process(3, "/bin/editor", start=99)))
        self.assertEqual(events[0]["reasons"], ["new_parent"])

    def test_root_and_shell(self):
        detector = Detector(learn())
        root, shell = detector.process(frame(0, init, process(uid=0), process(4, "/bin/bash", 2, 105)))
        self.assertEqual(root["reasons"], ["new_root"])
        self.assertIn("unexpected_shell", shell["reasons"])
        self.assertEqual(shell["severity"], "high")

    def test_shell_is_checked_even_if_previously_seen(self):
        base = learn()
        Detector(base, learning=True).process(frame(0, init, process(3, "/bin/sh")))
        event, = Detector(base).process(frame(1, init, process(), process(3, "/bin/sh", 2, 101)))
        self.assertEqual(event["reasons"], ["new_parent", "unexpected_shell"])

    def test_deleted_even_if_in_baseline(self):
        base = learn()
        deleted = process(path="/bin/job (deleted)")
        Detector(base, learning=True).process(frame(0, init, deleted))
        event, = Detector(base).process(frame(1, init, deleted))
        self.assertEqual(event["reasons"], ["deleted_image"])

    def test_cpu_requires_three_intervals_and_respects_baseline(self):
        detector = Detector(learn(100000))
        for t in range(3):
            self.assertFalse(detector.process(frame(t, init, process(cpu=t * 900000))))
        event, = detector.process(frame(3, init, process(cpu=2700000)))
        self.assertEqual((event["cpu_percent"], event["baseline_peak"]), (90, 10))
        busy = Detector(learn(900000))
        for t in range(5):
            self.assertFalse(busy.process(frame(t, init, process(cpu=t * 1000000))))

    def test_cpu_resets_on_counter_reset_or_pid_reuse(self):
        detector = Detector(learn())
        for t, (start, cpu) in enumerate([(1, 0), (1, 1), (1, 2), (2, 3), (2, 4), (2, 1), (2, 2)]):
            self.assertFalse(detector.process(frame(t, init, process(start=start, cpu=cpu * 1000000))))

    def test_limited_visibility(self):
        detector = Detector(learn())
        limited = process(path="", start=None, uid=None, cpu=None)
        for t in range(3):
            events = detector.process(frame(t, limited))
            self.assertEqual(events[-1]["reasons"], ["new_name"])
            self.assertEqual(len(events), 1 if t < 2 else 2)
        self.assertEqual(events[0]["event"], "visibility_drop")
        self.assertFalse(detector.process(frame(3, init, process())))

    def test_windows_path_normalisation(self):
        base = new_baseline("pc", "windows")
        Detector(base, learning=True).process(frame(1, process(path=r"C:\Bin\App.exe"), platform="windows"))
        detector = Detector(base)
        self.assertFalse(detector.process(frame(2, process(path="c:/bin/app.EXE"), platform="windows")))
        event, = detector.process(frame(3, process(path=r"C:\User\Temp\App.exe"), platform="windows"))
        self.assertIn("temporary_image", event["reasons"])

    def test_invalid_snapshots_and_baselines(self):
        base = learn()
        validate_baseline(base, "demo")
        with self.assertRaises(ValueError):
            validate_baseline(base, "another-host")
        detector = Detector(base)
        detector.process(frame(2, init))
        for bad in [frame(2, init), frame(3), frame(3, init, init), frame(3, {}),
                    frame(3, init, platform="windows"), frame(3, process(cpu=-100))]:
            with self.assertRaises(ValueError):
                detector.process(bad)


if __name__ == "__main__":
    unittest.main()
