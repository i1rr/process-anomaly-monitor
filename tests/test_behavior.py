"""Synthetic replay tests. No real applications, network or private process data."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tracemalloc
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from detector import Detector, MAX_FINDINGS, MIB, new_baseline, validate, validate_baseline
from test_detector import frame, init, learn, process


def worker(**changes):
    p = dict(process(), rss_bytes=64 * MIB, threads=4, handles=16, file_id="1:2",
             read_bytes=0, write_bytes=0, account=None, listeners=[], peers=[])
    p.update(changes)
    return p


def sample(t, *rows, **changes):
    snapshot = dict(frame(t, init, *rows), version=2, seq=t + 1, boot_id="boot",
                    truncated=False, net_limited=False)
    snapshot.update(changes)
    return snapshot


def train(n=12, make_row=lambda t: worker(cpu_us=t * 10000)):
    base = new_baseline("demo", "linux")
    learner = Detector(base, learning=True)
    for t in range(n):
        learner.process(sample(t, make_row(t)))
    validate_baseline(base, "demo")
    return base


class BehaviorTests(unittest.TestCase):
    def test_known_parent_and_user_do_not_authorize_a_new_combination(self):
        base = new_baseline("demo", "linux")
        trainer = Detector(base, learning=True)
        other = process(3, "/opt/other", 1, 3)
        for i in range(4):
            row = worker(privilege="caps:0", ppid=3 if i % 2 else 1, euid=0 if i % 2 else 1000)
            trainer.process(sample(i, row, other))
        validate_baseline(base, "demo")
        watch = Detector(base)
        result, = watch.process(sample(10, worker(privilege="caps:0", euid=0), other))
        self.assertEqual(result["reasons"], ["new_context"])
        self.assertEqual(result["severity"], "high")
        result, = watch.process(sample(11, worker(privilege="caps:1", euid=0), other))
        self.assertIn("privilege_changed", result["reasons"])
        base["profiles"][row["path"]]["contexts"].append(["incomplete"])
        with self.assertRaises(ValueError):
            validate_baseline(base, "demo")

    def test_schema_bounds(self):
        validate(sample(0, worker(peers=None, file_id=None)))
        validate(frame(0, process()))
        for key, bad in (("seq", True), ("boot_id", "x" * 65), ("truncated", 1),
                         ("net_limited", 1), ("version", 3), ("unexpected", 0)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(sample(0, worker(), **{key: bad}))
        for key, bad in (("rss_bytes", -1), ("threads", False), ("handles", 2**64),
                         ("read_bytes", 1.1), ("write_bytes", "10"), ("account", "a\0b"),
                         ("file_id", "x" * 257), ("name", "\ud800"), ("peers", ["x"] * 65),
                         ("listeners", [None]), ("peers", "abc"), ("listeners", ["x" * 97])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(sample(0, worker(**{key: bad})))

    def test_old_baseline_and_invalid_extensions(self):
        base = learn()
        del base["resolved_reference"]
        for p in base["profiles"].values():
            del p["stats"]
        validate_baseline(base, "demo")
        self.assertFalse(Detector(base).process(sample(0, worker())))
        for change in ({"stats": {"rss_bytes": {"count": 10}}},
                       {"peers": [""]}, {"required": 1}, {"accounts": None}):
            bad = deepcopy(base)
            bad["profiles"]["/usr/bin/worker"].update(change)
            with self.assertRaises(ValueError):
                validate_baseline(bad, "demo")

    def test_robust_training_frozen_watch_and_relative_cpu(self):
        # Three consecutive hot samples used to raise the reference permanently.
        base = train(60, lambda t: worker(cpu_us=t * 10000 + min(3, t) * 990000))
        profile = base["profiles"]["/usr/bin/worker"]
        self.assertEqual(profile["peak_cpu"], 100)
        self.assertEqual(profile["stats"]["cpu_percent"]["p90"], 1)
        before = deepcopy(base)
        detector = Detector(base)
        for t in range(4):
            result = detector.process(sample(t * 5, worker(cpu_us=t * 1750000), seq=t))
            if t < 3:
                self.assertFalse(result)
        self.assertEqual(result[0]["reasons"], ["cpu_shift"])
        self.assertEqual(result[0]["severity"], "suspicious")
        self.assertEqual(result[0]["evidence"]["cpu_percent"]["median"], 1)
        self.assertEqual(base, before)

    def test_gradual_cpu_drift_and_one_spike(self):
        for sustained in (False, True):
            detector = Detector(train())
            cpu = 0
            found = set()
            for t in range(35):
                cpu += (min(t, 11) if sustained else (100 if t == 8 else 1)) * 10000
                for event in detector.process(sample(t, worker(cpu_us=cpu))):
                    found.update(event["reasons"])
            self.assertEqual(found, {"cpu_drift"} if sustained else set())

    def test_memory_thread_and_handle_growth_need_continuity(self):
        detector = Detector(train())
        for t in range(7):
            events = detector.process(sample(t, worker(rss_bytes=(64 + 3 * t) * MIB,
                                                        threads=4 + t, handles=16 + 6 * t)))
        self.assertEqual(set(events[0]["reasons"]), {"memory_growth", "thread_growth", "handle_growth"})
        self.assertFalse(detector.process(sample(7, worker(start=101, rss_bytes=100 * MIB))))
        self.assertFalse(detector.process(sample(8, worker(start=101, rss_bytes=None))))

    def test_io_and_resource_shifts_reset_independently(self):
        detector = Detector(train())
        for t in range(4):
            events = detector.process(sample(t, worker(rss_bytes=200 * MIB, handles=200, threads=20,
                                                        read_bytes=t * 8 * MIB, write_bytes=t * 9 * MIB)))
        self.assertEqual(set(events[0]["reasons"]), {"memory_shift", "handle_shift", "thread_shift",
                                                     "read_shift", "write_shift"})
        self.assertEqual(events[0]["evidence"]["read_bps"]["minimum_last_3"], 8 * MIB)
        self.assertFalse(detector.process(sample(4, worker(write_bytes=None))))

    def test_identity_and_same_path_file_change(self):
        detector = Detector(train())
        self.assertFalse(detector.process(sample(0, worker())))
        event, = detector.process(sample(1, worker(euid=0)))
        self.assertIn("identity_changed", event["reasons"])
        self.assertIn("new_root", event["reasons"])
        event, = detector.process(sample(2, worker(file_id="1:3")))
        self.assertEqual(event["reasons"], ["file_replaced"])
        self.assertEqual(event["evidence"]["file_id"], "1:3")
        base = new_baseline("pc", "windows")
        learner = Detector(base, learning=True)
        for t in range(4):
            learner.process(frame(t, worker(euid=None, account="S-1-5-21-1"), platform="windows"))
        event, = Detector(base).process(frame(5, worker(euid=None, account="S-1-5-18"), platform="windows"))
        self.assertEqual(event["reasons"], ["new_system"])

    def test_peer_ports_and_network_visibility(self):
        peer = "tcp:[2001:db8::1]:123"
        detector = Detector(train(make_row=lambda _: worker(peers=[peer])))
        self.assertFalse(detector.process(sample(0, worker(peers=["tcp:[2001:db8::1]:456"]))))
        self.assertFalse(detector.process(sample(1, worker(peers=None, listeners=None))))
        detector = Detector(train())
        event, = detector.process(sample(0, worker(peers=[peer], listeners=["tcp:127.0.0.1:123"])))
        self.assertEqual(set(event["reasons"]), {"new_listener", "new_peer", "first_network"})
        self.assertEqual(event["evidence"]["peers"]["new"], ["tcp:[2001:db8::1]"])
        self.assertEqual(event["evidence"]["peers"]["sample_ports"], [[123]])
        from inbox import network_notes
        notes = " ".join(network_notes(event))
        self.assertIn("loopback", notes)
        self.assertIn("Sample ports [123]", notes)
        self.assertIn("wildcard binding", " ".join(network_notes({"evidence": {
            "listeners": {"new": ["udp:[::]:5353"]}}})))
        event, = detector.process(sample(1, worker(), net_limited=True))
        self.assertEqual(event["reasons"], ["network_incomplete"])

    def test_missing_samples_and_reboot_reset_deltas(self):
        detector = Detector(train())
        for t in range(3):
            self.assertFalse(detector.process(sample(t, worker(cpu_us=t * 1000000))))
        gap, = detector.process(sample(4, worker(cpu_us=4000000)))
        self.assertEqual(gap["reasons"], ["sequence_gap"])
        with self.assertRaises(ValueError):
            detector.process(sample(5, worker(), seq=5))
        gap, = detector.process(sample(0, worker(), boot_id="new-boot"))
        self.assertIn("boot_changed", gap["reasons"])
        gap, = detector.process(sample(1, worker(), boot_id="new-boot", truncated=True))
        self.assertEqual(gap["reasons"], ["snapshot_truncated"])
        learner = Detector(new_baseline("demo", "linux"), learning=True)
        learner.process(sample(0, worker()))
        with self.assertRaises(ValueError):
            learner.process(sample(2, worker()))
        with self.assertRaises(ValueError):
            learner.process(sample(3, worker(), truncated=True))

    def test_required_image_and_launch_patterns(self):
        base = train()
        base["profiles"]["/usr/bin/worker"]["required"] = True
        detector = Detector(base)
        for t in range(3):
            events = detector.process(sample(t))
        self.assertEqual(events[0]["missing_count"], 1)
        events = detector.process(sample(3, *(worker(pid=i) for i in range(2, 15))))
        self.assertEqual(events[0]["reasons"], ["launch_burst"])
        detector.reset()
        for t in range(6):
            events = detector.process(sample(t, worker(start=100 + t)))
        self.assertEqual(events[0]["reasons"], ["restart_burst"])
        self.assertEqual(events[0]["evidence"]["launches"]["replacements_60s"], 5)

    def test_utc_launch_window_requires_history_and_stable_clock(self):
        wall = 0
        base = new_baseline("demo", "linux")
        learner = Detector(base, learning=True, clock=lambda: wall)
        for h in range(28 * 24 + 1):
            wall = h * 3600
            rows = [worker(start=h)] if h % 24 == 8 else []
            learner.process(sample(wall, *rows, seq=h))
        validate_baseline(base, "demo")
        self.assertEqual(base["timing_days"], 28)

        def launch(hour, reference, jump=0):
            nonlocal wall
            wall = hour * 3600
            detector = Detector(reference, clock=lambda: wall)
            detector.process(sample(0))
            wall += 1 + jump
            return detector.process(sample(1, worker()))

        self.assertFalse(launch(9, base))  # One-hour tolerance.
        self.assertFalse(launch(20, dict(base, timing_days=27)))
        event, = launch(20, base)
        self.assertEqual(event["reasons"], ["unusual_time"])
        event, = launch(20, base, jump=3600)
        self.assertEqual(event["reasons"], ["observer_clock_change"])

    def test_learned_visible_lifetime_and_rate(self):
        base = new_baseline("demo", "linux")
        learner = Detector(base, learning=True)
        for t in range(10):
            learner.process(sample(t, *([worker(start=100 + t)] if t % 2 else [])))
        detector = Detector(base)
        for t in range(62):
            events = detector.process(sample(t, worker()))
        self.assertEqual(events[0]["reasons"], ["long_lifetime"])
        detector = Detector(train())
        observed = set()
        for t in range(18):
            rows = [worker(pid=2 + i) for i in range(1 + t)]
            for event in detector.process(sample(t * 3, *rows, seq=t)):
                observed.update(event["reasons"])
        self.assertEqual(observed, {"launch_rate"})

    def test_capacity_fails_explicitly(self):
        with patch("detector.MAX_SAMPLES", 2), self.assertRaises(ValueError):
            train()
        detector = Detector(train())
        detector.process(sample(0, worker()))
        with patch("detector.MAX_RATES", 0):
            event, = detector.process(sample(1, worker(start=101)))
            self.assertEqual(event["reasons"], ["rate_capacity"])

    def test_high_fan_out_bounded_even_with_long_parent(self):
        parent = dict(init, path="C:/" + "p" * 32000)
        rows = [process(i, f"C:/child{i}") for i in range(2, 2002)]
        data = frame(0, parent, *rows, process(3000, "C:/Temp/high.exe"), platform="windows")
        self.assertLess(len(json.dumps(data)), 8 * MIB)
        detector = Detector(new_baseline("pc", "windows"))
        tracemalloc.start()
        try:
            events = detector.process(data)
            self.assertLess(tracemalloc.get_traced_memory()[1], 16 * MIB)
        finally:
            tracemalloc.stop()
        self.assertEqual(len(events), MAX_FINDINGS + 1)
        self.assertEqual(events[0]["severity"], "high")
        self.assertLessEqual(len(events[0]["parent"]), 512)
        self.assertEqual(events[-1]["event"], "detection_overflow")
        self.assertEqual(events[-1]["omitted"], len(data["processes"]) - MAX_FINDINGS)


if __name__ == "__main__":
    unittest.main()
