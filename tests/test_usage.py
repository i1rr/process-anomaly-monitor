"""Synthetic resource intervals only, no live hosts or timers."""
from contextlib import closing
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "packaging/windows"), str(ROOT / "tests")]

from detector import Detector, new_baseline
import inbox
from ledger import Ledger, decode, encode
import reports
import review_hosts
import usage
from test_robustness import snapshot
from witness import export

HOUR = 3600
NOW = (int(time.time()) // HOUR - 1) * HOUR + 120


class Resources(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(closing(Ledger(self.root)))
        self.db = self.log.db
        self.detector = Detector(new_baseline("fixture", "linux"))
        self.batch = usage.Usage()

    def frame(self, step, *processes, wall=NOW, **fields):
        frame = dict(snapshot(step), processes=[snapshot(step, **p)["processes"][0] for p in processes], **fields)
        self.detector.process(frame)
        self.batch.observe(self.detector, wall * 1000)

    def save(self, now=NOW):
        self.log.record(changes={"resources": self.batch}, now=now)
        self.batch = usage.Usage()

    def leaders(self, metric, slot=-1, now=NOW):
        return [(r["program"], r["average"], r["seconds"]) for r in usage.rankings(self.db, now)["leaders"]
                if r["hour"] == slot and r["metric"] == metric]

    def test_concurrent_instances_weighted_by_time_and_independent_counters(self):
        self.frame(0, {}, dict(pid=8))
        self.frame(1, dict(cpu_us=500000, rss_bytes=70, read_bytes=100, write_bytes=None),
                   dict(pid=8, cpu_us=1000000, rss_bytes=30, read_bytes=40, write_bytes=None))
        self.save()
        self.frame(2, dict(cpu_us=500000, rss_bytes=300, read_bytes=0, write_bytes=100),
                   time_ms=4000, wall=NOW+3)
        self.save(NOW+3)
        self.assertEqual(self.leaders("cpu_percent"), [("worker", 37.5, 4)])
        self.assertEqual(self.leaders("rss_bytes"), [("worker", 250, 4)])
        self.assertEqual(self.leaders("read_bps"), [("worker", 140, 1)])
        self.assertFalse(self.leaders("write_bps"))

    def test_hour_boundary_repeated_days_and_expiry(self):
        boundary = NOW - 120
        slot = boundary // HOUR % 24
        self.frame(0, {})
        self.frame(1, dict(cpu_us=2000000), time_ms=4000, wall=boundary+1)
        self.save()
        self.assertEqual(self.leaders("cpu_percent", (slot-1) % 24), [("worker", 50, 3)])
        self.assertEqual(self.leaders("cpu_percent", slot), [("worker", 50, 1)])
        later = NOW + 24*HOUR
        self.detector.reset()
        self.frame(0, {})
        self.frame(1, dict(cpu_us=3000000), time_ms=3000, wall=later)
        self.save(later)
        self.assertEqual(self.leaders("cpu_percent", slot, later), [("worker", 87.5, 4)])
        self.assertEqual(self.leaders("cpu_percent", now=later), [("worker", 100, 3)])
        self.save(later + usage.HOURS * HOUR)
        self.assertEqual(self.db.execute("SELECT count(*) FROM resource_hour").fetchone()[0], 0)

    def test_reuse_resets_and_uncovered_intervals(self):
        self.frame(0, {})
        self.frame(1, dict(cpu_us=4000000, start=999, rss_bytes=None))
        self.frame(3, dict(cpu_us=5000000))
        self.frame(4, dict(cpu_us=6000000), truncated=True)
        self.frame(5, dict(cpu_us=7000000))
        self.save()
        self.assertFalse(usage.rankings(self.db, NOW)["leaders"])

    def test_capacity_and_order_survive_multiple_batches(self):
        processes = [dict(pid=i, path=f"/bin/p{i}", rss_bytes=i) for i in range(1, 10)]
        with patch.object(usage, "PER_HOUR", 7):
            self.frame(0, *processes)
            self.frame(1, *processes)
            self.save()
            self.frame(2, processes[-1])
            self.save()
        self.assertEqual(self.db.execute("SELECT count(*) FROM resource_hour").fetchone()[0], 7)
        self.assertTrue(usage.rankings(self.db, NOW)["limited"])
        self.assertEqual([p for p, _, _ in self.leaders("rss_bytes")], ["p7", "p6", "p5", "p4", "p3"])

    def test_same_basename_remains_distinct_without_exposing_paths(self):
        processes = [dict(pid=1, path="/one/job", rss_bytes=120), dict(pid=2, path="/two/job", rss_bytes=80)]
        self.frame(0, *processes)
        self.frame(1, *processes)
        self.save()
        rows = self.leaders("rss_bytes")
        self.assertEqual([value for _, value, _ in rows], [120, 80])
        self.assertEqual(len({name for name, _, _ in rows}), 2)
        self.assertTrue(all(name.startswith("job · ") and "/" not in name for name, _, _ in rows))

    def test_private_views_without_incidents_and_remote_validation(self):
        proc = dict(path="/secret/<canary>\u202e", rss_bytes=1048576)
        self.frame(0, proc)
        self.frame(1, dict(proc, cpu_us=1000000, write_bytes=2048))
        self.save()
        self.log.record(changes={"health": dict(time=NOW, running=True, visible=1, limited=0, warnings=[])})
        args = [sys.executable, "-I", "-B", ROOT / "scripts/agent.py", "report",
                "--state", self.root, "--format", "json"]
        report = decode(subprocess.check_output(args, timeout=10))
        self.assertNotIn("secret", encode(report))
        self.assertEqual(report["resources"], usage.rankings(self.db, NOW))
        box = inbox.Inbox({"Windows": (lambda: inbox.list_local(self.root, include_resources=True), None)},
                          self.root / "advisor.json")
        page = box.refresh()
        self.assertFalse(page["items"])
        self.assertEqual([r["value"] for r in page["resources"] if r["hour"] == -1],
                         ["100.0%", "1.0 MiB", "2.0 KiB/s"])
        self.assertNotIn("\u202e", str(page))
        summary, html = review_hosts.generate([("Linux", lambda: report)], NOW)
        self.assertNotIn("canary", encode(summary))
        for body in (html, reports.render(self.db, now=NOW)):
            self.assertIn(b"&lt;canary&gt;", body)
            self.assertNotIn(b"<canary>", body)
            self.assertIn(b"100.0%", body)
        for data in (reports.inspect(self.db), reports.trends(self.db), export(self.root, 0)):
            self.assertNotIn("canary", encode(data))
        report["resources"]["leaders"][0]["average"] = "<script>"
        summary, html = review_hosts.generate([("Linux", lambda: report)], NOW)
        self.assertNotIn("error", summary["hosts"]["Linux"])
        self.assertNotIn(b"<script>", html)

    def test_pre_upgrade_reader(self):
        self.db.execute("DROP TABLE resource_hour")
        self.assertEqual(usage.rankings(self.db, NOW), {})
        self.assertIn(b"Activity report", reports.render(self.db))


if __name__ == "__main__":
    unittest.main()
