"""Disposable journals and a simulated SSH stream. No external connections."""
from contextlib import contextmanager
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import Mock, patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from ledger import Ledger, entries, get
from witness import PAGE, Witness, export, fetch, validate


def page(progress=1, **changes):
    data = dict(version=1, stream="a" * 32, progress=progress, running=True, degraded=False, records=[])
    data.update(changes)
    return data


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = Ledger(self.root, ["fixture"])
        self.addCleanup(self.log.close)
        self.w = Witness(self.log)
        self.t = time.monotonic()
        self.now = int(time.time())

    def receive(self, update, seconds):
        return self.w.observe(update, self.t + seconds, self.now + seconds)

    def test_export_uses_progress_counter_and_reports_queue_health(self):
        health = dict(time=self.now, running=True, progress=42)
        self.log.record(changes={"health": health})
        result = export(self.root, 0)
        self.assertEqual(result["progress"], 42)
        self.assertFalse(result["degraded"])
        self.log.record(changes={"failure.email": {"since": self.now}})
        self.assertTrue(export(self.root, 0)["degraded"])
        self.log.record(changes={"health": dict(health, progress=-1)})
        with self.assertRaises(ValueError):
            export(self.root, 0)

    def test_full_page_keeps_last_urgent_row_and_checkpoint(self):
        rows = [[i, "anomaly", "review"] for i in range(1, PAGE)]
        rows.append([PAGE, "anomaly", "high"])
        self.assertTrue(self.receive(page(records=rows), 0))
        saved = list(entries(self.log.db, PAGE + 1, after=0))
        self.assertEqual([e["evidence"]["remote_id"] for e in saved], list(range(1, PAGE + 1)))
        self.assertEqual(saved[-1]["severity"], "high")
        self.assertEqual(Witness(self.log).after, PAGE)
        self.assertEqual(self.log.next_delivery("fixture", self.now)[0]["counts"]["remote_alert"], 1)

    def test_stale_oscillating_progress_and_exact_deadline(self):
        # Subtracting floating-point timestamps can round an exact deadline down.
        self.t = 255.0000001
        self.w.changed = self.t
        self.receive(page(10), 0)
        for i in range(1, 6):
            self.receive(page(10 - i % 2), i * 30)
        self.assertEqual(self.w.progress, 10)
        self.w.expire(self.t + 179.9, self.now + 179)
        self.assertFalse(self.w.offline)
        self.w.expire(self.t + 180, self.now + 180)
        self.assertTrue(self.w.offline)
        self.w.expire(self.t + 181, self.now + 181)
        names = [e["event"] for e in entries(self.log.db)]
        self.assertEqual(names.count("remote_offline"), 1)
        self.assertIn("remote_gap", names)

    def test_two_fresh_healthy_checkpoints_for_recovery(self):
        self.receive(page(1, running=False), 0)
        self.receive(page(2), 30)
        self.receive(None, 60)
        self.receive(page(3), 90)
        self.assertTrue(self.w.offline)
        self.receive(page(4, degraded=True), 120)
        self.receive(page(5), 150)
        self.receive(page(5), 180)  # Normal poll between minute checkpoints.
        self.assertTrue(self.w.offline)
        self.receive(page(6), 210)
        self.assertFalse(self.w.offline)
        self.assertEqual([e["event"] for e in entries(self.log.db)].count("remote_restored"), 1)

    def test_restart_does_not_grant_new_grace_period(self):
        self.receive(page(51), 0)
        with patch("witness.time.time", return_value=self.now + 170), \
             patch("witness.time.monotonic", return_value=self.t + 170):
            restarted = Witness(self.log)
        restarted.expire(self.t + 180, self.now + 180)
        self.assertTrue(restarted.offline)

    def test_journal_replacement_refetches_without_extending_liveness(self):
        self.receive(page(2, records=[[1, "other", "info"]]), 0)
        update = page(1, stream="b" * 32, records=[[2, "other", "info"]])
        self.assertTrue(self.receive(update, 120))
        self.assertEqual(self.w.after, 0)
        self.assertEqual(len(update["records"]), 1)
        self.receive(page(1, stream="b" * 32, records=[[1, "other", "info"]]), 150)
        self.assertEqual(self.w.after, 1)
        self.w.expire(self.t + 180, self.now + 180)
        self.assertTrue(self.w.offline)

    def test_report_failure_and_recovery(self):
        self.receive(page(), 0)
        with patch("witness.publish", side_effect=[False, True]):
            self.w.report(self.root, self.now)
            self.assertIn("Report unavailable", get(self.log.db, "health")["warnings"])
            self.w.report(self.root, self.now + 5)
            self.assertNotIn("Report unavailable", get(self.log.db, "health")["warnings"])

    def test_ssh_wait_checks_deadline(self):
        self.receive(page(), 0)

        @contextmanager
        def stalled(cmd, timeout, tick):
            self.assertIn("StrictHostKeyChecking=yes", cmd)
            self.assertEqual(cmd[-3:], ["export", "--after", "0"])
            tick()
            yield iter(Mock(side_effect=TimeoutError("simulated delay")), None)

        with patch("witness.snapshots", stalled), self.assertRaises(TimeoutError):
            fetch("fixture", "process-monitor", 0, tick=lambda: self.w.expire(self.t + 180, self.now + 180))
        self.assertTrue(self.w.offline)
        with self.assertRaises(ValueError):
            fetch("", "process-monitor", 0)

    def test_invalid_remote_data(self):
        for bad in (page(True), page(-1), page(2**63), page(1, records=[[1, "anomaly", "high"]] * 2),
                    page(1, stream="bad"), page(1, extra="data"), page(1, records=[[1, "other", "bad"]])):
            with self.assertRaises(ValueError):
                validate(bad, 0)


if __name__ == "__main__":
    unittest.main()
