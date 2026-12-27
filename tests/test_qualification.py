"""Synthetic time and temporary journals only. No promotion or network access."""
from contextlib import closing
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from ledger import DAY, Ledger, entries, put
from qualification import Trial, WEEK
from reports import trends
from reviews import annotate, decide

T = 1700000000
ROWS = [dict(pid=os.getpid(), rss_bytes=1000000, handles=12, threads=4)]


class Qualification(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(closing(Ledger(self.root)))
        self.db = self.log.db
        self.trial = Trial("fixture", 5)
        self.sample(0)
        self.save(0)

    def sample(self, delta, ready=True, warnings=(), rows=ROWS, clock=0):
        self.trial.sample(self.db, T+delta+clock, delta, rows, ready, warnings)

    def save(self, delta, running=True):
        health = dict(time=T+delta, running=running, review_ready=True, interval=5, warnings=[])
        self.log.record([], dict(health=health, field=self.trial.snapshot()), T+delta)

    def data(self, delta):
        return trends(self.db, T+delta)["field"]

    def opening(self, n, delta=1):
        event = dict(event="anomaly", severity="high", image="private-label-" + str(n),
                     reasons=["unexpected_shell", "private-label"])
        self.log.record([event], now=T+delta)

    def choose(self, action, reason="private note"):
        item = annotate(self.db, list(entries(self.db, 1)), T+3)[0]
        decide(self.root, dict(id=item["id"], token=item["review"]["token"],
                               action=action, reason=reason), T+3)

    def test_frozen_week_includes_boundary_start_and_excludes_next_week(self):
        self.opening(1, 0)
        self.choose("expected")
        for delta in range(5, WEEK + 1, 5):
            self.sample(delta, warnings=["Limited file identities"])
            if delta == 3 * DAY:
                self.save(delta)
                self.assertEqual(self.data(delta)["holds"], ["under_seven_days"])
        self.opening(2, WEEK)
        self.save(WEEK)
        result = self.data(WEEK)
        self.assertEqual(result["holds"], [])
        self.assertEqual(result["week"]["high"], 1)
        self.assertEqual(result["week"]["false_high"], 1)
        self.assertEqual(result["limited_samples"], WEEK // 5)
        self.assertNotIn("private", str(result))
        self.assertIn("incomplete_coverage", self.data(WEEK+121)["holds"])
        self.save(WEEK, False)
        self.assertIn("incomplete_coverage", self.data(WEEK)["holds"])

    def test_journal_not_inbox_and_loss_does_not_improve_score(self):
        for n in range(1002):
            self.opening(n)
        self.opening(1001, 2)
        self.sample(5)
        self.save(5)
        self.assertEqual(self.data(5)["week"]["unresolved"], 1002)
        with self.db:
            self.db.execute("DELETE FROM incident WHERE id=1")
        result = self.data(5)
        self.assertEqual(result["week"]["missing_high_since_start"], 1)
        self.assertIn("missing_high_evidence", result["holds"])

    def test_rotation_preserves_label_and_reports_unavoidable_high_loss(self):
        with patch("ledger.MAX_ROWS", 4):
            self.opening(1)
            self.choose("expected")
            self.log.record([dict(event="anomaly", severity="review", image=str(i))
                             for i in range(4)], now=T+2)
            self.sample(5)
            self.save(5)
            self.assertEqual(self.data(5)["week"]["false_high"], 1)
            self.assertEqual(self.data(5)["week"]["missing_high_since_start"], 0)
            for n in range(2, 7):
                self.opening(n, 6)
            self.sample(10)
            self.save(10)
            result = self.data(10)
            self.assertEqual(result["week"]["missing_high_since_start"], 2)
            self.assertIn("missing_high_evidence", result["holds"])
            self.assertTrue(trends(self.db, T+10)["decisions_intact"])

    def test_manual_labels_undo_and_damaged_history(self):
        self.opening(1)
        self.choose("expected")
        self.opening(2)
        self.choose("expected")
        self.sample(5)
        self.save(5)
        self.assertIn("false_high_budget", self.data(5)["holds"])
        self.choose("undo")
        self.choose("investigate")
        self.assertEqual(self.data(5)["week"]["unresolved"], 1)
        self.choose("undo")
        self.choose("investigate", "Confirmed: verified test condition")
        result = self.data(5)
        self.assertEqual(result["week"]["confirmed"], 1)
        self.assertEqual(result["week"]["false_high"], 1)
        self.assertNotIn("verified", str(result))
        with self.db:
            put(self.db, "review_tip", [1, "damaged"])
        result = self.data(5)
        self.assertIn("review_integrity", result["holds"])
        self.assertEqual(result["week"]["unresolved"], 2)

    def test_no_stitching_gaps_and_restarts(self):
        self.sample(5)
        self.sample(25)
        self.sample(30)
        self.save(30)
        self.assertEqual(self.data(30)["elapsed_s"], 5)
        self.sample(35, clock=3600)
        self.assertEqual(self.trial.breaks, 2)
        self.sample(40, ready=False)
        self.save(40)
        self.assertIn("no_sample_window", self.data(40)["holds"])
        self.trial = Trial("new", 5)
        self.sample(45)
        self.save(45)
        self.assertEqual(self.data(45)["elapsed_s"], 0)
        self.assertEqual(self.data(45)["version"], "new")
        self.sample(50, warnings=["Coverage gap"])
        self.assertIsNone(self.trial.start)

    def test_resource_window_and_missing_values(self):
        for t in range(5, 900, 5):
            self.sample(t)
        for t in range(900, 1505, 5):
            self.sample(t, rows=[dict(ROWS[0], rss_bytes=8000000)])
        self.save(1500)
        self.assertIn("investigate_growth", self.data(1500)["holds"])
        self.sample(1505, rows=[])
        self.save(1505)
        self.assertIn("missing_resource_data", self.data(1505)["holds"])


if __name__ == "__main__":
    unittest.main()
