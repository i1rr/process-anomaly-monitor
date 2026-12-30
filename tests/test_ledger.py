import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ledger as l

HIGH = dict(event="anomaly", severity="high", image="/private/name", reasons=["unexpected_shell"])


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = l.Ledger(self.root, ["webhook"])
        self.addCleanup(lambda: self.log.close())

    def test_commit_retry_restart(self):
        self.log.record([HIGH, HIGH], {"cursor": 5}, 20)
        self.log.record([HIGH], {"cursor": 6}, 25)
        self.assertEqual(next(l.entries(self.log.db))["hits"], 3)
        m = self.log.next_delivery("webhook", 25)
        self.assertEqual(len(m), 1)
        self.assertNotIn("private", str(m))
        self.log.delivered("webhook", m, False, 26)
        self.log.close()
        self.log = l.Ledger(self.root, ["webhook"])
        self.assertEqual(l.get(self.log.db, "cursor"), 6)
        self.assertFalse(self.log.next_delivery("webhook", 29))
        self.assertEqual(self.log.next_delivery("webhook", 31), m)
        self.log.delivered("webhook", m, True, 32)
        self.assertFalse(self.log.next_delivery("webhook", 45))

    def test_restart_gaps_keep_independent_checkpoints_and_notifications(self):
        from reports import trends

        # A second restart can happen before any new progress was saved.
        boundary = 10 * l.DAY
        attempts = [(-30, -50), (15, -50), (75, 40)]
        for start, checkpoint in attempts:
            self.log.close()
            self.log = l.Ledger(self.root, ["webhook"])
            self.log.record([dict(event="monitor_started", severity="info"),
                             dict(event="restart_gap", severity="high",
                                  last_progress=boundary + checkpoint)], now=boundary + start)
            self.assertTrue(self.log.urgent_opened)

        rows = [r for r in l.entries(self.log.db, after=0) if r["event"] == "restart_gap"]
        self.assertEqual([(r["first"] - boundary, r["last"] - boundary, r["hits"],
                           r["evidence"]["last_progress"] - boundary) for r in rows],
                         [(start, start, 1, checkpoint) for start, checkpoint in attempts])
        self.assertEqual(l.get(self.log.db, "high_opened"), len(attempts))
        messages = self.log.next_delivery("webhook", boundary + 90)
        self.assertEqual([m["counts"] for m in messages], [{"restart_gap": 1}] * len(attempts))
        days = trends(self.log.db, boundary + l.DAY)["days"][-2:]
        self.assertEqual([(d["high"], d["interruptions"]) for d in days], [(1, 1), (2, 2)])

    def test_minute_boundary_one_commit_one_update_no_evidence_rewrite(self):
        item = dict(HIGH, scope="scope", run="fixed")
        self.log.record([item], now=10)
        db = self.log.db
        db.execute("""CREATE TEMP TRIGGER no_rewrite BEFORE UPDATE OF body,fingerprint ON incident
                      BEGIN SELECT RAISE(ABORT,'redundant evidence write'); END""")
        statements = []
        db.set_trace_callback(statements.append)
        changes = db.total_changes
        self.log.record([item], {"checkpoint": 70}, 70,
                        repeats=[dict(item, observed_at=65, count=11)])
        db.set_trace_callback(None)
        self.assertEqual(statements.count("COMMIT"), 1)
        # One incident, one observation and one checkpoint.
        self.assertEqual(db.total_changes-changes, 3)
        row, = l.entries(db)
        self.assertEqual((row["hits"], row["last"], row["evidence"]), (13, 70, item))
        self.assertEqual(db.execute("SELECT seen FROM observation").fetchone()[0], 70)
        self.assertEqual(l.get(db, "high_opened"), 1)
        self.assertEqual(len(self.log.next_delivery("webhook", 71)), 1)

    def test_changed_evidence_and_disappearing_repeat_keep_times_and_peaks(self):
        item = dict(HIGH, scope="scope", run="fixed", cpu_percent=88)
        self.log.record([item], now=10)
        self.log.record([dict(item, cpu_percent=89)], now=70,
                        repeats=[dict(item, cpu_percent=97, observed_at=65, count=11)])
        row, = l.entries(self.log.db)
        self.assertEqual((row["hits"], row["evidence"]["cpu_percent"]), (13, 89))
        self.assertEqual(self.log.db.execute("SELECT peak FROM observation").fetchone()[0], 97)
        self.log.record([], now=130, repeats=[dict(item, observed_at=85, count=3)])
        row, = l.entries(self.log.db)
        self.assertEqual((row["last"], row["hits"]), (85, 16))
        self.assertNotIn("observed_at", row["evidence"])
        self.assertNotIn("count", row["evidence"])

    def test_full_database_rolls_back_counts_queue_and_checkpoint(self):
        self.log.record([HIGH], {"checkpoint": 10}, 10)
        db = self.log.db
        self.assertEqual(db.execute("PRAGMA synchronous").fetchone()[0], 3)
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={pages}")
        with self.assertRaises(sqlite3.OperationalError) as error:
            self.log.record([dict(HIGH, image="new")], {"checkpoint": "x"*262144}, 70,
                            repeats=[dict(HIGH, observed_at=65, count=11)])
        self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
        self.log.close()
        self.log = l.Ledger(self.root, ["webhook"])
        self.assertEqual(l.get(self.log.db, "checkpoint"), 10)
        self.assertEqual([r["hits"] for r in l.entries(self.log.db)], [1])
        self.assertEqual(len(self.log.next_delivery("webhook", 80)), 1)
        self.log.record([dict(HIGH, image="new")], {"checkpoint": 90}, 90)
        self.assertEqual(len(self.log.next_delivery("webhook", 91)), 2)

    def test_abrupt_exit_recovers_previous_commit(self):
        self.log.record([HIGH], {"checkpoint": 1}, 1)
        self.log.close()
        # Only the disposable writer exits. Force dirty pages out of its tiny
        # cache before leaving a transaction open for rollback on restart.
        program = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA cache_size=2")
db.execute("PRAGMA synchronous=EXTRA")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE incident SET hits=888")
db.execute("DELETE FROM pending")
db.execute("INSERT OR REPLACE INTO meta VALUES('checkpoint','999')")
db.execute("INSERT INTO meta VALUES('scratch',zeroblob(131072))")
os._exit(17)
"""
        child = subprocess.run([sys.executable, "-I", "-B", "-c", program,
                                str(self.root/l.DB_NAME)], timeout=15)
        self.assertEqual(child.returncode, 17)
        self.log = l.Ledger(self.root, ["webhook"])
        self.assertEqual(l.get(self.log.db, "checkpoint"), 1)
        self.assertEqual([r["hits"] for r in l.entries(self.log.db)], [1])
        self.assertEqual(len(self.log.next_delivery("webhook", 2)), 1)

    def test_index_upgrade_and_priority_order_across_page_sizes(self):
        db = self.log.db
        db.execute("DROP INDEX by_time")
        db.execute("CREATE INDEX expiry ON incident(last)")
        self.log.record([dict(HIGH, image="old")], now=2)
        self.log.close()
        self.log = l.Ledger(self.root)
        items = [dict(HIGH, image=str(n), severity=level) for n, level in
                 enumerate(["suspicious", "info", "review", "suspicious", "high"])]
        self.log.record(items, now=15)
        db = self.log.db
        for minimum, order in (("info", [6, 5, 2, 4, 3, 1]), ("review", [6, 5, 2, 4, 1]),
                               ("suspicious", [6, 5, 2, 1]), ("high", [6, 1])):
            for n in range(8):
                page = list(l.entries(db, n, minimum, priority_since=15))
                self.assertEqual([r["id"] for r in page], order[:n])
        self.assertEqual([r["id"] for r in l.entries(db, 2, after=1, priority_since=15)], [2, 3])

    def test_rollback_and_readonly(self):
        with self.assertRaises(ValueError):
            self.log.record([HIGH], {"cursor": float("inf")})
        self.assertFalse(list(l.entries(self.log.db)))
        self.assertFalse(self.log.next_delivery("webhook", 1))
        db = l.connect(self.root, readonly=True)
        self.addCleanup(db.close)
        with self.assertRaises(sqlite3.OperationalError):
            l.put(db, "cursor", 5)

    def test_retention_and_full_queue(self):
        with patch.object(l, "MAX_ROWS", 2), patch.object(l, "MAX_PENDING", 1):
            self.log.record([HIGH], now=1)
            self.log.record([dict(HIGH, image="b")], now=2)
            self.log.record([dict(HIGH, image="c")], now=3)
            self.assertEqual(l.get(self.log.db, "undeliverable"), 2)
            self.assertEqual(len(list(l.entries(self.log.db))), 2)
            self.log.record(now=l.HISTORY+4)
            self.assertFalse(list(l.entries(self.log.db)))
            self.assertEqual(len(self.log.next_delivery("webhook", 10)), 1)

    def test_large_batch_is_accounted(self):
        self.log.record((dict(HIGH, image=str(i)) for i in range(10000)))
        events = list(l.entries(self.log.db, 10000))
        self.assertEqual(len(events), l.MAX_BATCH+1)
        self.assertEqual(sum(e["hits"] for e in events), 10000)
        self.assertTrue(any(e["event"] == "incident_overflow" for e in events))

    def test_size_rotation_preserves_highs_and_observations(self):
        low = dict(HIGH, severity="review", reasons=["new_image"])
        with patch.object(l, "MAX_ROWS", 8):
            self.log.record([dict(HIGH, scope="urgent", run="a")], now=1)
            self.log.record([dict(low, image=str(i), scope="routine", run=str(i))
                             for i in range(7)], now=2)
            queued = self.log.next_delivery("webhook", 3)
            self.log.record([dict(low, image="extra"), dict(low, image="another")], now=3)
            db = self.log.db
            self.assertEqual([r["id"] for r in l.entries(db, after=0)], [1, 4, 5, 6, 7, 8, 9, 10])
            self.assertEqual([r[0] for r in db.execute(
                "SELECT incident FROM observation ORDER BY incident")], [1, 4, 5, 6, 7, 8])
            self.assertEqual(self.log.next_delivery("webhook", 4), queued)
            self.assertEqual(l.get(db, "expired_by_size"), 2)
            self.assertEqual(l.get(db, "high_evicted_since_tracking", 0), 0)

    def test_high_saturation_allows_recent_activity_and_counts_loss(self):
        from reports import trends
        with patch.object(l, "MAX_ROWS", 4):
            self.log.record([dict(HIGH, image=str(i)) for i in range(4)], now=1)
            self.log.record([dict(HIGH, image="later", severity="suspicious")], now=2)
            self.assertEqual(next(l.entries(self.log.db))["id"], 5)
            self.log.record([dict(HIGH, image="more"), dict(HIGH, image="urgent")], now=3)
            self.assertEqual([r["id"] for r in l.entries(self.log.db, after=0)], [3, 4, 6, 7])
            summary = trends(self.log.db, now=7*l.DAY)
            self.assertEqual(summary["evicted"], 3)
            self.assertEqual(summary["high_evicted_since_tracking"], 2)
            self.assertEqual(len(self.log.next_delivery("webhook", 5)), 2)
            self.log.record(now=l.HISTORY+6)
            self.assertFalse(list(l.entries(self.log.db)))
            self.assertEqual(l.get(self.log.db, "expired_by_size"), 3)

    def test_upgrade_keeps_historical_evictions_separate_and_rolls_back_trim(self):
        db = self.log.db
        self.log.record([HIGH, dict(HIGH, image="second")], now=1)
        with db:
            db.execute("DROP INDEX IF EXISTS retention")
            l.put(db, "expired_by_size", 9)
        self.log.close()
        self.log = l.Ledger(self.root, ["webhook"])
        db = self.log.db
        with patch.object(l, "MAX_ROWS", 2):
            db.execute("""CREATE TEMP TRIGGER interrupt_trim BEFORE DELETE ON incident
                       BEGIN SELECT RAISE(ABORT,'fixture'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                self.log.record([dict(HIGH, image="third")], now=2)
            self.assertEqual([r["id"] for r in l.entries(db, after=0)], [1, 2])
            self.assertEqual(l.get(db, "expired_by_size"), 9)
            self.assertEqual(len(self.log.next_delivery("webhook", 3)), 1)
            db.execute("DROP TRIGGER interrupt_trim")
            self.log.record([dict(HIGH, image="third")], now=2)
            self.assertEqual(l.get(db, "expired_by_size"), 10)
            self.assertEqual(l.get(db, "high_evicted_since_tracking"), 1)

    def test_failed_route_does_not_block_healthy_destination(self):
        self.log.channels = ("email", "webhook")
        with patch.object(l, "MAX_PENDING", 1):
            self.log.record([HIGH], now=10)
            ok = self.log.next_delivery("email", 11)
            self.log.delivered("email", ok, True, 12)
            self.log.record([dict(HIGH, image="another")], now=80)
            self.assertEqual(len(self.log.next_delivery("email", 81)), 1)
            self.assertEqual(l.get(self.log.db, "undeliverable"), 1)

    def test_lock_and_atomic_replacement(self):
        with l.single_writer(self.root), self.assertRaises(RuntimeError):
            with l.single_writer(self.root):
                self.fail()
        p = self.root / "file"
        l.atomic_write(p, b"before")
        with patch("os.replace", side_effect=OSError), self.assertRaises(OSError):
            l.atomic_write(p, b"after")
        self.assertEqual(l.read_private(p, 6), b"before")
        with self.assertRaises(ValueError):
            l.read_private(p, 5)
        if os.name == "posix":
            (self.root / "other").symlink_to(p)
            with self.assertRaises(ValueError):
                l.atomic_write(self.root / "other", b"after")


if __name__ == "__main__":
    unittest.main()
