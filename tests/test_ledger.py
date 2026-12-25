import os
from pathlib import Path
import sqlite3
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
