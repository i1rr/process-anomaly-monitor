from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from detector import new_baseline
from ledger import Ledger, connect, entries
from reports import render
from runtime import EventRules
from witness import Witness, export, validate


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def invoke(self, *args, rc=0):
        p = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/agent.py"),
                            *args, "--state", str(self.root)], timeout=25, capture_output=True)
        self.assertEqual(p.returncode, rc, p.stderr[:300])
        return p.stdout

    def test_lifecycle(self):
        if not collector:
            self.skipTest("provide a native collector")
        cmd = ("--collector", collector, "--interval", "1")
        self.invoke("run", "--once", *cmd)
        self.assertIn("No approved baseline", json.loads(self.invoke("status", rc=1))["warnings"])
        self.invoke("learn", "--samples", "4", *cmd)
        digest = json.loads(self.invoke("review").splitlines()[-1])["sha256"]
        self.invoke("approve", "--digest", "wrong", "--reason", "fixture", rc=1)
        self.assertFalse((self.root/"baseline.json").exists())
        self.invoke("approve", "--digest", digest, "--reason", "fixture")
        baseline = (self.root / "baseline.json").read_bytes()
        self.invoke("run", "--once", *cmd)
        page = json.loads(self.invoke("export"))
        validate(page, 0)
        self.assertGreaterEqual(len(page["records"]), 1)
        report = json.loads(self.invoke("report", "--format", "json"))
        self.assertIn("Approved", report["health"]["mode"])
        self.invoke("report", "--format", "html")
        self.assertIn("Activity report", (self.root/"report.html").read_text(encoding="utf-8"))
        self.assertEqual(baseline, (self.root / "baseline.json").read_bytes())
        (self.root / "baseline.json").write_bytes(baseline + b" ")
        self.invoke("run", "--once", *cmd, rc=1)

    def test_injection_and_private_export(self):
        with closing(Ledger(self.root)) as log:
            log.record([dict(event="anomaly", severity="high", image="<script>private</script>\u202e",
                             pid=7777, account="canary", reasons=["new_image"])])
            rendered = render(log.db)
            self.assertNotIn(b"<script>", rendered)
            self.assertIn(b"&lt;script&gt;", rendered)
            self.assertNotIn("\u202e".encode(), rendered)
        page = export(self.root, 0)
        self.assertNotIn("canary", str(page))
        self.assertNotIn("private", str(page))
        self.assertNotIn("7777", str(page["records"]))
        with self.assertRaises(ValueError):
            validate(dict(page, records=[[3, "private", "high"]]), 0)

    def test_event_rules_with_short_lived_workload(self):
        rules = EventRules(new_baseline("test", "linux"))
        row = dict(event="process_start", image="/tmp/job", event_ms=10, pid=7, record_id=1, euid=42)
        for i in range(10):
            event = rules.evaluate(dict(row, pid=i+10, record_id=i+1))
        self.assertIn("launch_burst", event["reasons"])
        self.assertEqual(event["severity"], "high")
        self.assertIsNone(rules.evaluate(dict(row, event="process_exit")))
        rules.evaluate({"event": "event_source_gap"})
        self.assertNotIn("launch_burst", rules.evaluate(row)["reasons"])

    def test_remote_stale_recovery_gap_and_deduplication(self):
        with closing(Ledger(self.root, ["email"])) as log:
            w = Witness(log)
            start = time.monotonic()
            page = {"version": 1, "stream": "a"*32, "running": True, "progress": 1,
                    "degraded": False, "records": [[1, "anomaly", "high"], [3, "other", "review"]]}
            w.observe(page, start, 10)
            w.observe(dict(page, records=[]), start+181, 191)
            self.assertTrue(w.offline)
            w.observe(dict(page, records=[], progress=2), start+241, 251)
            self.assertTrue(w.offline)
            w.observe(dict(page, records=[], progress=3), start+301, 311)
            self.assertFalse(w.offline)
            self.assertEqual(Witness(log).after, 3)
            names = [e["event"] for e in entries(log.db)]
            for name in ("remote_gap", "remote_offline", "remote_restored"):
                self.assertEqual(names.count(name), 1)
            with self.assertRaises(ValueError):
                w.observe(page, start+302, 312)

    def test_corrupt_state_preserved(self):
        db = self.root / "incidents.sqlite3"
        db.write_bytes(b"broken")
        db.chmod(0o600)
        with self.assertRaises(sqlite3.DatabaseError):
            connect(self.root)
        self.assertEqual(db.read_bytes(), b"broken")


collector = None
if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        collector = sys.argv.pop(1)
    unittest.main()
