"""Exercise real SQLite migrations, concurrent decisions and snapshot evidence."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import reviews as r
from ledger import DAY, Ledger, connect, entries, get
from reports import inspect, trends
from detector import Detector, new_baseline
from test_detector import process, frame

T = 1700000000


def verified_sample(root):
    # Use a read-only local OS file for real package/CLI tests. Never launch it.
    from ledger import atomic_write, encode
    path = (Path(os.environ["SystemRoot"]) / "System32/where.exe" if os.name == "nt"
            else Path("/usr/bin/true"))
    # Some distributions implement true as a link to a multicall binary.
    # Pin its canonical target in the fixture. The verifier must reject links.
    path = path.resolve(strict=True)
    key = path.as_posix().lower() if os.name == "nt" else path.as_posix()
    proof = dict(source="Local test fixture", sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    atomic_write(root / "packages.json", encode({key: proof}).encode())
    result = r.provenance.verify(root)
    assert result["verified"] == 1, (path.name, result)
    return dict(path=key, file_id=r.provenance.measure(key)[0])


def observation(n, user=1000, reasons=None, complete=True, change=None, parent_change=None, platform="linux"):
    child = dict(process(n + 10, parent=1, start=n + 100, uid=user), privilege="caps:0",
                 file_id="child", peers=[], listeners=[])
    parent = dict(process(1, "/opt/parent", parent=0, start=1), file_id="parent", privilege="caps:0")
    if platform == "windows":
        for p in (child, parent):
            p.update(privilege="standard", account="S-1-5-21-77", euid=None)
    child.update(change or {})
    parent.update(parent_change or {})
    event = dict(event="anomaly", severity="review", reasons=reasons or ["new_image"],
                 pid=child["pid"], image=child["path"], parent=parent["path"], euid=child["euid"],
                 episode="ep", start=child["start"])
    if reasons == ["sustained_cpu"]:
        event.update(severity="high", cpu_percent=109)
    r.bind([event], frame(n, child, parent, platform=platform), "policy", "session", complete)
    return event


class Reviews(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(closing(Ledger(self.root, ["email"])))
        self.db = self.log.db
        # The policy tests use synthetic file IDs and a frozen clock.
        ref = dict(sha256="a"*64, source="Fixture", checked=T, match=True)
        self.enterContext(patch.object(r.provenance, "catalog", return_value={
            "/usr/bin/worker": dict(ref, file_id="child"), "/opt/parent": dict(ref, file_id="parent")}))
        self.enterContext(patch.object(r.provenance, "recheck"))

    def sample(self, n, now, **args):
        health = dict(time=now, running=True, review_ready=True, review_policy="policy",
                      review_session="session", live_cpu=["ep"])
        self.log.record([observation(n, **args)], {"health": health}, now)

    def read(self, now, number=None):
        rows = r.annotate(self.db, list(entries(self.db, 1000)), now)
        return next(row for row in rows if number is None or row["id"] == number)

    def request(self, action, now, number=None):
        row = self.read(now, number)
        return dict(id=row["id"], action=action, reason="confirmed test workload", token=row["review"]["token"])

    def apply(self, action, now, number=None):
        return r.decide(self.root, self.request(action, now, number), now)

    def learn(self):
        self.sample(1, T)
        self.apply("expected", T)
        self.sample(2, T+300)
        self.sample(3, T+DAY)

    def test_approval_scope_expiry_revoke_and_100_replays(self):
        self.learn()
        now = T+DAY
        req = self.request("remember", now)
        self.assertIn("7 days", self.read(now)["review"]["preview"])
        receipt = r.decide(self.root, req, now)
        with self.assertRaises(ValueError):
            r.decide(self.root, req, now)
        for i in range(4, 104):
            self.sample(i, now+i)
        rows = r.annotate(self.db, list(entries(self.db, 100)), now+110)
        self.assertEqual(sum(row["review"]["status"] == "remembered" for row in rows), 100)
        self.assertEqual(self.read(now+110, 1)["review"]["status"], "expected")
        self.apply("undo", now+110, 1)
        self.assertEqual(self.read(now+110)["review"]["status"], "remembered")
        self.sample(104, receipt["expires"])
        self.assertEqual(self.read(receipt["expires"])["review"]["status"], "open")
        self.assertTrue(r.intact(self.db))
        self.assertEqual(r.history(self.db)[0]["action"], "undo")

    def test_frequency_alone_never_grants_trust(self):
        for i in range(20):
            self.sample(i, T+i*DAY)
        self.assertNotIn("remember", self.read(T+19*DAY)["review"]["actions"])
        with self.assertRaises(ValueError):
            self.apply("remember", T+19*DAY)
        self.assertEqual(r.history(self.db), [])

    def test_reviewed_holdout_requires_separate_runs(self):
        self.sample(1, T)
        self.apply("expected", T)
        for i in range(1, 4):
            self.sample(1, T+i*DAY, parent_change={"start": i+1})
        info = self.read(T+3*DAY)["review"]
        self.assertEqual(info["learning"]["runs"], 1)
        self.assertNotIn("remember", info["actions"])

    def test_sensitive_missing_privileged_and_new_evidence(self):
        self.learn()
        now = T+DAY
        self.apply("remember", now)
        for i, changes in enumerate((
                dict(user=0), dict(user=1010), dict(complete=False), dict(change={"file_id": None}),
                dict(change={"file_id": "update"}), dict(parent_change={"file_id": "replaced"}),
                dict(change={"privilege": "caps:1"}), dict(parent_change={"privilege": "caps:1"}),
                dict(change={"listeners": None}), dict(change={"peers": ["tcp:127.0.0.1:80"]}),
                dict(reasons=["new_image", "new_listener"]), dict(reasons=["launch_burst"]),
                dict(change={"path": "/tmp/x"}), dict(change={"path": "/usr/bin/bash"}),
                dict(change={"path": "c:/app/pwsh.exe"}, platform="windows"),
                dict(platform="windows", change={"privilege": "elevated"})), 1):
            self.sample(3, now+i, **changes)
            info = self.read(now+i)["review"]
            self.assertEqual(info["status"], "open", changes)
            self.assertNotIn("remember", info["actions"], changes)
        self.assertEqual(len(list(entries(self.db))), 19)
        self.apply("revoke", now+20, 3)
        self.sample(10, now+30)
        self.assertEqual(self.read(now+30)["review"]["status"], "open")

    def test_wrong_host_stale_and_changed_context(self):
        self.learn()
        now = T+DAY
        req = self.request("remember", now)
        (self.root/"other").mkdir(mode=0o700)
        with closing(Ledger(self.root/"other")) as other:
            other.record([observation(1)], now=now)
            wrong = self.request("expected", now, 1)
            with self.assertRaises(ValueError):
                r.decide(self.root/"other", wrong, now)
        with self.assertRaises(ValueError):
            r.decide(self.root, req, now+301)
        self.sample(3, now+1, change={"peers": ["tcp:192.0.2.3:80"]})
        with self.assertRaises(ValueError):
            r.decide(self.root, req, now+1)
        self.apply("investigate", now+1, 1)
        self.sample(5, now+2)
        self.assertNotIn("remember", self.read(now+2)["review"]["actions"])
        self.assertEqual(self.read(now+2, 1)["review"]["actions"], ["undo"])

    def test_live_cpu_session_and_gap(self):
        self.sample(1, T, reasons=["sustained_cpu"])
        self.assertNotIn("defer", self.read(T)["review"]["actions"])
        receipt = self.apply("session", T)
        self.assertEqual(receipt["expires"], T+3600)
        self.assertEqual(self.read(T)["review"]["status"], "session")
        self.assertEqual(self.read(T)["severity"], "high")
        self.assertEqual(len(self.log.next_delivery("email", T)), 1)
        self.log.record(changes={"health": dict(get(self.db, "health"), live_cpu=[])}, now=T+5)
        self.assertEqual(self.read(T+5)["review"]["status"], "open")
        self.assertNotIn("session", self.read(T+5)["review"]["actions"])

    def test_integrity_and_bounded_history(self):
        self.sample(1, T)
        with patch.object(r, "MAX_DECISIONS", 3):
            for i in range(8):
                self.apply("defer" if i % 2 == 0 else "undo", T+i)
        self.assertTrue(r.intact(self.db))
        self.assertEqual(len(r.history(self.db)), 3)
        with self.db:
            self.db.execute("UPDATE decision SET reason='altered' WHERE rev=6")
        self.assertFalse(r.intact(self.db))
        self.assertFalse(self.read(T+8)["review"]["actions"])
        self.assertIn("integrity", str(inspect(self.db, T+8)["warnings"]))

    def test_existing_journal_and_no_baseline_rewrite(self):
        before = b"fixture"
        (self.root / "baseline.json").write_bytes(before)
        self.log.record([dict(event="anomaly", image="cmd.exe", severity="high", reasons=["unexpected_shell"])], now=T)
        self.apply("expected", T)
        with closing(connect(self.root, readonly=True)) as db:
            self.assertEqual(r.annotate(db, list(entries(db)), T)[0]["review"]["status"], "expected")
        self.assertEqual((self.root/"baseline.json").read_bytes(), before)

    def test_passive_workload_does_not_train_on_high_or_modify_baseline(self):
        base = new_baseline("fixture", "linux")
        watch = Detector(base)
        parent = dict(process(1, "/opt/parent", parent=0, start=1), file_id="parent", privilege="caps:0")
        child = dict(process(11), file_id="child", privilege="caps:0", rss_bytes=32*1048576)
        watch.process(frame(0, parent, child))
        for n, pct in enumerate((1, 2, 40, 99), 1):
            child["cpu_us"] += pct * 10000
            snap = frame(n, parent, child)
            watch.process(snap)
            alerts = [] if n != 4 else [{"severity": "high", "pid": 11}]
            samples = r.sample_workloads(watch, snap, "policy", alerts)
            self.log.record(changes={"workloads": samples}, now=T+n*3600)
        stats = r.typical(self.db, observation(1)["role"], T+4*3600)
        self.assertEqual((stats["hours"], stats["cpu_median"], stats["cpu_mad"]), (3, 2, 1))
        self.assertEqual(stats["memory_mib_median"], 32)
        self.assertFalse(base["profiles"])
        self.assertEqual(r.typical(self.db, observation(1)["role"], T+31*DAY), {})

    def test_weekly_counts_omit_sensitive_fields(self):
        self.sample(1, T)
        self.sample(2, T+1)
        self.apply("expected", T+1)
        self.log.record([dict(event="monitor_offline", severity="high", reason="sensitive")], now=T+DAY)
        data = trends(self.db, T+DAY)
        self.assertEqual(len(data["days"]), 7)
        self.assertEqual(data["days"][-2]["opened"], 1)
        latest = data["days"][-1]
        self.assertEqual((latest["opened"], latest["high"], latest["interruptions"]), (2, 1, 1))
        self.assertEqual(latest["decisions"], {"expected": 1})
        for text in ("sensitive", "confirmed test workload", "worker", "parent", "account", "policy"):
            self.assertNotIn(text, str(data))


if __name__ == "__main__":
    unittest.main()
