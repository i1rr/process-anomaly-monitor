"""Bounded, read-only browsing of a disposable journal and contextual job evidence."""
from contextlib import closing
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"scripts"), str(ROOT/"packaging/windows")]
from inbox import Inbox, journal, list_local, presentation
from ledger import Ledger, get
from reviews import decide, history
import review_window


def query(**kw):
    return dict(dict(view="highs", before=0, search="", group=True, scope=""), **kw)


class Journal(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(closing(Ledger(self.root)))
        self.now = int(time.time())
        self.event = dict(event="anomaly", severity="high", image="/bin/sh", parent="/bin/runner",
                          reasons=["new_image", "unexpected_shell"], run="f"*64, scope="a"*64,
                          launch=dict(lifetime=True, launcher_pid=1, unresolved=0, commands=[]),
                          context=dict(covered=True, policy="fixture"))
        self.log.record([self.event], dict(health=dict(running=True, time=self.now,
                        review_policy="fixture", review_ready=True)), now=self.now)

    def page(self, **kw):
        return journal(self.root, query(**kw))

    def test_group_counts_search_and_pagination(self):
        for start in (1, 301, 601, 901):
            self.log.record([dict(self.event, run=str(n), pid=n) for n in range(start, start+300)])
        self.log.record([dict(self.event, run="risk", reasons=["unexpected_shell", "new_peer"]),
                         dict(event="restart_gap", severity="high"),
                         dict(event="monitor_started", severity="info")])
        overview = self.page()
        self.assertEqual(overview["page"]["matches"], 1203)
        self.assertEqual(overview["page"]["retained"], 1204)
        self.assertEqual(len(overview["incidents"]), 3)
        self.assertEqual(max(r["occurrences"] for r in overview["incidents"]), 1201)
        self.assertEqual(self.page(search="RUNNER")["page"]["matches"], 1202)
        self.assertEqual(self.page(search="#1")["incidents"][0]["id"], 1)
        self.assertEqual(self.page(search="unexpected shell")["page"]["matches"], 1202)
        self.assertEqual(self.page(view="records", search="monitor started")["page"]["matches"], 1)
        self.assertFalse(self.page(search="monitor started")["incidents"])
        seen, cursor = [], 0
        while True:
            page = self.page(scope=self.event["scope"], before=cursor)
            self.assertLessEqual(len(page["incidents"]), 120)
            seen.extend(r["id"] for r in page["incidents"])
            cursor = page["page"]["older"]
            if not cursor:
                break
        self.assertEqual(seen, list(range(1201, 0, -1)))
        self.assertEqual(self.page(before=2)["page"]["older"], 0)
        self.assertFalse(self.page(before=2)["incidents"])
        self.assertEqual(get(self.log.db, "high_opened"), 1203)
        self.assertFalse(history(self.log.db))

    def test_no_decision_via_archive(self):
        def fetch(q=None):
            return list_local(self.root) if q is None else journal(self.root, q)
        box = Inbox({"Windows": (fetch, lambda req: decide(self.root, req))}, self.root/"advisor.json")
        before = review_window.respond(box, {"op": "refresh"})
        item, = before["items"]
        archived = review_window.respond(box, dict(op="archive", query=query()))
        self.assertEqual(archived["items"][0]["actions"], [])
        self.assertEqual(box.items[item["key"]][3]["number"], 1)
        opened = review_window.respond(box, dict(op="open_one", number=1))
        self.assertEqual(opened["items"][0]["actions"], ["expected", "investigate"])
        with self.assertRaises(ValueError):
            review_window.respond(box, dict(op="open_one", number=0))
        self.assertFalse(history(self.log.db))
        box.handle(dict(op="decide", key=item["key"], action="expected", reason="verified fixture"))
        self.log.record([dict(self.event, run="other")])
        self.assertEqual(len(self.page()["incidents"]), 2)
        self.assertEqual(self.page(scope="a"*64)["page"]["matches"], 1)
        self.assertEqual(self.page(search="verified fixture")["incidents"][0]["id"], 1)
        self.assertEqual(len(history(self.log.db)), 1)

    def test_invalid_query(self):
        for delta in (dict(group=1), dict(before=True), dict(before=-1), dict(before=2**63),
                      dict(search="x"*97), dict(search="x\n"), dict(view=";"), dict(scope="root"), dict(extra=1)):
            with self.assertRaises(ValueError):
                self.page(**delta)

    def test_job_evidence_is_local_exact_and_never_grants_access(self):
        f = self.root/"job-receipts.json"
        receipt = dict(run=self.event["run"], scope=self.event["scope"], observed=self.now, label="Build 42")
        for bad in ([dict(receipt, observed=self.now-120)], [dict(receipt, run="e"*64)],
                    [dict(receipt, label="x\n")], [receipt, receipt], [dict(receipt, scope="e"*64)]):
            f.write_text(json.dumps(bad))
            f.chmod(0o600)
            self.assertNotIn("job", self.page()["incidents"][0]["review"])
        f.write_text(json.dumps([receipt]))
        r, = self.page()["incidents"]
        self.assertIn("Build 42", presentation("Host", r, True, detail=True))
        self.assertEqual(r["review"]["actions"], ["expected", "investigate"])
        f.write_text("[]")
        with self.assertRaises(ValueError):
            decide(self.root, dict(id=1, token=r["review"]["token"], action="expected", reason="test"))
        self.assertFalse(history(self.log.db))


if __name__ == "__main__":
    unittest.main()
