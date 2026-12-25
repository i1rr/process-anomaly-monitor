"""Exercise manual repeat decisions on disposable journals only."""
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"scripts"), str(ROOT/"packaging/windows"), str(ROOT/"tests")]
import inbox
import review_window
import reviews as r
from ledger import Ledger, decode, encode, entries, get
from test_reviews import observation, verified_sample


class Batches(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(closing(Ledger(self.root)))
        self.db = self.log.db
        self.program = verified_sample(self.root)
        self.t = int(time.time())
        self.state = dict(time=self.t, running=True, review_ready=True, review_policy="policy",
                          review_session="session", visible=1, limited=0, warnings=[])
        self.log.record(changes={"health": self.state}, now=self.t)

    def add(self, n, **opts):
        for field in ("change", "parent_change"):
            opts[field] = {**self.program, **opts.get(field, {})}
        event = observation(n, **opts)
        if opts.get("platform") == "windows":
            event["account"] = "S-1-5-21-77"
        self.log.record([event], now=self.t - 60 + n)

    def single(self, number=1, action="expected"):
        row = next(row for row in entries(self.db) if row["id"] == number)
        info = r.annotate(self.db, [row], self.t)[0]["review"]
        return r.decide(self.root, dict(id=number, action=action, reason="one", token=info["token"]), self.t)

    def request(self, n=4):
        for i in range(1, n+1):
            self.add(i)
        first, = r.repeat_rows(self.db, self.t)
        self.assertNotIn("batch", first["review"])
        self.single()
        match, = r.repeat_rows(self.db, self.t)
        preview = match["review"]["batch"]
        self.assertEqual(preview["anchor"], 1)
        return dict(ids=[i[0] for i in preview["items"]], action="batch",
                    token=preview["token"], reason="verified repeats")

    def test_one_manual_example_atomic_replay_and_individual_undo(self):
        req = self.request()
        self.assertEqual(req["ids"], [2, 3, 4])
        receipt = r.decide(self.root, req, self.t)
        self.assertEqual(receipt["revision"], 4)
        self.assertTrue(r.intact(self.db))
        self.assertEqual([d["action"] for d in r.history(self.db)], ["expected"]*4)
        self.assertFalse(any(d["expires"] for d in r.history(self.db)))
        with self.assertRaises(ValueError):
            r.decide(self.root, req, self.t)
        self.single(2, "undo")
        self.add(5)
        statuses = {x["id"]: x["review"]["status"] for x in r.annotate(self.db, list(entries(self.db)),self.t)}
        self.assertEqual(statuses, {1:"expected",2:"open",3:"expected",4:"expected",5:"open"})
        self.single(1, "undo")
        self.add(6)
        self.add(7)
        self.assertFalse(any("batch" in x["review"] for x in r.repeat_rows(self.db, self.t)))

    def test_reject_missing_duplicate_forged_expired_and_changed_evidence(self):
        req = self.request()
        for bad in [dict(ids=[]),dict(ids=[2,2,3]),dict(ids=[2,3]),dict(ids=[3,2,4]),
                    dict(ids=[True,3,4]),dict(ids=[2,3,99]),dict(reason=" "),dict(token="1.invalid"),
                    dict(reason="bad\nnote"),dict(extra=1)]:
            with self.assertRaises(ValueError):
                r.decide(self.root, dict(req, **bad), self.t)
        with self.assertRaises(ValueError):
            r.decide(self.root, req, self.t+301)
        self.add(3)
        with self.assertRaises(ValueError):
            r.decide(self.root, req, self.t)
        self.assertEqual(len(r.history(self.db)), 1)

    def test_rollback_on_second_write(self):
        req = self.request()
        self.db.execute("""CREATE TRIGGER fail BEFORE INSERT ON decision WHEN NEW.incident=3
                           BEGIN SELECT RAISE(ABORT,'fixture'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            r.decide(self.root,req,self.t)
        self.assertEqual(get(self.db,"review_revision"),1)
        self.assertTrue(r.intact(self.db))
        self.assertEqual(len(r.history(self.db)),1)

    def test_new_agent_episode_same_process_never_inflates_run_count(self):
        for i in range(1, 4):
            self.add(i)
            item = observation(i, change=self.program, parent_change=self.program)
            self.log.record([dict(item, episode="restart")], now=self.t-30+i)
        self.assertEqual(self.db.execute("select count(*) from incident").fetchone()[0], 3)
        self.assertEqual(r.repeat_rows(self.db,self.t)[0]["review"]["repeats"], 3)
        self.single(3)
        self.log.record([dict(item, episode="next")], now=self.t)
        self.assertEqual(self.db.execute("select count(*) from incident").fetchone()[0], 4)
        group, = r.repeat_rows(self.db, self.t)
        self.assertEqual([x[0] for x in group["review"]["batch"]["items"]], [1,2])
        self.assertEqual(r.history(self.db)[0]["incident"], 3)

    def test_changed_digest_during_confirmation_and_stale_receipt(self):
        request = self.request()
        with patch.object(r.provenance, "measure", return_value=(self.program["file_id"], "f"*64)):
            with self.assertRaises(ValueError):
                r.decide(self.root, request, self.t)
        self.assertEqual(len(r.history(self.db)), 1)
        self.assertFalse(r.provenance.catalog(self.db, self.t+8*r.DAY))
        (self.root/"packages.json").write_text("{}", encoding="ascii")
        self.assertFalse(r.repeat_rows(self.db, self.t))
        with self.assertRaises(ValueError):
            r.decide(self.root, request, self.t)

    def test_incomplete_evidence_visible_with_one_occurrence_only(self):
        for i in range(1, 5):
            self.add(i, change=dict(peers=None))
        result = inbox.list_local(self.root, include_repeats=True)
        self.assertFalse(result["repeats"])
        row, = result["separate"]
        item = inbox.presentation("Local", row, True)
        self.assertEqual(item["separate"], 4)
        self.assertEqual(item["score"], "4/5")
        self.assertEqual(item["actions"], ["expected","investigate"])
        self.assertEqual(inbox.presentation("Local", row, False)["actions"], [])
        self.assertIn("[-] Observed empty socket set",inbox.presentation("Local", row, False, detail=True))
        fetch = lambda: inbox.list_local(self.root, include_repeats=True)
        box = inbox.Inbox({"Local":(fetch, lambda req:r.decide(self.root,req))},self.root/"disabled.json")
        first, = [x for x in box.refresh()["items"] if x["separate"]]
        with self.assertRaises(ValueError):
            box.handle(dict(op="decide",key=first["key"],action="batch",reason="no"))
        box.handle(dict(op="decide",key=first["key"],action="expected",reason="one only"))
        second, = [x for x in box.refresh()["items"] if x["separate"]]
        self.assertEqual((first["number"], second["number"]), (1, 2))
        self.assertEqual([entry["incident"] for entry in r.history(self.db)], [1])

    def test_small_sensitive_context_ahead_of_louder_partial_contexts(self):
        for i in range(1, 6):
            self.add(i, change={"peers":None})
        for i in range(6, 9):
            self.add(i, change={"path":"/opt/.tmp-tools/browser"})
        with patch.object(r, "BATCH_GROUPS", 1):
            row, = r.incomplete_rows(self.db, self.t, [])
            self.assertEqual(row["separate"], 3)
            self.assertIn("temporary location",inbox.presentation("Local",row,True,detail=True))

    def test_isolation_and_temporary_tools_stay_manual(self):
        for name in ("unknown", "docker pid:[5] mnt:[1] net:[2]", "isolated pid:[3] mnt:[1] net:[2]"):
            item = observation(1, change={"isolation":name}, parent_change={"isolation":name})
            self.assertNotIn("eligible", item)
        self.assertFalse(r.ordinary_path("/opt/.tmp-tools/browsers/app"))
        self.assertFalse(r.ordinary_path("c:/apps/ms-playwright/engine.exe"))

    def test_mismatch_reference_and_links_are_not_verified(self):
        from ledger import atomic_write
        path = self.root/"fixture.exe"
        path.write_bytes(b"fixture")
        key = path.as_posix().lower() if sys.platform == "win32" else path.as_posix()
        atomic_write(self.root/"packages.json",encode({key:dict(sha256="0"*64,source="test")}).encode())
        self.assertEqual(r.provenance.verify(self.root),{"verified":0,"failed":1})
        if sys.platform != "win32":
            link = self.root/"link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                r.provenance.measure(link)

    def test_process_escalation_policy_change_stale_or_investigated(self):
        req = self.request()
        for changes in (dict(running=False), dict(time=self.t-121), dict(review_ready=False),
                        dict(review_policy="other"), dict(review_session="next")):
            self.log.record(changes={"health": dict(self.state, **changes)}, now=self.t)
            with self.assertRaises(ValueError):
                r.decide(self.root,req,self.t)
        self.log.record(changes={"health":self.state},now=self.t)
        self.add(2,reasons=["sustained_cpu"])
        with self.assertRaises(ValueError):
            r.decide(self.root,req,self.t)
        self.single(3, "investigate")
        self.assertEqual(r.repeat_rows(self.db, self.t), [])

    def test_sensitive_or_uncovered_never_offered_even_with_manual_example(self):
        for opts in (dict(user=0), dict(complete=False), dict(change={"file_id":None}),
                     dict(change={"path":"/usr/bin/bash"}), dict(change={"path":"/tmp/worker"}),
                     dict(change={"path":"/usr/bin/1password"}), dict(parent_change={"path":"/bin/python3"}),
                     dict(change={"listeners":["tcp:127.0.0.1:1234"]}), dict(reasons=["sustained_cpu"]),
                     dict(change={"privilege":"elevated"}, platform="windows"),
                     dict(reasons=["new_peer"]),dict(change={"path":"/opt/app/cargo.exe"})):
            for i in range(1, 5):
                self.add(i, **opts)
            self.assertFalse(r.repeat_rows(self.db, self.t), opts)

    def test_windows_context_capped_group_and_overflow_safe(self):
        for i in range(1, 26):
            self.add(i, platform="windows")
        self.single()
        page = r.repeat_rows(self.db, self.t)
        self.assertEqual(len(page[0]["review"]["batch"]["items"]), r.BATCH_SIZE)
        for i in range(3):
            self.log.record([dict(event="anomaly",severity="high",image=f"fixture-{i}-{j}")
                             for j in range(400)],now=self.t)
        result = inbox.list_local(self.root, include_repeats=True)
        self.assertEqual(len(result["incidents"]),1000)
        self.assertTrue(all(row["severity"]=="high" for row in result["incidents"]))
        self.assertEqual(result["repeats"][0]["review"]["repeats"],20)

    def test_fresh_preview_worker_readonly_host_and_receipt(self):
        self.request()
        fetch = lambda: inbox.list_local(self.root, include_repeats=True)
        box = inbox.Inbox({"Windows": (fetch, lambda req:r.decide(self.root,req)),
                           "Linux": (fetch, None)},self.root/"advisor.json")
        page = review_window.respond(box,dict(op="refresh"))
        group, = [i for i in page["items"] if i["repeats"]]
        self.assertEqual(group["host"],"Windows")
        self.assertIn("batch",group["actions"])
        self.assertNotIn("token",str(group))
        key = group["key"]
        req = dict(op="decide", action="batch", key=key, reason="valid")
        with self.assertRaises(ValueError):
            box.handle(req)
        preview = box.handle(dict(op="match_preview",key=key))
        self.assertIn("#4",preview["prompt"])
        box.refresh()
        with self.assertRaises(ValueError):
            box.handle(req)
        box.handle(dict(op="match_preview",key=key))
        self.assertIn("3 occurrences",box.handle(req)["text"])
        self.assertEqual(len(r.history(self.db)),4)

    def test_cross_journal_and_command_line(self):
        req=self.request()
        other=self.root/"other"
        other.mkdir(mode=0o700)
        with closing(Ledger(other)) as log:
            log.record([observation(i) for i in range(1,5)],{"health":self.state},self.t)
            with self.assertRaises(ValueError):
                r.decide(other,req,self.t)
        cmd=[sys.executable,"-I","-B",str(ROOT/"scripts/agent.py")]
        result=subprocess.run([*cmd,"inbox","--repeats","--state",self.root],input=b"",capture_output=True,check=True)
        self.assertIn(b"3 repeats", result.stdout)
        result=subprocess.run([*cmd,"decision","--state",self.root],input=encode(req).encode(),capture_output=True,check=True)
        self.assertEqual(decode(result.stdout)["ids"],[2,3,4])
        self.assertTrue(r.intact(self.db))


if __name__ == "__main__":
    unittest.main()
