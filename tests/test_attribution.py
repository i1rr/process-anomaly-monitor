"""Offline command evidence, noise reduction and decision boundaries."""
from contextlib import closing
import copy
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "packaging/windows")]

import attribution
from detector import new_baseline, validate
from inbox import presentation
from ledger import Ledger, entries, get
from reports import render
import review_hosts
from reviews import annotate, decide, repeat_rows
from routes import Delivery
from runtime import Service
from test_detector import process, frame


def sample(platform="linux", step=1):
    rows = [process(1, "/opt/launcher", 0, 1), process(2, "/bin/bash", 1, 10),
            process(3, "/usr/bin/tool", 2, 20)]
    for p in rows:
        p.update(privilege="caps:0", file_id=str(p["pid"]), peers=[], listeners=[], isolation="host")
        if platform == "windows":
            p.pop("isolation")
            p.update(path="C:" + p["path"].replace("bash", "pwsh") + ".EXE",
                     privilege="standard", account="S-1-5-21-77", euid=None)
    return dict(frame(step, *rows, platform=platform), boot_id="test")


class Attribution(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = int(time.time())
        self.open()

    def open(self, platform="linux"):
        self.log = self.enterContext(closing(Ledger(self.root, ["email"])))
        self.service = Service(SimpleNamespace(state=self.root, interval=5, events=None),
                               new_baseline("test", platform), "Test", Mock(), self.log, Delivery("test", {}))

    def highs(self):
        return annotate(self.log.db, list(entries(self.log.db, 100, "high")), self.now)

    def test_direct_only_and_minimal_evidence(self):
        data = sample()
        data["processes"].append(process(4, "/private/grandchild", 3, 30))
        self.service.accept(data)
        row, = self.highs()
        self.assertEqual(attribution.command_label(row["evidence"]), "tool")
        self.assertEqual(row["review"]["actions"], ["expected", "investigate"])
        self.assertEqual(row["review"]["commands"][0]["status"], "No current package check")
        self.assertIn("tool", presentation("Host", row, True, detail=True))
        self.assertNotIn("grandchild", json.dumps(row))
        self.assertNotIn("tool", json.dumps(self.log.next_delivery("email", self.now+1)))
        self.assertFalse(repeat_rows(self.log.db, self.now))
        data["processes"][2]["argv"] = ["secret-canary"]
        with self.assertRaises(ValueError):
            validate(data)

    def test_unit_script_and_command_risk_change(self):
        a = sample()
        a["processes"][1].update(name="nightly.sh", service="example.service")
        self.service.accept(a)
        row, = self.highs()
        event = row["evidence"]
        self.assertIn("nightly.sh", attribution.command_label(event))
        self.assertIn("example.service", presentation("Host", row, True, detail=True))
        self.assertEqual(event["launch"]["commands"][0]["sockets"], "empty")
        b = sample(step=2)
        b["processes"][1].update(name="nightly.sh", service="example.service")
        b["processes"][2]["peers"] = ["tcp:203.0.113.2:443"]
        self.service.accept(b)
        newest, original = self.highs()
        self.assertNotEqual(newest["evidence"]["scope"], original["evidence"]["scope"])
        self.assertEqual(newest["evidence"]["launch"]["commands"][0]["sockets"], "observed")
        self.assertFalse(repeat_rows(self.log.db, self.now))
        self.assertEqual(get(self.log.db, "high_opened"), 2)

    def test_changed_script_and_service_reopen(self):
        for step, name, unit in ((1, "first.sh", "one.service"), (2, "second.sh", "one.service"),
                                 (3, "second.sh", "two.service")):
            a = sample(step=step)
            a["processes"][1].update(name=name, service=unit)
            self.service.accept(a)
        self.assertEqual(len(self.highs()), 3)
        self.assertEqual(len({r["evidence"]["scope"] for r in self.highs()}), 3)

    def test_missing_and_ambiguous_links(self):
        for change in ({"start": None}, {"start": 3}, {"start": 10}, {"file_id": None},
                       {"path": ""}, {"isolation": "docker other"}, {"path": "/" + "a"*280}):
            data = sample()
            data["processes"][2].update(change)
            events = [{"event": "anomaly", "pid": 2, "reasons": ["unexpected_shell"]}]
            chain = attribution.launches(events, data, {p["pid"]: p for p in data["processes"]})[2]
            self.assertEqual(chain["commands"], [])
            self.assertEqual(chain["unresolved"], 1)

    def test_windows_names_and_bound(self):
        self.log.close()
        self.open("windows")
        data = sample("windows")
        data["processes"].extend(dict(data["processes"][2], pid=n) for n in range(4, 12))
        self.service.accept(data)
        row, = self.highs()
        launch = row["evidence"]["launch"]
        self.assertEqual(len(launch["commands"]), 4)
        self.assertEqual(launch["unresolved"], 5)
        self.assertEqual(launch["commands"][0]["image"], "c:/usr/bin/tool.exe")

    def test_only_same_undecided_lifetime_resumes(self):
        self.service.accept(sample())
        first, = self.highs()
        self.log.close()
        self.open()
        self.service.accept(sample())
        current, = self.highs()
        self.assertEqual((current["id"], current["hits"]), (first["id"], 2))
        self.assertEqual(get(self.log.db, "high_opened"), 1)
        self.assertEqual(len(self.log.next_delivery("email", self.now+1)), 1)
        decide(self.root, dict(id=current["id"], token=current["review"]["token"],
                               action="expected", reason="Synthetic task"), now=self.now)
        self.log.close()
        self.open()
        self.service.accept(sample())
        self.assertEqual([r["review"]["status"] for r in self.highs()], ["open", "expected"])

    def test_changed_evidence_stays_separate(self):
        self.service.accept(sample())
        saved = self.highs()[0]["evidence"]
        self.assertTrue(attribution.same_launch(saved, saved))
        for path, val in [(("launch","lifetime"), False), (("launch","launcher_pid"), 7),
                          (("context","covered"), False), (("context","network"), "changed"),
                          (("launch","commands",0,"file_id"), "other"), (("run",), "new"),
                          (("parent_start",), 12), (("launch","unresolved"), 1),
                          (("reasons",), ["new_image","unexpected_shell","new_peer"])]:
            changed = copy.deepcopy(saved)
            target = changed
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = val
            self.assertFalse(attribution.same_launch(saved, changed))
        self.log.close()
        self.open()
        second = sample()
        second["processes"][2]["file_id"] = "replacement"
        self.service.accept(second)
        self.assertEqual(len({r["evidence"]["scope"] for r in self.highs()}), 2)

    def test_new_command_in_same_shell_reopens_even_after_decision(self):
        self.service.accept(sample())
        row, = self.highs()
        decide(self.root, dict(id=row["id"], token=row["review"]["token"],
                               action="expected", reason="Only this command"), now=self.now)
        idle = sample(step=2)
        idle["processes"].pop()
        self.service.accept(idle)
        self.assertEqual(len(self.highs()), 1)
        changed = sample(step=3)
        changed["processes"][2].update(pid=6, start=30)
        self.service.accept(changed)
        self.assertEqual([r["review"]["status"] for r in self.highs()], ["open", "expected"])
        self.assertIn("PID 6 ", presentation("Host", self.highs()[0], True, detail=True))

    def test_priority_and_manual_summary(self):
        self.service.accept(sample())
        row, = self.highs()
        event = row["evidence"]
        self.log.record([dict(event, reasons=event["reasons"]+["new_peer"], run="network", scope="risk")],
                        now=self.now+1)
        self.log.record([dict(event, run=str(n), start=100+n, pid=10+n) for n in range(70)],
                        now=self.now+2)
        page = list(entries(self.log.db, 2, priority_since=self.now-1))
        self.assertIn("new_peer", page[1]["evidence"]["reasons"])
        rows = self.highs()
        summary, active = review_hosts.summarize(dict(health={"running": True, "time": self.now, "report_time": self.now,
            "warnings": [], "visible": 4, "limited": 0}, incidents=rows), self.now+3)
        self.assertEqual(summary["outstanding"], {"high":72})
        self.assertEqual(summary["shell_repeats"], 70)
        self.assertEqual(len(summary["flags"]), 2)
        self.assertNotIn("/usr/bin/tool", json.dumps(summary))
        self.assertIn("71 individual alerts", review_hosts.card("Host", summary, active))
        self.assertIn("Direct commands", render(self.log.db).decode())
        self.assertTrue(all(r["review"]["actions"] == ["expected","investigate"] for r in rows))


if __name__ == "__main__":
    unittest.main()
