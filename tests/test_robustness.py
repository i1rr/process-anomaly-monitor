"""Deterministic, offline fault and replay checks. No live audit channel is required."""

from collections import Counter
from contextlib import closing
import io
import json
import queue
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from detector import Detector, new_baseline, validate_baseline
from ledger import Ledger, decode, encode, entries, get
from monitor import SnapshotTimeout, receive_frames
import os_events
import reports
import usage
from routes import Delivery
from runtime import EventRules, Service
from witness import Witness, export


MAX_U64 = 2**64 - 1


def snapshot(step, **fields):
    row = {"pid": 42, "ppid": 1, "start": 11, "name": "worker", "path": "/bin/worker",
           "euid": 1000, "cpu_us": 0, "read_bytes": 0, "write_bytes": 0,
           "threads": 4, "handles": 16, "rss_bytes": 4096, "peers": [], "listeners": []}
    row.update(fields)
    return {"version": 2, "platform": "linux", "seq": step, "time_ms": step * 1000,
            "boot_id": "fixture", "skipped": 0, "processes": [row]}


def reference():
    base = new_baseline("test", "linux")
    learner = Detector(base, learning=True)
    for i in range(12):
        learner.process(snapshot(i))
    validate_baseline(base, "test")
    return base


class FrameProperties(unittest.TestCase):
    def test_namespace_listeners_do_not_invent_a_process_owner(self):
        base = new_baseline("test", "linux")
        learner = Detector(base, learning=True)
        endpoint = "tcp:[::]:443"
        for i in range(4):
            learner.process(dict(snapshot(i), tcp_listeners=[endpoint]))
        validate_baseline(base, "test")
        self.assertEqual(base["tcp_listeners"], [endpoint])
        watch = Detector(base)
        frame = dict(snapshot(4, peers=None, listeners=None),
                     tcp_listeners=[endpoint, "tcp:0.0.0.0:81", "tcp:0.0.0.0:82"])
        events = watch.process(frame)
        self.assertEqual([e["listener"] for e in events], frame["tcp_listeners"][1:])
        self.assertTrue(all("pid" not in e and "image" not in e for e in events))
        self.assertEqual(base["tcp_listeners"], [endpoint])
        self.assertIn("listener_table_unavailable", watch.process(snapshot(5))[0]["reasons"])
        for bad in (None, [endpoint, endpoint], ["tcp:1.2.3.4:65536"], ["tcp:bad:80"], [endpoint] * 513):
            with self.assertRaises(ValueError):
                watch.process(dict(snapshot(6), tcp_listeners=bad))
            with self.assertRaises(ValueError):
                validate_baseline(dict(base, tcp_listeners=bad), "test")

    def test_rejected_metadata_cannot_advance_history_or_change_baseline(self):
        rng = random.Random(319)
        base = reference()
        frozen = encode(base)
        detector = Detector(base)
        detector.process(snapshot(0))
        bad_numbers = [-1, 2**64, False, {}, [], "0", 1.1, float("nan"), float("inf")]
        invalid = {
            **{k: bad_numbers for k in ("pid", "ppid", "start", "euid", "cpu_us", "handles",
                                        "read_bytes", "write_bytes", "rss_bytes", "threads")},
            "name": ["a" * 1025, "\0", "\udfff", 1, None],
            "path": ["a" * 32769, "x\0y", "\ud800", False, None],
            "account": ["a" * 257, "", ["value"]],
            "file_id": ["\0", 0, {}],
            "listeners": [[1], ["a" * 97], "\ud800"],
            "peers": [["p"] * 65, ["bad\0"], [False], {"port": 1}],
        }
        fields = [(k, value) for k, values in invalid.items() for value in values]
        rng.shuffle(fields)
        # Reject each invalid sample, then accept the same sequence with valid
        # metadata. Rejected samples must neither consume a slot nor reset CPU.
        for i, (key, value) in enumerate(fields, 1):
            bad = snapshot(i, **{key: value})
            with self.subTest(field=key, sample=i), self.assertRaises(ValueError):
                detector.process(decode(json.dumps(bad)))
            events = detector.process(snapshot(i, cpu_us=i * 900000))
            self.assertEqual(any("sustained_cpu" in e["reasons"] for e in events), i >= 3)
        self.assertEqual(encode(base), frozen)

    def test_equivalent_json_keys_and_malformed_ancestry(self):
        for text in (r'{"pid":42,"p\u0069d":43}', r'{"row":{"image":"first","\u0069mage":"second"}}'):
            with self.assertRaises(ValueError):
                decode(text)
        rng = random.Random(488)
        for i in range(64):
            data = snapshot(0, path="/bin/sh", name="sh")
            child = data["processes"][0]
            parent = dict(child, pid=1, name="parent", ppid=0, path="/usr/bin/parent",
                          start=rng.choice([None, 12, MAX_U64]))
            data["processes"].append(parent)
            rng.shuffle(data["processes"])
            findings = Detector(reference()).process(data)
            launch = next(e for e in findings if e["pid"] == 42)
            self.assertIsNone(launch["parent"])
            self.assertNotIn("unexpected_shell", launch["reasons"])

    def test_reset_or_missing_counter_breaks_each_rate_window(self):
        rng = random.Random(281)
        base = reference()
        for field, rule, step in [("cpu_us", "sustained_cpu", 950000),
                                  ("read_bytes", "read_shift", 8 * 1024**2),
                                  ("write_bytes", "write_shift", 8 * 1024**2)]:
            for missing in (False, True):
                for _ in range(20):
                    detector = Detector(base)
                    increment = step + rng.randrange(20000)
                    low = rng.randrange(1024)
                    # Two sustained intervals near a counter wrap, then loss or reset.
                    stream = [MAX_U64 - 2 * increment, MAX_U64 - increment, MAX_U64]
                    if missing:
                        stream.append(None)
                    stream.extend(low + n * increment for n in range(4))
                    for index, count in enumerate(stream):
                        events = detector.process(snapshot(index, **{field: count}))
                        reasons = [reason for event in events for reason in event["reasons"]]
                        self.assertEqual(reasons, [rule] if index == len(stream) - 1 else [])


class EventReplay(unittest.TestCase):
    def test_ten_thousand_audit_launches_survive_bounded_reads(self):
        # This exercises parsing and rule evaluation, not kernel capture fidelity.
        body = io.BytesIO()
        info = SimpleNamespace(st_dev=4, st_ino=32, st_size=0)
        _, cursor = os_events._audit_batch(body, info, None)
        for n in range(1, 10001):
            sec, millis = divmod(n * 50, 1000)
            header = f"msg=audit({1700000000 + sec}.{millis:03}:{n}):"
            body.write((f'type=SYSCALL {header} arch=c000003e syscall=59 success=yes '
                        f'ppid=1 pid={n + 10} euid=1000 exe="/tmp/fixture"\n'
                        f'type=EXECVE {header} argc=1 a0="private-argument"\n').encode())
        info.st_size = body.tell()
        rules = EventRules(new_baseline("test", "linux"))
        gaps = Counter()
        seen = []
        while cursor["offset"] < info.st_size:
            rows, following = os_events._audit_batch(body, info, cursor)
            self.assertGreater(following["offset"], cursor["offset"])
            self.assertLessEqual(following["offset"] - cursor["offset"], os_events.MAX_BYTES)
            self.assertNotIn("private-argument", encode([rows, following]))
            if not seen:
                # A poll that never commits must be repeatable exactly.
                self.assertEqual(os_events._audit_batch(body, info, cursor), (rows, following))
            cursor = decode(encode(following))
            for row in rows:
                finding = rules.evaluate(row)
                if finding["event"] == "event_source_gap":
                    gaps[finding["reason"]] += finding["count"]
                    continue
                number = finding["record_id"]
                seen.append(number)
                self.assertEqual(finding["pid"], number + 10)
                self.assertEqual(finding["event_ms"], 1700000000000 + 50 * number)
                self.assertIn("temporary_image", finding["reasons"])
                self.assertEqual(finding["severity"], "high")
        self.assertEqual(set(gaps), {"audit_backlog"})
        self.assertEqual(seen, list(range(1, 10001)))
        self.assertEqual(os_events._audit_batch(body, info, cursor), ([], cursor))


class ServiceFaults(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(closing(Ledger(self.root, ["webhook"])))
        self.now = int(time.time())
        self.tick = time.monotonic()

    def service(self, log, feed=None):
        supervisor = Mock()
        supervisor.stopping.return_value = False
        args = SimpleNamespace(events="windows" if feed else None, interval=5, state=self.root)
        with patch("runtime.EventSource", return_value=feed):
            return Service(args, reference(), "Fixture", supervisor, log, Delivery("fixture", {}))

    def interrupted(self, planned):
        service = self.service(self.log)
        service.args.collector = self.root / "fixture"
        service.args.socket = None
        service.args.once = True
        service.supervisor.shutdown.wait.side_effect = lambda _: setattr(
            service.supervisor.stopping, "return_value", planned)
        with patch("runtime.snapshots", side_effect=EOFError("fixture")):
            result = service.run()
        service.supervisor.shutdown.wait.assert_called_once_with(0.25)
        service.shutdown()
        return result, [row["event"] for row in entries(self.log.db)]

    def test_collector_eof_during_planned_stop_is_quiet(self):
        self.assertEqual(self.interrupted(True), (0, ["monitor_started"]))
        self.assertFalse(self.log.next_delivery("webhook", int(time.time())))

    def test_unexpected_collector_eof_still_queues_a_failure(self):
        result, events = self.interrupted(False)
        self.assertEqual(result, 1)
        self.assertIn("monitor_offline", events)
        self.assertEqual(self.log.next_delivery("webhook", int(time.time()))[0]["counts"],
                         {"monitor_offline": 1})

    def test_slow_tick_and_recovery_survive_an_agent_restart(self):
        q = queue.Queue()
        q.put(b"private")
        with patch("monitor.time.monotonic", side_effect=[0, 0, 16]):
            with self.assertRaises(SnapshotTimeout) as ex:
                next(receive_frames(q, 15, lambda: False))
        service = self.service(self.log)
        service.args.collector = self.root / "fixture"
        service.args.socket = None
        service.args.once = True
        with patch("runtime.snapshots", side_effect=ex.exception):
            self.assertEqual(service.run(), 1)
        service.shutdown()
        event = next(r["evidence"] for r in entries(self.log.db) if r["event"] == "monitor_offline")
        self.assertTrue(event["pending_frame"])
        self.assertEqual(event["longest_tick_ms"], 16000)
        self.assertNotIn("private", str(event))
        restarted = self.service(self.log)
        restarted.accept(snapshot(0))
        self.assertTrue(restarted.offline)
        self.assertFalse(get(self.log.db, "health")["review_ready"])
        restarted.accept(snapshot(1))
        restarted.accept(snapshot(2))
        self.assertFalse(restarted.offline)
        self.assertIsNone(get(self.log.db, "collector_outage"))
        restores = [r for r in entries(self.log.db) if r["event"] == "monitor_restored"]
        self.assertEqual(len(restores), 1)
        self.assertIn("outage_seconds", restores[0]["evidence"])

    def test_partial_coverage_is_visible_with_a_working_listener_table(self):
        service = self.service(self.log)
        service.accept(dict(snapshot(0, peers=None, listeners=None), tcp_listeners=["tcp:0.0.0.0:80"]))
        state = get(self.log.db, "health")
        self.assertEqual(state["tcp_listeners"], 1)
        self.assertIn("Limited socket ownership", state["warnings"])
        self.assertIn("Limited file identities", state["warnings"])
        page = reports.render(self.log.db)
        self.assertIn(b"Socket owners <b>0/1</b>", page)
        self.assertIn(b"TCP listeners <b>1</b>", page)
        self.assertIn(b"I/O counters <b>1/1</b>", page)
        service.accept(snapshot(1, file_id="known"))
        self.assertNotIn("Limited socket ownership", get(self.log.db, "health")["warnings"])
        self.assertNotIn("Limited file identities", get(self.log.db, "health")["warnings"])

    def test_resources_follow_batches_and_flush_once_at_shutdown(self):
        service = self.service(self.log)
        service.accept(snapshot(0))
        service.tick()
        service.accept(dict(snapshot(1, cpu_us=1000000), net_limited=True))
        self.assertFalse(usage.rankings(self.log.db, self.now)["leaders"])
        service.next_flush = 0
        service.accept(snapshot(2, cpu_us=2000000))
        service.next_report = 0
        service.tick()
        self.assertIn(b"100.0%", (self.root/"report.html").read_bytes())
        with patch("reports.usage.rankings", side_effect=AssertionError("duplicate scan")):
            service.next_report = 0
            service.tick()
        service.accept(snapshot(3, cpu_us=3000000))
        service.shutdown()
        self.assertEqual(self.log.db.execute("SELECT sum(cpu_ms) FROM resource_hour").fetchone()[0], 3000)

    def test_lost_permission_alert_retry_and_recovery(self):
        reader = Mock(spec=os_events.EventSource)
        reader.poll.side_effect = [PermissionError("private-path"), OSError("private-path"),
                                   ([], {"fixture": 1})]
        service = self.service(self.log, reader)
        service.poll_events(self.now, self.tick)
        service.accept(snapshot(0))
        self.assertIn("Process event source offline", get(self.log.db, "health")["warnings"])
        service.poll_events(self.now + 29, self.tick + 29)
        self.assertEqual(reader.poll.call_count, 1)
        service.poll_events(self.now + 30, self.tick + 30)
        self.assertIsNone(get(self.log.db, "cursor"))
        service.poll_events(self.now + 60, self.tick + 60)
        service.accept(snapshot(1))
        self.assertNotIn("Process event source offline", get(self.log.db, "health")["warnings"])
        self.assertEqual(get(self.log.db, "cursor"), {"fixture": 1})
        records = list(entries(self.log.db, after=0))
        self.assertEqual([(e["event"], e["hits"]) for e in records],
                         [("source_offline", 1), ("source_restored", 1)])
        self.assertNotIn("private-path", encode(records))

    def test_failed_outbox_insert_rolls_back_cursor_and_findings(self):
        reader = Mock(spec=os_events.EventSource)
        row = dict(event="process_start", image="/tmp/sample", pid=12, ppid=1,
                   record_id=2, euid=1000, event_ms=200)
        reader.poll.side_effect = [([], {"fixture": 1}), ([row], {"fixture": 2}),
                                   ([row], {"fixture": 2})]
        service = self.service(self.log, reader)
        service.poll_events(self.now, self.tick)

        # Fail the last write of the transaction without manipulating the filesystem.
        def deny_pending(action, table, *_):
            if action == sqlite3.SQLITE_INSERT and table == "pending":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self.log.db.set_authorizer(deny_pending)
        with self.assertRaises(sqlite3.DatabaseError):
            service.poll_events(self.now + 1, self.tick + 1)
        self.assertEqual(service.cursor, {"fixture": 1})
        self.log.close()
        with closing(Ledger(self.root, ["webhook"])) as reopened:
            self.assertFalse(list(entries(reopened.db)))
            self.assertFalse(reopened.next_delivery("webhook", self.now + 2))
            recovered = self.service(reopened, reader)
            recovered.poll_events(self.now + 2, self.tick + 2)
            reader.poll.assert_called_with({"fixture": 1})
            self.assertEqual(get(reopened.db, "cursor"), {"fixture": 2})
            self.assertEqual([e["hits"] for e in entries(reopened.db)], [1])
            self.assertEqual(len(reopened.next_delivery("webhook", self.now + 2)), 1)

    def test_new_findings_are_durable_before_coalesced_html_and_high_preempts(self):
        service = self.service(self.log)
        service.accept(snapshot(0))
        service.tick()
        with patch("runtime.time.monotonic", return_value=self.tick):
            service.record([dict(event="anomaly", severity="review", image="test")], self.now)
            self.assertEqual(len(list(entries(self.log.db))), 1)
            self.assertEqual(service.next_report, self.tick+30)
            service.record([dict(event="anomaly", severity="high", image="urgent")], self.now)
            self.assertEqual(service.next_report, self.tick+2)
            self.assertEqual(len(self.log.next_delivery("webhook", self.now+1)), 1)

    def test_container_instance_change_and_replacement_do_not_inherit_trust(self):
        service = self.service(self.log)
        for step, group, version in [(0, "docker 1 2 3", "a"), (1, "docker 1 2 3", "a"),
                                     (2, "docker 4 5 6", "a"), (3, "docker 4 5 6", "b")]:
            service.accept(snapshot(step, isolation=group, file_id=version, privilege="caps:0"))
        service.shutdown()
        rows = list(entries(self.log.db, after=0))
        self.assertEqual([r["hits"] for r in rows], [2, 1, 1])
        self.assertEqual(len({r["evidence"]["scope"] for r in rows}), 3)
        self.assertTrue(all("eligible" not in r["evidence"] for r in rows))

    def test_report_write_failure_degrades_health_without_clobbering_last_report(self):
        service = self.service(self.log)
        service.accept(snapshot(0))
        service.tick()
        path = self.root / "report.html"
        original = path.read_bytes()
        service.next_report = 0
        with patch("reports.atomic_write", side_effect=PermissionError("private-path")):
            service.tick()
        service.accept(snapshot(1))
        self.assertEqual(path.read_bytes(), original)
        self.assertIn("Report unavailable", get(self.log.db, "health")["warnings"])
        service.tick()
        service.accept(snapshot(2))
        self.assertNotIn("Report unavailable", get(self.log.db, "health")["warnings"])
        self.assertNotIn("private-path", encode(get(self.log.db, "health")))

    def test_untrusted_metadata_remains_inert_and_local(self):
        image = '/tmp/</bdi><img src="x" onerror="canary">\n\u202e'
        findings = Detector(reference()).process(snapshot(0, path=image))
        self.log.record(findings, now=self.now)
        page = reports.render(self.log.db, now=self.now).decode()
        self.assertIn("&lt;img", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("\u202e", page)
        self.assertNotIn("canary", encode(export(self.root, 0)))
        pending = self.log.next_delivery("webhook", self.now)
        self.assertTrue(pending)
        self.assertNotIn("canary", encode(pending))

    def test_invalid_remote_pages_cannot_advance_or_create_incidents(self):
        observer = Witness(self.log)
        page = {"version": 1, "stream": "c" * 32, "running": True, "progress": 1,
                "degraded": False, "records": [[1, "anomaly", "high"]]}
        observer.observe(page, self.tick, self.now)
        original = list(entries(self.log.db))
        bad = [True, 1, 0, -1, 1.0, [], {}, "2", 2**63]
        pages = [dict(page, records=[[n, "anomaly", "high"]]) for n in bad]
        pages += [dict(page, records=[[2, "anomaly", "high"], [2, "anomaly", "high"]]),
                  dict(page, records=[[2, "private-name", "high"]]),
                  dict(page, records=[[2, "anomaly", "private-label"]]),
                  dict(page, records=[], progress=False), dict(page, records=[], stream="c" * 33)]
        for malformed in pages:
            with self.assertRaises(ValueError):
                observer.observe(malformed, self.tick + 1, self.now + 1)
            self.assertEqual(observer.after, 1)
            self.assertEqual(get(self.log.db, "remote_id"), 1)
        self.assertEqual(list(entries(self.log.db)), original)


if __name__ == "__main__":
    unittest.main()
