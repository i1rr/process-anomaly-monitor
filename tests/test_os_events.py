"""Synthetic Security and Linux Audit tests. No policy changes or log writes."""

import ctypes as ct
import io
import json
from pathlib import Path
import random
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import os_events as reader


def audit(data, cursor=None, inode=1):
    info = SimpleNamespace(st_size=len(data), st_dev=2, st_ino=inode)
    return reader._audit_batch(io.BytesIO(data), info, cursor)


ROW = (b'type=SYSCALL msg=audit(1739130000.123:7): arch=c000003e syscall=59 success=yes '
       b'exit=0 a0=7f items=2 ppid=1 pid=14 euid=1000 comm="pid=123 fake" '
       b'exe="/usr/bin/sample" key="canary"\n')


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.cursor = audit(b"")[1]

    def test_first_tail_retry_and_resume(self):
        previous = audit(ROW)[1]
        increment = ROW.replace(b":7)", b":8)")
        before = json.dumps(previous)
        events, following = audit(ROW + increment, previous)
        self.assertEqual(json.dumps(previous), before)
        self.assertEqual(audit(ROW + increment, previous), (events, following))
        self.assertEqual(audit(ROW + increment, json.loads(json.dumps(following)))[0], [])
        self.assertEqual(events, [{"event": "process_start", "pid": 14, "ppid": 1, "euid": 1000,
                                   "image": "/usr/bin/sample", "account": None,
                                   "record_id": 8, "event_ms": 1739130000123}])

    def test_never_return_arguments_or_unrelated_fields(self):
        command = b'type=EXECVE msg=audit(1739130000.123:7): argc=1 a0="canary"\n'
        proctitle = command.replace(b"EXECVE", b"PROCTITLE")
        data = command + proctitle + ROW + ROW.replace(b"success=yes", b"success=no")
        events, cursor = audit(data, self.cursor)
        self.assertEqual(len(events), 1)
        self.assertNotIn("canary", json.dumps([events, cursor]))

    def test_architecture_and_escaped_executable(self):
        for arch, call in [(b"40000003", b"358"), (b"c00000b7", b"281"), (b"c00000f3", b"221")]:
            row = ROW.replace(b"c000003e", arch).replace(b"=59", b"=" + call)
            row = row.replace(b'"/usr/bin/sample"', b"2F612062").replace(b"\n", b"\x1dUID=root\n")
            self.assertEqual(audit(row, self.cursor)[0][0]["image"], "/a b")
        rows = ROW.replace(b"=59", b"=231") + ROW.replace(b"=59", b"=60")
        self.assertEqual([e["event"] for e in audit(rows, self.cursor)[0]], ["process_exit"])

    def test_interrupted_and_oversize_lines(self):
        events, partial = audit(ROW[:-1], self.cursor)
        self.assertEqual(events, [])
        self.assertEqual(partial["offset"], 0)
        self.assertEqual(audit(ROW, partial)[0][0]["pid"], 14)
        oversized = b"x" * (reader.MAX_LINE + 1)
        events, partial = audit(oversized, self.cursor)
        self.assertEqual(events[0]["reason"], "audit_oversize")
        self.assertTrue(partial["skip"])
        self.assertEqual(len(audit(oversized + ROW + ROW, partial)[0]), 1)

    def test_rotation_truncation_and_invalid_cursor(self):
        cursor = audit(ROW)[1]
        events, _ = audit(ROW, cursor, inode=5)
        self.assertEqual(events[0]["reason"], "audit_rotation")
        self.assertEqual(events[1]["event"], "process_start")
        for changed in (b"", ROW.replace(b":7)", b":9)") + ROW):
            self.assertEqual(audit(changed, cursor)[0][0]["reason"], "audit_truncation")
        for bad in ({}, "x", dict(cursor, offset=-1), dict(cursor, skip=1), dict(cursor, ino=True)):
            with self.assertRaises(ValueError):
                audit(ROW, bad)

    def test_backlog_keeps_position(self):
        data = ROW * 3
        for option, value in (("MAX_EVENTS", 2), ("MAX_RECORDS", 2), ("MAX_BYTES", len(ROW) * 2 + 9)):
            with patch.object(reader, option, value):
                events, cursor = audit(data, self.cursor)
                self.assertEqual(events[0]["reason"], "audit_backlog")
                self.assertEqual(len(events), 3)
                self.assertEqual(cursor["offset"], len(ROW) * 2)
                self.assertEqual(audit(data, cursor)[0], events[1:2])

    def test_malformed_data_and_loss_counters(self):
        data = (ROW.replace(b"euid=1000", b"pid=3") + ROW.replace(b"euid=1000", b"euid=-1")
                + ROW.replace(b"=59", b"=bad") + ROW.replace(b"/sample", b"/\xff")
                + ROW.replace(b"c000003e", b"bad") + ROW.replace(b"SYSCALL", b"DAEMON_LOST"))
        events, _ = audit(data, self.cursor)
        self.assertEqual({e["reason"]: e["count"] for e in events},
                         {"audit_invalid_record": 4, "audit_unsupported_abi": 1,
                          "audit_daemon_interruption": 1})
        self.assertTrue(all(e["severity"] == "high" for e in events))
        rng = random.Random(89)
        for i in range(250):
            pos = rng.randrange(len(ROW))
            data = ROW[:pos] + rng.randbytes(i) + ROW[pos:]
            records, state = audit(data, self.cursor)
            json.dumps([records, state], allow_nan=False)
            self.assertLessEqual(state["offset"], len(data))

    @unittest.skipUnless(sys.platform == "linux", "Linux descriptor checks")
    def test_linux_file_lifecycle_and_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            log = root / "audit.log"
            log.write_bytes(ROW)
            log.chmod(0o600)
            source = reader.EventSource("audit:" + str(log))
            self.addCleanup(source.close)
            events, cursor = source.poll(None)
            self.assertFalse(events)
            with log.open("ab") as writer:
                writer.write(ROW)
            self.assertEqual(source.poll(cursor)[0][0]["pid"], 14)
            log.chmod(0o622)
            with self.assertRaises(ValueError):
                source.poll(cursor)
            log.chmod(0o600)
            (root / "link").symlink_to(log)
            (root / "alias").symlink_to(root, target_is_directory=True)
            for path in (root / "link", root / "alias" / "audit.log", root):
                with self.assertRaises((OSError, ValueError)):
                    reader.EventSource("audit:" + str(path)).poll(None)
            (root / "hardlink").hardlink_to(log)
            with self.assertRaises(ValueError):
                source.poll(cursor)


class WindowsFixture(reader._Windows):
    def __init__(self):
        self.log = []
        self.closed = 0
        self.projected = []

    def add(self, number, kind, fields=None):
        self.log.append(((number, reader._EPOCH + number * 10000, kind, reader._PROVIDER), fields))

    def events(self, tail, record):
        try:
            if tail:
                yield from self.log[-1:]
            else:
                yield from ((header, event) for header, event in self.log if header[0] >= record)
        finally:
            self.closed += 1

    def _values(self, event, *, process):
        self.projected.append(process)
        if not event:
            raise ValueError("invalid")
        return event


class WindowsTests(unittest.TestCase):
    def setUp(self):
        self.api = WindowsFixture()
        self.api.add(91, 4688)
        self.cursor = self.api.poll(None)[1]
        self.start = ("0x123", "C:/sample.exe", 1, None, "S-1-5-18", "S-1-5-19", "C:/parent.exe")

    def test_tail_resume_and_projection(self):
        self.api.add(92, 4624)
        self.api.add(93, 4688, self.start)
        self.api.add(94, 4689, (None, None, 291, "C:/sample.exe", None, "S-1-5-18", None))
        events, cursor = self.api.poll(self.cursor)
        self.assertEqual(len(self.api.projected), 2)
        self.assertEqual(self.api.closed, 2)
        self.assertEqual(events[0], {"event": "process_start", "pid": 291, "ppid": 1,
                                     "image": "C:/sample.exe", "parent": "C:/parent.exe",
                                     "account": "S-1-5-18", "euid": None, "event_ms": 93, "record_id": 93})
        self.assertEqual(events[1]["event"], "process_exit")
        self.assertIsNone(events[1]["ppid"])
        self.assertEqual(self.api.poll(cursor)[0], [])
        self.assertFalse(any("commandline" in x.lower() for x in reader._PROCESS))

    def test_bad_cursor_and_replaced_log(self):
        for bad in (dict(self.cursor, record=-1), dict(self.cursor, ticks=None), {"source": "audit"}):
            with self.assertRaises(ValueError):
                self.api.poll(bad)
        self.api.log.clear()
        self.api.add(1, 1102)
        self.api.add(2, 4688, self.start)
        events, cursor = self.api.poll(self.cursor)
        self.assertEqual([e.get("reason") for e in events],
                         ["windows_stale_bookmark", "windows_audit_interruption", None])
        self.assertEqual(cursor["record"], 2)

    def test_backlog_and_gaps(self):
        self.api.add(92, 4688, self.start)
        self.api.add(93, 4688, self.start)
        self.api.add(95, 4688)
        with patch.object(reader, "MAX_EVENTS", 1):
            events, cursor = self.api.poll(self.cursor)
        self.assertEqual(events[0]["reason"], "windows_backlog")
        self.assertEqual(cursor["record"], 92)
        events, _ = self.api.poll(cursor)
        self.assertEqual([e.get("reason") for e in events],
                         ["windows_sequence_gap", "windows_invalid_record", None])

    def test_native_values_reject_bad_pointers_and_types(self):
        buf = ct.create_string_buffer(64)
        pointer = ct.addressof(buf)

        def variant(kind, raw, limit=64):
            struct.pack_into("<QII", buf, 0, raw, 0, kind)
            return reader._variant(buf, limit, 0)

        self.assertEqual(variant(6, 4688), 4688)
        buf[16:24] = "ABC\0".encode("utf-16-le")
        self.assertEqual(variant(1, pointer + 16), "ABC")
        buf[16:28] = bytes.fromhex("010100000000000512000000")
        self.assertEqual(variant(19, pointer + 16), "S-1-5-18")
        for kind, raw, limit in ((19, pointer + 16, 27), (1, pointer - 2, 64),
                                 (1, pointer + 64, 64), (128, 0, 64)):
            with self.assertRaises(ValueError):
                variant(kind, raw, limit)

    @unittest.skipUnless(sys.platform == "win32", "Windows native API")
    def test_native_projection_context_lifecycle(self):
        # This checks the configured XPath selectors without opening Security.
        for _ in range(10):
            api = reader._Windows()
            api.close()
            api.close()

    def test_invalid_spec(self):
        for spec in ("", "cmd ", "audit:relative", "audit:/a/../other", "audit:/x//y", "audit:/a\0"):
            with self.assertRaises(ValueError):
                reader.EventSource(spec)


if __name__ == "__main__":
    unittest.main()
