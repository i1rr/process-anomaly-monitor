"""Accelerated private fixture for comparing agent writes on the same filesystem.

No native process collection, OS event feed or external delivery. Process counters
also include interpreter I/O. They are not physical device or flash write totals.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from detector import Detector, new_baseline
from ledger import Ledger
from routes import Delivery
import runtime


def counters():
    if os.name == "nt":
        import ctypes
        data = (ctypes.c_ulonglong * 6)()
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        if not api.GetProcessIoCounters(ctypes.c_void_p(-1), ctypes.byref(data)):
            raise ctypes.WinError(ctypes.get_last_error())
        return dict(read=data[3], write=data[4], calls=data[1])
    proc = {k: int(v) for k, v in (line.split(":") for line in
                                  Path("/proc/self/io").read_text().splitlines())}
    return dict(read=proc["rchar"], write=proc["wchar"], calls=proc["syscw"],
                allocated=proc["write_bytes"], cancelled=proc["cancelled_write_bytes"])


WINDOWS = os.name == "nt"
PLATFORM = "windows" if WINDOWS else "linux"


def snapshot(i, mode):
    rows = []
    for pid in range(1, 121):
        label = "app-" + str(pid)
        if mode != "quiet" and pid > 1:
            label = ("cmd" if WINDOWS else "sh") if pid == 2 else "worker-" + str(pid)
        if mode == "churn" and pid == 120:
            label += "-" + str(i // 2)
        name = label + (".exe" if WINDOWS else "")
        rows.append(dict(pid=pid, ppid=int(pid > 1), start=pid, name=name,
                         path=("c:/tools/" if WINDOWS else "/opt/") + name,
                         cpu_us=i*50000, rss_bytes=8192, handles=9, threads=2,
                         read_bytes=i*100, write_bytes=i*10, listeners=[], peers=[],
                         euid=None if WINDOWS else 1000, account="S-1-5-21-77" if WINDOWS else None,
                         file_id=label, privilege="standard" if WINDOWS else "caps:0"))
    return dict(version=2, platform=PLATFORM, seq=i+1, time_ms=i*5000, boot_id="fixture",
                skipped=0, processes=rows)


def trial(root, mode):
    root.mkdir(mode=0o700)
    base = new_baseline("fixture", PLATFORM)
    train = Detector(base, learning=True, clock=lambda: i*5)
    for i in range(12):
        train.process(snapshot(i, "quiet"))
    args = SimpleNamespace(state=root, interval=5, events=None)
    watch = SimpleNamespace(stopping=lambda: False, progress=lambda: None)
    clock = SimpleNamespace(time=lambda: 1700000000 + tick, monotonic=lambda: tick)
    tick = 100
    with closing(Ledger(root)) as log, patch.object(runtime, "time", clock):
        service = runtime.Service(args, base, "fixture", watch, log, Delivery("fixture", {}))
        service.detector.clock = clock.time
        service.accept(snapshot(0, mode))
        service.tick()
        size = sum(p.stat().st_size for p in root.iterdir())
        reports = []
        transactions = []
        publish = runtime.publish

        def write(*args, **kwargs):
            result = publish(*args, **kwargs)
            if not result:
                raise RuntimeError("fixture publication failed")
            reports.append((root / "report.html").stat().st_size)
            return result

        log.db.set_trace_callback(lambda sql: transactions.append(1) if sql == "COMMIT" else None)
        baseline = counters()
        start = time.process_time()
        with patch.object(runtime, "publish", write):
            for i in range(1, 37):
                tick = 100+i*5
                service.accept(snapshot(i, mode))
                tick += 2
                service.tick()
        cpu = time.process_time()-start
        after = counters()
        log.db.set_trace_callback(None)
        hits, high, rows = log.db.execute(
            "SELECT sum(hits),sum(severity='high'),count(*) FROM incident").fetchone()
        if (hits or 0) != (0 if mode == "quiet" else 119*37) or (high or 0) != int(mode != "quiet"):
            raise RuntimeError("incident accounting changed")
        if log.db.execute("SELECT count(*) FROM pending").fetchone()[0]:
            raise RuntimeError("unexpected delivery queue")
        return dict(io={k: v-baseline[k] for k, v in after.items()}, commits=len(transactions),
                    html=len(reports), html_bytes=sum(reports), hits=hits or 0, high=high or 0,
                    rows=rows, cpu_ms=round(cpu*1000, 1),
                    growth=sum(p.stat().st_size for p in root.iterdir()) - size)


if __name__ == "__main__":
    if os.name == "posix":
        os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="monitor-writes-") as tmp:
        print(json.dumps({m: trial(Path(tmp) / m, m) for m in ("quiet", "repeat", "churn")}))
