"""Synthetic Python detector + SQLite replay. No real process scans or network calls.

Run python tests/benchmark.py for the quick smoke workload, --ci for more cycles
or --seconds 259200 for a 72-hour mixed run. Durations over 60 s use real 5 s
pacing to limit disk writes and CPU load. The other scenarios run once per invocation.
"""
import argparse
from collections import deque
from contextlib import closing
import gc
import json
import math
import os
from pathlib import Path
import sqlite3
from statistics import median
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from detector import Detector, MIB, new_baseline, validate_baseline
from ledger import Ledger, decode, encode, get, single_writer
from usage import Usage, rankings


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


if sys.platform == "win32":
    import ctypes as ct
    from ctypes import wintypes as wt

    class Counters(ct.Structure):
        _fields_ = [("cb", wt.DWORD), ("faults", wt.DWORD), ("peak", ct.c_size_t),
                    ("resident", ct.c_size_t), ("rest", ct.c_size_t * 6)]

    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wt.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = (wt.HANDLE, ct.POINTER(Counters), wt.DWORD)
    kernel.GetProcessHandleCount.argtypes = (wt.HANDLE, ct.POINTER(wt.DWORD))

    def resources():
        proc = kernel.GetCurrentProcess()
        memory = Counters(cb=ct.sizeof(Counters))
        count = wt.DWORD()
        if not (kernel.K32GetProcessMemoryInfo(proc, ct.byref(memory), memory.cb)
                and kernel.GetProcessHandleCount(proc, ct.byref(count))):
            raise ct.WinError(ct.get_last_error())
        return memory.resident, memory.peak, count.value

else:
    import resource

    def resources():
        pages = int(Path("/proc/self/statm").read_text(encoding="ascii").split()[1])
        return (pages * os.sysconf("SC_PAGE_SIZE"), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                len(os.listdir("/proc/self/fd")))


def disk(root):
    return sum(p.stat().st_size for p in root.iterdir() if p.is_file())


def p95(samples):
    return round(sorted(samples)[math.ceil(0.95 * len(samples)) - 1], 3)


def row(pid, path):
    return dict(pid=pid, ppid=1 if pid > 1 else 0, start=pid, path=path, name=path.rsplit("/", 1)[1],
                euid=1000, account=None, file_id=f"1:{pid % 16}", cpu_us=0, rss_bytes=16 * MIB,
                threads=4, handles=20, read_bytes=0, write_bytes=0, listeners=[], peers=[])


def workers(count):
    return "".join("," + encode(row(i, f"/opt/worker-{i % 16}")) for i in range(2, count + 1))


def packet(number, tail, cpu_us=0, interval=5):
    leader = row(1, "/opt/service")
    leader["cpu_us"] = cpu_us
    head = encode(dict(platform="linux", version=2, skipped=0, net_limited=False, truncated=False,
                       boot_id="fixture", seq=number + 1, time_ms=1000 * interval * number))
    return (head[:-1] + ',"processes":[' + encode(leader) + tail + "]}").encode("ascii")


def trained(tail):
    base = new_baseline("fixture", "linux")
    trainer = Detector(base, learning=True, clock=lambda: i * 5)
    for i in range(12):
        trainer.process(decode(packet(i, tail, i * 50000)))
    validate_baseline(base, "fixture")
    return base


class Measurements:
    def __init__(self):
        self.latency = deque(maxlen=4096)
        self.usage = Usage()
        self.rss = deque(maxlen=4096)
        self.wall_ns = self.cpu_ns = self.frames = 0

    def replay(self, detector, store, data, i):
        start = time.perf_counter_ns()
        cpu = time.process_time_ns()
        events = detector.process(decode(data))
        self.usage.observe(detector, i * 5000)
        changes = None
        if i % 12 == 0:
            changes = {"checkpoint": i, "resources": self.usage}
            self.usage = Usage()
        store.record(events, changes, now=i * 5)
        self.cpu_ns += time.process_time_ns() - cpu
        elapsed = time.perf_counter_ns() - start
        self.wall_ns += elapsed
        self.latency.append(elapsed / 1e6)
        self.rss.append(resources()[0] / MIB)
        self.frames += 1
        return events

    def report(self):
        mean = self.cpu_ns / self.frames / 1e6
        return {"frames": self.frames, "cpu_mean_ms": round(mean, 3),
                "estimated_core_pct_at_5s": round(mean / 50, 3),
                "wall_p95_ms": p95(self.latency), "resident_p95_mib": p95(self.rss),
                "percentile_window_frames": len(self.rss)}


def steady(root, count):
    tail = workers(count)
    detector = Detector(trained(tail), clock=lambda: i * 5)
    stats = Measurements()
    with single_writer(root), closing(Ledger(root)) as store:
        for i in range(3):
            detector.process(decode(packet(i, tail)))
        initial = disk(root)
        # Aggregate enough CPU ticks for the coarse Windows process clock.
        while stats.frames < 24 or (stats.wall_ns < 300_000_000 and stats.frames < 256):
            i = stats.frames + 3
            events = stats.replay(detector, store, packet(i, tail), i)
            check(not events, "unexpected alert during steady replay")
        check(get(store.db, "checkpoint") is not None, "missing SQLite checkpoint")
        check(rankings(store.db, i * 5)["leaders"], "missing resource averages")
        result = dict(stats.report(), rows=count, growth_bytes=disk(root) - initial)
    check(result["wall_p95_ms"] < 5000, "steady replay exceeded one entire polling interval")
    return result


def quality():
    base = trained("")
    result = {}
    for name, pct, expected in (
            ("single_spike", [1, 100] + [1] * 20, None),
            ("sustained", [35] * 12, "cpu_shift"),
            ("gradual", list(range(1, 12)) + [11] * 20, "cpu_drift")):
        detector = Detector(base, clock=lambda: i * 5)
        i = cpu = 0
        detector.process(decode(packet(0, "")))
        first = None
        for i, load in enumerate(pct, 1):
            cpu += load * 50000
            events = detector.process(decode(packet(i, "", cpu)))
            if events and first is None:
                first = i * 5
                check(expected in events[0]["reasons"] if expected else False, "unexpected replay finding")
        check((first is None) == (expected is None), "missing replay finding")
        result[name + "_first_finding_s"] = first
    return result


def burst(root, single):
    # One over-capacity frame and twenty in-capacity frames exercise different failure modes.
    detector = Detector(trained(""), clock=lambda: i * 3)
    size = 10000 if single else 500
    timings = []
    with single_writer(root), closing(Ledger(root, ["fixture"])) as store:
        initial = disk(root)
        for i, start in enumerate(range(2, 10002, size)):
            tail = "".join("," + encode(row(pid, f"/tmp/job-{pid}")) for pid in range(start, start + size))
            data = packet(i, tail, interval=3)
            check(len(data) <= 8 * MIB, "synthetic input exceeds the frame bound")
            begin = time.perf_counter()
            findings = detector.process(decode(data))
            store.record(findings, {"checkpoint": i}, now=i * 3)
            timings.append((time.perf_counter() - begin) * 1000)
        retained = store.db.execute("SELECT count(*) FROM incident WHERE kind='anomaly'").fetchone()[0]
        loss = sum(decode(r[0])["omitted"] for r in store.db.execute(
            "SELECT body FROM incident WHERE kind IN ('detection_overflow','incident_overflow')"))
        check(retained + loss == 10000, "silent loss under burst")
        check(loss > 0 if single else loss == 0, "unexpected overflow policy")
        batch = store.next_delivery("fixture", 60)
        check(len(batch) == len(timings), "missing urgent summaries")
        check(sum(m["counts"]["anomaly"] for m in batch) == retained, "incorrect urgent count")
        check("/tmp/" not in encode(batch), "process metadata in delivery queue")
        store.delivered("fixture", batch, False, 60)
        after = disk(root)
    with single_writer(root), closing(Ledger(root, ["fixture"])) as reopened:
        check(get(reopened.db, "checkpoint") == i, "lost incident checkpoint on restart")
        check(not reopened.next_delivery("fixture", 64), "lost retry delay")
        # Jump forward one synthetic day without a successful send.
        retried = reopened.next_delivery("fixture", 86460)
        check({m["id"] for m in batch} == {m["id"] for m in retried}, "lost pending work on restart")
        reopened.delivered("fixture", retried, True, 86460)
        pending = reopened.db.execute("SELECT count(*) FROM pending").fetchone()[0]
        check(pending == 0, "acknowledged messages remained queued")
    return {"frames": len(timings), "inputs": 10000, "retained": retained, "explicitly_omitted": loss,
            "growth_bytes": after - initial, "summaries_retried_after_24h": len(batch), "pending_after_ack": pending,
            "queue_payload_bytes": len(encode(batch)), "wall_total_ms": round(sum(timings), 3),
            "process_peak_mib_so_far": round(resources()[1] / MIB, 3)}


def mixed(root, seconds, frames=None):
    tail = workers(500)
    detector = Detector(trained(tail), clock=lambda: i * 5)
    stats = Measurements()
    paced = frames is None and seconds > 60
    cpu = i = pending_peak = 0
    with single_writer(root), closing(Ledger(root, ["fixture"])) as store:
        initial = disk(root)
        gc.collect()
        _, _, handles = resources()
        threads = threading.active_count()
        start = time.monotonic()
        warm, final = [], deque(maxlen=16)
        while (i < frames if frames is not None else time.monotonic() - start < seconds):
            phase = i % 24
            cpu += (92 if 8 <= phase <= 11 else 1) * 50000
            events = stats.replay(detector, store, packet(i, tail, cpu), i)
            check(bool(events) == (10 <= phase <= 11), "missed load or failed return to baseline")
            if phase < 8:
                final.append(stats.rss[-1])
                if len(warm) < 16:
                    warm.append(stats.rss[-1])
            batch = store.next_delivery("fixture", 5 * i)
            if batch:
                pending_peak = max(pending_peak, len(batch))
                store.delivered("fixture", batch, phase != 10, 5 * i)
            i += 1
            if paced:
                time.sleep(max(0, min(start + seconds, start + i * 5) - time.monotonic()))
        gc.collect()
        delta = resources()[2] - handles
        drift = median(final) - median(warm)
        check(delta <= 4 and threading.active_count() <= threads, "resource count growth")
        check(drift < 32, "excessive resident memory drift")
        check(not get(store.db, "undeliverable", 0), "queue limit reached")
        pending = store.db.execute("SELECT count(*) FROM pending").fetchone()[0]
        check(pending <= 1, "delivery queue grew during recovery")
        return dict(stats.report(), paced=paced, duration_s=round(time.monotonic() - start, 3),
                    cycles=i // 24, simulated_seconds=5*i,
                    steady_resident_drift_mib=round(drift, 3), handle_or_fd_delta=delta,
                    growth_bytes=disk(root) - initial, max_due_batch=pending_peak, pending_at_end=pending)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--ci", action="store_true", help="run the mixed workload for 15 seconds")
    mode.add_argument("--frames", type=int, help="replay this many five-second frames without sleeping")
    mode.add_argument("--seconds", type=int, default=3, help="mixed replay duration, default 3 seconds")
    args = parser.parse_args()
    if args.frames is not None and args.frames < 24:
        parser.error("frames must include at least one full 24-frame cycle")
    if args.seconds < 1:
        parser.error("--seconds must be positive")
    if os.name == "posix":
        os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="monitor-replay-") as tmp:
        root = Path(tmp)
        report = {
            "scope": "Synthetic v2 JSON decode, detector and SQLite. Excludes native sampling and transport.",
            "memory_scope": "Whole benchmark process including fixtures and Python runtime",
            "platform": sys.platform, "python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version,
            "steady": [steady(root / str(n), n) for n in (100, 500, 2000)],
            "quality": quality(),
            "burst_20_batches": burst(root / "batches", False),
            "burst_single_frame": burst(root / "overflow", True),
            "mixed_500": mixed(root / "mixed", 15 if args.ci else args.seconds, args.frames),
        }
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
