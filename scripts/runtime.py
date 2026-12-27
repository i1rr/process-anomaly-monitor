"""Service loop, source reconciliation, health reporting and bounded incident batching."""
from collections import OrderedDict, deque
import ctypes
import hashlib
import os
import secrets
import signal
import socket
import threading
import time

from attribution import command_context
from detector import Detector, HIGH, image, reasons_for, short_label
from ledger import Ledger, get, identity, MAX_BATCH, single_writer
from monitor import SnapshotTimeout, command, snapshots
from os_events import EventSource
from qualification import Trial
import provenance
from reports import publish
from reviews import bind, digest, sample_workloads
from routes import Delivery, config
from usage import Usage


class Supervisor:
    def __init__(self):
        self.shutdown = threading.Event()
        self.ready = False
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: self.shutdown.set())
        self.stop_event = self.health_event = None
        if os.name == "nt" and "PAM_STOP_HANDLE" in os.environ:
            ctypes.windll.kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            ctypes.windll.kernel32.SetEvent.argtypes = [ctypes.c_void_p]
            self.stop_event = ctypes.c_void_p(int(os.environ.pop("PAM_STOP_HANDLE")))
            self.health_event = ctypes.c_void_p(int(os.environ.pop("PAM_HEALTH_HANDLE")))

    def stopping(self):
        if self.stop_event and ctypes.windll.kernel32.WaitForSingleObject(self.stop_event, 0) == 0:
            self.shutdown.set()
        return self.shutdown.is_set()

    def progress(self):
        if self.health_event:
            if not ctypes.windll.kernel32.SetEvent(self.health_event):
                raise RuntimeError("failed to signal service supervisor")
        address = os.environ.get("NOTIFY_SOCKET") if os.name == "posix" else None
        if address:
            if address.startswith("@"):
                address = "\0" + address[1:]
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                sock.sendto(b"WATCHDOG=1" if self.ready else b"READY=1\nWATCHDOG=1", address)
        self.ready = True


class EventRules:
    def __init__(self, base):
        self.base = base
        self.launches = OrderedDict()

    def evaluate(self, record):
        if record["event"] == "event_source_gap":
            self.launches.clear()
            return record
        platform = self.base["platform"]
        proc = dict(record, path=record["image"], name=record["image"])
        key = image(proc, platform)
        pid, now = proc["pid"], proc["event_ms"]
        parent = record.get("parent")
        if parent and platform == "windows":
            parent = parent.replace("\\", "/").casefold()
        if record["event"] == "process_exit":
            return None
        # Do not infer a parent from a bare PID. Event feeds can miss PID reuse.
        label = short_label(key)
        history = self.launches.setdefault(label, deque(maxlen=128))
        self.launches.move_to_end(label)
        if len(self.launches) > 4096:
            self.launches.popitem(last=False)
        if history and history[-1] > now:
            history.clear()
        while history and history[0] < now - 10000:
            history.popleft()
        history.append(now)
        profile = self.base["profiles"].get(key)
        reasons = reasons_for(proc, key, parent, profile, 0, platform)
        reference = (profile or {}).get("stats", {}).get("starts_60s", {}).get("p90", 0)
        if len(history) >= max(10, 3 * reference):
            reasons.append("launch_burst")
        if not reasons:
            return None
        return {"event": "anomaly", "source": "process_event", "reasons": reasons,
                "severity": "high" if HIGH.intersection(reasons) else "review",
                "euid": proc.get("euid"), "account": proc.get("account"),
                "pid": pid, "image": label, "parent": short_label(parent),
                "event_ms": now, "record_id": record["record_id"], "starts_10s": len(history)}


class Service:
    def __init__(self, args, base, mode, supervisor, ledger, delivery):
        self.args = args
        self.detector = Detector(base)
        self.event_rules = EventRules(base)
        self.supervisor, self.log, self.delivery = supervisor, ledger, delivery
        self.feed = EventSource(args.events) if args.events else None
        self.feed_key = hashlib.sha256((args.events or "").encode()).hexdigest()
        self.cursor = (get(ledger.db, "cursor") if self.feed and
                       get(ledger.db, "source_id") == self.feed_key else None)
        self.next_poll = self.next_health = self.next_delivery = 0
        self.next_report = self.next_flush = 0
        self.next_verification = 0
        self.verifier = None
        self.verification_failed = False
        self.next_learning = 0
        self.usage = Usage()
        self.resource_cache = {}
        self.last_sample = None
        self.feed_failed = False
        self.feed_gap = 0
        self.progress = get(ledger.db, "health", {}).get("progress", 0)
        self.trial = Trial(getattr(args, "version", "unknown"), args.interval)
        self.report_failed = False
        self.pending, self.recent = {}, set()
        self.health = {"running": True, "interval": args.interval, "mode": mode,
                       "source": args.events.split(":")[0] if self.feed else "Snapshots only",
                       "channels": sorted(delivery.routes), "starts": 0, "exits": 0}
        self.outage = get(ledger.db, "collector_outage")
        self.offline, self.valid_frames = self.outage is not None, 0
        self.last_clock = time.time() - time.monotonic()
        self.policy = digest([get(ledger.db, "stream"), base, self.feed_key, args.interval,
                              getattr(args, "socket", None)])
        self.session = secrets.token_hex(16)
        self.episodes = {}
        self.high_water = get(ledger.db, "health", {}).get("high_water", 0)

    def record(self, events, now, changes=None, *, repeats=()):
        if self.log.record(events, changes, now, repeats=repeats):
            # Commit immediately. The inbox reads SQLite directly. Bound HTML
            # rebuilds during churn without delaying a newly opened high.
            delay = 2 if self.log.urgent_opened else 30
            self.next_report = min(self.next_report, time.monotonic() + delay)

    def poll_events(self, now, tick):
        if not self.feed or tick < self.next_poll:
            return
        self.next_poll = tick + 1
        try:
            rows, cursor = self.feed.poll(self.cursor)
        except (OSError, ValueError):
            if not self.feed_failed:
                self.record([{"event": "source_offline", "severity": "high"}], now)
                self.next_health = 0
            self.feed_failed = True
            self.next_poll = tick + 30
            return
        events = []
        if self.feed_failed:
            self.feed_failed = False
            self.next_health = 0
            events.append({"event": "source_restored", "severity": "info"})
        for row in rows:
            kind = row["event"]
            if kind == "event_source_gap":
                self.feed_gap = tick + 120
            else:
                self.health["starts" if kind == "process_start" else "exits"] += 1
            result = self.event_rules.evaluate(row)
            if result:
                events.append(result)
        if events or cursor != self.cursor:
            self.record(events, now, {"cursor": cursor, "source_id": self.feed_key})
            self.cursor = cursor

    def verify_local_packages(self):
        try:
            result = provenance.verify(self.args.state)
            self.verification_failed = bool(result["failed"])
        except (OSError, ValueError, OverflowError, RecursionError):
            self.verification_failed = True

    def tick(self):
        if self.supervisor.stopping():
            return True
        now, tick = int(time.time()), time.monotonic()
        self.poll_events(now, tick)
        if tick >= self.next_verification:
            self.next_verification = tick + 86400
            if ((self.args.state / "packages.json").is_file() and
                    (not self.verifier or not self.verifier.is_alive())):
                self.verifier = threading.Thread(target=self.verify_local_packages, daemon=True)
                self.verifier.start()
        if tick >= self.next_delivery:
            self.delivery.tick(self.log, now)
            self.next_delivery = tick + 1
        if tick >= self.next_report and self.last_sample:
            self.report_failed = not publish(self.args.state, self.log.db, resource_cache=self.resource_cache)
            self.next_report = tick + 60
        return False

    def accept(self, frame):
        wall, tick = time.time(), time.monotonic()
        now = int(wall)
        events = self.detector.process(frame)
        offset = wall - tick
        clock_change = abs(offset - self.last_clock) > 30
        if clock_change:
            events.append({"event": "clock_change", "severity": "high"})
            self.next_health = 0
        self.last_clock = offset
        self.valid_frames += 1
        restored = self.offline and self.valid_frames >= 2
        if restored:
            self.offline = False
            self.next_health = 0
            events.append({"event": "monitor_restored", "severity": "info",
                           "outage_seconds": max(0, now - self.outage)})
            self.outage = None
        self.last_sample = tick
        self.progress += 1
        rows = frame["processes"]
        warnings = []
        if self.report_failed:
            warnings.append("Report unavailable")
        if self.verification_failed:
            warnings.append("Check package references and installed files")
        if not self.detector.base["samples"]:
            warnings.append("No approved baseline")
        if self.offline:
            warnings.append("Recovering")
        if self.feed_failed:
            warnings.append("Process event source offline")
        if tick < self.feed_gap:
            warnings.append("Recent event source gap")
        if frame.get("truncated"):
            warnings.append("Snapshot truncated")
        visible_network = sum(p.get("peers") is not None for p in rows)
        visible_files = sum(p.get("file_id") is not None for p in rows)
        if visible_network * 2 < len(rows):
            warnings.append("Limited socket ownership")
        if visible_files * 2 < len(rows):
            warnings.append("Limited file identities")
        if frame.get("net_limited"):
            warnings.append("Network coverage limited")
        if any(e["event"] in ("visibility_drop", "coverage_gap", "detection_overflow") for e in events):
            warnings.append("Coverage gap")
        if any(now - start > 60 for start in self.delivery.busy.values()):
            warnings.append("Delivery worker delayed")
        if now < self.high_water:
            warnings.append("Clock behind checkpoint")
        self.high_water = max(self.high_water, now)
        complete = (not self.offline and not self.feed_failed and tick >= self.feed_gap
                    and now >= self.high_water and not frame.get("truncated") and not frame.get("net_limited")
                    and not any(e["event"] != "anomaly" for e in events))
        if not complete:
            self.session = secrets.token_hex(16)
        bind(events, frame, self.policy, self.session, complete)
        # A changed context followed by a return to the old one must reopen
        # a one-time classification even inside the ordinary cooldown.
        current = {}
        for event in events:
            if event.get("run"):
                run = event["run"]
                previous = self.episodes.get(run)
                # A falling CPU rate within one continuous episode cannot
                # exceed a previously reviewed ceiling. A higher band can.
                if previous and "cpu_band" in event and previous[0][0] == event["scope"]:
                    event["cpu_band"] = max(event["cpu_band"], previous[0][1])
                mark = (event["scope"], event.get("cpu_band"), event.get("parent_start"))
                continuing = previous and previous[0] == mark
                if continuing and event.get("launch") != previous[2]:
                    # A command ending is not another launch. Retain the
                    # opening sample until a new child or uncertainty appears.
                    launch = event.get("launch")
                    if (launch and previous[2] and not launch["unresolved"]
                            and launch["launcher_pid"] == previous[2]["launcher_pid"]
                            and launch.get("service") == previous[2].get("service")
                            and launch.get("script_hint") == previous[2].get("script_hint")
                            and all(p in previous[2]["commands"] for p in launch["commands"])):
                        event["launch"] = previous[2]
                    else:
                        continuing = False
                episode = previous[1] if continuing else secrets.token_hex(8)
                event["episode"] = episode
                if event.get("eligible") == "session":
                    event["scope"] = digest([event["scope"], episode])
                current[run] = (mark, episode, event.get("launch"))
                if event.get("launch"):
                    launch = event["launch"]
                    event["scope"] = digest([event["scope"], command_context(launch)])
        self.episodes = current
        revision = get(self.log.db, "review_revision", 0)
        ready = complete and bool(self.detector.base["samples"])
        breaks = self.trial.breaks
        self.trial.sample(self.log.db, now, tick, rows, ready, warnings)
        if self.trial.breaks != breaks:
            self.next_health = 0
        live_cpu = sorted(e["episode"] for e in events if e.get("eligible") == "session")
        if (revision != self.health.get("review_revision") or ready != self.health.get("review_ready")
                or live_cpu != self.health.get("live_cpu")):
            self.next_health = 0
        update = {}
        if restored:
            update["collector_outage"] = None
        # Socket visibility and alert severity do not affect resource counters.
        if (not clock_change and now >= self.high_water and not self.offline
                and self.detector.interval and self.detector.interval <= 3 * self.args.interval * 1000):
            self.usage.observe(self.detector, int(wall * 1000))
        if complete and tick >= self.next_learning and self.detector.interval:
            update["workloads"] = sample_workloads(self.detector, frame, self.policy, events)
            self.next_learning = tick + 300
        if tick >= self.next_health or warnings != self.health.get("warnings"):
            if (warnings != self.health.get("warnings")
                    or revision != self.health.get("review_revision")
                    or ready != self.health.get("review_ready")):
                self.next_report = 0
            self.health.update(time=now, visible=len(rows), skipped=frame["skipped"],
                               review_policy=self.policy, review_revision=revision, review_ready=ready,
                               review_session=self.session, live_cpu=live_cpu, high_water=self.high_water,
                               limited=sum(not p["path"] for p in rows),
                               network_visible=visible_network, file_identity_visible=visible_files,
                               isolated=sum((p.get("isolation") or "").startswith(("isolated ", "docker ")) for p in rows),
                               docker=sum((p.get("isolation") or "").startswith("docker ") for p in rows),
                               scoped_network=sum((p.get("isolation") or "").startswith(("isolated ", "docker "))
                                                  and p.get("peers") is not None for p in rows),
                               handles_visible=sum(p.get("handles") is not None for p in rows),
                               io_visible=sum(p.get("read_bytes") is not None for p in rows),
                               tcp_listeners=len(frame["tcp_listeners"]) if "tcp_listeners" in frame else None,
                               progress=self.progress, warnings=warnings, running=True)
            update["health"] = self.health
            update["field"] = self.trial.snapshot()
            self.next_health = tick + 60
        # Store the first occurrence immediately. Fold recurring observations into minute totals.
        flush = []
        rollover = tick >= self.next_flush
        if rollover:
            if self.usage.hours:
                update["resources"] = self.usage
            self.recent.clear()
        for event in events:
            key = identity(event)
            if key not in self.recent or len(self.pending) >= MAX_BATCH:
                flush.append(event)
                if len(self.recent) < MAX_BATCH:
                    self.recent.add(key)
            else:
                count = self.pending.get(key, {}).get("count", 0)
                if event["event"] == "detection_overflow":
                    count = self.pending.get(key, {}).get("omitted", 0)
                    self.pending[key] = dict(event, omitted=count + event["omitted"])
                else:
                    self.pending[key] = dict(event, count=count + 1, observed_at=now)
        if flush or update or (rollover and self.pending):
            self.record(flush, now, update, repeats=self.pending.values() if rollover else ())
            if "resources" in update:
                self.usage = Usage()
                self.resource_cache.clear()
        if rollover:
            self.pending.clear()
            self.next_flush = tick + 60
        self.supervisor.progress()

    def run(self):
        delay = 1
        cmd = command(str(self.args.collector.absolute()), None, self.args.interval)
        prev = get(self.log.db, "health")
        events = [{"event": "monitor_started", "severity": "info"}]
        if prev and prev.get("running"):
            events.append({"event": "restart_gap", "severity": "high", "last_progress": prev["time"]})
        self.record(events, int(time.time()))
        while not self.supervisor.stopping():
            try:
                with snapshots(cmd, max(15, 3*self.args.interval), tick=self.tick,
                               endpoint=self.args.socket) as stream:
                    for frame in stream:
                        self.accept(frame)
                        delay = 1
                        if self.args.once:
                            return 0
            except (EOFError, OSError, ValueError) as exc:
                # With socket activation systemd can stop the native sampler
                # just before SIGTERM reaches the observer. Allow one poll
                # interval for that stop request before declaring an outage.
                if isinstance(exc, (EOFError, ConnectionError)):
                    self.supervisor.shutdown.wait(0.25)
                if self.supervisor.stopping():
                    return 0
                if isinstance(exc, OSError) and exc.errno is not None:
                    raise
                self.detector.reset()
                self.valid_frames = 0
                self.next_health = 0
                if not self.offline:
                    self.offline = True
                    self.outage = int(time.time())
                    self.health.update(time=self.outage, warnings=["Collector offline"], review_ready=False)
                    fault = dict(event="monitor_offline", severity="high", reason=type(exc).__name__,
                                 progress=self.progress, interval=self.args.interval)
                    if self.last_sample is not None:
                        fault["since_sample_ms"] = round(1000 * (time.monotonic() - self.last_sample))
                    if isinstance(exc, SnapshotTimeout):
                        fault.update(exc.timings)
                    self.record([fault], self.outage, {"health": self.health, "collector_outage": self.outage})
                    publish(self.args.state, self.log.db)
                if self.args.once:
                    return 1
                end = time.monotonic() + delay
                while time.monotonic() < end and not self.tick():
                    time.sleep(0.25)
                delay = min(delay * 2, 30)
        return 0

    def shutdown(self):
        if self.feed:
            self.feed.close()
        now = int(time.time())
        self.delivery.tick(self.log, now, stopping=True)
        self.health.update(running=False, time=now, progress=self.progress)
        self.record(list(self.pending.values()), now, {"health": self.health, "resources": self.usage})
        publish(self.args.state, self.log.db)


def run(args, base, mode):
    label, routes = config(args.routes)
    with single_writer(args.state):
        log = Ledger(args.state, routes)
        try:
            if get(log.db, "target"):
                raise ValueError("an independent observer requires a separate state directory")
            service = Service(args, base, mode, Supervisor(), log, Delivery(label, routes))
            rc = service.run()
            service.shutdown()
            return rc
        finally:
            log.close()
