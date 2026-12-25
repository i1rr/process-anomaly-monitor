"""An optional off-host observer. No incoming network service on either agent."""
from contextlib import closing
import hashlib
import re
import time

from ledger import Ledger, RANK, connect, get, single_writer
from monitor import command, snapshots
from reports import inspect, publish
from routes import CATEGORIES, Delivery, config
from runtime import Supervisor

PAGE = 256
DEADLINE = 180


def export(root, after):
    # Only export program-defined categories, severity and counters. Never forward raw evidence.
    with closing(connect(root, readonly=True)) as db:
        db.execute("BEGIN")
        health = inspect(db)
        records = []
        for r in db.execute("SELECT id,kind,severity FROM incident WHERE id>? ORDER BY id LIMIT ?",
                            (after, PAGE)):
            records.append([r["id"], r["kind"] if r["kind"] in CATEGORIES else "other", r["severity"]])
        page = {"version": 1, "stream": get(db, "stream"), "running": bool(health.get("running")),
                "progress": health.get("progress", 0), "degraded": bool(health.get("warnings")),
                "records": records}
        validate(page, after)
        return page


def validate(page, after):
    if (not isinstance(page, dict) or set(page) !=
            {"version", "stream", "running", "progress", "degraded", "records"} or
            type(page["version"]) is not int or page["version"] != 1 or
            type(page["progress"]) is not int or not 0 <= page["progress"] < 2**63 or
            type(page["running"]) is not bool or type(page["degraded"]) is not bool or
            not isinstance(page["stream"], str) or not re.fullmatch("[a-f0-9]{32}", page["stream"]) or
            not isinstance(page["records"], list) or len(page["records"]) > PAGE):
        raise ValueError("invalid remote status")
    for item in page["records"]:
        if (not isinstance(item, list) or len(item) != 3 or type(item[0]) is not int or
                not after < item[0] < 2**63 or not isinstance(item[1], str) or
                item[1] not in CATEGORIES | {"other"} or not isinstance(item[2], str)
                or item[2] not in RANK):
            raise ValueError("invalid remote observation")
        after = item[0]


def fetch(host, executable, after, *, tick=None):
    # Reuse the SSH command's strict host, forwarding and remote path checks.
    if not host:
        raise ValueError("an SSH host is required")
    cmd = command(executable, host, 1)[:-2] + ["export", "--after", str(after)]
    with snapshots(cmd, 12, tick=tick) as stream:
        page = next(stream, None)
    validate(page, after)
    return page


class Witness:
    def __init__(self, log):
        self.log = log
        self.after = get(log.db, "remote_id", 0)
        self.stream = get(log.db, "remote_stream")
        self.progress = get(log.db, "remote_progress")
        # Persist the observer's own receipt time to avoid granting a fresh grace
        # period on every restart. Use only the monotonic clock during a run.
        self.last_seen = get(log.db, "remote_seen")
        self.changed = time.monotonic()
        if self.last_seen is None:
            self.last_seen = int(time.time())
        else:
            age = int(time.time()) - self.last_seen
            self.changed -= min(age, DEADLINE) if age >= 0 else DEADLINE
        self.offline = get(log.db, "remote_offline", False)
        self.good = 0
        self.warnings = []
        self.report_failed = False

    def _record(self, incidents, now):
        for event in incidents:
            if event["event"] in ("remote_offline", "remote_restored"):
                event.update(source=self.stream, progress=self.progress)
        self.log.record(incidents, {"remote_stream": self.stream, "remote_id": self.after,
                                    "remote_progress": self.progress, "remote_offline": self.offline,
                                    "remote_seen": self.last_seen, "health": self.status(now)}, now)

    def expire(self, tick, now):
        """Run between polls and while waiting for a reply from SSH."""
        if tick - self.changed < DEADLINE:
            return
        self.good = 0
        if not self.offline:
            self.offline = True
            self._record([{"event": "remote_offline", "severity": "high"}], now)

    def observe(self, page, tick, now):
        self.expire(tick, now)
        incidents = []
        self.warnings = []
        backlog = False
        fresh = False
        if page is not None:
            validate(page, self.after)
            records = page["records"]
            if self.stream and self.stream != page["stream"]:
                self.after = 0
                self.progress = page["progress"]
                self.good = 0
                incidents.append({"event": "remote_gap", "severity": "high", "reason": "journal_changed"})
                # Refetch the new stream from its beginning. A stream change
                # alone is not evidence of forward progress.
                records = []
                backlog = True
            elif self.progress is not None and page["progress"] < self.progress:
                self.good = 0
                self.warnings.append("Remote progress regressed")
                incidents.append({"event": "remote_gap", "severity": "high", "reason": "progress_regressed"})
            elif page["progress"] > (self.progress or 0):
                self.progress = page["progress"]
                if page["running"]:
                    self.changed, self.last_seen = tick, now
                    fresh = True
            self.stream = page["stream"]
            if page["degraded"]:
                self.warnings.append("Remote coverage degraded")
                self.good = 0
            backlog |= len(records) == PAGE
            for number, kind, severity in records:
                if number != self.after + 1:
                    incidents.append({"event": "remote_gap", "severity": "high",
                                      "reason": "missing_records", "count": number-self.after-1})
                incidents.append({"event": "remote_alert", "severity": severity, "reason": kind,
                                  "source": self.stream, "remote_id": number})
                self.after = number
        if backlog:
            self.warnings.append("Catching up")
        if page is None:
            self.warnings.append("SSH unavailable")
            self.good = 0
        elif not page["running"]:
            if not self.offline:
                incidents.append({"event": "remote_offline", "severity": "high"})
            self.offline = True
            self.good = 0
        elif self.offline and fresh and not page["degraded"]:
            self.good += 1
            if self.good >= 2:
                self.offline = False
                incidents.append({"event": "remote_restored", "severity": "info"})
        self._record(incidents, now)
        return backlog

    def status(self, now, running=True):
        warnings = list(self.warnings)
        if self.offline:
            warnings.append("Remote progress stopped")
        if self.report_failed:
            warnings.append("Report unavailable")
        return {"running": running, "source": "SSH", "mode": "Independent observer",
                "interval": 30, "warnings": warnings, "time": now,
                "last_remote_id": self.after, "remote_progress": self.progress}

    def report(self, root, now, running=True):
        failed = not publish(root, self.log.db)
        if failed != self.report_failed:
            self.report_failed = failed
            self.log.record(changes={"health": self.status(now, running)}, now=now)


def observe(args):
    label, routes = config(args.routes)
    supervisor = Supervisor()
    target = hashlib.sha256((args.ssh + "\0" + args.remote).encode()).hexdigest()
    if not args.ssh:
        raise ValueError("an SSH host is required")
    command(args.remote, args.ssh, 1)
    with single_writer(args.state), closing(Ledger(args.state, routes)) as log:
        if get(log.db, "target") != target:
            if get(log.db, "health") or get(log.db, "target"):
                raise ValueError("use a new private state directory for each source")
            log.record(changes={"target": target})
        watcher = Witness(log)
        delivery = Delivery(label, routes)

        def tick():
            if supervisor.stopping():
                return True
            now = int(time.time())
            watcher.expire(time.monotonic(), now)
            delivery.tick(log, now)
            return False

        due = 0
        while not tick():
            if time.monotonic() >= due:
                try:
                    page = fetch(args.ssh, args.remote, watcher.after, tick=tick)
                except (OSError, ValueError, EOFError):
                    page = None
                if supervisor.stopping():
                    break
                received, now = time.monotonic(), int(time.time())
                backlog = watcher.observe(page, received, now)
                due = received + (2 if backlog else 30)
                watcher.report(args.state, now)
                supervisor.progress()
            time.sleep(0.5)
        now = int(time.time())
        delivery.tick(log, now, stopping=True)
        log.record(changes={"health": watcher.status(now, False)}, now=now)
        watcher.report(args.state, now, False)
    return 0
