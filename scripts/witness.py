"""An optional off-host observer. No incoming network service on either agent."""
from contextlib import closing
import hashlib
import re
import time

from ledger import Ledger, RANK, connect, get, single_writer
from monitor import command, snapshots
from reports import publish
from routes import CATEGORIES, Delivery, config
from runtime import Supervisor

PAGE = 256


def export(root, after):
    # Only export program-defined categories, severity and counters. Never forward raw evidence.
    with closing(connect(root, readonly=True)) as db:
        db.execute("BEGIN")
        health = get(db, "health", {})
        records = []
        for r in db.execute("SELECT id,kind,severity FROM incident WHERE id>? ORDER BY id LIMIT ?",
                            (after, PAGE)):
            records.append([r["id"], r["kind"] if r["kind"] in CATEGORIES else "other", r["severity"]])
        return {"version": 1, "stream": get(db, "stream"), "running": bool(health.get("running")),
                "progress": health.get("time", 0), "degraded": bool(health.get("warnings")),
                "records": records}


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


def fetch(host, executable, after):
    # Reuse the SSH command's strict host, forwarding and remote path checks.
    cmd = command(executable, host, 1)[:-2] + ["export", "--after", str(after)]
    with snapshots(cmd, 12) as stream:
        page = next(stream)
    validate(page, after)
    return page


class Witness:
    def __init__(self, log):
        self.log = log
        self.after = get(log.db, "remote_id", 0)
        self.stream = get(log.db, "remote_stream")
        self.progress = get(log.db, "remote_progress")
        self.changed = time.monotonic()
        self.offline = get(log.db, "remote_offline", False)
        self.good = 0
        self.warnings = []

    def observe(self, page, tick, now):
        incidents = []
        self.warnings = []
        backlog = False
        if page is not None:
            validate(page, self.after)
            if self.stream and self.stream != page["stream"]:
                self.after = 0
                self.progress = None
                incidents.append({"event": "remote_gap", "severity": "high", "reason": "journal_changed"})
                page["records"] = []
                backlog = True
            self.stream = page["stream"]
            if self.progress != page["progress"] and page["running"]:
                self.progress = page["progress"]
                self.changed = tick
            if page["degraded"]:
                self.warnings.append("Remote coverage degraded")
            backlog |= len(page["records"]) == PAGE
            for number, kind, severity in page["records"]:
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
        if tick - self.changed >= 180 or (page and not page["running"]):
            if not self.offline:
                incidents.append({"event": "remote_offline", "severity": "high"})
            self.offline = True
            self.good = 0
        elif page is not None and self.offline and self.changed == tick:
            self.good += 1
            if self.good >= 2:
                self.offline = False
                incidents.append({"event": "remote_restored", "severity": "info"})
        if self.offline:
            self.warnings.append("Remote progress stopped")
        self.log.record(incidents, {"remote_stream": self.stream, "remote_id": self.after,
                                    "remote_progress": self.progress, "remote_offline": self.offline,
                                    "health": self.status(now)}, now)
        return backlog

    def status(self, now, running=True):
        return {"running": running, "source": "SSH", "mode": "Independent observer",
                "interval": 30, "warnings": self.warnings, "time": now,
                "last_remote_id": self.after, "remote_progress": self.progress}


def observe(args):
    label, routes = config(args.routes)
    supervisor = Supervisor()
    target = hashlib.sha256((args.ssh + "\0" + args.remote).encode()).hexdigest()
    command(args.remote, args.ssh, 1)
    with single_writer(args.state), closing(Ledger(args.state, routes)) as log:
        if get(log.db, "target") != target:
            if get(log.db, "health") or get(log.db, "target"):
                raise ValueError("use a new private state directory for each source")
            log.record(changes={"target": target})
        watcher = Witness(log)
        delivery = Delivery(label, routes)
        due = 0
        while not supervisor.stopping():
            if time.monotonic() >= due:
                try:
                    page = fetch(args.ssh, args.remote, watcher.after)
                except (OSError, ValueError, EOFError):
                    page = None
                tick = time.monotonic()
                backlog = watcher.observe(page, tick, int(time.time()))
                due = tick + (2 if backlog else 30)
                publish(args.state, log.db)
                supervisor.progress()
            delivery.tick(log, int(time.time()))
            time.sleep(0.5)
        log.record(changes={"health": watcher.status(int(time.time()), False)})
        publish(args.state, log.db)
    return 0
