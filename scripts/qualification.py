"""Private field measurements for one uninterrupted run of a frozen candidate."""
from collections import Counter, deque
import math
import os
from statistics import median

from detector import HIGH, SUSPICIOUS
from ledger import DAY, decode, get

WEEK = 7 * DAY
GAUGES = ("rss_bytes", "threads", "handles")
# These existing scope limitations still require a separate coverage assessment.
SCOPE = {"Limited socket ownership", "Limited file identities"}


class Trial:
    """One bounded pair of ten-minute windows, sampled with the existing snapshots."""

    def __init__(self, version, interval):
        self.version, self.interval = version, interval
        self.width = math.ceil(600 / interval)
        self.pid = os.getpid()
        self.breaks = 0
        self.start = None

    def sample(self, db, now, tick, rows, ready, warnings):
        good = ready and not set(warnings).difference(SCOPE)
        if self.start is not None:
            delta = tick - self.previous
            if (not good or not 0 < delta <= 2 * self.interval or now < self.last
                    or abs((now - self.start) - (tick - self.origin)) > 2):
                self.breaks += 1
                self.start = None
        if not good:
            return
        if self.start is None:
            self.start, self.origin = now, tick
            self.after = db.execute("SELECT coalesce(max(id),0) FROM incident").fetchone()[0]
            self.before_high = get(db, "high_opened", 0)
            self.max_gap = self.samples = self.scoped = 0
            self.first, self.recent = [], deque(maxlen=self.width)
        else:
            self.max_gap = max(self.max_gap, delta)
        self.previous, self.last = tick, now
        self.samples += 1
        self.scoped += int(bool(warnings))
        if tick - self.origin >= 300:
            proc = next((p for p in rows if p["pid"] == self.pid), {})
            point = tuple(proc.get(k) for k in GAUGES)
            if len(self.first) < self.width:
                self.first.append(point)
            self.recent.append(point)

    def snapshot(self):
        if self.start is None:
            return {"version": self.version, "breaks": self.breaks}

        def summary(points):
            if len(points) < self.width:
                return {}
            return {k: median(series) for k, series in zip(GAUGES, zip(*points))
                    if None not in series}

        return dict(version=self.version, breaks=self.breaks, start=self.start, last=self.last,
                    interval=self.interval,
                    elapsed_s=int(min(self.last - self.start, self.previous - self.origin)),
                    after=self.after, before_high=self.before_high, samples=self.samples,
                    limited_samples=self.scoped, max_gap_ms=round(self.max_gap * 1000),
                    initial=summary(self.first), recent=summary(self.recent))


def review_counts(db, trial, trustworthy):
    # Count journal incidents once, independent of the UI grouping or report page.
    # An investigation is unresolved unless a human explicitly confirms the finding.
    counts, rules = Counter(), {}
    stop = min(trial["last"] + 1, trial["start"] + WEEK)
    rows = db.execute("""SELECT i.body,i.kind,i.first,d.action,d.reason,d.stamp FROM incident i
          LEFT JOIN decision d ON d.rev=(SELECT max(rev) FROM decision
             WHERE incident=i.id AND action IN ('expected','investigate','undo','defer'))
          WHERE i.id>? AND i.id<=? AND i.severity='high'""", (trial["after"], trial["through"]))
    retained = 0
    for row in rows:
        retained += 1
        if not trial["start"] <= row["first"] < stop:
            continue
        label = "unresolved"
        if trustworthy and row["stamp"] is not None and row["stamp"] >= row["first"]:
            if row["action"] == "expected":
                label = "false_high"
            elif row["action"] == "investigate" and row["reason"].startswith("Confirmed: "):
                if row["reason"].removeprefix("Confirmed: ").strip():
                    label = "confirmed"
        counts[label] += 1
        codes = set(decode(row["body"]).get("reasons", [])) & (HIGH | SUSPICIOUS)
        for code in codes or {"other"}:
            rules.setdefault(code, Counter())[label] += 1
    missing = trial["through_high"] - trial["before_high"] - retained
    return dict(high=sum(counts.values()), false_high=counts["false_high"],
                confirmed=counts["confirmed"], unresolved=counts["unresolved"],
                missing_high_since_start=missing, by_rule=rules)


def field_summary(db, status, trustworthy):
    trial = get(db, "field", {})
    result = {k: trial[k] for k in ("version", "breaks", "start", "last", "interval", "elapsed_s", "samples",
              "max_gap_ms", "limited_samples", "initial", "recent") if k in trial}
    holds = []
    result["holds"] = holds
    if ("start" not in trial or not status.get("running") or not status.get("review_ready")
            or not 0 <= status["age"] <= 120 or status["time"] != trial.get("last")
            or set(status["warnings"]).difference(SCOPE)):
        holds.append("incomplete_coverage")
    if not trustworthy:
        holds.append("review_integrity")
    if "start" not in trial or not get(db, "reviews_enabled"):
        holds.append("no_sample_window")
        return result
    if trial["elapsed_s"] < 3 * DAY:
        holds.append("under_72_hours")
    if trial["elapsed_s"] < WEEK:
        holds.append("under_seven_days")
    if (trial["samples"] < 1 + trial["elapsed_s"] // (2 * status["interval"])
            or trial["max_gap_ms"] > 2000 * status["interval"]):
        holds.append("insufficient_samples")
    drift = {k: trial["recent"][k] - trial["initial"][k] for k in GAUGES
             if k in trial["recent"] and k in trial["initial"]}
    result["agent_drift"] = drift
    if len(drift) != len(GAUGES):
        holds.append("missing_resource_data")
    elif drift["rss_bytes"] > 5 * 1024 * 1024 or drift["threads"] > 0 or drift["handles"] > 0:
        holds.append("investigate_growth")
    counts = result["week"] = review_counts(db, trial, trustworthy)
    if counts["missing_high_since_start"] != 0:
        holds.append("missing_high_evidence")
    if counts["unresolved"]:
        holds.append("unresolved_high")
    if counts["false_high"] > 1:
        holds.append("false_high_budget")
    return result
