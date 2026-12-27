"""Evaluate process snapshots against an explicitly learned, frozen baseline."""

from collections import Counter, deque
from dataclasses import dataclass, field
from hashlib import blake2s
from ipaddress import ip_address
import math
import random
from statistics import median
import time

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe"}
HIGH = {"deleted_image", "temporary_image", "unexpected_shell", "new_root", "sustained_cpu",
        "new_system", "file_replaced", "restart_burst", "launch_burst", "privilege_changed",
        "new_context"}
SUSPICIOUS = {"identity_changed", "new_listener", "first_network", "launch_rate", "long_lifetime",
              "cpu_shift", "cpu_drift", "memory_shift", "memory_growth", "handle_shift",
              "handle_growth", "thread_shift", "thread_growth", "read_shift", "write_shift"}
MAX_PROCESSES = 32768
MAX_PROFILES = 16384
MAX_RELATIONS = 512
MAX_LEARNED_CHARS = 4 * 1024 * 1024
MAX_SAMPLES = 512 * 1024
MAX_FINDINGS = 512
MAX_RATES = 4096
FIELDS = {"pid", "ppid", "name", "path", "start", "cpu_us", "euid"}
GAUGES = ("rss_bytes", "threads", "handles")
COUNTERS = ("cpu_us", "read_bytes", "write_bytes")
ENDPOINTS = ("listeners", "peers")
EXTRA = {*GAUGES, *COUNTERS, "account", "file_id", "privilege", "isolation", "service", *ENDPOINTS}
HEADERS = {"time_ms", "processes", "platform", "skipped", "version", "seq", "boot_id",
           "net_limited", "truncated", "tcp_listeners"}
MIB = 1024 * 1024
# Metric -> reason prefix, minimum sustained increase, minimum six-step growth.
LIMITS = {"cpu_percent": ("cpu", 15, None), "rss_bytes": ("memory", 64 * MIB, 16 * MIB),
          "threads": ("thread", 8, 6), "handles": ("handle", 64, 32),
          "read_bps": ("read", 4 * MIB, None), "write_bps": ("write", 4 * MIB, None)}
STATS = {*LIMITS, "lifetime_s", "starts_60s"}


def counter(value):
    return type(value) is int and 0 <= value < 2**64


def text(value, limit, *, empty=False):
    if not isinstance(value, str) or len(value) > limit or "\0" in value or (not empty and not value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def valid_listeners(values):
    if not isinstance(values, list) or len(values) > MAX_RELATIONS:
        return False
    for value in values:
        if not text(value, 96) or not value.startswith("tcp:") or "%" in value:
            return False
        host, _, port = value[4:].rpartition(":")
        if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
            return False
        try:
            if host.startswith("[") and host.endswith("]"):
                if ip_address(host[1:-1]).version != 6:
                    return False
            elif ip_address(host).version != 4:
                return False
        except ValueError:
            return False
    return len(set(values)) == len(values)


def validate(frame):
    if (not isinstance(frame, dict) or not frame.keys() <= HEADERS
            or not counter(frame.get("version")) or frame["version"] not in (1, 2)
            or frame.get("platform") not in ("linux", "windows")
            or not counter(frame.get("time_ms")) or not counter(frame.get("skipped"))
            or ("seq" in frame and not counter(frame["seq"]))
            or ("tcp_listeners" in frame and not valid_listeners(frame["tcp_listeners"]))
            or (frame.get("boot_id") is not None and not text(frame["boot_id"], 64))
            or any(type(frame.get(k, False)) is not bool for k in ("net_limited", "truncated"))
            or not isinstance(frame.get("processes"), list)
            or not 1 <= len(frame["processes"]) <= MAX_PROCESSES):
        raise ValueError("invalid or empty snapshot")
    seen = set()
    for p in frame["processes"]:
        if (not isinstance(p, dict) or not FIELDS <= p.keys() <= FIELDS | EXTRA
                or not counter(p["pid"]) or p["pid"] == 0
                or p["pid"] in seen or not counter(p.get("ppid"))
                or any(p.get(k) is not None and not counter(p[k])
                       for k in ("start", "euid", *COUNTERS, *GAUGES))
                or not text(p["path"], 32768, empty=True) or not text(p["name"], 1024, empty=True)
                or ("service" in p and (frame["platform"] != "linux" or p.get("isolation") != "host"
                                        or not text(p["service"], 80) or not p["service"].endswith(".service")))
                or any(p.get(k) is not None and not text(p[k], 256) for k in ("account", "file_id", "privilege", "isolation"))
                or any(p.get(k) is not None and (not isinstance(p[k], list) or len(p[k]) > 64
                       or not all(text(x, 96) for x in p[k])) for k in ENDPOINTS)):
            raise ValueError("invalid process record")
        seen.add(p["pid"])


def image(p, platform):
    # Keep limited visibility distinct from a verified executable path.
    value = p["path"] or "name:" + p["name"]
    if platform == "linux" and (p.get("isolation") or "").startswith(("docker ", "isolated ")):
        return "[" + p["isolation"] + "]" + value
    return value.replace("\\", "/").casefold() if platform == "windows" else value


def parent_image(p, processes, platform, images=None):
    parent = processes.get(p["ppid"])
    if (not parent or parent is p or parent["start"] is None or p["start"] is None
            or parent["start"] > p["start"]):
        return None
    return images[parent["pid"]] if images is not None else image(parent, platform)


def relationship(p, parent, ancestor):
    return [parent, p.get("account"), p.get("euid"), p.get("file_id"), p.get("privilege"),
            ancestor.get("file_id"), ancestor.get("account"), ancestor.get("euid"), ancestor.get("privilege")]


def reasons_for(p, key, parent, profile, sustained, platform, ancestor=None):
    reasons = []
    if profile is None:
        reasons.append("new_image" if p["path"] else "new_name")
        temporary = ("/temp/" in key or "/tmp/" in key) if platform == "windows" else (
            p["path"].startswith(("/tmp/", "/var/tmp/", "/dev/shm/")))
        if p["path"] and temporary:
            reasons.append("temporary_image")
    else:
        if parent and parent not in profile["parents"]:
            reasons.append("new_parent")
        if p["euid"] is not None and profile["uids"] and p["euid"] not in profile["uids"]:
            reasons.append("new_root" if p["euid"] == 0 else "new_user")
        if p.get("account") and profile.get("accounts") and p["account"] not in profile["accounts"]:
            reasons.append("new_system" if p["account"] == "S-1-5-18" else "new_account")
        if (p["path"] and p.get("file_id") and profile.get("file_ids")
                and p["file_id"] not in profile["file_ids"]):
            reasons.append("file_replaced")
        # Old profiles cannot reconstruct these combinations. Never infer an
        # approved tuple by combining attributes of different observations.
        if (not reasons and parent and ancestor and profile.get("contexts") and p.get("file_id")
                and p.get("privilege") and (p.get("account") or p.get("euid") is not None)
                and relationship(p, parent, ancestor) not in profile["contexts"]):
            reasons.append("new_context")
        if (not reasons and parent and not profile.get("contexts")
                and sum(len(profile.get(k, ())) > 1 for k in ("parents", "uids", "accounts", "file_ids")) >= 2):
            reasons.append("unverified_context")

    name = key.rsplit("/", 1)[-1] if p["path"] else p["name"].casefold()
    if name in SHELLS and parent and (profile is None or {"new_parent", "new_context"}.intersection(reasons)):
        reasons.append("unexpected_shell")
    if platform == "linux" and p["path"].endswith(" (deleted)"):
        reasons.append("deleted_image")
    peak = cpu_reference(profile)
    if sustained >= max(80, 1.5 * peak + 10):
        reasons.append("sustained_cpu")
    return reasons


def cpu_reference(profile):
    if not profile:
        return 0
    stats = profile.get("stats", {}).get("cpu_percent")
    if stats and stats["count"] >= 10:
        return max(stats["p90"], stats["median"] + 6 * stats["mad"])
    return profile["peak_cpu"]


def new_baseline(source, platform):
    return {"version": 1, "source": source, "platform": platform, "samples": 0,
            "min_resolved": None, "profiles": {}}


def valid_summary(stats):
    return (isinstance(stats, dict) and stats.keys() == {"count", "median", "mad", "p90"}
            and counter(stats["count"]) and stats["count"] > 0
            and all(type(stats[k]) in (int, float) and 0 <= stats[k] < 2**80
                    for k in ("median", "mad", "p90"))
            and stats["p90"] >= stats["median"])


def validate_baseline(base, source):
    if (not isinstance(base, dict) or not counter(base.get("version")) or base["version"] != 1
            or base.get("source") != source or base.get("platform") not in ("linux", "windows")
            or not counter(base.get("samples")) or base["samples"] < 4
            or not counter(base.get("min_resolved")) or not base["min_resolved"]
            or not counter(base.get("timing_days", 0))
            or ("tcp_listeners" in base and not valid_listeners(base["tcp_listeners"]))
            or ("resolved_reference" in base and not valid_summary(base["resolved_reference"]))
            or not isinstance(base.get("profiles"), dict) or not 1 <= len(base["profiles"]) <= MAX_PROFILES):
        raise ValueError("invalid baseline or different source")
    for key, profile in base["profiles"].items():
        if (not text(key, 3 * 32768) or not isinstance(profile, dict) or "parents" not in profile
                or type(profile.get("required", False)) is not bool
                or not counter(profile.get("launch_weeks", 0)) or profile.get("launch_weeks", 0) > 4
                or not counter(profile.get("launch_observations", 0))
                or not isinstance(profile.get("hours_utc", []), list) or len(profile.get("hours_utc", [])) > 168
                or not all(counter(h) and h < 168 for h in profile.get("hours_utc", []))
                or not isinstance(profile.get("uids"), list) or not all(map(counter, profile["uids"]))
                or len(profile["uids"]) > MAX_RELATIONS
                or type(profile.get("peak_cpu")) not in (int, float)
                or not 0 <= profile["peak_cpu"] < 2**64
                or not isinstance(profile.get("stats", {}), dict)
                or any(k not in STATS or not valid_summary(v) for k, v in profile.get("stats", {}).items())):
            raise ValueError("invalid baseline profile")
        contexts = profile.get("contexts", [])
        if (not isinstance(contexts, list) or len(contexts) > MAX_RELATIONS
                or any(not isinstance(c, list) or len(c) != 9 or not text(c[0], 3 * 32768)
                       or any(c[i] is not None and not counter(c[i]) for i in (2, 7))
                       or any(c[i] is not None and not text(c[i], 256) for i in (1, 3, 4, 5, 6, 8))
                       for c in contexts)):
            raise ValueError("invalid baseline context")
        for name, limit in (("parents", 3 * 32768), ("accounts", 256), ("file_ids", 256),
                            ("listeners", 96), ("peers", 96)):
            items = profile.get(name, [])
            if (not isinstance(items, list) or len(items) > MAX_RELATIONS
                    or not all(text(item, limit) for item in items)):
                raise ValueError("invalid baseline relation")


class Training:
    """Bounded representative samples used only while producing a candidate."""

    def __init__(self):
        self.samples = {}
        self.weeks = {}
        self.size = self.chars = 0
        self.random = random.Random(0)  # Reproducible statistics, never a trust decision.

    def record(self, key, summaries, name, value):
        sample = self.samples.setdefault((key, name), [])
        count = summaries.get(name, {}).get("count", 0) + 1
        if len(sample) < 63:
            if self.size >= MAX_SAMPLES:
                raise ValueError("training sample capacity exceeded")
            sample.append(value)
            self.size += 1
        else:
            i = self.random.randrange(count)
            if i >= len(sample):
                summaries[name]["count"] = count
                return
            sample[i] = value
        ordered = sorted(sample)
        center = median(ordered)
        summaries[name] = {"count": count, "median": center,
                           "mad": median(abs(x - center) for x in ordered),
                           "p90": ordered[math.ceil(len(sample) * 0.9) - 1]}

    def relation(self, profile, name, value):
        items = profile.setdefault(name, [])
        if value is not None and value not in items:
            items.append(value)
            self.chars += len(str(value))
            if len(items) > MAX_RELATIONS or self.chars > MAX_LEARNED_CHARS:
                raise ValueError("baseline exceeds capacity, check process churn")

    def ensure(self, profiles, key):
        if key not in profiles:
            self.chars += len(key)
            if len(profiles) >= MAX_PROFILES or self.chars > MAX_LEARNED_CHARS:
                raise ValueError("baseline exceeds capacity, check process churn")
            profiles[key] = {"parents": [], "uids": [], "peak_cpu": 0}
        return profiles[key]

    def observe(self, profiles, key, p, parent, network, ancestor=None):
        profile = self.ensure(profiles, key)
        self.relation(profile, "parents", parent)
        self.relation(profile, "uids", p["euid"])
        if parent and ancestor and p.get("file_id") and p.get("privilege") and (p.get("account") or p["euid"] is not None):
            self.relation(profile, "contexts", relationship(p, parent, ancestor))
        if p.get("account"):
            self.relation(profile, "accounts", p["account"])
        if p["path"] and p.get("file_id"):
            self.relation(profile, "file_ids", p["file_id"])
        for name, endpoints in network.items():
            profile.setdefault(name, [])
            for value in sorted(endpoints):
                self.relation(profile, name, value)
        return profile

    def launch(self, key, profile, wall, hour):
        self.relation(profile, "hours_utc", hour)
        weeks = self.weeks.setdefault(key, set())
        if len(weeks) < 4:
            weeks.add((wall // 86400 + 3) // 7)  # Epoch was a Thursday.
        profile["launch_weeks"] = len(weeks)
        profile["launch_observations"] = profile.get("launch_observations", 0) + 1


def endpoint_sets(p):
    result = {}
    if p.get("listeners") is not None:
        result["listeners"] = set(p["listeners"])
    if p.get("peers") is not None:
        # Peer ports can be ephemeral on inbound connections. Preserve protocol and address.
        addresses = set()
        for peer in p["peers"]:
            address, _, port = peer.rpartition(":")
            if address.startswith(("tcp:", "udp:")) and port.isdecimal():
                peer = address
            addresses.add(peer)
        result["peers"] = addresses
    return result


def network_changes(network, profile, reasons, evidence):
    if profile and all(profile.get(k) == [] for k in ENDPOINTS) and any(network.values()):
        reasons.append("first_network")
    for name, endpoints in network.items():
        if endpoints and (profile is None or name in profile):
            new = endpoints.difference(profile[name]) if profile else endpoints
            if new:
                reasons.append("new_listener" if name == "listeners" else "new_peer")
                evidence[name] = {"new": sorted(new)[:3], "count": len(new)}


@dataclass(slots=True)
class Metric:
    value: float
    prior: float | None = None
    ewma: float = 0
    count: int = 1
    rising: int = 0
    origin: float = 0

    def add(self, value):
        if value > self.value:
            if not self.rising:
                self.origin = self.value
            self.rising += 1
        else:
            self.rising = 0
        self.ewma += 0.2 * (value - self.ewma)
        self.count += 1
        sustained = min(self.prior, self.value, value) if self.prior is not None else None
        self.prior, self.value = self.value, value
        return sustained


@dataclass(slots=True)
class Instance:
    first_ms: int
    observed_start: bool
    account: str | None = None
    euid: int | None = None
    privilege: str | None = None
    counters: tuple = ()
    metrics: dict = field(default_factory=dict)


def deviations(name, metric, sustained, summary, reasons, evidence):
    if sustained is None or not summary or summary["count"] < 3:
        return
    prefix, minimum, growth = LIMITS[name]
    center = summary["median"]
    upper = max(summary["p90"], center + 6 * summary["mad"])
    threshold = max(upper + minimum / 2, center + minimum, center * 1.5)
    rule = None
    if sustained >= threshold:
        rule = prefix + "_shift"
    elif name == "cpu_percent" and metric.count >= 12:
        threshold = max(upper + 2, center + 5, center * 1.25)
        if min(metric.ewma, sustained) >= threshold:
            rule = "cpu_drift"
    if rule:
        reasons.append(rule)
        evidence[name] = {"minimum_last_3": round(sustained, 2), "median": center,
                          "threshold": round(threshold, 2), "ewma": round(metric.ewma, 2)}
    if (growth and metric.rising >= 6 and metric.value > upper
            and metric.value - metric.origin >= growth):
        reasons.append(prefix + "_growth")
        evidence.setdefault(name, {}).update(before=metric.origin, after=metric.value,
                                              increases=metric.rising, baseline_upper=upper)


def short_label(value):
    if value is None or len(value) <= 512:
        return value
    return value[:448] + "…" + blake2s(value.encode(), digest_size=16).hexdigest()


class Findings:
    """Bound work passed downstream while reserving space for higher severity."""

    def __init__(self):
        self.groups = {name: [] for name in ("high", "suspicious", "review")}
        self.omitted = Counter()

    def add(self, p, key, parent, reasons, evidence):
        severity = ("high" if HIGH.intersection(reasons) else
                    "suspicious" if SUSPICIOUS.intersection(reasons) else "review")
        group = self.groups[severity]
        if len(group) >= MAX_FINDINGS:
            self.omitted[severity] += 1
            return
        event = {"event": "anomaly", "severity": severity, "reasons": reasons, "pid": p["pid"],
                 "image": short_label(key), "parent": short_label(parent), "euid": p["euid"],
                 "path_available": bool(p["path"]), "evidence": evidence, "start": p["start"]}
        if p.get("account"):
            event["account"] = p["account"]
        if "sustained_cpu" in reasons:
            event.update(cpu_percent=evidence["cpu_percent"]["minimum_last_3"],
                         baseline_peak=evidence["cpu_percent"]["reference"])
        group.append(event)

    def listener(self, address):
        # This came from the namespace table. No process attribution is implied.
        self.groups["suspicious"].append({"event": "anomaly", "severity": "suspicious",
                                          "reasons": ["new_namespace_listener"],
                                          "source": "network_namespace", "listener": address})

    def finish(self):
        result = []
        for severity, group in self.groups.items():
            room = MAX_FINDINGS - len(result)
            result.extend(group[:room])
            if len(group) > room:
                self.omitted[severity] += len(group) - room
        if self.omitted:
            result.append({"event": "detection_overflow", "severity": "high",
                           "omitted": sum(self.omitted.values()), "by_severity": dict(self.omitted)})
        return result


class Detector:
    def __init__(self, baseline, *, learning=False, clock=time.time):
        self.base = baseline
        self.clock = clock
        self.learning = learning
        self.training = Training() if learning else None
        self.required = {k for k, p in baseline["profiles"].items() if p.get("required")}
        self.reset()

    def reset(self):
        self.previous = {}
        self.counts = Counter()
        self.rates = {}
        self.absent = Counter()
        self.last_ms = self.interval = self.seq = self.boot = None
        self.first_wall = self.first_ms = None
        self.timing_ok = True
        self.low_visibility = 0

    def _continuity(self, frame):
        now, seq, boot = frame["time_ms"], frame.get("seq"), frame.get("boot_id")
        gaps = []
        if self.last_ms is not None:
            if boot != self.boot:
                gaps.append("boot_changed")
            elif now <= self.last_ms:
                raise ValueError("stale snapshot")
            elif self.seq is not None and seq is not None and seq <= self.seq:
                raise ValueError("stale sequence")
            elif self.interval and now - self.last_ms > max(15000, 3 * self.interval):
                gaps.append("sample_gap")
            if self.seq is not None and seq != self.seq + 1:
                gaps.append("sequence_gap")
        if frame.get("truncated"):
            gaps.append("snapshot_truncated")
        if gaps:
            if self.learning:
                raise ValueError("interrupted or incomplete training data")
            self.reset()
        self.seq, self.boot = seq, boot
        if frame.get("net_limited"):
            gaps.append("network_incomplete")
        return gaps

    def _wall_time(self, now, gaps):
        # Only the observer's receipt time is available. Durations always use monotonic time.
        wall = int(self.clock())
        if self.first_wall is None:
            self.first_wall, self.first_ms = wall, now
        elapsed = (now - self.first_ms) / 1000
        if self.timing_ok and abs(wall - self.first_wall - elapsed) > 120:
            self.timing_ok = False
            if self.base.get("timing_days", 0) >= 28:
                gaps.append("observer_clock_change")
        if self.learning:
            self.base["timing_days"] = int(elapsed // 86400) if self.timing_ok else 0
        utc = time.gmtime(wall)
        return wall, 24 * utc.tm_wday + utc.tm_hour

    def _coverage(self, resolved, counts, gaps):
        reference = self.base.get("resolved_reference", {}).get("median", self.base["min_resolved"]) or 0
        if self.learning:
            if not resolved or (reference and self.base["samples"] >= 3 and resolved < reference / 2):
                raise ValueError("insufficient executable visibility during learning")
            self.base["samples"] += 1
            self.base["min_resolved"] = min(self.base["min_resolved"] or resolved, resolved)
            self.training.record(None, self.base, "resolved_reference", resolved)
            return []
        events = []
        self.low_visibility = self.low_visibility + 1 if resolved < reference / 2 else 0
        if self.low_visibility >= 3:
            events.append({"event": "visibility_drop", "severity": "high", "resolved": resolved,
                           "baseline_min": self.base["min_resolved"], "reference": reference})
        for key in self.required:
            self.absent[key] = 0 if counts[key] else self.absent[key] + 1
        missing = [k for k, n in self.absent.items() if n >= 3]
        if missing:
            gaps.append("required_image_missing")
        if gaps:
            events.append({"event": "coverage_gap", "severity": "high", "reasons": gaps,
                           "missing": [short_label(k) for k in sorted(missing)[:3]],
                           "missing_count": len(missing)})
        return events

    def _starts(self, now, counts, starts, gaps):
        # Only identify a replacement when one instance replaced one instance.
        # Snapshots cannot prove a crash or distinguish every launch from regained visibility.
        if self.last_ms is None:
            return {}
        for key, history in list(self.rates.items()):
            while history and history[0][0] <= now - 60000:
                history.popleft()
            if not history:
                del self.rates[key]
        results = {}
        for key in counts:
            n = starts[key]
            profiles = self.base["profiles"]
            profile = self.training.ensure(profiles, key) if self.learning else profiles.get(key)
            total = recent = n
            replacements = 0
            if n and profile:
                if key not in self.rates and len(self.rates) >= MAX_RATES:
                    if self.learning:
                        raise ValueError("too many active launch windows")
                    if "rate_capacity" not in gaps:
                        gaps.append("rate_capacity")
                    continue
                history = self.rates.setdefault(key, deque())
                replaced = int(self.counts[key] == counts[key] == 1)
                if history and now // 1000 == history[-1][0] // 1000:
                    _, added, changes = history.pop()
                    n += added
                    replaced += changes
                history.append((now, n, replaced))
                total = sum(x[1] for x in history)
                recent = sum(x[1] for x in history if x[0] > now - 10000)
                replacements = sum(x[2] for x in history)
            if self.learning:
                if profile:
                    if not n:
                        total = sum(x[1] for x in self.rates.get(key, ()))
                    self.training.record(key, profile.setdefault("stats", {}), "starts_60s", total)
                continue
            if not n:
                continue
            reference = (profile or {}).get("stats", {}).get("starts_60s", {}).get("p90", 0)
            if replacements >= max(5, 3 * reference):
                rule = "restart_burst"
            elif recent >= max(10, 3 * reference):
                rule = "launch_burst"
            elif total >= max(15, 2 * reference):
                rule = "launch_rate"
            else:
                continue
            results[key] = (rule, {"observed_10s": recent, "observed_60s": total,
                                   "replacements_60s": replacements, "baseline_p90_60s": reference})
        return results

    def _resources(self, state, p, elapsed, key, profile, reasons, evidence):
        values = {name: p.get(name) for name in GAUGES}
        counters = tuple(p.get(name) for name in COUNTERS)
        for i, name in enumerate(("cpu_percent", "read_bps", "write_bps")):
            old = state.counters[i] if state.counters else None
            new = counters[i]
            if old is None or new is None or new < old:
                values[name] = None
            else:
                values[name] = (new - old) * (0.1 if i == 0 else 1000) / elapsed
        state.counters = counters
        sustained_cpu = 0
        for name, value in values.items():
            if value is None:
                state.metrics.pop(name, None)
                continue
            if self.learning:
                self.training.record(key, profile.setdefault("stats", {}), name, value)
            metric = state.metrics.get(name)
            if metric is None:
                state.metrics[name] = Metric(value, ewma=value)
                continue
            sustained = metric.add(value)
            if name == "cpu_percent" and sustained is not None:
                sustained_cpu = sustained
                if self.learning:
                    profile["peak_cpu"] = max(profile["peak_cpu"], math.ceil(sustained))
            if not self.learning and profile:
                deviations(name, metric, sustained, profile.get("stats", {}).get(name), reasons, evidence)
        return sustained_cpu

    def process(self, frame):
        validate(frame)
        platform = frame["platform"]
        if platform != self.base["platform"]:
            raise ValueError("collector platform changed")
        now = frame["time_ms"]
        gaps = self._continuity(frame)
        wall, hour = self._wall_time(now, gaps)
        elapsed = now - self.last_ms if self.last_ms is not None else None
        processes = {p["pid"]: p for p in frame["processes"]}
        # Normalize shared parents once. The same path may be referenced by thousands of children.
        images = {pid: image(p, platform) for pid, p in processes.items()}
        counts = Counter(images.values())
        identities = {pid: (pid, p["start"], images[pid], p.get("file_id"))
                      for pid, p in processes.items() if p["start"] is not None}
        starts = Counter(images[pid] for pid, ident in identities.items() if ident not in self.previous)
        batches = self._starts(now, counts, starts, gaps)
        findings = Findings()
        listeners = frame.get("tcp_listeners")
        if listeners is None:
            if "tcp_listeners" in self.base:
                gaps.append("listener_table_unavailable")
        elif self.learning and not frame.get("net_limited"):
            accepted = self.base.setdefault("tcp_listeners", [])
            combined = set(accepted).union(listeners)
            if len(combined) > MAX_RELATIONS:
                raise ValueError("listener training capacity exceeded")
            self.base["tcp_listeners"] = sorted(combined)
        elif not self.learning and "tcp_listeners" in self.base:
            for address in sorted(set(listeners).difference(self.base["tcp_listeners"])):
                findings.listener(address)
        events = self._coverage(sum(bool(p["path"]) for p in processes.values()), counts, gaps)
        current = {}
        profiles = self.base["profiles"]
        for pid, p in processes.items():
            key = images[pid]
            parent = parent_image(p, processes, platform, images)
            network = endpoint_sets(p)
            if self.learning:
                profile = self.training.observe(profiles, key, p, parent,
                                                {} if frame.get("net_limited") else network, processes.get(p["ppid"]))
            else:
                profile = profiles.get(key)
            reasons, evidence = [], {}
            sustained = 0
            identity = identities.get(pid)
            if identity is not None:
                state = self.previous.get(identity)
                if state is None:
                    state = Instance(now, self.last_ms is not None)
                if ((state.euid is not None and p["euid"] is not None and p["euid"] != state.euid)
                        or (state.account and p.get("account") and p["account"] != state.account)):
                    reasons.append("identity_changed")
                    evidence["previous_identity"] = {"euid": state.euid, "account": state.account}
                    if p["euid"] == 0 and state.euid != 0:
                        reasons.append("new_root")
                    if p.get("account") == "S-1-5-18" and state.account != "S-1-5-18":
                        reasons.append("new_system")
                state.euid, state.account = p["euid"], p.get("account")
                if state.privilege and p.get("privilege") and state.privilege != p["privilege"]:
                    reasons.append("privilege_changed")
                    evidence["previous_privilege"] = state.privilege
                state.privilege = p.get("privilege")
                sustained = self._resources(state, p, elapsed, key, profile, reasons, evidence)
                lifetime = (profile or {}).get("stats", {}).get("lifetime_s")
                duration = (now - state.first_ms) / 1000
                if lifetime and lifetime["count"] >= 3 and duration > max(60, 3 * lifetime["p90"]):
                    reasons.append("long_lifetime")
                    evidence["lifetime_s"] = {"minimum": duration, "baseline_p90": lifetime["p90"]}
                current[identity] = state
                if (profile and p["path"] and self.timing_ok and self.last_ms is not None
                        and identity not in self.previous and starts.pop(key, 0)):
                    if self.learning:
                        self.training.launch(key, profile, wall, hour)
                    elif (self.base.get("timing_days", 0) >= 28 and profile.get("launch_weeks") == 4
                          and profile.get("launch_observations", 0) >= 8 and profile.get("hours_utc")
                          and not any((hour + offset) % 168 in profile["hours_utc"] for offset in (-1, 0, 1))):
                        reasons.append("unusual_time")
                        evidence["hours_utc"] = {"observed": hour, "usual": profile["hours_utc"][:8]}
            if self.learning:
                continue
            basic = reasons_for(p, key, parent, profile, sustained, platform, processes.get(p["ppid"]))
            if "sustained_cpu" in basic:
                reasons = [r for r in reasons if r not in ("cpu_shift", "cpu_drift")]
                evidence["cpu_percent"] = {"minimum_last_3": round(sustained, 1),
                                           "reference": cpu_reference(profile) if profile else None}
            if "file_replaced" in basic:
                evidence["file_id"] = p["file_id"]
            reasons = list(dict.fromkeys(basic + reasons))
            network_changes(network, profile, reasons, evidence)
            if "peers" in evidence:
                # Keep ports as examples for the same three addresses. Ephemeral
                # ports must not split identities or imply connection direction.
                examples = evidence["peers"]["new"]
                ports = [set() for _ in examples]
                for peer in p.get("peers") or ():
                    address, _, port = peer.rpartition(":")
                    if (address in examples and port.isascii() and port.isdecimal()
                            and 1 <= len(port) <= 5 and 0 < int(port) <= 65535):
                        ports[examples.index(address)].add(int(port))
                evidence["peers"]["sample_ports"] = [sorted(values)[:3] for values in ports]
            if key in batches and identity is not None and identity not in self.previous:
                rule, evidence["launches"] = batches.pop(key)
                reasons.append(rule)
            if reasons:
                findings.add(p, key, parent, reasons, evidence)

        if self.learning:
            for identity, state in self.previous.items():
                if identity not in current and state.observed_start:
                    key = identity[2]
                    stats = profiles[key].setdefault("stats", {})
                    self.training.record(key, stats, "lifetime_s", (now - state.first_ms) / 1000)
        self.previous, self.last_ms, self.counts = current, now, counts
        self.interval = elapsed
        if frame.get("truncated"):
            self.reset()
        return events + findings.finish()
