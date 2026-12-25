"""Evaluate process snapshots against an explicitly learned, frozen baseline."""

import math

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe"}
HIGH = {"deleted_image", "temporary_image", "unexpected_shell", "new_root", "sustained_cpu"}
MAX_PROCESSES = 32768
MAX_PROFILES = 16384
MAX_RELATIONS = 512
MAX_LEARNED_CHARS = 4 * 1024 * 1024
FIELDS = {"pid", "ppid", "name", "path", "start", "cpu_us", "euid"}


def counter(value):
    return type(value) is int and 0 <= value < 2**64


def validate(frame):
    if (not isinstance(frame, dict) or not counter(frame.get("version")) or frame["version"] != 1
            or frame.get("platform") not in ("linux", "windows")
            or not counter(frame.get("time_ms")) or not counter(frame.get("skipped"))
            or not isinstance(frame.get("processes"), list)
            or not 1 <= len(frame["processes"]) <= MAX_PROCESSES):
        raise ValueError("invalid or empty snapshot")
    seen = set()
    for p in frame["processes"]:
        if (not isinstance(p, dict) or p.keys() != FIELDS or not counter(p["pid"]) or p["pid"] == 0
                or p["pid"] in seen or not counter(p.get("ppid"))
                or any(k not in p or (p[k] is not None and not counter(p[k]))
                       for k in ("start", "cpu_us", "euid"))
                or any(not isinstance(p[k], str) or len(p[k]) > 32768 or "\0" in p[k]
                       for k in ("path", "name")) or len(p["name"]) > 1024):
            raise ValueError("invalid process record")
        seen.add(p["pid"])


def image(p, platform):
    # Keep limited visibility distinct from a verified executable path.
    value = p["path"] or "name:" + p["name"]
    return value.replace("\\", "/").casefold() if platform == "windows" else value


def parent_image(p, processes, platform):
    parent = processes.get(p["ppid"])
    if (not parent or parent is p or parent["start"] is None or p["start"] is None
            or parent["start"] > p["start"]):
        return None
    return image(parent, platform)


def reasons_for(p, key, parent, profile, sustained, platform):
    reasons = []
    if profile is None:
        reasons.append("new_image" if p["path"] else "new_name")
        temporary = ("/temp/" in key or "/tmp/" in key) if platform == "windows" else (
            key.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")))
        if p["path"] and temporary:
            reasons.append("temporary_image")
    else:
        if parent and parent not in profile["parents"]:
            reasons.append("new_parent")
        if p["euid"] is not None and profile["uids"] and p["euid"] not in profile["uids"]:
            reasons.append("new_root" if p["euid"] == 0 else "new_user")

    name = key.rsplit("/", 1)[-1] if p["path"] else p["name"].casefold()
    if name in SHELLS and parent and (profile is None or "new_parent" in reasons):
        reasons.append("unexpected_shell")
    if platform == "linux" and p["path"].endswith(" (deleted)"):
        reasons.append("deleted_image")
    peak = profile["peak_cpu"] if profile else 0
    if sustained >= max(80, 1.5 * peak + 10):
        reasons.append("sustained_cpu")
    return reasons


def new_baseline(source, platform):
    return {"version": 1, "source": source, "platform": platform, "samples": 0,
            "min_resolved": None, "profiles": {}}


def validate_baseline(base, source):
    if (not isinstance(base, dict) or base.get("version") != 1 or base.get("source") != source
            or base.get("platform") not in ("linux", "windows")
            or not counter(base.get("samples")) or base["samples"] < 4
            or not counter(base.get("min_resolved")) or not base["min_resolved"]
            or not isinstance(base.get("profiles"), dict) or not 1 <= len(base["profiles"]) <= MAX_PROFILES):
        raise ValueError("invalid baseline or different source")
    for profile in base["profiles"].values():
        if (not isinstance(profile, dict) or not isinstance(profile.get("parents"), list)
                or len(profile["parents"]) > MAX_RELATIONS or not all(isinstance(x, str) for x in profile["parents"])
                or not isinstance(profile.get("uids"), list) or not all(map(counter, profile["uids"]))
                or len(profile["uids"]) > MAX_RELATIONS
                or type(profile.get("peak_cpu")) not in (int, float)
                or not 0 <= profile["peak_cpu"] < 2**64):
            raise ValueError("invalid baseline profile")


class Detector:
    def __init__(self, baseline, *, learning=False):
        self.base = baseline
        self.learning = learning
        self.learned_chars = 0
        self.reset()

    def reset(self):
        self.previous = {}
        self.last_ms = None
        self.low_visibility = 0

    def process(self, frame):
        validate(frame)
        platform = frame["platform"]
        if platform != self.base["platform"]:
            raise ValueError("collector platform changed")
        now = frame["time_ms"]
        if self.last_ms is not None and now <= self.last_ms:
            raise ValueError("stale snapshot")
        processes = {p["pid"]: p for p in frame["processes"]}
        resolved = sum(bool(p["path"]) for p in processes.values())
        events = []
        if self.learning:
            if not resolved:
                raise ValueError("no readable executable paths")
            self.base["samples"] += 1
            self.base["min_resolved"] = min(self.base["min_resolved"] or resolved, resolved)
        else:
            poor = resolved < self.base["min_resolved"] / 2
            self.low_visibility = self.low_visibility + 1 if poor else 0
            if self.low_visibility >= 3:
                events.append({"event": "visibility_drop", "severity": "high", "resolved": resolved,
                               "baseline_min": self.base["min_resolved"]})

        current = {}
        profiles = self.base["profiles"]
        for p in processes.values():
            key = image(p, platform)
            parent = parent_image(p, processes, platform)
            # A reused PID or exec must never inherit the previous image's CPU history.
            identity = (p["pid"], p["start"], key)
            window = []
            if p["start"] is not None and p["cpu_us"] is not None:
                if identity in self.previous:
                    old_cpu, old_window = self.previous[identity]
                    delta = p["cpu_us"] - old_cpu
                    if delta >= 0:
                        percent = delta / ((now - self.last_ms) * 10)
                        window = old_window[-2:] + [percent]
                current[identity] = (p["cpu_us"], window)
            sustained = min(window) if len(window) == 3 else 0
            if self.learning:
                if key not in profiles:
                    self.learned_chars += len(key)
                profile = profiles.setdefault(key, {"parents": [], "uids": [], "peak_cpu": 0})
                if parent and parent not in profile["parents"]:
                    profile["parents"].append(parent)
                    self.learned_chars += len(parent)
                if p["euid"] is not None and p["euid"] not in profile["uids"]:
                    profile["uids"].append(p["euid"])
                    self.learned_chars += 10
                if (len(profiles) > MAX_PROFILES or self.learned_chars > MAX_LEARNED_CHARS
                        or max(len(profile["parents"]), len(profile["uids"])) > MAX_RELATIONS):
                    raise ValueError("baseline exceeds capacity, check process churn")
                profile["peak_cpu"] = max(profile["peak_cpu"], math.ceil(sustained))
                continue

            profile = profiles.get(key)
            reasons = reasons_for(p, key, parent, profile, sustained, platform)
            if reasons:
                event = {"event": "anomaly", "severity": "high" if HIGH.intersection(reasons) else "review",
                         "reasons": reasons, "pid": p["pid"], "image": key, "parent": parent,
                         "euid": p["euid"], "path_available": bool(p["path"])}
                if "sustained_cpu" in reasons:
                    event.update(cpu_percent=round(sustained, 1),
                                 baseline_peak=profile["peak_cpu"] if profile else None)
                events.append(event)
        self.previous, self.last_ms = current, now
        return events
