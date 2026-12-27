"""Private resource rankings from the detector's existing interval measurements."""
from hashlib import blake2s
from heapq import heappush, heapreplace
import unicodedata

METRICS = ("cpu_percent", "rss_bytes", "read_bps", "write_bps")
PER_HOUR = 512
HOURS = 7 * 24
HOUR_MS = 3_600_000
TOP = 5
SCHEMA = """
CREATE TABLE IF NOT EXISTS resource_hour(
    hour INTEGER NOT NULL, image BLOB NOT NULL, name TEXT NOT NULL,
    cpu REAL NOT NULL, rss REAL NOT NULL, reads REAL NOT NULL, writes REAL NOT NULL,
    cpu_ms INTEGER NOT NULL, rss_ms INTEGER NOT NULL, read_ms INTEGER NOT NULL, write_ms INTEGER NOT NULL,
    PRIMARY KEY(hour,image)) WITHOUT ROWID;
"""


class Totals:
    __slots__ = ("weighted", "duration", "seen")

    def __init__(self):
        self.weighted = [0.0] * 4
        self.duration = [0] * 4
        self.seen = [None] * 4

    def add(self, metrics, elapsed, frame):
        # Sum concurrent processes, but count their shared interval only once.
        for i, name in enumerate(METRICS):
            metric = metrics.get(name)
            if metric is not None:
                self.weighted[i] += metric.value * elapsed
                if self.seen[i] != frame:
                    self.duration[i] += elapsed
                    self.seen[i] = frame


class Usage:
    def __init__(self):
        self.hours = {}
        self.limited = False
        self.frame = 0

    def observe(self, detector, wall_ms):
        elapsed = detector.interval
        if elapsed is None or not 0 < elapsed <= 45_000:
            return
        self.frame += 1
        # Split the occasional interval straddling a UTC hour.
        start = wall_ms - elapsed
        while start < wall_ms:
            hour = start // HOUR_MS
            end = min(wall_ms, (hour + 1) * HOUR_MS)
            if hour not in self.hours:
                # A minute batch can span at most two hours unless the clock jumps.
                if len(self.hours) >= 2:
                    self.limited = True
                    return
                self.hours[hour] = {}
            bucket = self.hours[hour]
            for (_, _, key, _), state in detector.previous.items():
                totals = bucket.get(key)
                if totals is None:
                    if len(bucket) >= PER_HOUR or len(key) > 512:
                        self.limited = True
                        continue
                    totals = bucket[key] = Totals()
                totals.add(state.metrics, end - start, self.frame)
            start = end


def store(db, usage, now):
    """Merge minute batches in the existing journal transaction, including after restart."""
    current = now // 3600
    db.execute("DELETE FROM resource_hour WHERE hour<?", (current - HOURS + 1,))
    for hour, bucket in usage.hours.items():
        if not current - HOURS < hour <= current:
            continue
        existing = {r[0] for r in db.execute("SELECT image FROM resource_hour WHERE hour=?", (hour,))}

        def rows():
            for key, totals in bucket.items():
                if not any(totals.duration):
                    continue
                image = blake2s(key.encode(), digest_size=16).digest()
                if image not in existing:
                    if len(existing) >= PER_HOUR:
                        usage.limited = True
                        continue
                    existing.add(image)
                name = key.rsplit("/", 1)[-1] or "(unknown)"
                yield hour, image, name[:64], *totals.weighted, *totals.duration

        db.executemany("""INSERT INTO resource_hour VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(hour,image) DO UPDATE SET
            cpu=cpu+excluded.cpu, rss=rss+excluded.rss,
            reads=reads+excluded.reads, writes=writes+excluded.writes,
            cpu_ms=cpu_ms+excluded.cpu_ms, rss_ms=rss_ms+excluded.rss_ms,
            read_ms=read_ms+excluded.read_ms, write_ms=write_ms+excluded.write_ms""", rows())
    if usage.limited:
        db.execute("INSERT OR REPLACE INTO meta VALUES('resource_limit_hour',?)", (str(current),))


def rankings(db, now):
    """Bound both the working set and the private report, independent of program churn."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resource_hour'").fetchone():
        return {}
    hour = now // 3600
    groups = {}
    for period, width in (("-1", 24), ("hour % 24", HOURS)):
        rows = db.execute(f"""SELECT {period} AS slot,image,name,
                sum(cpu)/sum(cpu_ms),sum(rss)/sum(rss_ms),
                sum(reads)/sum(read_ms),sum(writes)/sum(write_ms),
                sum(cpu_ms),sum(rss_ms),sum(read_ms),sum(write_ms)
            FROM resource_hour WHERE hour BETWEEN ? AND ? GROUP BY slot,image""",
                          (hour - width + 1, hour))
        for row in rows:
            slot = row[0]
            if slot not in groups:
                groups[slot] = [[] for _ in METRICS]
            for i, heap in enumerate(groups[slot]):
                value = row[3+i]
                if not value:
                    continue
                if len(heap) < TOP:
                    heappush(heap, (value, row[7+i], row[2], row[1]))
                elif value >= heap[0][0]:
                    item = (value, row[7+i], row[2], row[1])
                    if item > heap[0]:
                        heapreplace(heap, item)
    # Disambiguate same-name programs even if they lead at different hours.
    names = {}
    for boards in groups.values():
        for heap in boards:
            for _, _, name, image in heap:
                if names.setdefault(name, image) != image:
                    names[name] = None
    leaders = []
    for slot in sorted(groups):
        for metric, heap in zip(METRICS, groups[slot]):
            for average, ms, name, image in sorted(heap, reverse=True):
                if names[name] is None:
                    name += " · " + image.hex()[:8]
                leaders.append(dict(hour=slot, metric=metric, program=name,
                                    average=average, seconds=ms/1000))
    limited = db.execute("SELECT v FROM meta WHERE k='resource_limit_hour'").fetchone()
    return dict(leaders=leaders, limited=bool(limited and hour - HOURS < int(limited[0]) <= hour))


LABELS = {"cpu_percent": "CPU", "rss_bytes": "Memory", "read_bps": "Read", "write_bps": "Write"}


def format_value(metric, value):
    if metric == "cpu_percent":
        return "<0.1%" if value < 0.1 else f"{value:,.1f}%"
    unit = "B"
    for prefix in ("KiB", "MiB", "GiB", "TiB"):
        if value < 1024:
            break
        value /= 1024
        unit = prefix
    number = "<0.1" if value < 0.1 else f"{value:,.1f}"
    return f"{number} {unit}" + ("" if metric == "rss_bytes" else "/s")


def duration(seconds):
    if seconds < 60:
        return f"{seconds:g} s"
    if seconds < 3600:
        return f"{seconds/60:.1f} min"
    return f"{seconds/3600:.1f} h"


def display(resources):
    """Validate optional remote data independently of incident availability."""
    if not isinstance(resources, dict):
        return []
    rows = resources.get("leaders")
    if not isinstance(rows, list) or len(rows) > 25 * len(METRICS) * TOP:
        return []
    result = []
    maxima = {}
    counts = {}
    for row in rows:
        if not isinstance(row, dict):
            return []
        hour, metric, name = row.get("hour"), row.get("metric"), row.get("program")
        value, seconds = row.get("average"), row.get("seconds")
        if (type(hour) is not int or not -1 <= hour < 24 or metric not in METRICS
                or not isinstance(name, str) or not 0 < len(name) <= 80
                or any(type(n) not in (float, int) or not 0 < n < 1e30 for n in (value, seconds))):
            return []
        rank = counts.get((hour, metric), 0) + 1
        if rank > TOP:
            return []
        counts[hour, metric] = rank
        maximum = maxima.setdefault((hour, metric), value)
        program = "".join(c if unicodedata.category(c)[0] != "C" else "�" for c in name)
        result.append(dict(hour=hour, metric=LABELS[metric], rank=rank, program=program,
                           share=round(100 * min(value, maximum) / maximum, 2),
                           value=format_value(metric, value), observed=duration(seconds)))
    return result
