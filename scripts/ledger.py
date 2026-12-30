"""Private journal. The collector owns observations. Review transactions append decisions."""
from contextlib import contextmanager
import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import tempfile
import time

from monitor import private_file, unique_fields
from attribution import same_launch, shell_only
import usage

MAX_ROWS = 32768
MAX_PENDING = 8192  # Independent quota for each destination.
MAX_BATCH = 512
MAX_NOTICES = 16
MAX_DETAILS = 4096
DAY = 86400
HISTORY = 30 * DAY
COOLDOWN = 600
RANK = {"info": 0, "review": 1, "suspicious": 2, "high": 3}
DB_NAME = "incidents.sqlite3"


def private_dir(path, create=False):
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("state directory must be a real directory")
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("use a private directory owned by the service account (0700)")


def read_private(path, limit):
    private_file(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                not os.path.samestat(info, path.lstat())):
            raise ValueError("file changed while opening")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("file exceeds size limit")
    return raw


def atomic_write(path, data):
    private_dir(path.parent)
    if path.exists() or path.is_symlink():
        private_file(path)
    f = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    tmp = Path(f.name)
    try:
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


@contextmanager
def single_writer(root):
    private_dir(root, create=True)
    path = root / ".lock"
    if path.exists() or path.is_symlink():
        private_file(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("state is already in use") from exc
        yield
    finally:
        os.close(fd)


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def decode(value):
    return json.loads(value, object_pairs_hook=unique_fields)


def identity(event):
    # Count repeat observations across respawns without retaining long identity text.
    keys = ("event", "image", "parent", "account", "euid", "reasons", "reason", "source",
            "severity", "remote_id")
    if "listener" in event:
        keys += ("listener",)
    if event.get("scope"):
        keys += ("scope", "run", "cpu_band", "eligible", "episode", "parent_start")
    elif event.get("source") == "process_event":
        keys += ("record_id", "event_ms")
    return hashlib.sha256(encode([event.get(k) for k in keys]).encode()).hexdigest()


def details(event):
    # The journal already stores the batch time and hit count in typed columns.
    if "observed_at" in event and "count" in event:
        event = {k: v for k, v in event.items() if k not in ("observed_at", "count")}
    data = encode(event)
    if len(data) <= MAX_DETAILS:
        return data
    brief = {"details_truncated": True}
    for field in ("event", "image", "parent", "pid", "severity", "reason"):
        if field in event:
            v = event[field]
            brief[field] = v[:72] if isinstance(v, str) else v
    brief["reasons"] = [r[:40] for r in event.get("reasons", [])[:6]]
    data = encode(brief)
    return data if len(data) <= MAX_DETAILS else encode({"details_truncated": True})


def compact(events):
    groups = {}
    omitted = 0
    anomalies = 0
    for event in events:
        key = identity(event)
        count = min(max(event.get("count", 1), 1), 2**31)
        if event["event"] in ("detection_overflow", "incident_overflow"):
            count = event.get("omitted", count)
        finding = event["event"] in ("anomaly", "remote_alert")
        if key in groups:
            groups[key][1] += count
        elif ((finding and anomalies < MAX_BATCH) or
              (not finding and len(groups) - anomalies < MAX_NOTICES)):
            groups[key] = [event, count]
            anomalies += int(finding)
        else:
            omitted += count
    if omitted:
        event = {"event": "incident_overflow", "severity": "high", "omitted": omitted}
        groups[identity(event)] = [event, omitted]
    return groups


def connect(root, readonly=False, *, review=False):
    private_dir(root)
    path = root / DB_NAME
    for suffix in ("", "-journal", "-wal", "-shm"):
        p = Path(str(path) + suffix)
        if p.exists() or p.is_symlink():
            private_file(p)
    if not readonly and not review and not path.exists():
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    mode = "ro" if readonly else "rw"
    db = sqlite3.connect(path.absolute().as_uri() + "?mode=" + mode, uri=True, timeout=2)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        if hasattr(db, "setconfig"):
            db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2**20)
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1) or ((readonly or review) and version != 1):
            raise ValueError("unsupported or uninitialized database")
        if readonly:
            db.execute("PRAGMA query_only=ON")
            return db
        if not review and db.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
            raise ValueError("database failed integrity check")
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA synchronous=EXTRA")
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={256 * 1024 * 1024 // page_size}")
        if version == 0:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
                CREATE TABLE incident(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT NOT NULL,
                    first INTEGER NOT NULL, last INTEGER NOT NULL, hits INTEGER NOT NULL,
                    severity TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL);
                CREATE INDEX recent ON incident(fingerprint,id);
                CREATE INDEX by_time ON incident(last,id,severity);
                CREATE TABLE pending(
                    id TEXT PRIMARY KEY, channel TEXT NOT NULL, created INTEGER NOT NULL,
                    due INTEGER NOT NULL, attempts INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE INDEX delivery ON pending(channel,due);
                PRAGMA user_version=1;
                COMMIT;
            """)
        return db
    except BaseException:
        db.close()
        raise


def get(db, key, default=None):
    row = db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
    return decode(row[0]) if row else default


def put(db, key, value):
    db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, encode(value)))


def entries(db, limit=100, minimum="info", after=None, *, priority_since=None):
    levels = [k for k, n in RANK.items() if n >= RANK[minimum]]
    placeholders = ",".join("?" for _ in levels)
    condition, order = ("id>?", "id ASC") if after is not None else ("id>?", "last DESC,id DESC")
    params = [*levels, after or 0]
    if priority_since is not None and after is None and get(db, "reviews_enabled"):
        # Apply the capacity limit only after reserving space for the day's
        # urgent records. Cursor exports always remain in journal order.
        # Give each shell context one turn before filling the page with its
        # repeats. Never demote a combined signal, a feed record or a health
        # event. Scan narrow keys only, then fetch the selected bodies.
        # Only recent highs need body inspection for the shell partition.
        # The covering time index can select the other candidates without
        # reading every evidence page. Unary + disqualifies a rowid range
        # scan for the always-zero cursor. Keep one SQLite snapshot.
        sql = f"""WITH candidates AS (
            SELECT id FROM incident WHERE last>=? AND severity='high' AND id>0
            UNION ALL
            SELECT id FROM (
                SELECT id FROM incident WHERE severity IN ({placeholders}) AND +id>?
                    AND (last<? OR severity!='high')
                ORDER BY CASE WHEN last<? THEN 4 WHEN severity='suspicious' THEN 2 ELSE 3 END,
                         last DESC,id DESC LIMIT ?
            )
        ), priorities AS (
            SELECT i.id,i.last,i.severity,
                   CASE WHEN i.kind='anomaly' AND i.severity='high' AND
                       (instr(i.body,?) OR instr(i.body,?)) THEN o.scope END AS shell
            FROM incident i LEFT JOIN observation o ON i.id=o.incident
            WHERE i.id IN (SELECT id FROM candidates)
        ), ranked AS (
            SELECT id,last,severity,shell,
                   row_number() OVER (PARTITION BY shell ORDER BY last DESC,id DESC) AS pos
            FROM priorities
        ), page AS (
            SELECT id, CASE WHEN last < ? THEN 4 WHEN shell IS NOT NULL AND pos>1 THEN 1
                         WHEN severity='high' THEN 0 WHEN severity='suspicious' THEN 2 ELSE 3 END AS rank
            FROM ranked ORDER BY rank,last DESC,id DESC LIMIT ?
        ) SELECT i.* FROM page JOIN incident i ON i.id=page.id ORDER BY page.rank,i.last DESC,i.id DESC"""
        params = ([priority_since, *params, priority_since, priority_since, limit]
                  + ['"reasons":' + encode([reason, "unexpected_shell"])
                     for reason in ("new_image", "new_parent")] + [priority_since])
    else:
        if priority_since is not None and after is None:
            order = ("CASE WHEN last < ? THEN 3 WHEN severity='high' THEN 0 "
                     "WHEN severity='suspicious' THEN 1 ELSE 2 END, last DESC,id DESC")
            params.append(priority_since)
        sql = (f"SELECT * FROM incident WHERE severity IN ({placeholders}) AND {condition} "
               f"ORDER BY {order} LIMIT ?")
    for row in db.execute(sql, (*params, limit)):
        yield {"id": row["id"], "first": row["first"], "last": row["last"], "hits": row["hits"],
               "severity": row["severity"], "event": row["kind"], "evidence": decode(row["body"])}


def trim_incidents(db, excess):
    """Retain recent activity and prefer high evidence within the existing cap."""
    # Leave room for the latest full batch, notices and an overflow record.
    # Otherwise an all-high journal would immediately discard every new review.
    reserve = min(MAX_ROWS // 2, MAX_BATCH + MAX_NOTICES + 1)
    cutoff = db.execute("SELECT last,id FROM incident ORDER BY last DESC,id DESC "
                        "LIMIT 1 OFFSET ?", (reserve,)).fetchone()
    victims = db.execute("""SELECT id,severity='high' FROM incident
        WHERE (last,id) <= (?,?) ORDER BY severity='high',last,id LIMIT ?""",
                         (*cutoff, excess)).fetchall()
    ids = [(row[0],) for row in victims]
    db.executemany("DELETE FROM observation WHERE incident=?", ids)
    db.executemany("DELETE FROM incident WHERE id=?", ids)
    put(db, "expired_by_size", get(db, "expired_by_size", 0) + len(ids))
    high = sum(row[1] for row in victims)
    if high:
        key = "high_evicted_since_tracking"
        put(db, key, get(db, key, 0) + high)


class Ledger:
    def __init__(self, root, channels=()):
        from reviews import SCHEMA
        self.db = connect(root)
        self.db.executescript(SCHEMA + usage.SCHEMA)
        # Upgrade the time index once. It still serves age-based expiry and
        # older readers. Keep the old index if construction fails.
        self.db.execute("CREATE INDEX IF NOT EXISTS by_time ON incident(last,id,severity)")
        self.db.execute("DROP INDEX IF EXISTS expiry")
        self.db.execute("CREATE INDEX IF NOT EXISTS retention ON incident(severity='high',last)")
        self.db.execute("CREATE INDEX IF NOT EXISTS high_id ON incident(id) WHERE severity='high'")
        if not get(self.db, "reviews_enabled"):
            with self.db:
                put(self.db, "reviews_enabled", True)
        self.channels = tuple(channels)
        self.first_sample = True
        self.urgent_opened = False
        self.cleanup_due = 0
        if not get(self.db, "stream"):
            with self.db:
                put(self.db, "stream", secrets.token_hex(16))

    def close(self):
        self.db.close()

    def record(self, events=(), changes=None, now=None, *, repeats=()):
        from reviews import store_workloads, track
        now = int(time.time()) if now is None else now
        db = self.db
        notice = {}
        total = 0
        high = 0
        # Keep the two capacity budgets and observation order independent. One
        # rollback journal now covers both the previous minute and this frame.
        previous = compact(repeats)
        groups = compact(events)
        with db:
            for key, (event, count) in chain(previous.items(), groups.items()):
                seen = event.get("observed_at", now)
                last = db.execute("SELECT id,last,body FROM incident WHERE fingerprint=? ORDER BY id DESC LIMIT 1",
                                  (key,)).fetchone()
                rekey = False
                # Only the opening snapshot can resume an identical, undecided
                # shell lifetime. A later return to the same scope must reopen.
                resume = (self.first_sample and "health" in (changes or {}) and shell_only(event))
                routine = event.get("eligible") == "remember" and event.get("severity") == "review"
                if not last and event.get("run") and (resume or routine):
                    prior = db.execute("""SELECT i.id,i.last,i.body FROM observation o
                        JOIN incident i ON i.id=o.incident WHERE o.run=?
                        ORDER BY i.id DESC LIMIT 1""", (event["run"],)).fetchone()
                    if prior and 0 <= seen - prior["last"] < COOLDOWN and not db.execute(
                            "SELECT 1 FROM decision WHERE incident=?", (prior["id"],)).fetchone():
                        other = decode(prior["body"])
                        if resume and same_launch(other, event):
                            last = prior
                            rekey = True
                        elif (routine and other.get("eligible") == "remember" and other.get("scope") == event.get("scope")
                                and other.get("parent_start") == event.get("parent_start")
                                and other.get("severity") == "review" and not other.get("details_truncated")):
                            last = prior
                            rekey = True
                data = details(event)
                # Every unclean restart is a separate interruption, even if
                # the agent never advanced past the previous checkpoint.
                transition = (event["event"] == "restart_gap" or
                              event["event"].endswith(("_offline", "_restored", "_started")))
                if last and not transition and 0 <= seen - last["last"] < COOLDOWN:
                    # Collapse identical repeats across the minute boundary
                    # only for a still-present incident. Keep both updates
                    # when evidence (including CPU peak) or timing differs.
                    current = groups.get(key)
                    if (current and current[0] is not event and event["event"] == "anomaly"
                            and "observed_at" not in current[0] and 0 <= now - seen < COOLDOWN
                            and details(current[0]) == data and "details_truncated" not in data):
                        seen = now
                        count += current[1]
                        del groups[key]
                    if rekey:
                        db.execute("UPDATE incident SET last=?,hits=hits+?,body=?,fingerprint=? WHERE id=?",
                                   (seen, count, data, key, last["id"]))
                    elif last["body"] != data:
                        db.execute("UPDATE incident SET last=?,hits=hits+?,body=? WHERE id=?",
                                   (seen, count, data, last["id"]))
                    else:
                        db.execute("UPDATE incident SET last=?,hits=hits+? WHERE id=?",
                                   (seen, count, last["id"]))
                    track(db, last["id"], event, seen)
                    continue
                severity = event.get("severity", "info")
                kind = event["event"]
                created = db.execute("INSERT INTO incident(fingerprint,first,last,hits,severity,kind,body) "
                                     "VALUES (?,?,?,?,?,?,?)", (key, seen, seen, count, severity, kind, data))
                track(db, created.lastrowid, event, seen)
                total += 1
                high += int(severity == "high")
                if severity == "high" or kind in ("monitor_restored", "source_restored", "remote_restored"):
                    # Categories are fixed by the program. Never put process metadata in the outbox.
                    category = "anomaly" if kind == "anomaly" else kind
                    notice[category] = notice.get(category, 0) + count
            if high:
                put(db, "high_opened", get(db, "high_opened", 0) + high)
            for k, v in (changes or {}).items():
                if k == "workloads":
                    store_workloads(db, now, v)
                elif k == "resources":
                    usage.store(db, v, now)
                elif k == "field" and "start" in v:
                    through = db.execute("SELECT coalesce(max(id),0) FROM incident").fetchone()[0]
                    put(db, k, dict(v, through=through, through_high=get(db, "high_opened", 0)))
                else:
                    put(db, k, v)
            if notice and self.channels:
                for channel in self.channels:
                    n = db.execute("SELECT count(*) FROM pending WHERE channel=?", (channel,)).fetchone()[0]
                    if n >= MAX_PENDING:
                        put(db, "undeliverable", get(db, "undeliverable", 0) + sum(notice.values()))
                        put(db, "queue_full_at", now)
                        continue
                    msg = {"id": secrets.token_hex(16), "time": now, "counts": notice}
                    db.execute("INSERT INTO pending VALUES(?,?,?,?,0,?)",
                               (msg["id"], channel, now, now, encode(msg)))
            if now >= self.cleanup_due or total:
                if now >= self.cleanup_due:
                    db.execute("DELETE FROM incident WHERE last<?", (now - HISTORY,))
                    db.execute("DELETE FROM observation WHERE incident NOT IN (SELECT id FROM incident)")
                    self.cleanup_due = now + 3600
                if total and db.execute("SELECT max(id) FROM incident").fetchone()[0] > MAX_ROWS:
                    excess = db.execute("SELECT count(*) FROM incident").fetchone()[0] - MAX_ROWS
                    if excess > 0:
                        trim_incidents(db, excess)
        if "health" in (changes or {}):
            self.first_sample = False
        self.urgent_opened = bool(high)
        return total

    def next_delivery(self, channel, now):
        if 0 < get(self.db, "next." + channel, 0) - now <= 900:
            return []
        return [decode(row[0]) for row in self.db.execute(
            "SELECT payload FROM pending WHERE channel=? AND (due<=? OR due>?) ORDER BY due,id LIMIT 128",
            (channel, now, now + 900))]

    def delivered(self, channel, messages, ok, now, jitter=0):
        db = self.db
        ids = [(m["id"], channel) for m in messages]
        with db:
            if ok:
                db.executemany("DELETE FROM pending WHERE id=? AND channel=?", ids)
                put(db, "failure." + channel, None)
                wait = 60
            else:
                failures = get(db, "failure." + channel) or {"since": now, "attempts": 0}
                failures["attempts"] += 1
                put(db, "failure." + channel, failures)
                wait = min(900, 5 * 2**min(8, failures["attempts"] - 1) + jitter)
                db.executemany("UPDATE pending SET attempts=attempts+1,due=? WHERE id=? AND channel=?",
                               [(now + wait, *i) for i in ids])
            put(db, "next." + channel, now + wait)
