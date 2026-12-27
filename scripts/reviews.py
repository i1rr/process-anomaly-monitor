"""Local review of retained evidence. No process control or baseline writes."""

from contextlib import closing
from hashlib import sha256
import math
from statistics import median
import time
import unicodedata

from detector import SHELLS, image, endpoint_sets, parent_image
from ledger import DAY, connect, decode, encode, get, put
import attribution
import provenance

TRIAL = 7 * DAY
SESSION = 3600
MAX_DECISIONS = 8192
ACTIONS = ("expected", "investigate", "defer", "remember", "session", "undo", "revoke")
INTERPRETERS = SHELLS | {"wscript", "cscript", "mshta", "rundll32", "regsvr32", "java", "node",
                          "powershell", "perl", "ruby", "php", "python", "pythonw", "lua", "env",
                          "osascript", "busybox", "sudo", "su", "ssh", "dotnet", "ash", "tcsh", "csh",
                          "nodejs", "powershell_ise", "wsl", "msbuild", "regasm", "installutil"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS observation(
    incident INTEGER PRIMARY KEY, scope TEXT NOT NULL, run TEXT NOT NULL, eligible TEXT NOT NULL,
    start INTEGER NOT NULL, seen INTEGER NOT NULL, peak REAL);
CREATE INDEX IF NOT EXISTS recurrence ON observation(scope, start);
CREATE INDEX IF NOT EXISTS instance ON observation(run, incident);
CREATE TABLE IF NOT EXISTS workload(role TEXT NOT NULL, hour INTEGER NOT NULL, cpu REAL NOT NULL,
    memory INTEGER, PRIMARY KEY(role,hour));
CREATE INDEX IF NOT EXISTS oldest_workload ON workload(hour);
CREATE TABLE IF NOT EXISTS decision(
    rev INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER NOT NULL, scope TEXT NOT NULL,
    action TEXT NOT NULL, stamp INTEGER NOT NULL, expires INTEGER NOT NULL,
    ceiling INTEGER NOT NULL, reason TEXT NOT NULL, token TEXT NOT NULL, digest TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS history ON decision(incident,rev);
CREATE INDEX IF NOT EXISTS policies ON decision(scope,rev);
"""


def digest(value):
    return sha256(encode(value).encode("ascii")).hexdigest()


def role(policy, key, parent, child, ancestor):
    if not ancestor or not parent or not child["path"] or not ancestor["path"]:
        return None
    attributes = ("file_id", "account", "euid", "privilege")
    for proc in (child, ancestor):
        if (not proc.get("file_id") or not proc.get("privilege")
                or (not proc.get("account") and proc.get("euid") is None)):
            return None
    return digest([policy, key, parent, [p.get(k) for p in (child, ancestor) for k in attributes]])


def sample_workloads(detector, frame, policy, events):
    """Diagnostic context only. Keep point samples from covered, non-escalated intervals."""
    skip = {e.get("pid") for e in events if e.get("severity") in ("high", "suspicious")}
    processes = {p["pid"]: p for p in frame["processes"]}
    samples = {}
    for ident, state in detector.previous.items():
        pid, _, key, _ = ident
        if pid in skip or "cpu_percent" not in state.metrics or len(key) > 512:
            continue
        p = processes[pid]
        parent = parent_image(p, processes, frame["platform"])
        if not parent or len(parent) > 512:
            continue
        key = role(policy, key, parent, p, processes.get(p["ppid"]))
        if key:
            cpu = round(state.metrics["cpu_percent"].value, 1)
            rss = min(p["rss_bytes"] // 1048576, 2**40) if p.get("rss_bytes") is not None else None
            if key not in samples or samples[key][0] < cpu:
                samples[key] = (cpu, rss)
        if len(samples) >= 512:
            break
    return samples


def store_workloads(db, now, samples):
    hour = now // 3600
    db.executemany("""INSERT INTO workload VALUES(?,?,?,?) ON CONFLICT(role,hour)
                     DO UPDATE SET cpu=excluded.cpu,memory=excluded.memory WHERE cpu<excluded.cpu""",
                   ((key, hour, *values) for key, values in samples.items()))
    db.execute("DELETE FROM workload WHERE hour<?", (hour - 719,))
    extra = db.execute("SELECT count(*) FROM workload").fetchone()[0] - 32768
    if extra > 0:
        db.execute("DELETE FROM workload WHERE rowid IN (SELECT rowid FROM workload ORDER BY hour LIMIT ?)",
                   (extra,))


def typical(db, key, now):
    rows = db.execute("SELECT hour,cpu,memory FROM workload WHERE role=? AND hour BETWEEN ? AND ?",
                      (key, now//3600-719, now//3600)).fetchall()
    if not rows:
        return {}
    cpu = [r["cpu"] for r in rows]
    memory = [r["memory"] for r in rows if r["memory"] is not None]
    center = median(cpu)
    return dict(hours=len(rows), hours_utc=sorted({r["hour"] % 24 for r in rows}),
                cpu_median=round(center, 1), cpu_mad=round(median(abs(x-center) for x in cpu), 1),
                memory_mib_median=median(memory) if memory else None)


def sensitive(path):
    name = path.casefold().rsplit("/", 1)[-1].removesuffix(".exe")
    return (name in INTERPRETERS or name + ".exe" in INTERPRETERS or name.startswith("python")
            or any(x in path.casefold() for x in ("/temp/", "/tmp/", "/dev/shm/", " (deleted)"))
            or any(unicodedata.category(c).startswith("C") or c in "\ufffd…" for c in path))


def bind(events, frame, policy, session, complete):
    """Bind exact evidence before batching. Never use display labels to identify a rule."""
    rows = {p["pid"]: p for p in frame["processes"]}
    platform = frame["platform"]
    launches = attribution.launches(events, frame, rows)
    for e in events:
        if e["event"] != "anomaly" or "pid" not in e:
            continue
        p = rows[e["pid"]]
        parent = rows.get(p["ppid"]) if e["parent"] else None
        key = image(p, platform)
        ancestor = image(parent, platform) if parent else ""
        context = {"file_id": p.get("file_id"), "privilege": p.get("privilege"),
                   "parent_file_id": (parent or {}).get("file_id"),
                   "parent_privilege": (parent or {}).get("privilege"),
                   "parent_user": (parent or {}).get("account" if platform == "windows" else "euid")}
        # Include all endpoints, even those absent from the three-example report.
        endpoints = endpoint_sets(p)
        sockets = [sorted(endpoints[k]) if k in endpoints else None for k in ("peers", "listeners")]
        context["network"] = digest(sockets)
        context["covered"] = complete
        context["policy"] = policy
        if "isolation" in p:
            context["isolation"] = p.get("isolation")
            context["parent_isolation"] = (parent or {}).get("isolation")
        run = digest([frame.get("boot_id"), p["pid"], p["start"]])
        scope = digest([policy, key, ancestor, p.get("account"), p["euid"], context, e["reasons"]])
        e.update(context=context, scope=scope, run=run, parent_start=(parent or {}).get("start"))
        if p["pid"] in launches:
            e["launch"] = launches[p["pid"]]
        if len(key) <= 512 and len(ancestor) <= 512:
            e["role"] = role(policy, key, ancestor, p, parent)
        if "sustained_cpu" in e["reasons"]:
            e["cpu_band"] = math.ceil(e["cpu_percent"] / 25) * 25
        if (not complete or not parent or not p["path"] or not parent["path"]
                or not same_host(context)
                or len(key) > 512 or len(ancestor) > 512 or not p["start"]
                or not context["file_id"] or not context["parent_file_id"]
                or sensitive(key) or sensitive(ancestor) or sockets != [[], []]):
            continue
        if platform == "windows":
            if (not p.get("account") or p["account"] != context["parent_user"]
                    or p["account"] in ("S-1-5-18", "S-1-5-19", "S-1-5-20")
                    or context["privilege"] != "standard" or context["parent_privilege"] != "standard"):
                continue
        elif (not p["euid"] or p["euid"] != context["parent_user"]
              or context["privilege"] != "caps:0" or context["parent_privilege"] != "caps:0"):
            continue
        if e["severity"] == "review" and e["reasons"] in (["new_parent"], ["new_image"]):
            e["eligible"] = "remember"
        elif e["reasons"] == ["sustained_cpu"] and 0 < e["cpu_band"] <= 6400:
            # A session never transfers to another process or across a service restart.
            e["scope"] = digest([scope, session, run])
            e["session"] = session
            e["eligible"] = "session"


def track(db, incident, event, now):
    if not event.get("scope"):
        return
    peak = event.get("cpu_percent")
    db.execute("""INSERT INTO observation VALUES(?,?,?,?,?,?,?)
                  ON CONFLICT(incident) DO UPDATE SET seen=excluded.seen,
                  peak=CASE WHEN excluded.peak>peak THEN excluded.peak ELSE peak END""",
               (incident, event["scope"], event["run"], event.get("eligible", ""), now, now, peak))


def head(db):
    row = db.execute("SELECT rev,digest FROM decision ORDER BY rev DESC LIMIT 1").fetchone()
    return list(row) if row else [0, ""]


def intact(db):
    """Detect accidental edits or incomplete recovery. Same-account attackers can rewrite state."""
    previous = get(db, "review_anchor", [0, ""])
    for row in db.execute("SELECT * FROM decision ORDER BY rev"):
        if row["rev"] != previous[0] + 1 or digest([previous, list(row)[1:-1]]) != row["digest"]:
            return False
        previous = [row["rev"], row["digest"]]
    return previous == get(db, "review_tip", [0, ""])


def history(db, limit=50):
    if not get(db, "reviews_enabled"):
        return []
    return [dict(row) for row in db.execute("""SELECT rev,incident,action,stamp,expires,ceiling,reason
            FROM decision ORDER BY rev DESC LIMIT ?""", (limit,))]


def policy_for(db, scope):
    return db.execute("""SELECT * FROM decision WHERE scope=? AND
                         action IN ('remember','session','investigate','revoke')
                         ORDER BY rev DESC LIMIT 1""", (scope,)).fetchone()


def pattern(db, scope, now):
    # Count independent process instances, never the number of five-second hits.
    # A holdout needs to be a later instance after at least a day of observations.
    rows = db.execute("""SELECT run,min(start) AS first,max(seen) AS last,max(peak) AS peak
                         FROM observation WHERE scope=? AND seen>=? AND seen<=?
                         GROUP BY run ORDER BY first""", (scope, now - 30 * DAY, now)).fetchall()
    if not rows:
        return {}
    feedback = db.execute("""SELECT action,stamp,token FROM decision d WHERE scope=? AND
        action IN ('expected','investigate') AND NOT EXISTS (
        SELECT 1 FROM decision newer WHERE newer.incident=d.incident AND newer.rev>d.rev
        AND newer.action IN ('expected','investigate','undo','defer'))""", (scope,)).fetchall()
    checked = any(d["action"] == "expected" and not d["token"].startswith("batch.")
                  and d["stamp"] < rows[-1]["first"] for d in feedback)
    blocked = any(d["action"] == "investigate" for d in feedback)
    days = {r["first"] // DAY for r in rows}
    return {"runs": len(rows), "days": len(days), "first": rows[0]["first"],
            "last": max(r["last"] for r in rows),
            "reviewed_example": checked, "investigating": blocked,
            "ready": checked and not blocked and len(rows) >= 3 and rows[-1]["first"] - rows[0]["first"] >= DAY
                     and rows[-1]["first"] > rows[-2]["first"],
            "peak": max((r["peak"] or 0 for r in rows), default=0)}


def same_host(ctx):
    return ("isolation" not in ctx or
            (ctx["isolation"] == "host" and ctx.get("parent_isolation") == "host"))


def evaluate(db, row, now, state, revision, cache, issued=None):
    event = row["evidence"]
    number = row["id"]
    scope = event.get("scope") or digest([number, event])
    info = {"status": "open", "actions": [], "learning": {}}
    if row["event"] != "anomaly":
        return dict(info, status="monitor")
    if "catalog" not in cache:
        cache["catalog"] = provenance.catalog(db, now)
    info["files"] = provenance.evidence(cache["catalog"], event)
    if event.get("launch"):
        info["commands"] = [provenance.evidence(cache["catalog"], {
            "image": child["image"], "context": {"file_id": child["file_id"]}})["image"]
            for child in event["launch"]["commands"]]
        if "jobs" not in cache:
            cache["jobs"] = provenance.job_receipts(db, now)
        job = cache["jobs"].get((event.get("run"), scope))
        if (job and abs(job["observed"] - row["first"]) <= 15 and not event.get("details_truncated")
                and event["launch"].get("lifetime") and event["launch"].get("launcher_pid")):
            info["job"] = job["label"]
    if scope not in cache:
        cache[scope] = (policy_for(db, scope), pattern(db, scope, now))
    policy, learned = cache[scope]
    info["learning"] = learned
    if event.get("role"):
        key = ("workload", event["role"])
        if key not in cache:
            cache[key] = typical(db, event["role"], now)
        info["workload"] = cache[key]
    last = db.execute("""SELECT * FROM decision WHERE incident=? AND
                         action IN ('expected','defer','investigate','undo') ORDER BY rev DESC LIMIT 1""",
                      (number,)).fetchone()
    ready = (state.get("running") and 0 <= now - state.get("time", 0) <= 120
             and state.get("review_policy") == event.get("context", {}).get("policy")
             and state.get("review_ready") is True)
    kind = event.get("eligible")
    if kind == "session":
        ready = (ready and state.get("review_session") == event.get("session")
                 and event.get("episode") in state.get("live_cpu", []))
    if policy and policy["action"] in ("remember", "session"):
        info["rule"] = {"origin": policy["incident"], "expires": policy["expires"],
                        "ceiling": policy["ceiling"], "revision": policy["rev"]}
        if (ready and kind == policy["action"] and policy["stamp"] <= now < policy["expires"]
                and (kind != "remember" or
                     (info["files"]["verified"] and ordinary(event, state.get("review_policy"))))
                and (number == policy["incident"] or row["first"] > policy["stamp"])
                and (kind != "session" or event.get("cpu_band", 10**6) <= policy["ceiling"])):
            info["status"] = "remembered" if kind == "remember" else "session"
    if last:
        info["last"] = {k: last[k] for k in ("rev", "stamp", "action", "expires", "reason")}
        if last["action"] in ("expected", "investigate"):
            info["status"] = last["action"]
        elif last["action"] == "defer" and last["stamp"] <= now < last["expires"]:
            info["status"] = "deferred"
    actions = info["actions"]
    if info["status"] not in ("remembered", "session", "investigate"):
        actions.extend(("expected", "investigate"))
        if row["severity"] == "review":
            actions.append("defer")
    if last and last["action"] != "undo":
        actions.append("undo")
    if "rule" in info and policy["expires"] > now:
        actions.extend(("revoke", "investigate") if "investigate" not in actions else ("revoke",))
    if (ready and info["status"] == "open" and kind and not event.get("details_truncated")
            and 0 <= now - row["last"] <= (90 if kind == "session" else DAY)
            and not learned.get("investigating") and "revoke" not in actions):
        # An intervening change on this run invalidates even an open preview.
        newest = db.execute("SELECT max(incident) FROM observation WHERE run=?", (event["run"],)).fetchone()[0]
        if newest == number:
            if (kind == "remember" and learned.get("ready") and ordinary(event, state.get("review_policy"))
                    and info["files"]["verified"]):
                actions.append(kind)
                info["preview"] = (f"7 days on this host for this exact image, parent, file IDs, "
                                   f"account, privilege and reason with no sockets. "
                                   f"{learned['runs']} matching runs. Other alerts stay open.")
            elif kind == "session":
                actions.append(kind)
                info["preview"] = (f"CPU only for this process, up to {event['cpu_band']}% "
                                   "(100% per logical core), for up to 60 minutes.")
    # Non-secret compare-and-swap token. Authorization comes from the OS account.
    issued = now if issued is None else issued
    stable = {k: v for k, v in event.items() if k not in ("observed_at", "count")}
    info["token"] = str(issued) + "." + digest([issued, get(db, "stream"), revision, number, row["first"],
                                                stable, actions, info["files"], info.get("commands"), info.get("job"),
                                                info.get("preview"), state.get("review_policy")])
    return info


def annotate(db, rows, now):
    if not get(db, "reviews_enabled"):
        return rows
    if not intact(db):
        for row in rows:
            row["review"] = {"status": "open", "actions": [], "learning": {}}
        return rows
    state, revision, cache = get(db, "health", {}), head(db), {}
    for row in rows:
        row["review"] = evaluate(db, row, now, state, revision, cache)
    return rows


def check_current_files(root, number):
    with closing(connect(root, readonly=True)) as db:
        item = db.execute("SELECT body FROM incident WHERE id=?", (number,)).fetchone()
        if item is None:
            raise ValueError("incident unavailable")
        event = decode(item[0])
    try:
        provenance.recheck(root, event)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("package evidence unavailable or changed") from exc


def decide(root, request, now=None):
    """One atomic change, serialized with evidence updates and competing reviewers."""
    if isinstance(request, dict) and request.get("action") == "batch":
        return commit_batch(root, request, int(time.time()) if now is None else now)
    if (not isinstance(request, dict) or request.keys() != {"id", "action", "token", "reason"}
            or type(request["id"]) is not int or not 0 < request["id"] < 2**63
            or request["action"] not in ACTIONS or not isinstance(request["reason"], str)
            or not isinstance(request["token"], str) or len(request["token"]) > 84
            or not 1 <= len(request["reason"].strip()) <= len(request["reason"]) <= 160
            or any(unicodedata.category(c).startswith("C") for c in request["reason"])):
        raise ValueError("choose an incident, action and short reason")
    now = int(time.time()) if now is None else now
    action, number = request["action"], request["id"]
    if action == "remember":
        check_current_files(root, number)
    with closing(connect(root, review=True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        item = db.execute("SELECT * FROM incident WHERE id=?", (number,)).fetchone()
        if not item or not get(db, "reviews_enabled") or not intact(db):
            raise ValueError("incident unavailable")
        event = decode(item["body"])
        row = dict(item, event=item["kind"], evidence=event)
        revision = head(db)
        issued = int(request["token"].partition(".")[0])
        if not 0 <= now - issued <= 300:
            raise ValueError("preview expired, refresh before deciding")
        info = evaluate(db, row, now, get(db, "health", {}), revision, {}, issued)
        if action not in info["actions"] or request["token"] != info["token"]:
            raise ValueError("review changed or unavailable, refresh before deciding")
        scope = event.get("scope") or digest([number, event])
        ttl = {"remember": TRIAL, "session": SESSION, "defer": SESSION}.get(action)
        expires = now + ttl if ttl else 0
        ceiling = event["cpu_band"] if action == "session" else 0
        rev, checksum = append_review(db, revision, number, scope, action, now, expires, ceiling,
                                      request["reason"], request["token"])
        return {"id": number, "revision": rev, "action": action, "expires": expires, "digest": checksum}


def append_review(db, revision, number, scope, action, now, expires, ceiling, reason, token):
    fields = [number, scope, action, now, expires, ceiling, reason, token]
    checksum = digest([revision, fields])
    rev = db.execute("INSERT INTO decision VALUES(NULL,?,?,?,?,?,?,?,?,?)",
                     (*fields, checksum)).lastrowid
    put(db, "review_revision", rev)
    put(db, "review_tip", [rev, checksum])
    if rev > MAX_DECISIONS:
        anchor = db.execute("SELECT rev,digest FROM decision WHERE rev=?", (rev-MAX_DECISIONS,)).fetchone()
        put(db, "review_anchor", list(anchor))
        db.execute("DELETE FROM decision WHERE rev<=?", (anchor["rev"],))
    return [rev, checksum]

BATCH_SIZE = 20
BATCH_GROUPS = 80
EMPTY_NETWORK = digest([[], []])
LAUNCHERS = {"bash", "zsh", "dash", "sh", "pwsh", "powershell", "cmd", "conhost", "ssh", "sshd",
             "cargo", "rustc", "cmake", "msbuild", "dotnet", "npm", "npx", "git", "run-parts", "env",
             "rundll32", "regsvr32", "msiexec", "schtasks", "wsl", "wslhost", "certutil", "mshta",
             "installutil", "wmic", "wscript", "cscript", "psexec", "javaw", "taskhostw", "svchost",
             "codex", "node_repl", "cl", "link", "clang", "gcc", "g++", "curl", "wget", "sudo", "su",
             "ssh-agent", "gpg", "gpg-agent", "vault", "op", "bw", "security", "systemctl", "docker"}


def ordinary_path(path):
    if not isinstance(path, str) or sensitive(path) or len(path) > 512:
        return False
    name = path.casefold().rsplit("/", 1)[-1].removesuffix(".exe")
    return (bool(name) and name not in LAUNCHERS and not name.startswith(("python", "powershell"))
            and not any(s in path.casefold() for s in ("password", "credential", "keepass", "bitwarden",
                                                        "keychain", "keyring", "authenticator", "lastpass"))
            and (path.startswith("/") or (len(path) > 3 and path[1:3] == ":/"))
            and not any(s in path.casefold() for s in
                        ("/downloads/", "/.cache/", "/appdata/local/temp/", "/var/tmp/", "/../",
                         "/.tmp-", "/ms-playwright/", "/playwright/", "/.tmp/")))


def ordinary(event, policy):
    """Recheck the recorded facts rather than accepting a display grouping or client assertion."""
    ctx = event.get("context", {})
    program, parent = event.get("image"), event.get("parent")
    if (event.get("eligible") != "remember" or event.get("details_truncated")
            or event.get("event") != "anomaly" or event.get("severity") != "review"
            or event.get("source") or not event.get("run") or not event.get("start")
            or not event.get("parent_start") or not ordinary_path(program) or not ordinary_path(parent)
            or event.get("reasons") not in (["new_image"], ["new_parent"])
            or not policy or ctx.get("policy") != policy or ctx.get("covered") is not True
            or not same_host(ctx) or ctx.get("network") != EMPTY_NETWORK
            or not ctx.get("file_id") or not ctx.get("parent_file_id")):
        return False
    account, uid = event.get("account"), event.get("euid")
    if account:
        if (account != ctx.get("parent_user") or uid is not None or account in ("S-1-5-18","S-1-5-19","S-1-5-20")
                or ctx.get("privilege") != "standard" or ctx.get("parent_privilege") != "standard"):
            return False
    elif (type(uid) is not int or uid <= 0 or uid != ctx.get("parent_user")
          or ctx.get("privilege") != "caps:0" or ctx.get("parent_privilege") != "caps:0"):
        return False
    return event.get("scope") == digest([policy, program, parent, account, uid, ctx, event["reasons"]])


def repeat_rows(db, now, *, scope=None, issued=None):
    """Return a first example or a bounded, exact set per context, independent of the alert page."""
    state = get(db, "health", {})
    if (not get(db, "reviews_enabled") or not state.get("running") or not state.get("review_ready")
            or not 0 <= now - state.get("time", 0) <= 120 or not intact(db)):
        return []
    issued = now if issued is None else issued
    rev = head(db)
    stream = get(db, "stream")
    if not stream:
        return []
    groups = {}
    # Restrict this scan to observations eligible at collection. A second check below
    # rejects partial context, sensitive paths and any escalation of the same process.
    sql = """SELECT o.scope,o.run,i.id,i.first,i.last,i.hits,i.kind,i.severity,
             d.action,d.token,d.stamp FROM observation o JOIN incident i ON i.id=o.incident
             LEFT JOIN decision d ON d.rev=(SELECT max(rev) FROM decision WHERE incident=i.id)
             WHERE o.eligible='remember' AND i.kind='anomaly' AND i.severity='review'
             AND i.first BETWEEN ? AND ? AND i.last<=?"""
    params = [now-TRIAL, now, now]
    if scope is not None:
        sql += " AND o.scope=?"
        params.append(scope)
    sql += """ AND NOT EXISTS (SELECT 1 FROM observation b JOIN incident j ON j.id=b.incident
              WHERE b.run=o.run AND (j.severity IN ('high','suspicious') OR b.scope!=o.scope))
              ORDER BY i.id"""
    for row in db.execute(sql, params):
        groups.setdefault(row["scope"], []).append(row)
    ready, seeds = [], []
    cache = {}
    for key, members in groups.items():
        if len(members) < 3:
            continue
        policy = policy_for(db, key)
        if policy and policy["action"] in ("remember", "session") and policy["expires"] > now:
            continue
        if pattern(db, key, now)["investigating"]:
            continue
        anchor, candidates = None, []
        for row in members:
            if row["action"] == "expected" and not row["token"].startswith("batch.") and row["stamp"] <= now:
                anchor = row
            elif row["action"] is None and row["first"] >= now-DAY:
                candidates.append(row)
        # A restart may create additional journal entries for the very same
        # process. Never count one launch twice, or implicitly approve siblings.
        decided = {r["run"] for r in members if r["action"] is not None}
        unique = {}
        for r in candidates:
            if r["run"] not in decided:
                unique.setdefault(r["run"], r)
        candidates = list(unique.values())
        if len(candidates) < (2 if anchor else 3):
            continue
        candidates = candidates[:BATCH_SIZE]
        evidence = {}
        for member in candidates + ([anchor] if anchor else []):
            raw = db.execute("SELECT body FROM incident WHERE id=?", (member["id"],)).fetchone()[0]
            e = decode(raw)
            if e.get("scope") != key or e.get("run") != member["run"] or not ordinary(e, state.get("review_policy")):
                break
            evidence[member["id"]] = e
        else:
            first = candidates[0]
            record = dict(first, event=first["kind"], evidence=evidence[first["id"]])
            record = {k: record[k] for k in ("id", "first", "last", "hits", "severity", "event", "evidence")}
            info = record["review"] = evaluate(db, record, now, state, rev, cache, issued)
            if info["status"] != "open" or "expected" not in info["actions"]:
                continue
            if not info["files"]["verified"]:
                continue
            info["repeats"] = len(candidates)
            info["distinct_runs"] = len(unique)
            if anchor:
                items = [[r["id"], r["first"], r["last"], r["hits"], evidence[r["id"]]["pid"]]
                         for r in candidates]
                proof = digest(["batch-v1", stream, state.get("review_session"), rev, issued,
                                anchor["id"], items, evidence, info["files"]])
                info["batch"] = dict(anchor=anchor["id"], items=items, token=f"{issued}.{proof}")
                ready.append(record)
            else:
                seeds.append(record)
        if len(ready) >= BATCH_GROUPS:
            break
    return (ready + seeds)[:BATCH_GROUPS]


def incomplete_rows(db, now, repeats):
    """Select one open example per context, including those beyond the ordinary page."""
    active = {r["evidence"]["scope"] for r in repeats}
    result = []
    # Preserve small groups with complete collector evidence ahead of noisy
    # partial contexts. Count all runs but offer only the first open ID.
    for r in db.execute("""WITH contexts AS (
              SELECT o.scope, count(DISTINCT o.run) AS runs, max(o.eligible='remember') AS covered,
                  min(CASE WHEN d.action IS NULL OR d.action='undo' THEN i.id END) AS example
              FROM incident i JOIN observation o ON o.incident=i.id
              LEFT JOIN decision d ON d.rev=(SELECT max(rev) FROM decision WHERE incident=i.id)
              WHERE i.kind='anomaly' AND i.severity='review' AND i.first BETWEEN ? AND ?
              GROUP BY o.scope HAVING count(DISTINCT o.run)>=2)
            SELECT i.*, c.scope, c.runs FROM contexts c JOIN incident i ON i.id=c.example
            ORDER BY c.covered DESC, c.runs DESC, c.example LIMIT ?""", (now-DAY, now, 2*BATCH_GROUPS)):
        if r["scope"] in active:
            continue
        e = decode(r["body"])
        if e.get("reasons") not in (["new_image"], ["new_parent"]):
            continue
        result.append(dict(id=r["id"], first=r["first"], last=r["last"], hits=r["hits"],
                           event=r["kind"], evidence=e, severity=r["severity"], separate=r["runs"]))
        if len(result) == BATCH_GROUPS:
            break
    return annotate(db, result, now)


def commit_batch(root, request, now):
    if (request.keys() != {"action", "ids", "reason", "token"} or not isinstance(request["ids"], list)
            or not 2 <= len(request["ids"]) <= BATCH_SIZE
            or not all(type(i) is int and 0 < i < 2**63 for i in request["ids"])
            or not isinstance(request["token"], str) or len(request["token"]) > 84
            or not isinstance(request["reason"], str) or not 1 <= len(request["reason"].strip())
            <= len(request["reason"]) <= 160
            or any(unicodedata.category(c).startswith("C") for c in request["reason"])):
        raise ValueError("invalid repeat review")
    ids, token = request["ids"], request["token"]
    issued = int(token.partition(".")[0])
    if not 0 <= now - issued <= 300:
        raise ValueError("repeat preview expired")
    check_current_files(root, ids[0])
    with closing(connect(root, review=True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        entry = db.execute("SELECT scope FROM observation WHERE incident=?", (ids[0],)).fetchone()
        rows = repeat_rows(db, now, scope=entry["scope"], issued=issued) if entry else []
        batch = rows[0]["review"].get("batch") if rows else None
        if not batch or token != batch["token"] or ids != [item[0] for item in batch["items"]]:
            raise ValueError("repeat evidence changed, refresh and review again")
        rev = head(db)
        for number in ids:
            rev = append_review(db, rev, number, entry["scope"], "expected", now,
                                0, 0, request["reason"], "batch." + token)
        return dict(ids=ids, action="batch", revision=rev[0], digest=rev[1])
