"""Shared review presentation. External evidence only enters escaped text fields."""
from contextlib import closing
import json
from ipaddress import ip_address
import re
import sqlite3
import subprocess
import sys
import time

import advisor
import usage
from attribution import command_label
from ledger import connect, decode, encode, entries
from reports import describe, inspect, stamp
from reviews import (BATCH_GROUPS, BATCH_SIZE, EMPTY_NETWORK, annotate, decide, history,
                     incomplete_rows, ordinary_path, repeat_rows, same_host)

LABELS = {"expected": "Expected this time", "investigate": "Investigate", "undo": "Undo review",
          "remember": "Remember for 7 days", "session": "CPU for 1 hour", "defer": "Later (1 hour)",
          "revoke": "Revoke rule", "batch": "Review matches"}
OPEN = ("open", "investigate")
ORDER = ("high", "suspicious", "review", "info")


def quoted(value):
    return json.dumps(value, ensure_ascii=True)


def network_notes(event):
    notes = []
    for kind in ("listeners", "peers"):
        record = event.get("evidence", {}).get(kind, {})
        for i, address in enumerate(record.get("new", [])[:3]):
            _, _, part = address.partition(":")
            if kind == "listeners":
                part = part.rpartition(":")[0]
            try:
                ip = ip_address(part.strip("[]"))
            except ValueError:
                continue
            label = ("wildcard binding" if ip.is_unspecified else "loopback" if ip.is_loopback
                     else "link-local" if ip.is_link_local else "multicast" if ip.is_multicast
                     else "global address" if ip.is_global else "non-global address")
            ports = record.get("sample_ports", [])
            examples = "   Sample ports " + quoted(ports[i]) if i < len(ports) and ports[i] else ""
            notes.append(("Local listener" if kind == "listeners" else "Peer") +
                         "   " + quoted(address) + "   " + label + examples)
    if notes:
        notes.append("Check the workload, firewall and port mappings. Direction and reachability are unknown.")
    return notes


def guidance(row):
    reasons = row["evidence"].get("reasons", [])
    lines = [describe(row)[1]]
    if "unexpected_shell" in reasons:
        lines = [advisor.CHECKS["shell"]]
    if "sustained_cpu" in reasons:
        lines.append("CPU is the minimum over three intervals. 100% represents one logical core.")
    if "new_peer" in reasons:
        lines.append(advisor.CHECKS["network"])
    if "file_replaced" in reasons or "new_context" in reasons:
        lines.append(advisor.CHECKS["update"])
    return " ".join(lines)


def coverage(event, review):
    ctx = event.get("context") or {}
    files = review.get("files", {})
    account = event.get("account")
    user = account or event.get("euid")
    privilege = "standard" if account else "caps:0"
    checks = [
        ("Complete sample", ctx.get("covered") is True and not event.get("details_truncated")),
        ("Child and parent file IDs", ctx.get("file_id") and ctx.get("parent_file_id")),
        ("Matching ordinary accounts", user and user == ctx.get("parent_user") and
         ctx.get("privilege") == ctx.get("parent_privilege") == privilege),
        ("Observed empty socket set", ctx.get("network") == EMPTY_NETWORK),
        ("Both package hashes", files.get("verified")),
    ]
    summary = f"{sum(bool(v) for _, v in checks)}/{len(checks)}"
    lines = [f"Evidence   {summary} checks met"]
    if ctx.get("isolation"):
        lines.append("Scope   " + quoted(ctx["isolation"]))
    lines.extend(("[+] " if v else "[-] ") + title for title, v in checks)
    for key in ("image", "parent"):
        proof = files.get(key, {})
        if proof:
            lines.append(key.title() + "   " + proof["status"] + (
                "   " + quoted(proof["source"]) + "   " + stamp(proof["checked"]) + " UTC"
                if proof.get("source") else ""))
    if event.get("severity") != "review" or event.get("reasons") not in (["new_image"], ["new_parent"]):
        why = "This signal needs individual review."
    elif not same_host(ctx):
        why = "Isolated or uncertain namespace. Review individually."
    elif not all(ordinary_path(event.get(k)) for k in ("image", "parent")):
        why = "Sensitive tool, temporary location or unknown path. Review individually."
    elif not all(v for _, v in checks):
        why = "Incomplete evidence. Review individually."
    elif review.get("batch"):
        why = "Eligible for a manual batch preview."
    elif review.get("repeats"):
        why = "Review one example before confirming matches."
    elif review.get("learning", {}).get("investigating"):
        why = "An investigation is still open."
    else:
        why = "No eligible batch. Check distinct open runs, prior decisions and changes on this run."
    return summary, [why, *lines]


def presentation(host, row, writable, *, detail=False):
    event, review = row["evidence"], row.get("review", {})
    reasons = event.get("reasons") or [row["event"]]
    title = (event.get("image") or event.get("listener") or row["event"]).replace("\\", "/").split("/")[-1]
    label = quoted(title[:96])[1:-1]
    number = row["id"]
    actions = list(review.get("actions", [])) if writable else []
    count = review.get("repeats", 0)
    if type(count) is not int or not 0 <= count <= BATCH_SIZE or "batch" in actions:
        raise ValueError("invalid repeat count")
    if writable and review.get("batch") and "expected" in actions:
        actions.insert(0, "batch")
    state = review.get("status", "open")
    separate = row.get("separate", 0)
    if type(separate) is not int or not 0 <= separate <= 32768:
        raise ValueError("invalid distinct count")
    if separate:
        actions = [k for k in actions if k in ("expected", "investigate", "undo")]
    score, checks = coverage(event, review)
    if row["event"] != "anomaly":
        score = "-"
    if (type(number) is not int or not 0 < number < 2**63 or row["severity"] not in ORDER
            or state not in (*OPEN, "expected", "remembered", "session", "deferred", "monitor")
            or not isinstance(actions, list) or not all(k in LABELS for k in actions)):
        raise ValueError("invalid review")
    observed = command_label(event)
    if not detail:
        return dict(key=f"{host}/{number}", host=host, number=number, level=row["severity"], status=state,
                    command=quoted(observed)[1:-1][:160],
                    launcher=quoted((event.get("parent") or "").replace(chr(92), "/").split("/")[-1][:96])[1:-1],
                    program=label, signals=quoted(", ".join(reasons).replace("_", " "))[1:-1][:160],
                    actions=actions, proposal=bool({"remember", "session"}.intersection(actions)), repeats=count,
                    score=score, separate=separate, when=stamp(row["last"]))
    learned = review.get("learning", {})
    hits = int(row["hits"])
    lines = [f"{host}   #{number}   {row['severity'].upper()}   {state.upper()}",
             f"{stamp(row['last'])} UTC    {hits} observation{'s' if hits != 1 else ''}",
             "", guidance(row), "", "Program  " + quoted(event.get("image")),
             "Parent   " + quoted(event.get("parent")),
             "Signals  " + quoted(reasons)]
    if row["event"] == "anomaly":
        lines[2:2] = ["", *network_notes(event), *checks]
    if observed:
        launch = event.get("launch", {})
        chain = ["", "Shell launch at first observation",
                 "Launcher   " + quoted(event.get("parent")),
                 "Shell   " + quoted(event.get("image")),
                 "Direct commands   " + quoted(observed)]
        checks = review.get("commands", [])
        if review.get("job"):
            chain.append("Local job record   " + quoted(review["job"]) + "   (context only)")
        if launch.get("service"):
            chain.append("System service at sampling   " + quoted(launch["service"]))
        if launch.get("script_hint"):
            chain.append("Process name hint, unverified   " + quoted(launch["script_hint"]))
        if launch.get("unresolved") or not launch.get("commands"):
            chain.append("Incomplete command evidence. Verify this launch against a separate job or service log.")
        elif not review.get("job"):
            chain.append("File checks cannot establish which job requested this command.")
        for pos, child in enumerate(launch.get("commands", [])):
            status = checks[pos]["status"] if pos < len(checks) else "No package check"
            chain.append(f'PID {int(child["pid"])}   {quoted(child["image"])}   {quoted(status)}')
            chain.append("    Privilege " + quoted(child.get("privilege")) + "   Socket activity "
                         + quoted(child.get("sockets", "unknown")))
        chain.append("Only visible child programs are shown. Builtins and brief commands can be missed.")
        chain.append("Arguments are not collected. This decision covers only this incident.")
        lines[2:2] = chain
    if separate:
        lines[0:0] = [f"{separate} distinct runs. A decision applies only to #{number}.", ""]
    if learned:
        lines += ["", f"Matching runs   {int(learned['runs'])}     Days observed (UTC)   {int(learned['days'])}",
                  "A previous run was reviewed." if learned.get("reviewed_example") else
                  "No earlier example confirmed before the latest run."]
    if "preview" in review:
        lines += ["", "Proposed scope", quoted(review["preview"])]
    if review.get("workload"):
        trend = review["workload"]
        lines += ["", f"Local reference across {int(trend['hours'])} sampled hours",
                  f"Median hourly CPU peak {float(trend['cpu_median']):.1f}% (one core = 100%).",
                  "Hours seen (UTC)  " + quoted(trend["hours_utc"]),
                  "Median memory at those peaks (MiB)  " + quoted(trend["memory_mib_median"])]
    if "last" in review:
        lines += ["", "Last decision  " + quoted(review["last"])]
    if "rule" in review:
        rule = review["rule"]
        lines += [f"Rule from #{int(rule['origin'])} expires {stamp(rule['expires'])} UTC."]
    if count:
        if "batch" in actions:
            lines[0:0] = [f"{count} exact repeats. Choose Review matches to check every ID.",
                          "This creates no future rule.", ""]
        else:
            lines[0:0] = [f"{count} similar occurrences. Review this first example individually.",
                          "If expected, refresh Repeat review to see eligible matches.", ""]
    if not writable:
        lines += ["", "This connection is read-only."]
    if not count and not {"remember", "session"}.intersection(actions):
        lines += ["", "No new future rule available. A review applies to this occurrence only."]
    lines += ["", "Local evidence", json.dumps(event, ensure_ascii=True, indent=2, sort_keys=True),
              "Package checks", json.dumps(review.get("files", {}), ensure_ascii=True, indent=2)]
    return "\r\n".join(lines)


def journal(root, query):
    """Search every retained record, keeping the response and decision surface bounded."""
    from attribution import display_group
    from ledger import get
    if (not isinstance(query, dict) or set(query) != {"view", "before", "search", "group", "scope"}
            or query["view"] not in ("highs", "records")
            or type(query["before"]) is not int or not 0 <= query["before"] < 2**63
            or type(query["group"]) is not bool or not isinstance(query["scope"], str)
            or not re.fullmatch("(?:[0-9a-f]{64})?", query["scope"])
            or not isinstance(query["search"], str) or len(query["search"]) > 96
            or any(not c.isprintable() for c in query["search"])):
        raise ValueError("invalid journal search")
    search = query["search"].strip().casefold()
    before = query["before"] or 2**63
    high = query["view"] == "highs"
    sql = "SELECT id,body,severity,kind FROM incident"
    where, params = [], []
    if high:
        where.append("severity='high'")
    number = re.fullmatch("#?([0-9]{1,19})", search)
    if number:
        where.append("id=?")
        params.append(min(int(number[1]), 2**63 - 1))
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC"
    with closing(connect(root, readonly=True)) as db:
        db.execute("BEGIN")
        health = inspect(db)
        now = health["report_time"]
        # An earlier decision always separates that ID, including undo and investigation.
        reviewed = {r[0] for r in db.execute("SELECT DISTINCT incident FROM decision")}
        retained = db.execute("SELECT count(*) FROM incident").fetchone()[0]
        highs = db.execute("SELECT count(*) FROM incident WHERE severity='high'").fetchone()[0]
        notes = set()
        if search and not number:
            notes = {k for k, action, reason in db.execute("SELECT incident,action,reason FROM decision")
                     if search in action.casefold() or search in reason.casefold()}
        selected, grouped = [], {}
        matches = 0
        more = False
        skip = set()
        for row in db.execute(sql, params):
            i = row["id"]
            if (not high or not query["group"]) and not query["scope"] and not search:
                if i >= before:
                    continue
                if len(selected) == 120:
                    more = True
                    break
                selected.append(i)
                continue
            event = decode(row["body"])
            if not number and search and i not in notes:
                fields = [event.get("image"), event.get("parent"), command_label(event),
                          event.get("launch", {}).get("service"), row["kind"], row["severity"],
                          *event.get("reasons", [])]
                if not any(search in str(x).casefold() or search in str(x).casefold().replace("_", " ")
                           for x in fields if x):
                    continue
            scope = display_group(event, "open") if high and row["severity"] == "high" else None
            if query["scope"] and (scope != query["scope"] or i in reviewed):
                continue
            matches += 1
            if not query["group"] or query["scope"] or i in reviewed or number:
                scope = None
            if scope:
                if scope in skip:
                    continue
                if scope in grouped:
                    grouped[scope][1] += 1
                    continue
                if i >= before:
                    skip.add(scope)
            if i >= before:
                continue
            if len(selected) >= 120:
                more = True
                if scope:
                    skip.add(scope)
                continue
            selected.append(i)
            if scope:
                grouped[scope] = [i, 1]
        if not search and not query["scope"]:
            matches = highs if high else retained
        counts = {i: n for i, n in grouped.values() if n > 1}
        rows = []
        for i in selected:
            r = db.execute("SELECT * FROM incident WHERE id=?", (i,)).fetchone()
            rows.append(dict(id=i, event=r["kind"], severity=r["severity"], first=r["first"], last=r["last"],
                             hits=r["hits"], evidence=decode(r["body"]), occurrences=counts.get(i, 1)))
        page = dict(retained=retained, highs=highs, matches=matches, older=selected[-1] if more else 0,
                    evicted=health["expired_by_size"], high_lost=get(db, "high_evicted_since_tracking", 0))
        return dict(health=health, incidents=annotate(db, rows, now), history=history(db), page=page)


def list_local(root, limit=1000, number=None, *, include_repeats=False, include_resources=False):
    with closing(connect(root, readonly=True)) as db:
        db.execute("BEGIN")
        health = inspect(db)
        if number is not None:
            row = db.execute("SELECT * FROM incident WHERE id=?", (number,)).fetchone()
            rows = [dict(row, event=row["kind"], evidence=decode(row["body"]))] if row else []
        else:
            rows = list(entries(db, limit, priority_since=health["report_time"]-86400))
        repeats = repeat_rows(db, health["report_time"]) if include_repeats else []
        return dict(health=health, incidents=annotate(db, rows, health["report_time"]), history=history(db),
                    resources=usage.rankings(db, health["report_time"]) if include_resources else {},
                    repeats=repeats, separate=incomplete_rows(db, health["report_time"], repeats) if include_repeats else [])


class Inbox:
    def __init__(self, sources, path):
        self.sources = sources
        self.path = path
        self.items = {}
        self.confirm = None

    def refresh(self, query=None):
        self.items.clear()
        self.confirm = None
        self.batch = None
        messages, items, log = [], [], []
        window = None
        resources, limited = [], False
        for host, (fetch, submit) in self.sources.items():
            try:
                report = fetch() if query is None else fetch(query)
                window = report.get('page')
                health = report["health"]
                rows = list(report["incidents"])
                extras = report.get("repeats", []) if submit else []
                separate = report.get("separate", [])
                if len(rows) > 1000 or max(len(extras), len(separate)) > BATCH_GROUPS:
                    raise ValueError("page too large")
                page = [presentation(host, row, bool(submit)) for row in rows]
                for item, row in zip(page, rows):
                    count = row.get("occurrences", 1)
                    if type(count) is not int or not 1 <= count <= 32768:
                        raise ValueError("invalid occurrence count")
                    item["occurrences"] = count
                    item["cluster"] = row["evidence"].get("scope", "") if count > 1 else ""
                for extra in extras:
                    entry = presentation(host, extra, True)
                    if entry["repeats"] < 2 or entry["level"] != "review":
                        raise ValueError("invalid repeat page")
                    entry["key"] += "/repeat"
                    page.append(entry)
                normal = len(rows)
                rows.extend(extras)
                for extra in separate:
                    entry = presentation(host, extra, bool(submit))
                    if entry["separate"] < 2 or entry["repeats"]:
                        raise ValueError("invalid evidence page")
                    entry["key"] += "/separate"
                    page.append(entry)
                rows.extend(separate)
                if len({x["key"] for x in page}) != len(rows):
                    raise ValueError("duplicate incident")
                warnings = list(health["warnings"])
                if not health["running"] or abs(time.time()-health["time"]) > 120:
                    warnings.append("Stopped or stale")
                if normal == 1000:
                    warnings.append("1,000 shown, recent high and suspicious first")
                message = host + "  " + (quoted(" / ".join(warnings))[1:-1][:220] if warnings else "Running")
                records = [f"{stamp(d['stamp'])} UTC  {host} #{int(d['incident'])}  "
                           f"r{int(d['rev'])}  {quoted(d['action'])}  {quoted(d['reason'])}"
                           for d in report.get("history", [])[:50]]
                messages.append(message)
                stats = report.get("resources")
                if isinstance(stats, dict):
                    resources.extend(usage.display(stats))
                    limited |= stats.get("limited") is True
                log.extend(records)
                for item, row in zip(page, rows):
                    self.items[item["key"]] = (host, health, row, item)
                    items.append(item)
            except (OSError, sqlite3.Error, subprocess.SubprocessError, RuntimeError, ValueError, TypeError, KeyError, EOFError, StopIteration,
                    IndexError, AttributeError, OverflowError, RecursionError):
                messages.append(host + "  Unavailable. Refresh and check the connection.")
        items.sort(key=lambda x: (-self.items[x["key"]][2]["last"], -x["number"]))
        items.sort(key=lambda x: (x["status"] not in (*OPEN, "monitor"), ORDER.index(x["level"])))
        return dict(items=items, messages=messages, page=window, history="\r\n".join(sorted(log, reverse=True)),
                    resources=resources, limited=limited, ai=self.path.is_file())

    def handle(self, req, peers=()):
        if req == {"op": "refresh"}:
            return self.refresh()
        host, health, row, item = self.items[req["key"]]
        op = req["op"]
        if op == "detail":
            return {"details": presentation(host, row, bool(self.sources[host][1]), detail=True)}
        if op == "match_preview" and "batch" in item["actions"]:
            batch = row["review"]["batch"]
            event = row["evidence"]
            ids = [i[0] for i in batch["items"]]
            if (len(ids) != item["repeats"] or not 2 <= len(ids) <= BATCH_SIZE or ids[0] != row["id"]
                    or any(type(n) is not int or n <= 0 for n in ids) or len(set(ids)) != len(ids)):
                raise ValueError("invalid repeat selection")
            lines = [f"{host}   /   {len(ids)} exact matches to manually reviewed #{int(batch['anchor'])}",
                     "Only these occurrences will be marked expected. No future rule.",
                     "", "Program  " + quoted(event["image"]), "Parent   " + quoted(event["parent"]),
                     "Signals  " + quoted(event["reasons"]), "Account  " + quoted(event.get("account") or event.get("euid")),
                     "Same file identities and ordinary privileges. No observed sockets.",
                     *coverage(event, row["review"])[1], "",
                     "Incident     First seen to last seen (UTC)     Samples     PID"]
            for number, first, last, hits, pid in batch["items"]:
                lines.append(f"#{number}     {stamp(first)} to {stamp(last)}     {int(hits)}     {int(pid)}")
            self.batch = (req["key"], ids, batch["token"])
            return dict(prompt="\r\n".join(lines))
        if op == "preview":
            cfg = advisor.settings(self.path)
            others = [other for name, _, other, _ in self.items.values() if name != host]
            others.extend(peers)
            facts = advisor.facts(row, health, others)
            self.confirm = (req["key"], cfg, facts)
            return dict(prompt=f"Send these categories to {cfg['endpoint']} using {cfg['model']}?\n"
                        "The provider may retain them. Advice is read-only.\n\n" + encode(facts))
        if op == "advice":
            if not self.confirm or self.confirm[0] != req["key"]:
                raise ValueError("preview required")
            _, cfg, facts = self.confirm
            self.confirm = None
            checks = advisor.ask(cfg, facts)
            return dict(text=f"AI-selected checks for {host} #{item['number']}. Verify independently.\n\n"
                        + "\n\n".join(checks))
        if op != "decide" or req["action"] not in item["actions"]:
            raise ValueError("unavailable action")
        submit = self.sources[host][1]
        if req["action"] == "batch":
            if not self.batch or self.batch[0] != req["key"]:
                raise ValueError("preview required")
            _, ids, token = self.batch
            self.batch = None
            result = submit(dict(ids=ids, token=token, action="batch", reason=req["reason"]))
            self.items.clear()
            if (result.get("ids") != ids or result.get("action") != "batch"
                    or type(result.get("revision")) is not int):
                raise ValueError("check history before retrying")
            return dict(text=f"{host} recorded {len(ids)} occurrences through revision {result['revision']}.")
        request = dict(id=row["id"], action=req["action"], reason=req["reason"], token=row["review"]["token"])
        result = submit(request)
        if (result["id"] != request["id"] or result["action"] != request["action"]
                or type(result["revision"]) is not int):
            raise ValueError("unconfirmed decision")
        self.items.clear()
        return dict(text=f"{host} #{request['id']} recorded at revision {result['revision']}.")


def interactive(root, number=None, repeats=False):
    box = Inbox({"Local": (lambda: list_local(root, number=number, include_repeats=repeats),
                           lambda req: decide(root, req))},
                root / "advisor.json")
    page = box.refresh()
    if repeats:
        for item in (i for i in page["items"] if i["separate"]):
            row = box.items[item["key"]][2]
            print("Individual", item["number"], item["program"], item["score"],
                  coverage(row["evidence"], row["review"])[1][0])
    page["items"] = [item for item in page["items"] if not item["separate"] and bool(item["repeats"]) == repeats]
    print(*page["messages"])
    if repeats and not page["items"]:
        print("No eligible routine groups. New and sensitive findings need individual review.")
    for item in page["items"][:BATCH_GROUPS if repeats else 40]:
        label = (f"{item['repeats']} repeats" if "batch" in item["actions"] else "first example") if repeats else ""
        print(item["number"], item["level"], item["status"], item["program"], item["signals"], label)
    if not page["items"] or not sys.stdin.isatty():
        return
    selected = number or int(input("Incident number (0 exits) > "))
    if not selected:
        return
    key = f"Local/{selected}" + ("/repeat" if repeats else "")
    if key not in box.items:
        raise ValueError("use inbox --id NUMBER for older incidents")
    item = box.items[key][3]
    print(box.handle(dict(op="detail", key=key))["details"])
    options = item["actions"] + (["ai"] if page["ai"] else [])
    if not options:
        return
    action = input(" / ".join(options) + " (Enter cancels) > ").strip()
    if action == "ai" and page["ai"]:
        print(box.handle(dict(op="preview", key=key))["prompt"])
        if input("Type send to proceed > ") == "send":
            print(box.handle(dict(op="advice", key=key))["text"])
    elif action == "batch" and action in item["actions"]:
        print(box.handle(dict(op="match_preview", key=key))["prompt"])
        reason = input("Reason for all selected matches > ").strip()
        count = item["repeats"]
        if reason and input(f"Type expected {count} to confirm > ") == f"expected {count}":
            print(box.handle(dict(op="decide", action=action, reason=reason, key=key))["text"])
    elif action in item["actions"]:
        reason = input("Brief reason > ")
        if input(f"Type {action} to confirm for #{selected} > ") == action:
            print(box.handle(dict(op="decide", action=action, reason=reason, key=key))["text"])
