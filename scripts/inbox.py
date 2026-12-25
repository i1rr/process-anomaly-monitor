"""Shared review presentation. External evidence only enters escaped text fields."""
from contextlib import closing
import json
import sqlite3
import subprocess
import sys
import time

import advisor
from ledger import connect, decode, encode, entries
from reports import describe, inspect, stamp
from reviews import BATCH_GROUPS, BATCH_SIZE, annotate, decide, history, repeat_rows

LABELS = {"expected": "Expected this time", "investigate": "Investigate", "undo": "Undo review",
          "remember": "Remember for 7 days", "session": "CPU for 1 hour", "defer": "Later (1 hour)",
          "revoke": "Revoke rule", "batch": "Review matches"}
OPEN = ("open", "investigate")
ORDER = ("high", "suspicious", "review", "info")


def quoted(value):
    return json.dumps(value, ensure_ascii=True)


def guidance(row):
    reasons = row["evidence"].get("reasons", [])
    lines = [describe(row)[1]]
    if "unexpected_shell" in reasons:
        lines.append(advisor.CHECKS["shell"])
    if "sustained_cpu" in reasons:
        lines.append("CPU is the minimum over three intervals. 100% represents one logical core.")
    if "new_peer" in reasons:
        lines.append(advisor.CHECKS["network"])
    if "file_replaced" in reasons or "new_context" in reasons:
        lines.append(advisor.CHECKS["update"])
    return " ".join(lines)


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
    if (type(number) is not int or not 0 < number < 2**63 or row["severity"] not in ORDER
            or state not in (*OPEN, "expected", "remembered", "session", "deferred", "monitor")
            or not isinstance(actions, list) or not all(k in LABELS for k in actions)):
        raise ValueError("invalid review")
    if not detail:
        return dict(key=f"{host}/{number}", host=host, number=number, level=row["severity"], status=state,
                    program=label, signals=quoted(", ".join(reasons).replace("_", " "))[1:-1][:160],
                    actions=actions, proposal=bool({"remember", "session"}.intersection(actions)), repeats=count,
                    when=stamp(row["last"]))
    learned = review.get("learning", {})
    hits = int(row["hits"])
    lines = [f"{host}   #{number}   {row['severity'].upper()}   {state.upper()}",
             f"{stamp(row['last'])} UTC    {hits} observation{'s' if hits != 1 else ''}",
             "", guidance(row), "", "Program  " + quoted(event.get("image")),
             "Parent   " + quoted(event.get("parent")),
             "Signals  " + quoted(reasons)]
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
    lines += ["", "Local evidence", json.dumps(event, ensure_ascii=True, indent=2, sort_keys=True)]
    return "\r\n".join(lines)


def list_local(root, limit=1000, number=None, *, include_repeats=False):
    with closing(connect(root, readonly=True)) as db:
        db.execute("BEGIN")
        health = inspect(db)
        if number is not None:
            row = db.execute("SELECT * FROM incident WHERE id=?", (number,)).fetchone()
            rows = [dict(row, event=row["kind"], evidence=decode(row["body"]))] if row else []
        else:
            rows = list(entries(db, limit, priority_since=health["report_time"]-86400))
        return dict(health=health, incidents=annotate(db, rows, health["report_time"]), history=history(db),
                    repeats=repeat_rows(db, health["report_time"]) if include_repeats else [])


class Inbox:
    def __init__(self, sources, path):
        self.sources = sources
        self.path = path
        self.items = {}
        self.confirm = None

    def refresh(self):
        self.items.clear()
        self.confirm = None
        self.batch = None
        messages, items, log = [], [], []
        for host, (fetch, submit) in self.sources.items():
            try:
                report = fetch()
                health = report["health"]
                rows = list(report["incidents"])
                extras = report.get("repeats", []) if submit else []
                if len(rows) > 1000 or len(extras) > BATCH_GROUPS:
                    raise ValueError("page too large")
                page = [presentation(host, row, bool(submit)) for row in rows]
                for extra in extras:
                    entry = presentation(host, extra, True)
                    if entry["repeats"] < 2 or entry["level"] != "review":
                        raise ValueError("invalid repeat page")
                    entry["key"] += "/repeat"
                    page.append(entry)
                normal = len(rows)
                rows.extend(extras)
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
                log.extend(records)
                for item, row in zip(page, rows):
                    self.items[item["key"]] = (host, health, row, item)
                    items.append(item)
            except (OSError, sqlite3.Error, subprocess.SubprocessError, RuntimeError, ValueError, TypeError, KeyError, EOFError, StopIteration,
                    IndexError, AttributeError, OverflowError, RecursionError):
                messages.append(host + "  Unavailable. Refresh and check the connection.")
        items.sort(key=lambda x: (-self.items[x["key"]][2]["last"], -x["number"]))
        items.sort(key=lambda x: (x["status"] not in (*OPEN, "monitor"), ORDER.index(x["level"])))
        return dict(items=items, messages=messages, history="\r\n".join(sorted(log, reverse=True)),
                    ai=self.path.is_file())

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
                     "Same file identities and ordinary privileges. No observed sockets.", "",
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
    page["items"] = [item for item in page["items"] if bool(item["repeats"]) == repeats]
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
