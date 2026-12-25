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
from reviews import annotate, decide, history

LABELS = {"expected": "Expected this time", "investigate": "Investigate", "undo": "Undo review",
          "remember": "Remember for 7 days", "session": "CPU for 1 hour", "defer": "Later (1 hour)",
          "revoke": "Revoke rule"}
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
    actions = review.get("actions", []) if writable else []
    state = review.get("status", "open")
    if (type(number) is not int or not 0 < number < 2**63 or row["severity"] not in ORDER
            or state not in (*OPEN, "expected", "remembered", "session", "deferred", "monitor")
            or not isinstance(actions, list) or not all(k in LABELS for k in actions)):
        raise ValueError("invalid review")
    if not detail:
        return dict(key=f"{host}/{number}", host=host, number=number, level=row["severity"], status=state,
                    program=label, signals=quoted(", ".join(reasons).replace("_", " "))[1:-1][:160],
                    actions=actions, proposal=bool({"remember", "session"}.intersection(actions)),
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
    if not writable:
        lines += ["", "This connection is read-only."]
    if not {"remember", "session"}.intersection(actions):
        lines += ["", "No new future rule available. A review applies to this occurrence only."]
    lines += ["", "Local evidence", json.dumps(event, ensure_ascii=True, indent=2, sort_keys=True)]
    return "\r\n".join(lines)


def list_local(root, limit=1000, number=None):
    with closing(connect(root, readonly=True)) as db:
        db.execute("BEGIN")
        health = inspect(db)
        if number is not None:
            row = db.execute("SELECT * FROM incident WHERE id=?", (number,)).fetchone()
            rows = [dict(row, event=row["kind"], evidence=decode(row["body"]))] if row else []
        else:
            rows = list(entries(db, limit, priority_since=health["report_time"]-86400))
        return dict(health=health, incidents=annotate(db, rows, health["report_time"]), history=history(db))


class Inbox:
    def __init__(self, sources, path):
        self.sources = sources
        self.path = path
        self.items = {}
        self.confirm = None

    def refresh(self):
        self.items.clear()
        self.confirm = None
        messages, items, log = [], [], []
        for host, (fetch, submit) in self.sources.items():
            try:
                report = fetch()
                health = report["health"]
                rows = report["incidents"]
                if len(rows) > 1000:
                    raise ValueError("page too large")
                page = [presentation(host, row, bool(submit)) for row in rows]
                if len({x["key"] for x in page}) != len(rows):
                    raise ValueError("duplicate incident")
                warnings = list(health["warnings"])
                if not health["running"] or abs(time.time()-health["time"]) > 120:
                    warnings.append("Stopped or stale")
                if len(rows) == 1000:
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
        request = dict(id=row["id"], action=req["action"], reason=req["reason"], token=row["review"]["token"])
        result = submit(request)
        if (result["id"] != request["id"] or result["action"] != request["action"]
                or type(result["revision"]) is not int):
            raise ValueError("unconfirmed decision")
        self.items.clear()
        return dict(text=f"{host} #{request['id']} recorded at revision {result['revision']}.")


def interactive(root, number=None):
    box = Inbox({"Local": (lambda: list_local(root, number=number), lambda req: decide(root, req))},
                root / "advisor.json")
    page = box.refresh()
    print(*page["messages"])
    for item in page["items"][:40]:
        print(item["number"], item["level"], item["status"], item["program"], item["signals"])
    if not page["items"] or not sys.stdin.isatty():
        return
    selected = number or int(input("Incident number (0 exits) > "))
    if not selected:
        return
    key = f"Local/{selected}"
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
    elif action in item["actions"]:
        reason = input("Brief reason > ")
        if input(f"Type {action} to confirm for #{selected} > ") == action:
            print(box.handle(dict(op="decide", action=action, reason=reason, key=key))["text"])
