"""Refresh a private local 24-hour report from a Windows agent and optional Linux system agent."""
from collections import Counter
from datetime import datetime
import html
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unicodedata

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / "runtime"
PYTHON = RUNTIME / "python/python.exe"
LEVELS = ("high", "suspicious", "review", "info")
LIMIT = 1000


def safe(value):
    text = "".join(c if not unicodedata.category(c).startswith("C") else " " for c in str(value))
    return html.escape(text[:512])


def stamp(when):
    return datetime.fromtimestamp(when).astimezone().strftime("%d %b, %H:%M %Z")


def basename(path):
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1][:96]


def load_report(alias=None, *, field=False):
    from monitor import command, snapshots

    operation = "trends" if field else "report"
    if alias is None:
        cmd = [str(PYTHON), "-I", "-B", str(RUNTIME / "scripts/agent.py"),
               operation, "--state", str(ROOT / "state")]
    else:
        if not isinstance(alias, str) or not alias:
            raise ValueError("invalid alias")
        # Reuse the agent's strict alias, host-key and forwarding checks. No
        # process-supplied text, local paths or credentials enter the command.
        cmd = command("/usr/bin/sudo", alias, 1)[:-2]
        cmd[0] = str(Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh.exe")
        cmd += ["-n", "-u", "process-monitor", "/usr/local/bin/process-monitor", operation]
    with snapshots(cmd if field else cmd + ["--format", "json", "--limit", str(LIMIT)], 20) as pages:
        return next(pages)


def field_check(data, version, now):
    """Two-host preflight. A clear result still needs independent release evidence."""
    from qualification import WEEK, GAUGES

    field = data["field"]
    if (field["version"] != version or data["running"] is not True
            or data["decisions_intact"] is not True or field["holds"] != []):
        return False
    week = field["week"]
    values = (data["checkpoint_age_s"], field["start"], field["last"], field["elapsed_s"],
              field["samples"], field["max_gap_ms"], field["interval"], week["high"],
              week["false_high"], week["confirmed"], week["unresolved"],
              week["missing_high_since_start"])
    if not all(type(n) is int and 0 <= n < 2**63 for n in values):
        return False
    for key in GAUGES:
        a, b = field["initial"][key], field["recent"][key]
        if not all(type(x) in (int, float) and 0 <= x < 2**63 for x in (a, b)):
            return False
        if b - a > (5 * 1024 * 1024 if key == "rss_bytes" else 0):
            return False
    return (data["checkpoint_age_s"] <= 120 and -5 <= now - field["last"] <= 120
            and WEEK <= field["elapsed_s"] <= field["last"] - field["start"]
            and 1 <= field["interval"] <= 15 and 0 < field["max_gap_ms"] <= 2000 * field["interval"]
            and field["samples"] >= 1 + field["elapsed_s"] // (2 * field["interval"])
            and week["high"] == week["false_high"] + week["confirmed"]
            and week["false_high"] <= 1 and week["unresolved"] == week["missing_high_since_start"] == 0)


def collect_field(alias, version, now):
    result = dict(time=now, hosts={}, field_checks_clear=False)
    checks = []
    for name, target in (("Windows", None), ("Linux", alias)):
        try:
            if name == "Linux" and not target:
                raise ValueError("no remote")
            data = load_report(target, field=True)
            checks.append(field_check(data, version, now))
            result["hosts"][name] = data
        except (KeyError, TypeError, ValueError, OSError, EOFError, StopIteration, RuntimeError,
                RecursionError, subprocess.SubprocessError):
            result["hosts"][name] = {"error": "Field evidence unavailable"}
    result["field_checks_clear"] = checks == [True, True]
    return result


def summarize(report, now):
    from attribution import display_group
    health, rows = report["health"], report["incidents"]
    if not isinstance(rows, list) or len(rows) > LIMIT or type(health["running"]) is not bool:
        raise ValueError("invalid report")
    if not isinstance(health["warnings"], list) or not all(isinstance(s, str) for s in health["warnings"]):
        raise ValueError("invalid health")
    age = now - health.get("time", 0)
    warnings = list(health["warnings"])
    if age < -60 or abs(health["report_time"] - now) > 120:
        warnings.append("Clock difference")
    if age > 120 and "Stale progress" not in warnings:
        warnings.append("Stale progress")
    if not health["running"] and "Stopped" not in warnings:
        warnings.append("Stopped")
    observed = health.get("observed_24h")
    if observed is not None and (not isinstance(observed, dict) or not set(observed) <= set(LEVELS)
                                 or not all(type(n) is int and 0 <= n <= 32768 for n in observed.values())):
        raise ValueError("invalid totals")
    if len(rows) == LIMIT and min(r["last"] for r in rows) >= now - 86400:
        if observed and sum(observed.values()) > LIMIT:
            warnings.append(f"Showing 1,000 of {sum(observed.values()):,} incidents. "
                            "High and suspicious first. Counts below cover shown items.")
        elif not observed:
            warnings.append("At least 1,000 active incidents. Review the journal for the full window.")
    active, counts, flagged = [], Counter(), []
    shell_groups = {}
    outstanding = Counter()
    suggested = reviewed = deferred = 0
    for row in rows:
        if row["last"] < now - 86400:
            continue
        if row["severity"] not in LEVELS:
            raise ValueError("invalid priority")
        evidence = row["evidence"]
        reasons = evidence.get("reasons") or [row["event"]]
        if not isinstance(reasons, list) or not all(isinstance(r, str) for r in reasons):
            raise ValueError("invalid finding")
        item = {"id": int(row["id"]), "level": row["severity"], "last": int(row["last"]),
                "first": int(row["first"]), "program": basename(evidence.get("image")),
                "parent": basename(evidence.get("parent")), "reasons": [r[:60] for r in reasons[:12]]}
        review = row.get("review", {})
        status = review.get("status", "open")
        if status not in ("open", "monitor", "expected", "remembered", "session", "deferred", "investigate"):
            raise ValueError("invalid review state")
        item["status"] = status
        counts[row["severity"]] += 1
        if status in ("expected", "remembered", "session"):
            reviewed += 1
        elif status == "deferred":
            deferred += 1
        elif row["severity"] != "info":
            outstanding[row["severity"]] += 1
        if review.get("preview") and report.get("writable", True):
            suggested += 1
        if (status in ("open", "investigate", "monitor")
                and (row["severity"] in ("high", "suspicious") or status == "investigate")):
            group = display_group(evidence, status)
            if group and group in shell_groups:
                first = shell_groups[group]
                first["occurrences"] += 1
                first["first"] = min(first["first"], item["first"])
            else:
                flag = dict(item)
                if group:
                    flag["occurrences"] = 1
                    shell_groups[group] = flag
                flagged.append(flag)
        active.append((item, evidence))
    order = lambda item: (LEVELS.index(item["level"]), -item["last"])
    flagged.sort(key=order)
    active.sort(key=lambda pair: (pair[0]["status"] not in ("open", "investigate", "monitor"), order(pair[0])))
    summary = {k: health.get(k) for k in ("running", "time", "progress", "visible", "limited", "pending",
                                          "network_visible", "file_identity_visible", "io_visible",
                                          "isolated", "docker", "scoped_network")}
    summary.update(warnings=warnings, counts=dict(counts), observed_24h=observed or dict(counts),
                   outstanding=dict(outstanding),
                   suggestions=suggested, reviewed=reviewed, deferred=deferred,
                   learning="active" if (health.get("review_ready") and health["running"]
                       and 0 <= age <= 120 and not any("integrity" in w for w in warnings)) else "limited",
                   shell_repeats=sum(f["occurrences"]-1 for f in shell_groups.values()),
                   flags=flagged[:50],
                   more_flags=max(0, len(flagged) - 50))
    return summary, active


STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f3f6f7;color:#172d3a;font:15px/1.5 system-ui,sans-serif}
main{max-width:1120px;margin:auto;padding:38px 24px}header,p{color:#496371}header{font-weight:650}
h1{margin:6px 0;font-size:32px;letter-spacing:-.04em}h2{margin:0;font-size:21px}
section{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;margin:22px 0}
article,aside{background:white;border:1px solid #d8e2e5;border-radius:13px;padding:20px;overflow-wrap:anywhere}
strong{color:#0c7469}.warn{color:#93430f}.high{color:#9e2530}.suspicious{color:#984a0d}
.row{display:flex;justify-content:space-between;align-items:baseline;gap:10px;flex-wrap:wrap}
.stats{display:flex;gap:22px;margin:14px 0;flex-wrap:wrap}.stats span{font-size:13px}
.stats b{display:block;font-size:24px}small{color:#516978}summary{cursor:pointer;padding:9px 0}
details{border-top:1px solid #dde6e9}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;background:#f3f6f7;padding:10px}
em{font-size:12px;font-style:normal;font-weight:650;text-transform:uppercase;margin-right:8px}
@media(max-width:760px){section{grid-template-columns:1fr}main{padding:16px}h1{font-size:26px}}
"""


def card(name, summary, rows, resources=None):
    from attribution import command_label, display_group
    from reports import resource_html
    if "error" in summary:
        return f'<article><h2>{name}</h2><p class="warn">Unavailable · {safe(summary["error"])}</p></article>'
    state = "Stopped" if not summary["running"] else "Needs review" if summary["warnings"] else "Running"
    style = "warn" if state != "Running" else ""
    out = [f'<article><div class="row"><h2>{name}</h2><strong class="{style}">{state}</strong></div>',
           f'<small>Checkpoint {stamp(summary["time"])}</small>', '<div class="stats">']
    for key in LEVELS[:3]:
        out.append(f'<span class="{key}"><b>{summary["outstanding"].get(key, 0)}</b>{key.title()}</span>')
    visible, limited = int(summary["visible"]), int(summary["limited"])
    out.append(f'</div><div>{summary["reviewed"]} reviewed · {summary["deferred"]} deferred · '
               f'{summary["suggestions"]} suggestions · learning {summary["learning"]}</div>'
               f'<div>{visible} visible · {visible-limited} readable paths</div>')
    if sum(summary["observed_24h"].values()) > len(rows):
        totals = summary["observed_24h"]
        out.append(f'<div>Full day including reviewed items · {totals.get("high", 0)} high · '
                   f'{totals.get("suspicious", 0)} suspicious · {totals.get("review", 0)} review</div>')
    out.append(f'<small>File IDs {safe(summary["file_identity_visible"])} · '
               f'Socket owners {safe(summary["network_visible"])} · I/O {safe(summary["io_visible"])}</small>')
    if summary.get("isolated"):
        out.append(f'<small>Isolated socket owners {safe(summary["scoped_network"])}/{safe(summary["isolated"])}'
                   f' · Docker processes {safe(summary["docker"])}</small>')
    if summary["warnings"]:
        out.append('<p class="warn">' + ' · '.join(map(safe, summary["warnings"])) + '</p>')
    out.append(resource_html(resources))
    if not rows:
        out.append('<p>No recent incidents in the available history.</p>')
    groups = {}
    for item, evidence in rows:
        key = display_group(evidence, item["status"]) or item["id"]
        groups.setdefault(key, []).append((item, evidence))
    for group in groups.values():
        item, evidence = group[0]
        level = item["level"]
        title = item["program"] or evidence.get("listener") or "Monitor"
        reasons = ", ".join(r.replace("_", " ") for r in item["reasons"])
        observed = command_label(evidence)
        if observed:
            title = (item["parent"] or "Unknown") + " → " + title + " → " + observed
        if len(group) > 1:
            reasons += f" · {len(group)} individual alerts"
        out.append(f'<details><summary><em class="{level}">{level}</em><b>{safe(title)}</b>'
                   f'<br>{safe(reasons)}<br><small>#{item["id"]} · {safe(item["status"])} · Last seen {stamp(item["last"])}</small>'
                   '</summary>')
        for member, detail in group:
            if len(group) > 1:
                out.append(f'<details><summary>#{member["id"]} · {stamp(member["last"])}</summary>')
            out.append(f'<pre>{safe_json(detail)}</pre>')
            if len(group) > 1:
                out.append('</details>')
        out.append('</details>')
    out.append("</article>")
    return "".join(out)


def safe_json(evidence):
    return html.escape(json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=True))


def generate(sources, now):
    from reports import RESOURCE_STYLE
    result = {"generated": now, "hosts": {}}
    cards = []
    for name, fetch in sources:
        try:
            report = fetch()
            summary, rows = summarize(report, now)
            body = card(name, summary, rows, report.get("resources"))
        except (OSError, EOFError, RuntimeError, ValueError, TypeError, KeyError, AttributeError,
                OverflowError, StopIteration, subprocess.SubprocessError):
            summary = {"error": "Check the local agent and state." if name == "Windows" else
                       "Check SSH connectivity, host trust and the Linux agent."}
            body = card(name, summary, [])
        result["hosts"][name] = summary
        cards.append(body)
    page = ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            'style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Process Anomaly Monitor · Daily review</title><style>' + STYLE + RESOURCE_STYLE +
            '</style></head><body><main><header>PROCESS ANOMALY MONITOR</header>'
            '<h1>Last 24 hours</h1><div>Generated ' + stamp(now) + '</div>'
            '<p>Priority counts show items still needing attention. Reviewed activity stays below. '
            'Open <b>Process Review</b> from Start to review evidence or change a decision.</p><section>' + "".join(cards) +
            '</section><aside>Private snapshot. Run the report shortcut again to refresh both machines. '
            'Times use this PC’s time zone. Missing permissions can hide activity.</aside></main></body></html>')
    return result, page.encode("utf-8")


def main(field=False):
    sys.path.insert(0, str(RUNTIME / "scripts"))
    from ledger import atomic_write, read_private, single_writer
    config = json.loads(read_private(ROOT / "review.json", 2048))
    if field:
        version = (RUNTIME / "VERSION").read_text(encoding="ascii").strip()
        now = int(time.time())
        folder = ROOT / "reports"
        with single_writer(folder):
            result = collect_field(config.get("ssh"), version, now)
            # One snapshot per UTC date, in a bounded ring of private daily files.
            path = folder / f"field-{(now // 86400) % 60:02d}.json"
            raw = json.dumps(result, ensure_ascii=True, allow_nan=False).encode("ascii")
            if len(raw) > 131072:
                raise ValueError("oversized field evidence")
            atomic_write(path, raw)
        if sys.stdout is not None:
            print(raw.decode("ascii"))
        if any("error" in page for page in result["hosts"].values()):
            return 3
        return 0 if result["field_checks_clear"] else 4
    sources = [("Windows", load_report)]
    if config.get("ssh"):
        sources.append(("Linux", lambda: dict(load_report(config["ssh"]),
                                              writable=config.get("decision_host") == config["ssh"])))
    folder = ROOT / "reports"
    with single_writer(folder):
        result, page = generate(sources, int(time.time()))
        atomic_write(folder / "index.html", page)
        atomic_write(folder / "summary.json", json.dumps(result, ensure_ascii=True).encode("ascii"))
    if sys.stdout is not None:
        print(json.dumps(result, ensure_ascii=True))
    return 3 if any("error" in s for s in result["hosts"].values()) else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--field"]:
        sys.exit(main(field=True))
    elif sys.argv[1:] in (["--review-worker"], ["--test-worker"]):
        sys.path[:0] = [str(ROOT), str(RUNTIME / "scripts")]
        from review_window import serve
        sys.exit(serve(sys.argv[1] == "--test-worker"))
    elif sys.argv[1:] in (["--inbox"], ["--test-inbox"]):
        args = [str(RUNTIME/"packaging/windows/ProcessReview.exe")]
        if sys.argv[1] == "--test-inbox":
            args.append("--self-test")
        sys.exit(subprocess.run(args, cwd=ROOT).returncode)
    elif sys.argv[1:] in (["--open"], ["--refresh"]):
        # Open only freshly generated HTML. A failed host still gets its own card.
        rc = subprocess.run([str(PYTHON), "-I", "-B", str(Path(__file__).resolve())],
                            cwd=ROOT, creationflags=subprocess.CREATE_NO_WINDOW,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL).returncode
        if sys.argv[1] == "--open" and rc in (0, 3) and (ROOT / "reports/index.html").is_file():
            os.startfile(ROOT / "reports/index.html")
        sys.exit(rc)
    else:
        sys.exit(main())
