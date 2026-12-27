"""Local, script-free incident reports. All process-derived text is untrusted."""
from datetime import datetime, timezone
import html
import json
import time
import unicodedata

from attribution import command_label, display_group
from ledger import atomic_write, entries, get
from qualification import field_summary
from reviews import ACTIONS, annotate, intact
import usage

CHECKS = {
    "process": "Check the executable owner, parent and recent software changes.",
    "network": "Compare listener and peer changes with the service configuration.",
    "load": "Compare the sustained load with deployments, backups and scheduled jobs.",
    "health": "Check service status, source permissions, free space and queue age.",
}


def stamp(when):
    if when is None:
        return "—"
    return datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def inspect(db, now=None):
    now = int(time.time()) if now is None else now
    state = get(db, "health", {})
    age = now - state.get("time", 0)
    issues = list(state.get("warnings", []))
    if get(db, "reviews_enabled") and not intact(db):
        issues.append("Review history integrity failure. Decisions suspended")
    if not state.get("running"):
        issues.append("Stopped")
    elif age < -5 or age > max(120, state.get("interval", 5) * 3 + 60):
        issues.append("Stale progress")
    pending, oldest = db.execute("SELECT count(*),min(created) FROM pending").fetchone()
    totals = dict(db.execute("SELECT severity,count(*) FROM incident WHERE last>=? GROUP BY severity",
                             (now-86400,)))
    if pending and oldest < now - 300:
        issues.append("Overdue deliveries")
    missed = get(db, "undeliverable", 0)
    if missed:
        issues.append("Delivery capacity exceeded")
    for name in ("webhook", "telegram", "email"):
        if get(db, "failure." + name):
            issues.append(name + " unavailable")
    public = {k: v for k, v in state.items() if k not in ("live_cpu", "review_session", "review_policy")}
    return {**public, "warnings": issues, "age": age, "pending": pending, "observed_24h": totals,
            "oldest_pending": oldest, "unqueued": missed, "report_time": now,
            "expired_by_size": get(db, "expired_by_size", 0)}


def trends(db, now=None):
    """Aggregate only retained observations. Never include process text, IDs or review notes."""
    status = inspect(db, now)
    now = status["report_time"]
    days = []
    enabled = get(db, "reviews_enabled", False)
    for offset in range(6, -1, -1):
        end = now - offset * 86400
        start = end - 86400
        # Attribute each incident once to the window in which it opened.
        counts = db.execute("""SELECT count(*),coalesce(sum(severity='high'),0),
               coalesce(sum(severity='suspicious'),0),coalesce(sum(kind IN
               ('coverage_gap','event_source_gap','monitor_offline','source_offline',
                'restart_gap','visibility_drop','incident_overflow','detection_overflow')),0)
               FROM incident WHERE first>? AND first<=?""", (start, end)).fetchone()
        day = dict(ending_utc=stamp(end), opened=counts[0], high=counts[1], suspicious=counts[2],
                   interruptions=counts[3])
        if enabled:
            observations, scopes = db.execute("""SELECT count(*),count(DISTINCT scope)
                FROM observation WHERE start>? AND start<=?""", (start, end)).fetchone()
            day.update(snapshot_findings=observations, distinct_contexts=scopes,
                       decisions={k: count for k, count in db.execute("""SELECT action,count(*) FROM decision
                           WHERE stamp>? AND stamp<=? GROUP BY action""", (start, end)) if k in ACTIONS})
        days.append(day)
    trustworthy = enabled and intact(db)
    return dict(running=status.get("running") is True, checkpoint_age_s=int(status["age"]),
                health_warnings=len(status["warnings"]), evicted=int(status["expired_by_size"]),
                high_evicted_since_tracking=get(db, "high_evicted_since_tracking", 0),
                decisions_intact=trustworthy, days=days, field=field_summary(db, status, trustworthy))


def safe(value):
    s = str(value)
    return html.escape("".join(c if unicodedata.category(c)[0] != "C" else f"\\u{ord(c):04x}" for c in s))


def describe(row):
    e = row["evidence"]
    reasons = e.get("reasons", []) or [row["event"]]
    label = ", ".join(str(x).replace("_", " ") for x in reasons)
    if row["event"] != "anomaly":
        key = "health"
    elif any(x in label for x in ("listener", "network", "peer")):
        key = "network"
    elif any(x in label for x in ("cpu", "thread", "growth", "memory", "shift")):
        key = "load"
    else:
        key = "process"
    observed = command_label(e)
    return label[:1].upper() + label[1:], (
        "Direct commands at first observation  " + observed + ". " if observed else "") + CHECKS[key]


RESOURCE_STYLE = """
.usage{margin:16px 0;background:white;border:1px solid #d9e2e6;border-radius:10px;padding:10px 14px}
.usage summary{color:#116b64;cursor:pointer;font-weight:600}
.usage p{font-size:13px;color:#516977;margin:6px 0 12px}
.usage .boards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:12px 22px}
.usage table{width:100%;border-collapse:collapse;text-align:left;font-size:14px;font-variant-numeric:tabular-nums}
.usage th,.usage td{padding:5px 2px;border-bottom:1px solid #e6edf0;overflow-wrap:anywhere}
.usage .num{text-align:right;white-space:nowrap;padding-left:8px}
.usage td:last-child{color:#516977;font-size:13px}
.usage details{margin-top:8px}
.usage .leader{display:inline-block;margin-left:12px;font-size:13px;color:#415b69;font-weight:400}
.usage .bar{background:linear-gradient(to right,#d6f0e9 var(--share),transparent var(--share)) bottom left/100% 3px no-repeat}
"""


def resource_html(resources):
    rows = usage.display(resources)
    if not rows:
        return ('<p class="muted">Resource averages · No activity to rank yet. '
                'The running agent saves observed usage about once a minute.</p>')
    periods = {}
    for row in rows:
        periods.setdefault(row["hour"], {}).setdefault(row["metric"], []).append(row)
    out = ['<details class="usage"><summary>Resource averages · Top programs by hour</summary>',
           '<p>Up to five programs per resource, averaged over observed time. '
           'Concurrent processes are added together. 100% CPU = one logical core. '
           'Memory is resident and can count shared pages twice. I/O may include non-disk traffic. '
           'Gaps and missing counters can hide usage. GPU data is unavailable.</p>']
    if resources.get("limited"):
        out.append('<p><b>Partial rankings.</b> Some programs exceeded tracking limits.</p>')
    first_hour = min((h for h in periods if h >= 0), default=None)
    for hour, boards in sorted(periods.items()):
        if hour == -1:
            out.append('<b>Current hour and previous 23 hours</b>')
        else:
            if hour == first_hour:
                out.append('<p>By time of day · Up to seven days, UTC · Expand an hour for all rankings</p>')
            out.append(f'<details><summary>{hour:02}:00–{hour:02}:59 UTC')
            for label, leaders in boards.items():
                first = leaders[0]
                out.append(f'<span class="leader">{label} · <bdi>{safe(first["program"])}</bdi> '
                           f'{safe(first["value"])}</span>')
            out.append('</summary>')
        out.append('<div class="boards">')
        for label, entries_for_metric in boards.items():
            out.append(f'<table><thead><tr><th>{label}</th><th class="num">Average</th>'
                       '<th class="num">Observed</th></tr></thead><tbody>')
            for row in entries_for_metric:
                out.append(f'<tr><td class="bar" style="--share:{row["share"]}%"><bdi>{safe(row["program"])}</bdi></td>'
                           f'<td class="num">{safe(row["value"])}</td>'
                           f'<td class="num">{row["observed"]}</td></tr>')
            out.append('</tbody></table>')
        out.append('</div>')
        if hour >= 0:
            out.append('</details>')
    out.append('</details>')
    return "".join(out)


STYLE = RESOURCE_STYLE + """
*{box-sizing:border-box}
body{margin:0;background:#f3f6f8;color:#172c39;font:15px/1.55 system-ui,sans-serif}
main{max-width:1120px;margin:0 auto;padding:32px 24px}
header,.line,section{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}
header{border-bottom:1px solid #cedbe1;padding-bottom:18px}
header b,.tag,small{font-size:12px;font-weight:650;letter-spacing:.08em;text-transform:uppercase}
header b{color:#146c63}h1{margin:28px 0 6px;font-size:30px;line-height:1.18;letter-spacing:-.025em}
h2{font-size:20px;margin:27px 0 10px}time,.muted,small{color:#516977}
aside{border-left:4px solid #15786d;background:#e4f4ee;padding:12px 16px;margin:18px 0}
aside.warn{border-color:#c47618;background:#fff0d5;color:#6a3900}
section{display:grid;grid-template-columns:repeat(auto-fit,minmax(138px,1fr))}
section div,article{background:white;border:1px solid #d9e2e6;border-radius:10px;padding:16px 18px}
section strong{font-size:26px;display:block;font-variant-numeric:tabular-nums}
.sources{margin:15px 0 0;display:flex;flex-wrap:wrap;gap:6px 20px;font-size:14px;color:#405f71}
.sources b{color:#172c39;font-variant-numeric:tabular-nums}
article{margin-bottom:10px;overflow-wrap:anywhere}article b{font-size:16px}
.tag{display:inline-block;padding:3px 8px;background:#eaf1f7;color:#294d69;border-radius:5px;margin-right:10px}
.high{background:#fde7e4;color:#a92f27}.suspicious{background:#fff0d5;color:#834005}
code,pre{font:13px/1.65 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
code{display:block;margin:8px 0}pre{background:#f1f6f8;border-radius:6px;padding:14px}
summary{cursor:pointer;color:#116b64;font-weight:600}details{margin-top:8px}
footer{margin-top:30px;font-size:13px;color:#516977}
@media print{article,section{break-inside:avoid}body{background:white}main{padding:0}}
"""


def render(db, limit=100, minimum="info", now=None, *, resource_cache=None):
    s = inspect(db, now)
    lines = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; '
             'style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             '<title>Process Anomaly Monitor · Incident report</title><style>', STYLE,
             '</style></head><body><main><header><b>Process Anomaly Monitor</b>',
             f'<time>Generated {stamp(s["report_time"])} UTC</time></header>',
             '<h1>Activity report</h1>',
             f'<span class="muted">Last checkpoint {stamp(s.get("time"))} UTC · ',
             f'{safe(s.get("mode", "No baseline"))} · {safe(s.get("source", "Snapshots"))}</span>']
    if s["warnings"]:
        lines.append('<aside class="warn"><b>Needs attention</b> &nbsp; ' +
                     " · ".join(map(safe, s["warnings"])) + '</aside>')
    else:
        lines.append('<aside>Monitoring was active at report time.</aside>')
    urgent = s["observed_24h"].get("high", 0)
    lines.append('<section>')
    for title, number in (("Visible", s.get("visible", 0)), ("Limited paths", s.get("limited", 0)),
                          ("Skipped", s.get("skipped", 0)), ("High · 24 h", urgent),
                          ("Pending sends", s["pending"])):
        lines.append(f'<div><small>{title}</small><strong>{safe(number)}</strong></div>')
    lines.append('</section>')
    if s.get("visible"):
        lines.append('<div class="sources">')
        for name, key in (("File IDs", "file_identity_visible"), ("Socket owners", "network_visible"),
                          ("Handles or FDs", "handles_visible"), ("I/O counters", "io_visible")):
            if key in s:
                lines.append(f'<span>{name} <b>{safe(s[key])}/{safe(s["visible"])}</b></span>')
        if s.get("tcp_listeners") is not None:
            lines.append(f'<span>TCP listeners <b>{safe(s["tcp_listeners"])}</b></span>')
        if s.get("isolated"):
            lines.append(f'<span>Isolated socket owners <b>{safe(s.get("scoped_network"))}/{safe(s["isolated"])}</b>'
                         f' · Docker processes {safe(s.get("docker"))}</span>')
        lines.append('</div>')
    lines.append('<details><summary>Coverage and delivery</summary><pre>' +
                 safe(json.dumps(s, indent=2, sort_keys=True)) + '</pre></details>')
    # Incident bursts can regenerate this file many times between usage checkpoints.
    hour = s["report_time"] // 3600
    if resource_cache is None:
        resource_cache = {}
    if hour not in resource_cache:
        resource_cache.clear()
        resource_cache[hour] = resource_html(usage.rankings(db, s["report_time"]))
    lines.append(resource_cache[hour])
    lines.append('<h2>Recent incidents</h2>')
    count = 0
    recent = entries(db, limit, minimum, priority_since=s["report_time"] - 86400)
    groups = {}
    for row in annotate(db, list(recent), s["report_time"]):
        group = display_group(row["evidence"], row.get("review", {}).get("status"))
        groups.setdefault(group or row["id"], []).append(row)
    for group in groups.values():
        if len(group) > 1:
            e = group[0]["evidence"]
            lines.append(f'<details><summary><b class="high">High · {len(group)} individual alerts</b> · '
                         f'{safe(e.get("parent"))} → {safe(e.get("image"))} → {safe(command_label(e))}</summary>')
        for row in group:
            lines.extend(incident_html(row))
        if len(group) > 1:
            lines.append('</details>')
        count += len(group)
    if not count:
        lines.append('<article>No incidents match this filter.</article>')
    lines.append(f'<footer>Showing up to {limit} incidents, recent high and suspicious first · UTC · Local snapshot at generation time. '
                 'Reload the file for updates. Limited visibility can hide activity. '
                 'Treat this report as private.</footer></main></body></html>')
    return "".join(lines).encode("utf-8")


def incident_html(row):
    e = row["evidence"]
    title, check = describe(row)
    sev = safe(row["severity"])
    return ['<article><div class="line">',
              f'<div><span class="tag {sev}">{sev}</span><b>{safe(title)}</b></div>',
              f'<time>{stamp(row["last"])} · {row["hits"]} observations</time></div>',
              '<code><bdi>' + safe(e.get("image", e.get("listener", e.get("reason", "")))) + '</bdi></code>',
              '<b>' + safe(row.get("review", {}).get("status", "unreviewed")).title() + '</b> · ',
              '<span class="muted">' + safe(check) + '</span>',
              f'<details><summary>Evidence · #{row["id"]}</summary>',
              f'<p>First observed {stamp(row["first"])} UTC</p>',
              '<pre>' + safe(json.dumps(row.get("review", {}).get("files", {}), indent=2)) + '</pre>',
              '<pre>' + safe(json.dumps(e, indent=2, sort_keys=True)) + '</pre></details></article>']


def publish(root, db, limit=100, minimum="info", *, resource_cache=None):
    data = render(db, limit, minimum, resource_cache=resource_cache)
    try:
        atomic_write(root / "report.html", data)
    except (OSError, ValueError):
        return False
    return True
