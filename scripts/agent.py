"""Process Anomaly Monitor. Local reports and optional outbound summary delivery."""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import time

# Service and embedded runtimes run isolated, without the caller's search path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from detector import new_baseline, validate_baseline
from ledger import (RANK, atomic_write, connect, decode, encode, entries, private_dir,
                    read_private, single_writer)
from monitor import MAX_BASELINE, command, learn, snapshots
from attribution import command_label
from reports import describe, inspect, render, stamp, trends
from runtime import run
from reviews import annotate, decide, history, repeat_rows
from usage import rankings

VERSION = "1.0.0-rc.14"
PLATFORM = "windows" if os.name == "nt" else "linux"
SOURCE = "local:" + socket.gethostname()


def load(root, filename):
    raw = read_private(root / filename, MAX_BASELINE)
    base = decode(raw.decode("utf-8"))
    validate_baseline(base, SOURCE)
    if base["platform"] != PLATFORM:
        raise ValueError("baseline platform mismatch")
    return raw, base


def active(root):
    receipt = root / "approval.json"
    if not (root / "baseline.json").exists() and not (root / "baseline.json").is_symlink():
        if receipt.exists() or receipt.is_symlink():
            raise ValueError("approved baseline missing, recover the reviewed copy")
        return new_baseline(SOURCE, PLATFORM), "Inventory only"
    raw, base = load(root, "baseline.json")
    digest = hashlib.sha256(raw).hexdigest()
    approval = decode(read_private(receipt, 8192).decode("utf-8"))
    if not isinstance(approval, dict) or approval.get("sha256") != digest:
        raise ValueError("baseline and approval digest disagree, restore the reviewed pair")
    return base, "Approved " + digest[:12]


def candidate(args):
    root = args.state
    private_dir(root, create=True)
    if args.action == "learn":
        with single_writer(root / "learning"):
            target = root / "candidate.json"
            if target.exists():
                raise ValueError("candidate exists, review or archive it first")
            with snapshots(command(str(args.collector.absolute()), None, args.interval),
                           max(15, 3 * args.interval), endpoint=args.socket) as stream:
                learn(stream, SOURCE, args.samples, target, lambda _: None)
        print("Candidate saved. Run review before approval.")
        return
    raw, base = load(root, "candidate.json")
    digest = hashlib.sha256(raw).hexdigest()
    if args.action == "review":
        old = load(root, "baseline.json")[1] if (root / "baseline.json").exists() else new_baseline(SOURCE, PLATFORM)
        for field in sorted((old.keys() | base.keys()) - {"profiles"}):
            if old.get(field) != base.get(field):
                print(encode({"scope": field, "before": old.get(field), "after": base.get(field)}))
        keys = sorted(set(old["profiles"]) | set(base["profiles"]))
        for k in keys:
            before, after = old["profiles"].get(k), base["profiles"].get(k)
            if before != after:
                print(encode({"image": k, "before": before, "after": after}))
        print(encode({"samples": base["samples"], "profiles": len(base["profiles"]),
                      "min_resolved": base["min_resolved"], "sha256": digest}))
        return
    if digest != args.digest or not args.reason.strip() or len(args.reason) > 256:
        raise ValueError("review the candidate digest and supply a brief approval reason")
    with single_writer(root / "learning"):
        if raw != read_private(root / "candidate.json", MAX_BASELINE):
            raise ValueError("candidate changed")
        target = root / "baseline.json"
        before = None
        if target.exists():
            data, _ = load(root, "baseline.json")
            before = hashlib.sha256(data).hexdigest()
            atomic_write(root / "previous.json", data)
            if (root / "approval.json").exists():
                atomic_write(root / "previous-approval.json", read_private(root / "approval.json", 8192))
        atomic_write(root / "approval.json", encode({
            "sha256": digest, "previous": before, "reason": args.reason,
            "approved": int(time.time())}).encode())
        atomic_write(target, raw)
        (root / "candidate.json").unlink()
    print("Baseline approved. Restart the service to apply it.")


def read_report(args):
    with closing(connect(args.state, readonly=True)) as db:
        db.execute("BEGIN")
        status = inspect(db)
        if args.action == "report":
            if args.format == "html":
                page = render(db, args.limit, args.minimum)
            else:
                now = status["report_time"]
                data = annotate(db, list(entries(db, args.limit, args.minimum, priority_since=now-86400)), now)
                recent = history(db) if args.format == "json" else []
                resources = rankings(db, now) if args.format == "json" else {}
                from reviews import incomplete_rows
                full = args.format == "json" and args.minimum == "info" and args.limit == 1000
                repeats = repeat_rows(db, now) if full else []
                separate = incomplete_rows(db, now, repeats) if full else []
    # Never hold a SQLite read transaction while a terminal, disk or pipe is blocked.
    if args.action == "status":
        print(encode(status))
        return 1 if status["warnings"] else 0
    if args.format == "html":
        atomic_write(args.state / "report.html", page)
        print(args.state / "report.html")
    elif args.format == "json":
        print(encode({"health": status, "incidents": data, "history": recent, "resources": resources,
                      "repeats": repeats, "separate": separate}))
    else:
        print(encode(status))
        for row in data:
            title, _ = describe(row)
            observed = command_label(row["evidence"])
            print("#" + str(row["id"]), stamp(row["last"]), row["severity"],
                  row.get("review", {}).get("status", ""), title, "x" + str(row["hits"]),
                  json.dumps(row["evidence"].get("image", row["evidence"].get("listener", ""))),
                  "direct commands " + json.dumps(observed) if observed else "")
    return 0


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version=VERSION)
    commands = p.add_subparsers(dest="action", required=True)
    root = Path(__file__).resolve().parents[1]
    binary = "process-anomaly-monitor" + (".exe" if os.name == "nt" else "")
    for name, desc in [
            ("run", "Run locally, with optional delivery."),
            ("verify-files", "Check private package references against installed files."),
            ("learn", "Collect a new candidate without replacing the active baseline."),
            ("review", "Show candidate changes and the digest needed for approval."),
            ("approve", "Approve the exact reviewed candidate."),
            ("observe", "Check another agent over SSH using a separate state directory."),
            ("export", "Emit a redacted journal page for an independent observer."),
            ("status", "Check the last durable checkpoint."),
            ("trends", "Read seven daily counts without process names, addresses, IDs or notes."),
            ("journal", "Search retained records using a bounded JSON query on standard input."),
            ("decision", "Apply one explicit, revision-checked review from standard input."),
            ("inbox", "Review incidents interactively and confirm individual decisions."),
            ("report", "Read recent incidents from local storage.")]:
        sub = commands.add_parser(name, help=desc)
        sub.add_argument("--state", type=Path, default=Path.home() / ".process-anomaly-monitor")
        if name in ("run", "learn"):
            sub.add_argument("--socket", choices=("/run/process-anomaly-monitor/collector.sock",),
                             help="Use the separately installed Linux system sampler")
            sub.add_argument("--collector", type=Path, default=root / binary)
            sub.add_argument("--interval", type=int, default=5, metavar="SECONDS")
        if name == "run":
            sub.add_argument("--events", help="windows or audit:/absolute/file")
            sub.add_argument("--once", action="store_true")
        if name in ("run", "observe"):
            sub.add_argument("--routes", type=Path, help="Private delivery settings JSON")
        if name == "observe":
            sub.add_argument("--ssh", required=True)
            sub.add_argument("--remote", default="process-monitor")
        if name == "export":
            sub.add_argument("--after", type=int, default=0)
        if name == "inbox":
            selection = sub.add_mutually_exclusive_group()
            selection.add_argument("--id", type=int)
            selection.add_argument("--history", action="store_true")
            selection.add_argument("--repeats", action="store_true", help="Review matched routine incidents.")
        if name == "learn":
            sub.add_argument("--samples", type=int, default=60)
        if name == "approve":
            sub.add_argument("--digest", required=True)
            sub.add_argument("--reason", required=True)
        if name == "report":
            sub.add_argument("--limit", default=100, type=int)
            sub.add_argument("--minimum", choices=RANK, default="info")
            sub.add_argument("--format", choices=("text", "json", "html"), default="text")
    return p


def main():
    if os.name == "posix":
        os.umask(0o077)
    p = parser()
    args = p.parse_args()
    if getattr(args, "socket", None) and (args.interval != 5 or sys.platform != "linux"):
        p.error("system sampler requires Linux and the default 5 s interval")
    if not 1 <= getattr(args, "interval", 1) <= 15:
        p.error("choose a sample interval between 1 and 15 seconds")
    if not 4 <= getattr(args, "samples", 4) <= 4_000_000:
        p.error("choose 4 to 4,000,000 learning samples")
    if not 1 <= getattr(args, "limit", 1) <= 1000:
        p.error("choose 1 to 1000 incidents")
    if args.action in ("learn", "review", "approve"):
        return candidate(args)
    if args.action == "verify-files":
        import provenance
        result = provenance.verify(args.state)
        print(encode(result))
        return int(result["failed"] != 0)
    if args.action == "trends":
        with closing(connect(args.state, readonly=True)) as db:
            db.execute("BEGIN")
            result = trends(db)
        print(encode(result))
        return 0
    if args.action == "journal":
        from inbox import journal
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            raise ValueError("journal query too large")
        print(encode(journal(args.state, decode(raw.decode("utf-8")))))
        return 0
    if args.action == "decision":
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            raise ValueError("decision too large")
        print(encode(decide(args.state, decode(raw.decode("utf-8")))))
        return 0
    if args.action == "inbox":
        from inbox import interactive
        if args.history:
            with closing(connect(args.state, readonly=True)) as db:
                print(encode(history(db, 8192)))
            return 0
        return interactive(args.state, args.id, args.repeats)
    if args.action == "observe":
        from witness import observe
        return observe(args)
    if args.action == "export":
        from witness import export
        if not 0 <= args.after < 2**63:
            p.error("invalid cursor")
        print(encode(export(args.state, args.after)))
        return 0
    if args.action == "run":
        args.version = VERSION
        private_dir(args.state, create=True)
        return run(args, *active(args.state))
    return read_report(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, EOFError, RuntimeError, ValueError, sqlite3.Error, RecursionError, OverflowError) as error:
        # Avoid dumping raw untrusted frames, settings, process details or secret URLs.
        if isinstance(error, FileNotFoundError):
            hint = "Check the collector, state, candidate and configuration paths."
        elif isinstance(error, sqlite3.Error):
            hint = "Check storage, database integrity and permissions. Preserve the original database."
        elif type(error) in (ValueError, RuntimeError) and error.__traceback__:
            tb = error.__traceback__
            while tb.tb_next:
                tb = tb.tb_next
            hint = (str(error) if Path(tb.tb_frame.f_code.co_filename).parent == Path(__file__).parent
                    else "Invalid input or configuration.")
        else:
            hint = "Check service logs, state permissions, configuration and available space."
        print(f"Monitor failed ({type(error).__name__}). {hint}", file=sys.stderr)
        sys.exit(1)
