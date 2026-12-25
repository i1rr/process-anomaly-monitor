"""Learn or monitor a local or SSH-connected process collector."""

import argparse
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import queue
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

from detector import Detector, new_baseline, validate, validate_baseline
from notify import Ntfy, Push

MAX_FRAME = 8 * 1024 * 1024
MAX_BASELINE = 32 * 1024 * 1024
MAX_RECENT = 8192
MAX_EVENTS = 100
COOLDOWN = 600


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def command(collector, host, interval):
    if host:
        # OpenSSH passes its remote command through the login shell.
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", host):
            raise ValueError("use an SSH config alias or user@hostname")
        if not re.fullmatch(r"[a-zA-Z0-9_./][a-zA-Z0-9_./+-]*", collector):
            raise ValueError("use a simple remote executable path without spaces")
        return ["ssh", "-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "VerifyHostKeyDNS=no",
                "-o", "ClearAllForwardings=yes", host, collector, "--interval", str(interval)]
    return [collector, "--interval", str(interval)]


def read_frames(stream, mailbox, stopped):
    try:
        while not stopped.is_set():
            line = stream.readline(MAX_FRAME + 1)
            if not line or len(line) > MAX_FRAME or not line.endswith(b"\n"):
                line = None
            while not stopped.is_set():
                try:
                    mailbox.put(line, timeout=0.25)
                    break
                except queue.Full:
                    continue
            if line is None:
                break
    except (OSError, ValueError):
        # The reader can lose its pipe during shutdown. The consumer has a deadline.
        return


@contextmanager
def collector_stream(cmd, endpoint):
    if endpoint is not None:
        # Use only the private, root-managed systemd socket. No command or input goes upstream.
        path = Path(endpoint)
        directory = path.parent.lstat()
        info = path.lstat()
        if (str(path) != "/run/process-anomaly-monitor/collector.sock" or
                not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or
                directory.st_mode & 0o022 or not stat.S_ISSOCK(info.st_mode) or
                info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise ValueError("collector socket permissions invalid")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as local:
            local.settimeout(5)
            local.connect(str(path))
            local.settimeout(20)
            with local.makefile("rb") as stream:
                try:
                    yield stream
                finally:
                    try:
                        local.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        return
    # Suppress untrusted SSH banners and process output on the observer's terminal.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("MONITOR_", "PAM_", "WATCHDOG_", "NOTIFY_SOCKET"))}
    with subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            yield child.stdout
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()


@contextmanager
def snapshots(cmd, timeout, *, tick=None, endpoint=None):
    mailbox = queue.Queue(maxsize=2)
    stopped = threading.Event()
    reader = None
    try:
        with collector_stream(cmd, endpoint) as stream:
            reader = threading.Thread(target=read_frames, args=(stream, mailbox, stopped), daemon=True)
            reader.start()
            try:
                yield receive_frames(mailbox, timeout, tick)
            finally:
                stopped.set()
    finally:
        if reader is not None and reader.ident is not None:
            reader.join(timeout=2)


class SnapshotTimeout(TimeoutError):
    """Keep timing evidence without retaining any process content."""

    def __init__(self, timeout, elapsed, longest_tick, pending):
        super().__init__("snapshot deadline missed")
        self.timings = dict(deadline_s=timeout, elapsed_ms=round(1000 * elapsed),
                            longest_tick_ms=round(1000 * longest_tick), pending_frame=pending)


def receive_frames(mailbox, timeout, tick):
    while True:
        started = time.monotonic()
        longest_tick = 0
        while True:
            before = time.monotonic()
            if tick and tick():
                return
            after = time.monotonic()
            longest_tick = max(longest_tick, after - before)
            remaining = timeout - (after - started)
            if remaining <= 0:
                raise SnapshotTimeout(timeout, after - started, longest_tick, not mailbox.empty())
            try:
                line = mailbox.get(timeout=min(remaining, 0.25) if tick else remaining)
                break
            except queue.Empty:
                continue
        if line is None:
            raise EOFError("collector stopped or frame incomplete")
        try:
            yield json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
        except (ValueError, RecursionError) as error:
            raise ValueError("invalid collector JSON") from error


def private_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("state must be a regular file without links")
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("state files must be private to the observer account (mode 600)")


def save_baseline(path, base):
    # Publish a complete file without ever replacing a trusted baseline.
    payload = (json.dumps(base, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > MAX_BASELINE:
        raise ValueError("baseline exceeds capacity")
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(tmp.name)
    try:
        with tmp:
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
        if os.name == "nt":
            # Unlike POSIX rename, Windows rename fails if the target exists.
            temp.rename(path)
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def load_baseline(path, source):
    private_file(path)
    with path.open("rb") as file:
        data = file.read(MAX_BASELINE + 1)
    if len(data) > MAX_BASELINE:
        raise ValueError("baseline exceeds capacity")
    base = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    validate_baseline(base, source)
    return base


class EventLog(RotatingFileHandler):
    def _open(self):
        path = Path(self.baseFilename)
        if path.exists() or path.is_symlink():
            private_file(path)
        flags = getattr(os, "O_NOFOLLOW", 0)
        return open(path, "a", encoding="utf-8",
                    opener=lambda name, mode: os.open(name, mode | flags, 0o600))

    def handleError(self, record):
        # Never dump the event payload or secrets through a logging traceback.
        print("Event log write failed. Check disk space and permissions.", file=sys.stderr)


def report(source, log_path=None):
    output = logging.getLogger("monitor")
    output.setLevel(logging.INFO)
    output.propagate = False
    output.addHandler(logging.StreamHandler(sys.stdout))
    if log_path:
        output.addHandler(EventLog(log_path, maxBytes=5_000_000, backupCount=3, encoding="utf-8"))

    def emit(event):
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        output.info(json.dumps({"time": timestamp, "source": source, **event}, ensure_ascii=True))

    return emit


def learn(frames, source, count, path, emit):
    if path.exists():
        raise FileExistsError("baseline exists, choose a new filename")
    first = next(frames)
    validate(first)
    base = new_baseline(source, first["platform"])
    detector = Detector(base, learning=True)
    detector.process(first)
    emit({"event": "learning", "samples_requested": count})
    for _ in range(count - 1):
        detector.process(next(frames))
    validate_baseline(base, source)
    # Only create a baseline after a complete, uninterrupted learning session.
    save_baseline(path, base)
    emit({"event": "learned", "samples": count, "profiles": len(base["profiles"]),
          "min_resolved": base["min_resolved"]})


class Watch:
    def __init__(self, baseline, emit):
        self.detector = Detector(baseline)
        self.emit = emit
        self.last = OrderedDict()
        self.health_due = 0
        self.offline = False

    def accept(self, frame, now):
        events = self.detector.process(frame)
        if self.offline:
            self.offline = False
            self.emit({"event": "monitor_restored", "severity": "info"})
        if now >= self.health_due:
            self.emit({"event": "health", "visible": len(frame["processes"]), "skipped": frame["skipped"],
                       "limited": sum(not p["path"] for p in frame["processes"])})
            self.health_due = now + 60
        while self.last and now - next(iter(self.last.values())) >= COOLDOWN:
            self.last.popitem(last=False)
        count = 0
        for event in sorted(events, key=lambda e: e["severity"] != "high"):
            identity = (event["event"], event.get("image", event.get("listener")), event.get("parent"),
                        event.get("euid"), event.get("reasons"))
            key = hashlib.sha256(json.dumps(identity).encode()).digest()
            if key in self.last:
                continue
            count += 1
            if count > MAX_EVENTS:
                continue
            self.emit(event)
            if len(self.last) >= MAX_RECENT:
                self.last.popitem(last=False)
            self.last[key] = now
        if count > MAX_EVENTS:
            self.emit({"event": "alert_overflow", "severity": "high", "omitted": count - MAX_EVENTS})

    def disconnect(self, error):
        self.detector.reset()
        self.health_due = 0
        if not self.offline:
            self.offline = True
            self.emit({"event": "monitor_offline", "severity": "high", "reason": type(error).__name__})


def run_watch(cmd, timeout, watcher, once):
    delay = 5
    while True:
        try:
            with snapshots(cmd, timeout) as frames:
                for frame in frames:
                    watcher.accept(frame, time.monotonic())
                    delay = 5
                    if once:
                        return 0
        except (OSError, EOFError, ValueError) as error:
            watcher.disconnect(error)
            if once:
                return 1
            time.sleep(delay)
            delay = min(60, delay * 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["learn", "watch"])
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--collector", help="local executable or path on the SSH host")
    parser.add_argument("--ssh", metavar="HOST", help="known SSH host or config alias")
    parser.add_argument("--interval", type=int, default=5, help="seconds between snapshots (default 5)")
    parser.add_argument("--samples", type=int, help="learning samples (default 60, minimum 4)")
    parser.add_argument("--once", action="store_true", help="watch one snapshot and exit")
    parser.add_argument("--ntfy", action="store_true", help="send high priority alerts to a private ntfy topic")
    args = parser.parse_args()
    if not 1 <= args.interval <= 3600:
        parser.error("interval must be 1 to 3600 seconds")
    if args.mode == "learn" and (args.once or (args.samples is not None and args.samples < 4)):
        parser.error("learn requires at least four samples and does not accept --once")
    if args.mode == "watch" and args.samples is not None:
        parser.error("--samples is only for learning")
    if args.mode == "learn" and args.ntfy:
        parser.error("--ntfy is only for watch mode")

    if os.name == "posix":
        os.umask(0o077)
    path = args.baseline
    source = "ssh:" + args.ssh if args.ssh else "local:" + socket.gethostname()
    collector = args.collector or ("./process-anomaly-monitor" if args.ssh else "./build/process-anomaly-monitor")
    cmd = command(collector, args.ssh, args.interval)
    timeout = max(15, args.interval * 3)
    if args.mode == "learn":
        path.parent.mkdir(parents=True, exist_ok=True)
        with snapshots(cmd, timeout) as frames:
            learn(frames, source, args.samples or 60, path, report(source))
        return 0
    base = load_baseline(path, source)
    emit = report(source, str(path) + ".events.jsonl")
    if args.ntfy:
        with Push(Ntfy.from_env(), emit) as push:
            return run_watch(cmd, timeout, Watch(base, push.emit), args.once)
    return run_watch(cmd, timeout, Watch(base, emit), args.once)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, EOFError, ValueError, RecursionError) as exc:
        print(f"Monitor error: {exc}", file=sys.stderr)
        sys.exit(1)
