"""Native private review window. Decisions use the selected agent and a fixed SSH operation."""
import os
from collections import Counter
from pathlib import Path
import queue
import subprocess
import threading
import sqlite3

from inbox import Inbox, list_local
from ledger import decode, encode, read_private
from monitor import command, read_frames, receive_frames
from review_hosts import ROOT, load_report
from reviews import decide, digest


def remote_decision(alias, request):
    # Same trusted host and strict SSH settings as the report reader. No dynamic
    # command words, no password prompt and no fallback to local state.
    cmd = command("/usr/bin/sudo", alias, 1)[:-2]
    cmd[0] = str(Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh.exe")
    cmd += ["-n", "-u", "process-monitor", "/usr/local/bin/process-monitor", "decision"]
    mailbox, stop = queue.Queue(maxsize=1), threading.Event()
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            child.stdin.write(encode(request).encode("ascii"))
            child.stdin.close()
            reader = threading.Thread(target=read_frames, args=(child.stdout, mailbox, stop), daemon=True)
            reader.start()
            receipt = next(receive_frames(mailbox, 18, tick=None))
            if child.wait(timeout=2):
                raise ValueError("decision unavailable")
            return receipt
        finally:
            stop.set()
            if child.poll() is None:
                child.kill()


def sources(config):
    state = ROOT / "state"
    hosts = {"Windows": (lambda: list_local(state), lambda request: decide(state, request))}
    alias = config.get("ssh")
    if alias:
        submit = None
        if config.get("decision_host") == alias:
            submit = lambda request: remote_decision(alias, request)
        hosts["Linux"] = (lambda: load_report(alias), submit)
    return hosts


def respond(box, req):
    if req["op"] == "detail":
        return {"details": box.items[req["key"]][3]["details"]}
    result = box.handle(req)
    if req["op"] == "refresh":
        # Navigation only. The decision interface still resolves one host and one ID.
        rows = []
        for item in result["items"]:
            event = box.items[item["key"]][2]["evidence"]
            family = digest([item["host"], item["level"], item["status"], event.get("parent"),
                             event.get("image"), event.get("reasons"), event.get("source"),
                             event.get("listener"), event.get("event")])
            parent = (event.get("parent") or "").replace("\\", "/").split("/")[-1]
            rows.append(dict({k: v for k, v in item.items() if k != "details"},
                             family=family, parent=encode(parent[:96])[1:-1]))
        counts = Counter(row["family"] for row in rows)
        for row in rows:
            row["related"] = counts[row["family"]]
        result["items"] = rows
    return result


def launch(smoke=False):
    config = decode(read_private(ROOT/"review.json", 2048).decode("utf-8"))
    box = Inbox(sources(config), ROOT/"advisor.json")
    program = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    args = [str(program), "-NoLogo", "-NoProfile", "-STA", "-File", str(ROOT/"ProcessReview.ps1")]
    if smoke:
        args.append("-SelfTest")
    with subprocess.Popen(args, cwd=ROOT, creationflags=subprocess.CREATE_NO_WINDOW,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as gui:
        try:
            while raw := gui.stdout.readline(8193):
                if len(raw) > 8192:
                    raise ValueError("invalid request")
                try:
                    req = decode(raw.decode("utf-8-sig"))
                    if smoke and req.get("op") not in ("refresh", "detail"):
                        raise ValueError("read only")
                    response = respond(box, req)
                except (sqlite3.Error, ValueError, KeyError, OSError, EOFError, TypeError, RuntimeError, StopIteration,
                        subprocess.SubprocessError, RecursionError, OverflowError):
                    response = {"error": "No confirmation. Refresh before retrying. Check the host, preview age and settings."}
                gui.stdin.write(encode(response).encode("ascii") + b"\n")
                gui.stdin.flush()
            return gui.wait(timeout=5)
        finally:
            if gui.poll() is None:
                gui.kill()
