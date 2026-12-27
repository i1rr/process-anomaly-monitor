"""Native private review window. Decisions use the selected agent and a fixed SSH operation."""
import os
from collections import Counter
from pathlib import Path
import queue
import subprocess
import threading
import sqlite3
import sys

from inbox import Inbox, journal, list_local
from ledger import decode, encode, read_private
from monitor import command, read_frames, receive_frames
from review_hosts import ROOT, load_report
from reviews import decide, digest


def remote_decision(alias, request):
    return remote_request(alias, request, "decision")


def remote_request(alias, request, operation):
    if operation not in ("decision", "journal"):
        raise ValueError("unsupported review operation")
    # Same trusted host and strict SSH settings as the report reader. No dynamic
    # command words, no password prompt and no fallback to local state.
    cmd = command("/usr/bin/sudo", alias, 1)[:-2]
    cmd[0] = str(Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh.exe")
    cmd += ["-n", "-u", "process-monitor", "/usr/local/bin/process-monitor", operation]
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
    hosts = {"Windows": (lambda query=None: journal(state, query) if query is not None else
                         list_local(state, include_repeats=True, include_resources=True),
                         lambda request: decide(state, request))}
    alias = config.get("ssh")
    if alias:
        submit = None
        if config.get("decision_host") == alias:
            submit = lambda request: remote_decision(alias, request)
        hosts["Linux"] = (lambda query=None: remote_request(alias, query, "journal")
                          if query is not None else load_report(alias), submit)
    return hosts


def respond(box, req, peers=()):
    op = req["op"]
    if op == "archive":
        # Browsing cannot displace a pending decision, its token or an AI preview.
        lookup = Inbox({h: (v[0], None) for h, v in box.sources.items()}, box.path)
        return lookup.refresh(req["query"])
    if op == "open_one":
        number = req["number"]
        if type(number) is not int or not 0 < number < 2**63:
            raise ValueError("invalid ID")
        result = box.refresh(dict(view="records", before=0, search="#" + str(number), group=False, scope=""))
        if len(result["items"]) != 1 or result["items"][0]["number"] != number:
            raise ValueError("incident expired or unavailable")
    else:
        result = box.handle({"op": "refresh"} if op == "refresh" else req, peers)
    if op in ("refresh", "open_one"):
        # Navigation never supplies a batch token. Only the journal can offer a preview.
        rows = []
        for item in result["items"]:
            event = box.items[item["key"]][2]["evidence"]
            family = digest([item["host"], bool(item["repeats"]), bool(item["separate"]), item["level"], item["status"], event.get("parent"),
                             event.get("image"), event.get("reasons"), event.get("source"),
                             event.get("listener"), event.get("event")])
            parent = (event.get("parent") or "").replace("\\", "/").split("/")[-1]
            # Group only matching, unreviewed contexts. The family filter is
            # deliberately broader and can never be used as a decision key.
            group = item["key"]
            if (item["status"] == "open" and event.get("scope") and not item["proposal"]
                    and not event.get("details_truncated")):
                group = digest([family, event["scope"], event.get("cpu_band")])
            rows.append(dict(item, family=family, group=group, parent=encode(parent[:96])[1:-1]))
        counts = Counter(row["family"] for row in rows)
        for row in rows:
            row["related"] = counts[row["family"]]
        result["items"] = rows
    return result


def serve(smoke=False):
    """One serialized queue per host. Slow SSH cannot block local reads or decisions."""
    config = decode(read_private(ROOT/"review.json", 2048).decode("utf-8"))
    write_lock = threading.Lock()
    snapshots = {}
    queues = {}

    def send(seq, payload):
        raw = encode(dict(payload, seq=seq)).encode("ascii") + b"\n"
        with write_lock:
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()

    def work(host, source, requests):
        box = Inbox({host: source}, ROOT/"advisor.json")
        while True:
            seq, req = requests.get()
            try:
                if smoke and req.get("op") not in ("refresh", "detail", "match_preview", "archive", "open_one"):
                    raise ValueError("read only")
                peer = "Linux" if host == "Windows" else "Windows"
                response = respond(box, req, snapshots.get(peer, ()))
                if req["op"] in ("refresh", "open_one"):
                    snapshots[host] = tuple(entry[2] for entry in box.items.values()
                                            if not entry[3]["repeats"] and not entry[3]["separate"])
                elif req["op"] == "decide":
                    snapshots[host] = ()
            except (sqlite3.Error, ValueError, KeyError, OSError, EOFError, TypeError, RuntimeError, StopIteration,
                    subprocess.SubprocessError, RecursionError, OverflowError):
                response = {"error": "No confirmation. Refresh the host and check History before retrying."}
            send(seq, response)

    for name, source in sources(config).items():
        queues[name] = queue.Queue(maxsize=12)
        threading.Thread(target=work, args=(name, source, queues[name]), daemon=True).start()
    while raw := sys.stdin.buffer.readline(8193):
        if len(raw) > 8192:
            return 1
        req = decode(raw.decode("utf-8-sig"))
        seq, host = req.pop("seq"), req.pop("host")
        if type(seq) is not int or host not in ("Windows", "Linux"):
            return 1
        if host not in queues:
            send(seq, {"disabled": True})
            continue
        try:
            queues[host].put_nowait((seq, req))
        except queue.Full:
            send(seq, {"error": "Requests pending. Refresh and check History."})
    return 0
