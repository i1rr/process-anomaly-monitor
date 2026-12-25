"""Opt-in summary transports. No process metadata or provider replies in logs."""
from collections import Counter
from datetime import datetime, timezone
from email.message import EmailMessage
import http.client
import queue
import random
import re
import smtplib
import ssl
import threading
from urllib.parse import urlsplit

from ledger import decode, encode, read_private

TIMEOUT = 8
FIELDS = {
    "webhook": {"url", "token"},
    "email": {"host", "port", "user", "password", "sender", "recipient"},
    "telegram": {"token", "chat_id"},
}
CATEGORIES = frozenset({
    "anomaly", "visibility_drop", "coverage_gap", "detection_overflow", "incident_overflow",
    "monitor_offline", "monitor_restored", "source_offline", "source_restored", "event_source_gap",
    "remote_offline", "remote_restored", "remote_gap", "remote_alert", "test", "delivery_failure",
    "clock_change", "baseline_invalid", "restart_gap", "source_stalled", "queue_overflow",
})


def config(path):
    if path is None:
        return "local", {}
    data = decode(read_private(path, 16384).decode("utf-8"))
    if not isinstance(data, dict) or set(data) != {"label", "channels"}:
        raise ValueError("invalid routing settings")
    label, routes = data["label"], data["channels"]
    if (not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", label)
            or not isinstance(routes, dict) or not routes.keys() <= FIELDS.keys()):
        raise ValueError("invalid host label or channel")
    for name, options in routes.items():
        if not isinstance(options, dict) or options.keys() != FIELDS[name]:
            raise ValueError("wrong delivery fields")
        if not all(isinstance(v, str) and v and v.isprintable() and len(v) <= 2048
                   for k, v in options.items() if k != "port"):
            raise ValueError("invalid delivery value")
        if name == "webhook":
            p = urlsplit(options["url"])
            if (p.scheme != "https" or not p.hostname or p.username is not None or p.query
                    or p.fragment or not options["url"].isascii() or " " in options["url"]
                    or "\\" in options["url"] or p.port == 0 or not options["token"].isascii()):
                raise ValueError("invalid HTTPS webhook")
        if name == "telegram" and (
                not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,100}", options["token"])
                or not re.fullmatch(r"-?\d{1,20}", options["chat_id"])):
            raise ValueError("invalid Telegram settings")
        if name == "email" and (
                type(options["port"]) is not int or not 1 <= options["port"] <= 65535
                or not re.fullmatch(r"[\w.-]{1,253}", options["host"], re.ASCII)
                or not all(re.fullmatch(r"[\w.+-]+@[\w.-]+", options[k], re.ASCII)
                           for k in ("sender", "recipient"))):
            raise ValueError("invalid SMTP settings")
    return label, routes


def summary(label, messages):
    counts = Counter()
    items = []
    for m in messages:
        if (not re.fullmatch("[a-f0-9]{32}", m["id"]) or type(m["time"]) is not int
                or not all(type(v) is int and v > 0 for v in m["counts"].values())):
            raise ValueError("invalid message")
        safe = Counter()
        for key, value in m["counts"].items():
            safe[key if key in CATEGORIES else "other"] += value
        counts.update(safe)
        items.append({"id": m["id"], "time": m["time"], "counts": dict(safe)})
    stamp = datetime.fromtimestamp(items[0]["time"], timezone.utc).isoformat(timespec="seconds")
    text = f"Process Anomaly Monitor · {label}\nSince {stamp}\n"
    text += "\n".join(f"{k.replace('_', ' ').capitalize()} × {v}" for k, v in sorted(counts.items()))
    return {"version": 1, "host": label, "messages": items}, text


def post(host, port, path, headers, payload, context, telegram=False):
    connection = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=context)
    try:
        connection.request("POST", path, body=encode(payload).encode("ascii"),
                           headers={"Content-Type": "application/json", **headers})
        with connection.getresponse() as reply:
            if not 200 <= reply.status < 300:
                raise OSError("delivery rejected")
            if telegram and decode(reply.read(32769)).get("ok") is not True:
                raise OSError("Telegram rejected delivery")
    finally:
        connection.close()


def send(name, options, label, messages, context=None):
    payload, text = summary(label, messages)
    context = context or ssl.create_default_context()
    if name == "webhook":
        p = urlsplit(options["url"])
        post(p.hostname, p.port, p.path or "/",
             {"Authorization": "Bearer " + options["token"]}, payload, context)
    elif name == "telegram":
        post("api.telegram.org", 443, "/bot" + options["token"] + "/sendMessage", {},
             {"chat_id": options["chat_id"], "text": text, "protect_content": True}, context, True)
    elif name == "email":
        msg = EmailMessage()
        msg["From"], msg["To"] = options["sender"], options["recipient"]
        msg["Subject"] = "Process Anomaly Monitor · " + label
        msg.set_content(text)
        with smtplib.SMTP_SSL(options["host"], options["port"], timeout=TIMEOUT, context=context) as mail:
            mail.login(options["user"], options["password"])
            mail.send_message(msg)
    else:
        raise ValueError("unknown channel")


class Delivery:
    """One in-flight request per route. A blocked provider never holds the DB or sampler."""

    def __init__(self, label, routes):
        self.label = label
        self.routes = routes
        self.finished = queue.Queue(maxsize=max(1, len(routes)))
        self.busy = {}

    def worker(self, channel, batch):
        success = False
        try:
            send(channel, self.routes[channel], self.label, batch)
            success = True
        except Exception:
            # Provider exceptions may contain tokens and other private values.
            pass
        finally:
            self.finished.put((channel, batch, success))

    def tick(self, ledger, now, stopping=False):
        while True:
            try:
                name, batch, ok = self.finished.get_nowait()
            except queue.Empty:
                break
            ledger.delivered(name, batch, ok, now, random.randint(0, 4))
            self.busy.pop(name)
        if stopping:
            return
        for name in self.routes:
            if name not in self.busy:
                batch = ledger.next_delivery(name, now)
                if batch:
                    self.busy[name] = now
                    threading.Thread(target=self.worker, args=(name, batch), daemon=True).start()
