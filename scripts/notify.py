"""Opt-in ntfy delivery. Only predefined text and counts leave the observer."""

from collections import Counter
from http.client import HTTPException
import os
import re
import threading
import time
from urllib.parse import urlsplit
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

LABELS = {
    "alert_overflow": "More process anomalies than the per-scan reporting limit",
    "unexpected_shell": "Unexpected shell launch",
    "new_root": "Program running as root for the first time",
    "temporary_image": "New executable in a temporary directory",
    "deleted_image": "Running executable marked deleted",
    "sustained_cpu": "Sustained unusual CPU usage",
    "monitor_offline": "Process monitoring interrupted",
    "monitor_restored": "Process monitoring resumed",
    "visibility_drop": "Fewer executable paths visible",
}


def category(event):
    if event["event"] == "monitor_restored":
        return "monitor_restored"
    if event.get("severity") != "high":
        return None
    if event["event"] in LABELS:
        return event["event"]
    return next((r for r in event.get("reasons", []) if r in LABELS), None)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Ntfy:
    def __init__(self, url, token):
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.query or parts.fragment or not re.fullmatch(r"/[\w-]{1,64}", parts.path, re.ASCII)
                or not re.fullmatch(r"[A-Za-z0-9._~-]+", token)):
            raise ValueError("set MONITOR_NTFY_URL to https://host/topic and MONITOR_NTFY_TOKEN to a token")
        self.url = url
        self.token = token
        self.opener = build_opener(NoRedirect())

    @classmethod
    def from_env(cls):
        return cls(os.environ.get("MONITOR_NTFY_URL", ""), os.environ.get("MONITOR_NTFY_TOKEN", ""))

    def send(self, counts):
        body = "\n".join(f"{LABELS[key]} ({count})" for key, count in counts.items())
        priority = "default" if set(counts) == {"monitor_restored"} else "high"
        request = Request(self.url, data=body.encode("utf-8"), headers={
            "Authorization": "Bearer " + self.token, "Title": "Process anomaly monitor",
            "Priority": priority, "Content-Type": "text/plain; charset=utf-8",
        })
        try:
            with self.opener.open(request, timeout=5) as response:
                if not 200 <= response.status < 300:
                    raise OSError("push delivery failed")
        except HTTPError as error:
            error.close()
            raise


class Push:
    """Coalesce bursts and retry failures without blocking the collector reader."""

    def __init__(self, client, log):
        self.client = client
        self.log = log
        self.pending = Counter()
        self.condition = threading.Condition()
        self.closed = False
        self.thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        with self.condition:
            self.closed = True
            self.condition.notify()
        self.thread.join(timeout=6)

    def emit(self, event):
        self.log(event)
        key = category(event)
        if key:
            with self.condition:
                self.pending[key] += 1
                self.condition.notify()

    def _run(self):
        due = 0
        while True:
            with self.condition:
                while not self.closed:
                    wait = due - time.monotonic()
                    if self.pending and wait <= 0:
                        break
                    self.condition.wait(wait if self.pending else None)
                if not self.pending:
                    return
                batch, self.pending = self.pending, Counter()
                final = self.closed
            try:
                self.client.send(batch)
            except (OSError, HTTPException, ValueError):
                self.log({"event": "notification_failed", "retry_seconds": None if final else 60})
                with self.condition:
                    self.pending.update(batch)
            if final:
                return
            due = time.monotonic() + 60
