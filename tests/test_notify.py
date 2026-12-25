import os
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from monitor import snapshots
from notify import Ntfy, NoRedirect, Push


alert = {"event": "anomaly", "severity": "high", "image": "/private/secret", "pid": 912,
         "reasons": ["new_image", "temporary_image"]}


class NotificationTests(unittest.TestCase):
    def test_no_unencrypted_or_ambiguous_endpoints(self):
        for url in ["http://example.org/topic", "https://user@example.org/topic",
                    "https://example.org/", "https://example.org/topic?token=private"]:
            with self.assertRaises(ValueError):
                Ntfy(url, "example")
        with self.assertRaises(ValueError):
            Ntfy("https://example.org/topic", "")
        self.assertIsNone(NoRedirect().redirect_request())

    def test_no_secret_or_process_details_in_payload(self):
        client = Ntfy("https://example.org/topic", "mock-token")
        with patch.object(client.opener, "open") as send:
            send.return_value.__enter__.return_value.status = 200
            with Push(client, lambda _: None) as push:
                push.emit(alert)
            request = send.call_args.args[0]
            self.assertEqual(request.data, b"New executable in a temporary directory (1)")
            self.assertEqual(request.get_header("Authorization"), "Bearer mock-token")
            self.assertEqual(request.get_header("Priority"), "high")

    def test_only_high_and_recovery_use_push(self):
        log = []
        client = Mock()
        with Push(client, log.append) as push:
            push.emit(dict(alert, severity="review"))
            push.emit({"event": "health"})
            push.emit({"event": "monitor_restored", "severity": "info"})
        client.send.assert_called_once_with({"monitor_restored": 1})
        self.assertEqual(len(log), 3)

    def test_failure_is_visible_and_retried(self):
        client = Mock()
        client.send.side_effect = [OSError("secret endpoint"), None]
        failure = threading.Event()
        log = []

        def record(event):
            log.append(event)
            if event["event"] == "notification_failed":
                failure.set()

        with Push(client, record) as push:
            push.emit(alert)
            self.assertTrue(failure.wait(2))
        self.assertNotIn("secret endpoint", repr(log))
        self.assertEqual(client.send.call_count, 2)

    def test_collector_does_not_inherit_ntfy_settings(self):
        cmd = [sys.executable, "-c", "import os; print(int('MONITOR_NTFY_TOKEN' in os.environ))"]
        with patch.dict(os.environ, MONITOR_NTFY_TOKEN="private"), snapshots(cmd, 5) as frames:
            self.assertEqual(next(frames), 0)


if __name__ == "__main__":
    unittest.main()
