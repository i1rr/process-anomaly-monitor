import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import routes
from ledger import atomic_write

BATCH = [{"id": "0"*32, "counts": {"anomaly": 7, "private-file": 1}, "time": 1234, "image": "secret"}]
HOOK = {"url": "https://example.org/alerts", "token": "private"}
MAIL = {"host": "example.org", "port": 465, "user": "user", "password": "private",
        "sender": "sender@example.org", "recipient": "ops@example.org"}


class RouteTests(unittest.TestCase):
    def test_off_by_default(self):
        self.assertEqual(routes.config(None), ("local", {}))

    def test_strict_config(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "test"
        def check(opts):
            atomic_write(path, json.dumps({"label": "node-1", "channels": opts}).encode())
            return routes.config(path)
        self.assertEqual(check({"email": MAIL})[1]["email"]["port"], 465)
        for opts in [{"webhook": dict(HOOK, url=u)} for u in
                     ["http://example.org", "https://a:b@example.org/x", "https://example.org/?x=token"]
                     ] + [{"email": dict(MAIL, recipient="one@example.org\nBcc: x@y.org")}, {"typo": {}}]:
            with self.assertRaises(ValueError):
                check(opts)

    def test_no_metadata_or_redirects(self):
        with patch("routes.http.client.HTTPSConnection") as conn:
            response = conn.return_value.getresponse.return_value.__enter__.return_value
            response.status = 307
            with self.assertRaises(OSError):
                routes.send("webhook", HOOK, "test", BATCH)
            request = conn.return_value.request
            self.assertEqual(request.call_count, 1)
            body = request.call_args.kwargs["body"]
            self.assertNotIn(b"private", body)
            self.assertNotIn(b"secret", body)
            self.assertEqual(json.loads(body)["messages"][0]["id"], BATCH[0]["id"])

    def test_email_and_telegram(self):
        with patch("routes.smtplib.SMTP_SSL") as smtp:
            routes.send("email", MAIL, "test", BATCH)
            message = smtp.return_value.__enter__.return_value.send_message.call_args.args[0]
            self.assertIn("Anomaly", message.get_content())
            self.assertNotIn("secret", message.get_content())
        with patch("routes.post") as post:
            routes.send("telegram", {"token": "private", "chat_id": "123"}, "test", BATCH)
            self.assertEqual(post.call_args.args[0], "api.telegram.org")
            self.assertNotIn("secret", post.call_args.args[4]["text"])


if __name__ == "__main__":
    unittest.main()
