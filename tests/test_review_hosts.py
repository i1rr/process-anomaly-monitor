"""No live SSH or service activity is needed for these checks."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "packaging/windows"), str(ROOT / "scripts")]
import review_hosts as review

NOW = 1700000000


def fixture():
    return {"health": {"time": NOW - 15, "report_time": NOW, "running": True, "progress": 20,
                       "warnings": [], "visible": 35, "limited": 3, "network_visible": 18,
                       "file_identity_visible": 29, "io_visible": 22, "pending": 0},
            "incidents": [{"id": 1, "first": NOW - 100000, "last": NOW - 100, "severity": "high",
                           "event": "anomaly", "hits": 18,
                           "evidence": {"image": "/private/folder/test", "parent": "/private/parent",
                                        "reasons": ["unexpected_shell"], "peer": "secret-canary"}}]}


class ReviewTests(unittest.TestCase):
    def test_rolling_window_and_summary_minimization(self):
        report = fixture()
        report["incidents"].append(dict(report["incidents"][0], id=2, last=NOW - 86401))
        summary, rows = review.summarize(report, NOW)
        self.assertEqual(len(rows), 1)
        self.assertEqual(summary["counts"], {"high": 1})
        self.assertEqual(summary["flags"][0]["program"], "test")
        self.assertEqual(summary["flags"][0]["parent"], "parent")
        self.assertNotIn("private", json.dumps(summary))
        self.assertNotIn("secret-canary", json.dumps(summary))

    def test_unavailable_remote_preserves_local_card(self):
        def disconnected():
            raise OSError("secret-canary")
        result, page = review.generate([("Windows", fixture), ("Linux", disconnected)], NOW)
        self.assertTrue(result["hosts"]["Windows"]["running"])
        self.assertIn("error", result["hosts"]["Linux"])
        self.assertNotIn("secret-canary", json.dumps(result))
        self.assertIn(b"Unavailable", page)
        self.assertIn(b"Windows", page)

    def test_untrusted_content_does_not_become_markup(self):
        report = fixture()
        report["incidents"][0]["evidence"]["image"] = "<script>alert(1)</script>"
        report["health"]["warnings"] = ["</p><iframe>"]
        _, page = review.generate([("Linux", lambda: report)], NOW)
        self.assertNotIn(b"<script>", page)
        self.assertNotIn(b"<iframe>", page)
        self.assertIn(b"&lt;script&gt;", page)
        self.assertIn(b"Content-Security-Policy", page)

    def test_stale_or_stopped_agent_and_truncation(self):
        report = fixture()
        report["health"].update(time=NOW-150, running=False)
        report["incidents"] *= review.LIMIT
        summary, _ = review.summarize(report, NOW)
        self.assertIn("Stopped", summary["warnings"])
        self.assertIn("Stale progress", summary["warnings"])
        self.assertTrue(any("1,000" in warning for warning in summary["warnings"]))
        self.assertEqual(summary["more_flags"], review.LIMIT - 50)

    def test_ssh_arguments_are_fixed(self):
        with patch.dict("os.environ", {"SystemRoot": "C:/Windows"}), patch("monitor.snapshots") as start:
            with self.assertRaises(ValueError):
                review.load_report("-oProxyCommand=bad")
            start.assert_not_called()
            start.return_value.__enter__.return_value = iter([fixture()])
            review.load_report("fixture")
            argv = start.call_args.args[0]
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("ClearAllForwardings=yes", argv)
            self.assertEqual(argv[argv.index("fixture")+1:],
                             ["/usr/bin/sudo", "-n", "-u", "process-monitor",
                              "/usr/local/bin/process-monitor", "report", "--format", "json",
                              "--limit", "1000"])


if __name__ == "__main__":
    unittest.main()
