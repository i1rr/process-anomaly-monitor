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
    def test_field_pair_only_passes_on_two_covered_matching_hosts(self):
        week = 604800
        mem = dict(rss_bytes=100000, handles=5, threads=4)
        sample = dict(start=NOW-week, last=NOW, elapsed_s=week, samples=120961, interval=5,
                      max_gap_ms=5050, initial=mem, recent=mem, holds=[], version="fixture",
                      week=dict(high=2, false_high=1, confirmed=1, unresolved=0, missing_high_since_start=0))
        data = dict(running=True, checkpoint_age_s=0, decisions_intact=True, field=sample)
        with patch.object(review, "load_report", return_value=data):
            self.assertTrue(review.collect_field("fixture", "fixture", NOW)["field_checks_clear"])
            for target, version, now in [(None, "fixture", NOW), ("fixture", "new", NOW),
                                         ("fixture", "fixture", NOW+125)]:
                self.assertFalse(review.collect_field(target, version, now)["field_checks_clear"])
        for bad in (dict(elapsed_s=week-1), dict(holds=["missing"]), dict(week={}),
                    dict(week=dict(sample["week"], false_high=2, confirmed=0)),
                    dict(week=dict(sample["week"], unresolved=1)), dict(recent=dict(mem, threads=7)),
                    dict(samples=1), dict(interval=0), dict(max_gap_ms=20000)):
            with patch.object(review, "load_report", side_effect=[data, dict(data, field=dict(sample, **bad))]):
                self.assertFalse(review.collect_field("fixture", "fixture", NOW)["field_checks_clear"])
        with patch.object(review, "load_report", side_effect=[data, OSError("secret-canary")]):
            result = review.collect_field("fixture", "fixture", NOW)
            self.assertFalse(result["field_checks_clear"])
            self.assertNotIn("secret-canary", str(result))
            self.assertEqual(result["hosts"]["Windows"], data)

    def test_field_remote_uses_fixed_aggregate_command(self):
        with patch.dict("os.environ", {"SystemRoot": "C:/Windows"}), patch("monitor.snapshots") as start:
            start.return_value.__enter__.return_value = iter([{}])
            review.load_report("fixture", field=True)
            argv = start.call_args.args[0]
            self.assertEqual(argv[argv.index("fixture")+1:],
                             ["/usr/bin/sudo", "-n", "-u", "process-monitor",
                              "/usr/local/bin/process-monitor", "trends"])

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
