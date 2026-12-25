"""Synthetic examples only."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from public_check import inspect


class Publication(unittest.TestCase):
    def test_paths_and_data(self):
        for name in ("build/CMakeCache.txt", "output/reports/index.html", "docs/.env.dev",
                     "APP/ADVISOR.JSON", "b/state/data", "x/old.sqlite3-wal", "out/raw", "field-12.json"):
            self.assertTrue(inspect(name, b""), name)
        for data in (b"person@" + b"gmail.com", b"/home/" + b"fixture/file", b"C:\\Users\\" + b"tester\\file",
                     b'192.168.' + b'23.4', b"\0", b"-----BEGIN " + b"PRIVATE KEY-----"):
            self.assertTrue(inspect("example.txt", data))
        self.assertIsNone(inspect("docs/demo.md", b"admin@example.org 192.0.2.1"))


if __name__ == "__main__":
    unittest.main()
