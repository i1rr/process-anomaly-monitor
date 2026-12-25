"""No remote access, publication or real packages."""
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import release_assets as assets


def bundle(name, extra=False, content=b"fixture"):
    raw = BytesIO()
    with ZipFile(raw, "w") as z:
        z.writestr(name, content)
        z.writestr(name+".sha256", sha256(b"fixture").hexdigest()+"  "+name+"\n")
        if extra:
            z.writestr("../extra", b"other")
    data = raw.getvalue()
    return data, "sha256:"+sha256(data).hexdigest()


class ReleaseTests(unittest.TestCase):
    def test_outer_digest_and_inner_contents(self):
        self.assertEqual(assets.verified(*bundle("a"), "a"), b"fixture")
        for args in (bundle("a", True), bundle("a", content=b"bad"), bundle("b"), (b"", "bad")):
            with self.assertRaises(ValueError):
                assets.verified(*args, "a")

    def test_wrong_commit_or_incomplete_checks(self):
        run = dict(head_sha="a", head_branch="main", event="push", conclusion="success", id=1)
        for sha, runs in (("b", [run]), ("a", []), ("a", [dict(run, conclusion="failure")]),
                          ("a", [dict(run, head_sha="wrong")]), ("a", [dict(run, event="pull_request")])):
            with patch.object(assets, "api", side_effect=[dict(sha=sha), dict(workflow_runs=runs)]):
                with self.assertRaises(ValueError):
                    assets.source_run("a")

    def test_dry_run_and_qualified_tag_share_all_three_packages(self):
        sha = "a"*40
        artifacts, bundles = [], []
        for i, (name, suffix) in enumerate(assets.TARGETS.items()):
            raw, digest = bundle("process-anomaly-monitor-1.0.0-"+suffix)
            artifacts.append(dict(id=i, name=f"monitor-{name}-{sha}", digest=digest,
                                  expired=False, size_in_bytes=len(raw)))
            bundles.append(raw)
        run = dict(head_sha=sha, head_branch="main", event="push", conclusion="success", id=9)
        for ref in ("refs/heads/main", "refs/tags/v1.0.0"):
            prefix = [] if ref.endswith("main") else [dict(sha=sha), dict(workflow_runs=[run])]
            with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, GITHUB_REF=ref,
                     GITHUB_EVENT_NAME="push", GITHUB_SHA=sha, RUNNER_TEMP=folder, GITHUB_RUN_ID="9"), \
                    patch.object(assets, "api", side_effect=[*prefix, dict(artifacts=artifacts), *bundles]), \
                    patch.object(Path, "read_text", return_value="1.0.0"):
                assets.prepare()
                self.assertEqual(len(list((Path(folder)/"verified-assets").iterdir())), 4)

    def test_tag_cannot_publish_a_candidate(self):
        with patch.dict(os.environ, GITHUB_REF="refs/tags/v1.0.0", GITHUB_SHA="a"*40), \
                patch.object(Path, "read_text", return_value="1.0.0-rc.7"), patch.object(assets, "api") as api:
            with self.assertRaises(ValueError):
                assets.prepare()
            api.assert_not_called()


if __name__ == "__main__":
    unittest.main()
