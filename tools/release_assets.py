"""Verify exact-run Actions archives. Never execute or extract downloaded binaries."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
from zipfile import ZipFile

TARGETS = {"ubuntu-24.04": "linux-x86_64.tar.gz", "ubuntu-26.04": "linux-x86_64.tar.gz",
           "windows-2025-vs2026": "windows-x86_64.zip"}
LIMIT = 80 * 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError("Release evidence or package mismatch")


def api(path, binary=False):
    data = subprocess.check_output(["gh", "api", "repos/" + os.environ["GITHUB_REPOSITORY"] + "/" + path],
                                   timeout=90)
    return data if binary else json.loads(data)


def verified(data, digest, package):
    require(len(data) <= LIMIT and digest == "sha256:" + sha256(data).hexdigest())
    with ZipFile(BytesIO(data)) as archive:
        require(sorted(archive.namelist()) == [package, package + ".sha256"])
        require(archive.getinfo(package).file_size <= LIMIT and
                archive.getinfo(package + ".sha256").file_size < 256)
        payload = archive.read(package)
        line = f"{sha256(payload).hexdigest()}  {package}\n"
        require(payload and archive.read(package + ".sha256") == line.encode("ascii"))
    return payload


def source_run(sha):
    require(api("commits/main")["sha"] == sha)
    runs = api(f"actions/workflows/test.yml/runs?branch=main&event=push&head_sha={sha}")["workflow_runs"]
    require(runs and runs[0]["head_sha"] == sha and runs[0]["head_branch"] == "main"
            and runs[0]["event"] == "push" and runs[0]["conclusion"] == "success")
    return int(runs[0]["id"])


def prepare():
    sha = os.environ["GITHUB_SHA"]
    require(re.fullmatch("[0-9a-f]{40}", sha))
    version = Path("VERSION").read_text(encoding="ascii").strip()
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?", version))
    if os.environ["GITHUB_REF"] == "refs/tags/v1.0.0":
        require(version == "1.0.0" and os.environ["GITHUB_EVENT_NAME"] == "push"
                and Path("docs/releases/1.0.0.md").read_text(encoding="utf-8").strip())
        run = source_run(sha)
    else:
        require(os.environ["GITHUB_REF"] == "refs/heads/main")
        run = int(os.environ["GITHUB_RUN_ID"])
    artifacts = api(f"actions/runs/{run}/artifacts")["artifacts"]
    output = Path(os.environ["RUNNER_TEMP"]) / "verified-assets"
    output.mkdir(mode=0o700)
    lines = []
    for target, suffix in TARGETS.items():
        item, = [i for i in artifacts if i["name"] == f"monitor-{target}-{sha}"]
        require(not item["expired"] and 0 < item["size_in_bytes"] <= LIMIT)
        original = f"process-anomaly-monitor-{version}-{suffix}"
        data = api(f"actions/artifacts/{int(item['id'])}/zip", binary=True)
        payload = verified(data, item["digest"], original)
        name = original.replace("-linux-", f"-{target}-")
        (output / name).write_bytes(payload)
        lines.append(f"{sha256(payload).hexdigest()}  {name}\n")
    (output / "SHA256SUMS").write_bytes("".join(lines).encode("ascii"))
    print("".join(lines), end="")


if __name__ == "__main__":
    prepare()
