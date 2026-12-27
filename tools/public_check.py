"""Check the Git index without printing potentially sensitive matches. Run before publication."""
import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

BLOCKED = {"job-receipts.json", "packages.json", "verification.json", "routes.json", "review.json", "advisor.json", "baseline.json", "approval.json",
           "candidate.json", "previous.json", "previous-approval.json", "report.html", "summary.json",
           "initial-inventory.json", "id_ed25519", "id_rsa", "known_hosts", "cmakecache.txt"}
SUFFIXES = (".env", ".pem", ".pfx", ".p12", ".key", ".jsonl", ".bundle", ".log", ".dmp", ".exe",
            ".zip", ".tar.gz", ".db", ".private.json", ".local.json", ".baseline.json")
FOLDERS = {"state", "reports", "privatereports", "out", "build", ".ssh", ".aws", ".process-anomaly-monitor"}
PATTERNS = {
    "home path": rb"(?i)(?:[a-z]:[/\\]+users[/\\]+|/(?:users|home)/)[a-z0-9_.-]{2,}[/\\]",
    "personal address": rb"(?i)[a-z0-9._%+-]+@(?:gmail|outlook|hotmail|icloud|yahoo|protonmail)\.com\b",
    "private address": rb"(?<![\d.])(?:192\.168|172\.(?:1[6-9]|2[0-9]|3[01])|10\.\d{1,3})(?:\.\d{1,3}){2}(?![\d.])",
    "account SID": rb"S-1-5-21-(?:\d+-){3}\d+",
    "key material": rb"-----BEGIN (?:\w+ )?PRIVATE KEY-----|(?:ssh-rsa|ssh-ed25519)\s+[A-Za-z0-9+/]{32,}",
    "private report": rb'"(?:review_session|review_policy|file_identity_visible|observed_24h)"\s*:\s*(?:"[a-f0-9]{16,}"|\d{3,})',
}


def inspect(name, data):
    *folders, leaf = name.replace("\\", "/").casefold().split("/")
    if (any(f in FOLDERS or f.startswith("build-") for f in folders) or leaf in BLOCKED
            or leaf.startswith((".env", "field-")) or ".sqlite" in leaf or leaf.endswith(SUFFIXES)):
        return "local state, build or credential file"
    if b"\0" in data or len(data) > 2**21:
        return "binary or oversized file"
    payload = name.encode("utf-8") + b"\n" + data
    return next((label for label, regex in PATTERNS.items() if re.search(regex, payload)), None)


def git(*args, data=None):
    return subprocess.check_output(["git", *args], input=data)


def staged():
    rows = git("ls-files", "--stage", "-z").split(b"\0")[:-1]
    files = []
    for row in rows:
        meta, name = row.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if mode not in (b"100644", b"100755") or stage != b"0":
            raise SystemExit("Unexpected link, submodule or unmerged file")
        files.append((name.decode("utf-8"), oid))
    batch = b"".join(oid + b"\n" for _, oid in files)
    sizes = git("cat-file", "--batch-check=%(objectsize)", data=batch).splitlines()
    if any(int(n) > 2**21 for n in sizes) or sum(map(int, sizes)) > 64*2**20:
        raise SystemExit("Review large files before publication")
    raw = git("cat-file", "--batch", data=batch)
    i = 0
    for name, oid in files:
        j = raw.index(b"\n", i)
        actual, kind, length = raw[i:j].split()
        if actual != oid or kind != b"blob":
            raise SystemExit("Unexpected staged object")
        i = j + 1
        yield name, raw[i:i+int(length)]
        i += int(length) + 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", action="store_true", help="Require GitHub no-reply identities")
    parser.add_argument("--message", type=Path)
    args = parser.parse_args()
    if args.local:
        for identity in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
            if not re.search(rb"@users\.noreply\.github\.com> \d+ [+-]\d+$", git("var", identity).strip()):
                raise SystemExit("Set a GitHub no-reply address for this checkout")
    scope = [("message", args.message.read_bytes())] if args.message else staged()
    problems = Counter(inspect(name, data) for name, data in scope)
    problems.pop(None, None)
    if problems:
        print("Public source check blocked", dict(problems), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
