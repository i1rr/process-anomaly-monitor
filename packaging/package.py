"""Assemble an allowlisted platform archive with inventory, hashes and no live state."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PYTHON = "3.15.3"
RUNTIME = f"python-{PYTHON}-embed-amd64.zip"
RUNTIME_HASH = "7a81e95e5d28752c0a22b3eb6511738ce22749c78d58785bcd41678477b1be50"
SCRIPTS = ("agent", "attribution", "detector", "ledger", "monitor", "notify", "os_events", "reports", "routes",
           "runtime", "witness", "reviews", "inbox", "advisor", "qualification", "provenance", "usage")
NATIVE = "process-anomaly-monitor"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def windows_inbox():
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "ProcessReview.exe"
        subprocess.run([str(compiler), "/nologo", "/target:winexe", "/platform:x64", "/optimize+",
                        "/warnaserror+", "/reference:System.Windows.Forms.dll", "/reference:System.Drawing.dll",
                        "/reference:System.Web.Extensions.dll", "/out:" + str(target),
                        str(ROOT / "packaging/windows/ProcessReview.cs")], check=True, cwd=tmp)
        return target.read_bytes()


def runtime(path):
    if path:
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(f"https://www.python.org/ftp/python/{PYTHON}/{RUNTIME}",
                                    timeout=60) as response:
            data = response.read(32*1024*1024)
    if digest(data) != RUNTIME_HASH:
        raise ValueError("unverified Python runtime")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        files = {}
        for item in archive.infolist():
            name = item.filename
            if not re.fullmatch(r"[a-zA-Z0-9._-]+", name) or name in (".", ".."):
                raise ValueError("unexpected runtime layout")
            files["python/" + name] = archive.read(item)
    return files


def write_archive(files, path, windows):
    if windows:
        with zipfile.ZipFile(path, "w") as z:
            for name, data in sorted(files.items()):
                item = zipfile.ZipInfo(name)
                item.create_system = 3
                item.external_attr = 0o100644 << 16
                z.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    else:
        with path.open("wb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as gz:
            with tarfile.open(mode="w|", fileobj=gz) as tar:
                for name, data in sorted(files.items()):
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    item.mode = 0o755 if name == NATIVE or name.endswith(".sh") else 0o644
                    tar.addfile(item, io.BytesIO(data))


def package(build, output, archive):
    windows = os.name == "nt"
    if not windows and sys.platform != "linux":
        raise ValueError("build on a supported target OS")
    arch = platform.machine().lower().replace("amd64", "x86_64")
    if windows and arch != "x86_64":
        raise ValueError("this Windows package requires x64")
    version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?", version):
        raise ValueError("invalid version")
    label = "windows" if windows else "linux"
    name = f"{NATIVE}-{version}-{label}-{arch}"
    paths = ["LICENSE", "README.md", "SECURITY.md", "VERSION", "ROADMAP.md",
             "docs/architecture-proposal.md", "docs/detection.md", "docs/event-sources.md",
             "docs/linux.md", "CHANGELOG.md", "docs/operations.md", "docs/windows.md",
             "docs/testing.md", "docs/threat-model.md", "docs/release.md", "docs/failure-modes.md",
             "docs/review.md"]
    paths.extend("scripts/" + s + ".py" for s in SCRIPTS)
    if not windows:
        paths.extend(["packaging/linux/install.sh", "packaging/linux/" + NATIVE + ".service",
                      "packaging/linux/" + NATIVE + ".user.service",
                      "packaging/linux/" + NATIVE + "-collector.socket",
                      "packaging/linux/" + NATIVE + "-collector@.service"])
    else:
        paths.append("docs/windows-user.md")
        paths.extend("packaging/windows/" + name for name in (
            "review_hosts.py", "review_window.py", "user_monitor.py"))
    files = {p: (ROOT / p).read_bytes().replace(b"\r\n", b"\n") for p in paths}
    binary = NATIVE + (".exe" if windows else "")
    files[binary] = (build / binary).read_bytes()
    if windows:
        files["packaging/windows/ProcessReview.exe"] = windows_inbox()
        files.update(runtime(archive))
        files["monitor-service.exe"] = (build / "monitor-service.exe").read_bytes()
        files["install.ps1"] = (ROOT / "packaging/windows/install.ps1").read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for key, data in files.items():
            p = folder / key
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        (folder / binary).chmod(0o755)
        python = str(folder / "python/python.exe") if windows else sys.executable
        cmd = [python, "-I", "-B"]
        info = subprocess.check_output([*cmd, "-c", "import platform,sqlite3,ssl; "
                                        "print(platform.python_version(),sqlite3.sqlite_version,"
                                        "ssl.OPENSSL_VERSION.split()[1])"], text=True).strip().split()
        cli = [*cmd, str(folder / "scripts/agent.py")]
        if subprocess.check_output([*cli, "--version"], text=True).strip() != version:
            raise ValueError("runtime version differs from VERSION")
        state = str(folder / "smoke-state")
        subprocess.run([*cli, "run", "--once", "--state", state], check=True, timeout=30)
        subprocess.run([*cli, "report", "--state", state, "--format", "html"], check=True,
                       stdout=subprocess.DEVNULL, timeout=15)
    versions = dict(zip(("CPython", "SQLite", "OpenSSL"), info, strict=True))
    components = [{"type": "library", "name": k, "version": v,
                   "scope": "required" if windows else "excluded",
                   "description": "Bundled runtime" if windows else "Build host reference only. Supplied by target OS."}
                  for k, v in versions.items()]
    for k, data in sorted(files.items()):
        components.append({"type": "file", "name": k, "hashes": [{"alg": "SHA-256", "content": digest(data)}]})
    inventory = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                 "metadata": {"component": {"type": "application", "name": NATIVE, "version": version}},
                 "components": components}
    files["sbom.cdx.json"] = (json.dumps(inventory, indent=2, sort_keys=True) + "\n").encode()
    files["SHA256SUMS"] = "".join(f"{digest(v)}  {k}\n" for k, v in sorted(files.items())).encode()
    output.mkdir(parents=True, exist_ok=True)
    path = output / (name + (".zip" if windows else ".tar.gz"))
    write_archive(files, path, windows)
    # Re-read the actual compressed members. Never publish unexpected entries,
    # duplicate paths, links or a partially written archive.
    if windows:
        with zipfile.ZipFile(path) as package_zip:
            if (package_zip.namelist() != sorted(files) or
                    any(package_zip.read(k) != v for k, v in files.items())):
                raise ValueError("ZIP verification failed")
    else:
        with tarfile.open(path, "r:gz") as package_tar:
            if package_tar.getnames() != sorted(files):
                raise ValueError("unexpected tar file listing")
            for item in package_tar.getmembers():
                if not item.isfile():
                    raise ValueError("unexpected tar member")
                with package_tar.extractfile(item) as member:
                    if member.read() != files[item.name]:
                        raise ValueError("tar verification failed")
    line = f"{digest(path.read_bytes())}  {path.name}\n"
    path.with_name(path.name + ".sha256").write_bytes(line.encode("ascii"))
    print(versions)
    print(line, end="")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, default=Path("build"))
    p.add_argument("--out", type=Path, default=Path("out/release"))
    p.add_argument("--python-archive", type=Path, help="Local verified CPython embedded runtime")
    args = p.parse_args()
    package(args.build, args.out, args.python_archive)
