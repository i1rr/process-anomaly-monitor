#!/bin/sh
# Staging only. The test creates its own home and never calls systemctl.
set -eu
exec /usr/bin/python3 -I -B - "$0" "$@" <<'PYTHON'
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile


os.umask(0o022)
name = "process-anomaly-monitor"
repo = Path(sys.argv[1]).resolve().parents[1]
native = Path(sys.argv[2] if len(sys.argv) > 2 else "build/" + name).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix="monitor-install-") as scratch:
    base = Path(scratch).resolve()
    package = base / "package"
    home = base / "test user's home"
    home.mkdir(mode=0o700)
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    (package / "scripts").mkdir(parents=True)
    for script in (repo / "scripts").glob("*.py"):
        shutil.copyfile(script, package / "scripts" / script.name)
    shutil.copytree(repo / "packaging/linux", package / "packaging/linux")
    shutil.copyfile(native, package / name)
    version = package / "VERSION"
    version.write_text("1.0.0-rc.1\n")
    root = home / ".local/lib" / name
    state = home / ".local/state" / name
    command = home / ".local/bin/process-monitor"
    unit = home / ".config/systemd/user" / (name + ".service")
    install = package / "packaging/linux/install.sh"

    def manage(action, success=True):
        result = subprocess.run(["/bin/sh", install, "--user", "--no-start", action],
                                env=env, cwd=base, capture_output=True, timeout=30)
        if (result.returncode == 0) != success:
            raise AssertionError((action, result.returncode, result.stderr.decode()))

    command.parent.mkdir(parents=True)
    invalid = subprocess.run(["/bin/sh", install, "--user", "--system-scope", "--no-start"],
                             env=env, cwd=base, capture_output=True, timeout=15)
    assert invalid.returncode != 0 and not root.exists()
    # Model a trusted parent with a permissive inherited default ACL.
    if shutil.which("setfacl"):
        subtree = home / ".local/lib"
        subtree.mkdir()
        subprocess.run(["setfacl", "-m", "d:u::rwx,d:g::rwx,d:o::rx", subtree], check=True)
    command.write_text("unrelated")
    manage("install", False)
    assert command.read_text() == "unrelated"
    command.unlink()
    manage("install")
    manage("install")
    assert os.readlink(root / "current") == "releases/1.0.0-rc.1"
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    assert "WatchdogSec=60" in unit.read_text() and "User=" not in unit.read_text()
    assert "--socket" not in unit.read_text() and "--socket" not in command.read_text()
    assert not list(unit.parent.glob("*-collector*"))
    assert not list((root / "current/packaging/linux").glob("*-collector*"))
    assert (root / "current" / name).stat().st_mode & 0o111
    assert command.is_symlink() and command.resolve().is_file()
    assert not (root / "previous").exists()
    for options in (["--help"], ["run", "--once"], ["report", "--format", "html"],
                    ["export", "--after", "0"], ["observe", "--help"]):
        subprocess.run([command, *options], check=True, env=env, cwd=base,
                       stdout=subprocess.DEVNULL, timeout=30)
    assert (state / "report.html").is_file()
    assert (state / "incidents.sqlite3").is_file()
    sentinel = state / "operator-file"
    sentinel.write_text("keep")
    manage("rollback", False)
    version.write_text("../../bad\n")
    manage("install", False)
    version.write_text("1.0.0\n")
    manage("install")
    assert os.readlink(root / "previous") == "releases/1.0.0-rc.1"
    assert os.readlink(root / "current") == "releases/1.0.0"
    before = unit.read_bytes()
    unit.write_bytes(before + b"\n# local changes\n")
    manage("rollback", False)
    unit.write_bytes(before)
    manage("rollback")
    assert os.readlink(root / "current") == "releases/1.0.0-rc.1"
    assert os.readlink(root / "previous") == "releases/1.0.0"
    manage("rollback")
    assert os.readlink(root / "current") == "releases/1.0.0"
    unexpected = root / "current/local-change"
    unexpected.write_text("unmanaged")
    manage("uninstall", False)
    assert unexpected.read_text() == "unmanaged"
    unexpected.unlink()
    manage("uninstall")
    assert not root.exists() and not os.path.lexists(command) and not unit.exists()
    assert sentinel.read_text() == "keep" and (state / "incidents.sqlite3").is_file()
    root.symlink_to(state, target_is_directory=True)
    manage("install", False)
    assert sentinel.read_text() == "keep" and not (state / "releases").exists()
    print("Offline user installation, upgrade, rollback, command, report and removal passed.")
PYTHON
