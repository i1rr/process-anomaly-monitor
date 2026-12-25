#!/bin/sh
# Offline release installer. The application and installer share the Python runtime.
set -eu
exec /usr/bin/python3 -I -B - "$0" "$@" <<'PYTHON'
import argparse
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile


NAME = "process-anomaly-monitor"
ACCOUNT = "process-monitor"
UNIT = NAME + ".service"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9_.+-]+)?"
MARKER = ".installation"
OWNER = os.geteuid()
SYSTEMCTL = "/usr/bin/systemctl"
os.umask(0o022)
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
package = Path(sys.argv[1]).resolve().parents[2]
parser = argparse.ArgumentParser(prog="install.sh", description="Manage a verified Linux release")
parser.add_argument("action", choices=("install", "rollback", "uninstall"), nargs="?", default="install")
parser.add_argument("--user", action="store_true", help="install for this account using systemd --user")
parser.add_argument("--no-start", action="store_true", help="stage files offline without calling systemctl")
args = parser.parse_args(sys.argv[2:])


def require(test, message):
    if not test:
        raise SystemExit("Installation stopped. " + message)


require(sys.platform == "linux" and sys.version_info >= (3, 11), "Use Linux with Python 3.11 or newer.")
if args.user:
    home = Path.home()
    require(home.is_absolute() and home == home.resolve() and home != Path("/")
            and home.stat().st_uid == OWNER and not home.stat().st_mode & 0o022,
            "Use an absolute, owned home directory without group or other write access.")
    if not args.no_start:
        require(OWNER != 0 and str(home) == pwd.getpwuid(OWNER).pw_dir,
                "Run --user from the target user's own login session.")
    root = home / ".local/lib" / NAME
    state = home / ".local/state" / NAME
    command = home / ".local/bin" / ACCOUNT
    unit = home / ".config/systemd/user" / UNIT
    template = NAME + ".user.service"
else:
    require(OWNER == 0, "Use a system administrator account or choose --user.")
    root = Path("/opt") / NAME
    state = Path("/var/lib") / NAME
    command = Path("/usr/local/bin") / ACCOUNT
    unit = Path("/etc/systemd/system") / UNIT
    template = UNIT

releases = root / "releases"
current = root / "current"
previous = root / "previous"
wrapper = current / "packaging/linux" / ACCOUNT


def directory(path):
    """Require a trusted parent chain before any installation writes."""
    base = home if args.user else Path("/")
    for part in path.relative_to(base).parts:
        base = base / part
        base.mkdir(exist_ok=True, mode=0o755)
        info = base.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and not info.st_mode & 0o022,
                f"Untrusted directory {base}.")


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= 128 * 1024 * 1024,
            f"Expected a regular package file at {path}.")
    return path.read_bytes()


def atomic(path, data=None, target=None):
    tmp = path.parent / (".monitor-" + secrets.token_hex(12))
    try:
        if target is not None:
            tmp.symlink_to(target)
        else:
            with tmp.open("xb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def service(*words, check=True):
    if not args.no_start:
        subprocess.run([SYSTEMCTL, *(["--user"] if args.user else []), *words], check=check)


def state_directory():
    directory(state.parent)
    uid, gid = OWNER, os.getegid()
    if not args.user:
        try:
            account = pwd.getpwnam(ACCOUNT)
        except KeyError:
            subprocess.run(["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home",
                            "--home-dir", str(state), "--shell", "/usr/sbin/nologin", ACCOUNT], check=True)
            account = pwd.getpwnam(ACCOUNT)
        uid, gid = account.pw_uid, account.pw_gid
        require(uid and gid and grp.getgrgid(gid).gr_name == ACCOUNT
                and account.pw_dir == str(state) and Path(account.pw_shell).name == "nologin",
                "The service account name is already in use.")
    if not state.exists():
        state.mkdir(mode=0o700)
        os.chown(state, uid, gid, follow_symlinks=False)
    info = state.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700,
            "The existing state directory must be owned by the service user with mode 0700.")


def manifest(folder):
    files = {}
    for path in folder.rglob("*"):
        info = path.lstat()
        require(info.st_uid == OWNER and not info.st_mode & 0o022 and not path.is_symlink(),
                "Unexpected ownership, mode or link in release.")
        if path != folder / ".files.json" and not stat.S_ISDIR(info.st_mode):
            files[str(path.relative_to(folder))] = [stat.S_IMODE(info.st_mode),
                                                    hashlib.sha256(regular(path)).hexdigest()]
    return json.dumps(files, sort_keys=True).encode()


def verify(folder):
    require(folder.parent == releases and re.fullmatch(VERSION, folder.name)
            and stat.S_ISDIR(folder.lstat().st_mode) and folder.lstat().st_uid == OWNER
            and not folder.lstat().st_mode & 0o022
            and regular(folder / ".files.json") == manifest(folder), f"Unrecognized or modified release {folder}.")


def linked(link):
    if not os.path.lexists(link):
        return None
    require(link.is_symlink(), f"Unexpected file at {link}.")
    dest = os.readlink(link)
    require(re.fullmatch("releases/" + VERSION, dest), f"Unexpected link at {link}.")
    verify(root / dest)
    return root / dest


def stage():
    version = regular(package / "VERSION").decode("ascii").strip()
    require(len(version) <= 80 and re.fullmatch(VERSION, version), "Invalid release version.")
    final = releases / version
    src = package / "scripts"
    files = [Path("VERSION"), Path(NAME), Path("packaging/linux/install.sh"),
             Path("packaging/linux") / UNIT, Path("packaging/linux") / (NAME + ".user.service")]
    require(src.is_dir() and not src.is_symlink() and (src / "agent.py").is_file()
            and (src / "witness.py").is_file()
            and not (package / "packaging").is_symlink() and not (package / "packaging/linux").is_symlink(),
            "Incomplete package or unexpected link.")
    files.extend(p.relative_to(package) for p in src.glob("*.py"))
    cli = f"""#!/bin/sh
set -eu
root={shlex.quote(str(current))}
state={shlex.quote(str(state))}
case "${{1:-}}" in
    ""|-*) ;;
    *)
        op=$1
        shift
        case "$op" in
            run|learn) set -- --collector "$root/{NAME}" "$@" ;;
            observe) state="$HOME/.local/state/process-anomaly-observer" ;;
        esac
        set -- "$op" --state "$state" "$@" ;;
esac
exec /usr/bin/python3 -I -B "$root/scripts/agent.py" "$@"
"""
    tmp = Path(tempfile.mkdtemp(prefix=".staging-", dir=releases))
    try:
        for rel in files:
            data = regular(package / rel)
            if rel.suffix == ".py":
                compile(data, str(rel), "exec")
            target = tmp / rel
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(data)
            target.chmod(0o755 if str(rel) == NAME or rel.name == "install.sh" else 0o644)
        launcher = tmp / "packaging/linux" / ACCOUNT
        launcher.write_text(cli, encoding="utf-8")
        launcher.chmod(0o755)
        tmp.chmod(0o755)
        contents = manifest(tmp)
        atomic(tmp / ".files.json", data=contents)
        if os.path.lexists(final):
            verify(final)
            require(contents == regular(final / ".files.json"), "Different files already use this version.")
        else:
            tmp.rename(final)
        return final
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def activate(target):
    atomic(current, target=target.relative_to(root))
    atomic(unit, data=regular(target / "packaging/linux" / template))
    atomic(command, target=wrapper)
    service("daemon-reload")
    service("enable", "--now", UNIT)


def operate():
    require(all(p.name in {MARKER, "current", "previous", "releases"} for p in root.iterdir()),
            "Unmanaged files in installation directory. Store private files in the state directory.")
    old = linked(current)
    prior = linked(previous)
    require(not os.path.lexists(command) or (command.is_symlink() and os.readlink(command) == str(wrapper)),
            f"Refusing to replace unrelated command {command}.")
    if os.path.lexists(unit):
        require(old and regular(unit) == regular(old / "packaging/linux" / template),
                "Unit was modified. Keep local settings in a systemd drop-in.")
    if args.action == "uninstall":
        folders = list(releases.iterdir())
        for folder in folders:
            verify(folder)
        if unit.exists():
            service("disable", "--now", UNIT)
        for item in (command, unit, current, previous):
            item.unlink(missing_ok=True)
        service("daemon-reload")
        for folder in folders:
            shutil.rmtree(folder)
        releases.rmdir()
        (root / MARKER).unlink()
        root.rmdir()
        print(f"Uninstalled. Private state and any drop-ins remain. State directory {state}")
        return
    if args.action == "rollback":
        require(old and prior and old != prior, "No previous release is available.")
        target = prior
    else:
        target = stage()
    state_directory()
    if old and unit.exists():
        service("stop", UNIT)
    try:
        if old and old != target:
            atomic(previous, target=old.relative_to(root))
        activate(target)
    except (OSError, subprocess.CalledProcessError):
        service("disable", "--now", UNIT, check=False)
        if old:
            print("Restoring previous service after activation failure.", file=sys.stderr)
            if prior:
                atomic(previous, target=prior.relative_to(root))
            else:
                previous.unlink(missing_ok=True)
            activate(old)
        raise
    print(f"{'Staged' if args.no_start else 'Activated'} {target.name}. Command {command}. State {state}")


def main():
    if args.action != "install":
        require(root.is_dir(), "No installation found.")
    directory(root)
    lock = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker = b"process-anomaly-monitor installation 1\n"
        if not any(root.iterdir()) and args.action == "install":
            atomic(root / MARKER, data=marker)
        require(regular(root / MARKER) == marker, "Unmanaged installation directory.")
        directory(releases)
        directory(command.parent)
        directory(unit.parent)
        operate()
    finally:
        os.close(lock)


try:
    main()
except (OSError, KeyError, ValueError, SyntaxError, subprocess.CalledProcessError) as exc:
    raise SystemExit(f"Installation failed. {exc}") from None
PYTHON
