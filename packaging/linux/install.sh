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
SOCKET = NAME + "-collector.socket"
SAMPLER = NAME + "-collector@.service"
STREAM = Path("/run") / NAME / "collector.sock"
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
parser.add_argument("--system-scope", action="store_true",
                    help="opt into a separate system sampler with CAP_SYS_PTRACE")
parser.add_argument("--socket-owners", action="store_true",
                    help="also read descriptor directories in the isolated system sampler (requires seccomp)")
parser.add_argument("--no-start", action="store_true", help="stage files offline without calling systemctl")
args = parser.parse_args(sys.argv[2:])
if args.socket_owners and not args.system_scope:
    parser.error("--socket-owners requires --system-scope")


def require(test, message):
    if not test:
        raise SystemExit("Installation stopped. " + message)


require(sys.platform == "linux" and sys.version_info >= (3, 11), "Use Linux with Python 3.11 or newer.")
if args.user:
    require(not args.system_scope, "--system-scope requires a system installation.")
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
collector_units = (unit.with_name(SOCKET), unit.with_name(SAMPLER)) if not args.user else ()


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
            # Inherited default ACLs can override the process umask.
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "wb") as out:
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
                f"Unexpected ownership, mode or link in release at {path.relative_to(folder)}.")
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
    files.extend(Path("packaging/linux") / p.name for p in collector_units)
    require(src.is_dir() and not src.is_symlink() and (src / "agent.py").is_file()
            and (src / "witness.py").is_file()
            and not (package / "packaging").is_symlink() and not (package / "packaging/linux").is_symlink(),
            "Incomplete package or unexpected link.")
    files.extend(p.relative_to(package) for p in src.glob("*.py"))
    collect = f'set -- --collector "$root/{NAME}" "$@"'
    if not args.user:
        collect = (f'if [ -f {unit.with_name(SOCKET)} ]; then '
                   f'set -- --socket {STREAM} "$@"; else {collect}; fi')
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
            run|learn) {collect} ;;
            observe) state="$HOME/.local/state/process-anomaly-observer" ;;
        esac
        set -- "$op" --state "$state" "$@" ;;
esac
exec /usr/bin/python3 -I -B "$root/scripts/agent.py" "$@"
"""
    tmp = Path(tempfile.mkdtemp(prefix=".staging-", dir=releases))
    try:
        # Create each level with a write mask even under an inherited ACL.
        for name in ("scripts", "packaging", "packaging/linux"):
            (tmp / name).mkdir(mode=0o755)
        for rel in files:
            data = regular(package / rel)
            if rel.suffix == ".py":
                compile(data, str(rel), "exec")
            target = tmp / rel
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


def units(target, scoped, sockets=False):
    folder = target / "packaging/linux"
    main = regular(folder / template)
    if not scoped:
        return {unit: main}
    # Only the unprivileged observer depends on the socket. Neither helper
    # has an Install section or an independently enabled startup target.
    binary = f"--collector {current / NAME}".encode()
    require(main.count(binary) == 1 and main.count(b"[Unit]\n") == 1,
            "This release does not support the system sampler.")
    main = main.replace(binary, f"--socket {STREAM}".encode())
    main = main.replace(b"[Unit]\n", f"[Unit]\nRequires={SOCKET}\nAfter={SOCKET}\n".encode())
    result = {p: regular(folder / p.name) for p in collector_units}
    if sockets:
        path = unit.with_name(SAMPLER)
        data = result[path]
        require(b"# Optional descriptor reader" in data and data.count(b"=CAP_SYS_PTRACE\n") == 2,
                "Release has no isolated descriptor reader.")
        data = data.replace(b"=CAP_SYS_PTRACE\n", b"=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH\n")
        result[path] = data.replace(b"TasksMax=1", b"TasksMax=2") + (b"\nEnvironment=MONITOR_SOCKET_READER=1\n"
                               b"SystemCallFilter=clone pipe2 capget capset seccomp\n")
    result[unit] = main
    return result


def managed_units(old):
    paths = (unit, *collector_units)
    installed = {p for p in paths if os.path.lexists(p)}
    if not installed and not old:
        return {}
    require(old, "Found pre-existing units outside this installation.")
    sampler = unit.with_name(SAMPLER)
    sockets = sampler in installed and b"MONITOR_SOCKET_READER=1" in regular(sampler)
    expected = units(old, bool(installed.difference({unit})), sockets)
    require(installed == expected.keys(), "Managed unit files are missing.")
    for path, content in expected.items():
        info = path.lstat()
        require(info.st_uid == OWNER and info.st_nlink == 1 and not info.st_mode & 0o022
                and regular(path) == content, f"Untrusted or modified unit {path}.")
    return expected


def check_scope(previously_scoped):
    if not args.no_start:
        version = subprocess.check_output([SYSTEMCTL, "--version"], text=True)
        require("+SECCOMP" in version and "Seccomp:" in Path("/proc/self/status").read_text(),
                "The optional sampler needs systemd and kernel seccomp support.")
    directory(STREAM.parent)
    if os.path.lexists(STREAM):
        info = STREAM.lstat()
        require(previously_scoped and stat.S_ISSOCK(info.st_mode)
                and info.st_uid == pwd.getpwnam(ACCOUNT).pw_uid and stat.S_IMODE(info.st_mode) == 0o600,
                "Refusing to replace an untrusted collector socket.")


def stop(installed, *, disable=False, check=True):
    if unit in installed:
        if disable:
            service("disable", "--now", UNIT, check=check)
        else:
            service("stop", UNIT, check=check)
    if unit.with_name(SOCKET) in installed:
        # PartOf stops every accepted instance with its socket.
        service("stop", SOCKET, check=check)


def activate(target, selected, replaced):
    atomic(current, target=target.relative_to(root))
    for path in replaced.keys() - selected.keys():
        path.unlink(missing_ok=True)
    for path, data in selected.items():
        atomic(path, data=data)
    atomic(command, target=wrapper)
    service("daemon-reload")
    # Check activation separately. A successful enable only proves that
    # startup links were written, not that a notify service reached READY.
    service("enable", UNIT)
    service("start", UNIT)
    service("is-active", "--quiet", UNIT)


def operate():
    require(all(p.name in {MARKER, "current", "previous", "releases"} for p in root.iterdir()),
            "Unmanaged files in installation directory. Store private files in the state directory.")
    old = linked(current)
    prior = linked(previous)
    require(not os.path.lexists(command) or (command.is_symlink() and os.readlink(command) == str(wrapper)),
            f"Refusing to replace unrelated command {command}.")
    installed = managed_units(old)
    was_scoped = unit.with_name(SOCKET) in installed
    if args.action == "uninstall":
        folders = list(releases.iterdir())
        for folder in folders:
            verify(folder)
        stop(installed, disable=True)
        for item in (command, *installed, current, previous):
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
    selected = units(target, args.system_scope, args.socket_owners)
    state_directory()
    if args.system_scope:
        check_scope(was_scoped)
    stop(installed)
    try:
        if old and old != target:
            atomic(previous, target=old.relative_to(root))
        activate(target, selected, installed)
    except (OSError, subprocess.CalledProcessError):
        stop(selected, disable=True, check=False)
        if old:
            print("Restoring previous service after activation failure.", file=sys.stderr)
            if prior:
                atomic(previous, target=prior.relative_to(root))
            else:
                previous.unlink(missing_ok=True)
            activate(old, installed, selected)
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
