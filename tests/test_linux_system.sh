#!/bin/sh
# Only for a fresh, disposable GitHub-hosted Linux VM. Never run as part of
# a local build, an installation, a pull request or on a self-hosted runner.
set -eu
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] ||
   [ "${RUNNER_OS:-}" != Linux ] || [ "${GITHUB_REF:-}" != refs/heads/main ]; then
    echo 'Refusing system service test outside the disposable hosted Linux main runner.' >&2
    exit 2
fi
case "${GITHUB_EVENT_NAME:-}" in
    push|workflow_dispatch) ;;
    *) echo 'Refusing privileged tests for this trigger.' >&2; exit 2 ;;
esac
exec sudo -n /usr/bin/python3 -I -B - "$0" "$@" <<'PYTHON'
import grp
import atexit
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile


name = "process-anomaly-monitor"
account = "process-monitor"
root = Path("/opt") / name
state = Path("/var/lib") / name
runtime = Path("/run") / name
sock = runtime / "collector.sock"
cli = Path("/usr/local/bin") / account
unit = name + ".service"
listener, helper = name + "-collector.socket", name + "-collector@.service"
units = Path("/etc/systemd/system")
repo = Path(sys.argv[1]).resolve().parents[1]
native = Path(sys.argv[2]).resolve(strict=True)
os.umask(0o022)


def diagnosis():
    # Only service manager diagnostics for the private disposable fixture.
    journal = subprocess.run(["journalctl", "--no-pager", "-o", "cat", "-n", "40",
                              "-u", unit, "-u", listener, "-u", name + "-collector@*.service"],
                             capture_output=True, text=True, check=False)
    for line in journal.stdout.splitlines():
        if any(s in line for s in ("Failed at step", "Failed to set up", "status=", "NAMESPACE")):
            print(line[:300], flush=True)


def call(*cmd, user=None, accepted=(0,), timeout=160):
    opts = {}
    if user is not None:
        opts = dict(user=user.pw_uid, group=user.pw_gid, extra_groups=[])
    result = subprocess.run(cmd, timeout=timeout, capture_output=True, cwd="/",
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
                            **opts)
    if result.returncode not in accepted:
        # Installer diagnostics only. Keep process metadata and service logs private.
        if cmd[0] == "sh":
            diagnosis()
            print(result.stderr.decode(errors="replace")[-1300:], flush=True)
            subprocess.run(["systemctl", "show", "-p", "Result,ExecMainCode,ExecMainStatus",
                            unit, listener], check=False)
        if cmd[0] == "systemd-analyze":
            print(result.stderr.decode(errors="replace")[-800:], flush=True)
        raise AssertionError(f"Failed {Path(cmd[0]).name} {cmd[1]} with code {result.returncode}")
    return result.stdout.decode()


def active_helpers():
    listing = call("systemctl", "list-units", "--no-pager", "--no-legend", "--plain",
                   "--state=running", name + "-collector@*.service")
    return [line.split()[0] for line in listing.splitlines() if line.split()]


def process_status(service):
    pid = int(call("systemctl", "show", "-p", "MainPID", "--value", service))
    assert pid > 1
    return dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())


def coverage():
    data = json.loads(call(cli, "status", user=pwd.getpwnam(account), accepted=(0, 1)))
    if not data["running"] or not data.get("visible"):
        diagnosis()
        raise AssertionError(f"Missing active sample, warnings={data['warnings']}")
    status = process_status(unit)
    assert int(status["CapEff"], 16) == 0 and int(status["CapBnd"], 16) == 0
    if sock.exists():
        print(f"Executable identities visible={data['file_identity_visible']}", flush=True)
        assert data["file_identity_visible"] > 1
    return data["visible"] - data["limited"], data["visible"]


# Refuse to touch anything pre-existing, including local administrator overrides.
assert os.geteuid() == 0 and Path("/proc/1/comm").read_text().strip() == "systemd"
assert not any(os.path.lexists(p) for p in (root, state, runtime, cli))
for folder in (units, Path("/usr/lib/systemd/system"), Path("/run/systemd/system")):
    assert not list(folder.glob(name + "*"))
for lookup in (pwd.getpwnam, grp.getgrnam):
    try:
        lookup(account)
    except KeyError:
        continue
    raise AssertionError("test account or group already exists")

# Hosted images make /opt writable for tool installation. Reproduce the
# root-owned parent directories required by production, on this fresh VM
# only. Restore both mode and owner even on a failed lifecycle check.
def restore_parent(path, info):
    os.chown(path, info.st_uid, info.st_gid, follow_symlinks=False)
    os.chmod(path, stat.S_IMODE(info.st_mode))


for path in (Path("/opt"), Path("/usr/local"), Path("/usr/local/bin")):
    info = path.lstat()
    assert stat.S_ISDIR(info.st_mode)
    if info.st_uid != 0 or info.st_mode & 0o022:
        atexit.register(restore_parent, path, info)
        os.chown(path, 0, 0, follow_symlinks=False)
        os.chmod(path, 0o755)

with tempfile.TemporaryDirectory(prefix="monitor-system-") as scratch:
    package = Path(scratch)
    (package / "scripts").mkdir()
    for script in (repo / "scripts").glob("*.py"):
        shutil.copyfile(script, package / "scripts" / script.name)
    shutil.copytree(repo / "packaging/linux", package / "packaging/linux")
    shutil.copyfile(native, package / name)
    shutil.copyfile(repo / "VERSION", package / "VERSION")
    installer = package / "packaging/linux/install.sh"
    try:
        print("Checking ordinary system service", flush=True)
        call("sh", installer, "install")
        before, visible = coverage()
        assert not sock.exists() and not active_helpers()
        print(f"Ordinary visible={visible}, paths={before}", flush=True)
        print("Checking opt-in system sampler", flush=True)
        call("sh", installer, "install", "--system-scope")
        call("systemd-analyze", "verify", units / unit, units / listener, units / helper)
        after, visible = coverage()
        print(f"System sampler visible={visible}, paths={after}", flush=True)
        assert after > before
        agent = pwd.getpwnam(account)
        assert runtime.stat().st_uid == 0 and not runtime.stat().st_mode & 0o022
        info = sock.lstat()
        assert stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
        assert info.st_uid == agent.pw_uid
        instances = active_helpers()
        assert len(instances) == 1
        status = process_status(instances[0])
        assert int(status["Uid"].split()[1]) not in (0, agent.pw_uid)
        assert int(status["NoNewPrivs"]) == 1 and int(status["Seccomp"]) == 2
        helper_pid = int(call("systemctl", "show", "-p", "MainPID", "--value", instances[0]))
        assert not (Path(f"/proc/{helper_pid}/root") / sock.relative_to("/")).exists()
        for key in ("CapEff", "CapPrm", "CapBnd", "CapAmb"):
            assert int(status[key], 16) == 1 << 19
        # Check a second connection for candidate learning alongside monitoring.
        call(cli, "learn", "--samples", "4", user=agent, timeout=45)
        learned = json.loads((state / "candidate.json").read_text())
        assert learned["min_resolved"] > before
        print("Checking isolated descriptor reader", flush=True)
        call("sh", installer, "install", "--system-scope", "--socket-owners")
        coverage()
        sampler, = active_helpers()
        status = process_status(sampler)
        assert int(status["Uid"].split()[1]) not in (0, agent.pw_uid)
        assert int(status["NoNewPrivs"]) == 1 and int(status["Seccomp"]) == 2
        for key in ("CapEff", "CapPrm", "CapAmb"):
            assert int(status[key], 16) == 1 << 19
        sampler_pid = int(call("systemctl", "show", "-p", "MainPID", "--value", sampler))
        child, = Path(f"/proc/{sampler_pid}/task/{sampler_pid}/children").read_text().split()
        worker = dict(line.split(":", 1) for line in Path(f"/proc/{int(child)}/status").read_text().splitlines())
        assert int(worker["CapEff"], 16) == (1 << 19) | (1 << 2)
        assert int(worker["Seccomp_filters"]) > int(status["Seccomp_filters"])
        assert worker["Uid"] == status["Uid"]
        current = json.loads(call(cli, "status", user=agent, accepted=(0, 1)))
        assert current["network_visible"] > 1
        print("Checking scope removal during service upgrade", flush=True)
        (package / "VERSION").write_text("999.0.0-test\n")
        call("sh", installer, "install")
        coverage()
        assert not sock.exists() and not active_helpers()
        assert not (units / listener).exists() and not (units / helper).exists()
        call("sh", installer, "rollback", "--system-scope")
        assert sock.exists() and coverage()[0] > before
        call("systemctl", "restart", unit)
        assert coverage()[0] > before
        journal = json.loads(call(cli, "export", "--after", "0", user=agent))
        assert journal["running"]
        assert not any(kind in ("monitor_offline", "restart_gap") for _, kind, _ in journal["records"])
    finally:
        if (root / "current").is_symlink():
            call("sh", installer, "uninstall")
        assert not sock.exists() and not active_helpers()
        assert not any((units / filename).exists() for filename in (unit, listener, helper))
        assert not os.path.lexists(cli) and not root.exists()
        # Only remove private fixtures proven absent before this test.
        if runtime.is_dir():
            runtime.rmdir()
        try:
            user = pwd.getpwnam(account)
        except KeyError:
            pass
        else:
            assert user.pw_dir == str(state) and user.pw_uid and Path(user.pw_shell).name == "nologin"
            if state.exists():
                assert not state.is_symlink() and state.stat().st_uid == user.pw_uid
                shutil.rmtree(state)
            call("userdel", account)
            try:
                group = grp.getgrnam(account)
            except KeyError:
                pass
            else:
                assert group.gr_gid == user.pw_gid and not group.gr_mem
                call("groupdel", account)
    print("System service lifecycle and native sampler isolation passed.")
PYTHON
