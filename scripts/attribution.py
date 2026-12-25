"""Local shell launch evidence from one snapshot. No argv, environment or command text."""
from collections import defaultdict

from detector import image, parent_image

MAX_COMMANDS = 4


def launches(events, frame, processes):
    """Project bounded direct children. Never join unrelated samples by PID."""
    shells = {e["pid"] for e in events if e.get("event") == "anomaly"
              and "unexpected_shell" in e.get("reasons", ()) and e.get("pid") in processes}
    if not shells:
        return {}
    platform = frame["platform"]
    children = defaultdict(list)
    for p in processes.values():
        if p["ppid"] in shells:
            children[p["ppid"]].append(p)
    result = {}
    for pid in shells:
        shell = processes[pid]
        parent = processes.get(shell["ppid"])
        chain = {"commands": [], "unresolved": 0, "launcher_pid": None,
                 "lifetime": platform == "windows" or bool(frame.get("boot_id"))}
        if parent and parent_image(shell, processes, platform) and parent["path"]:
            chain["launcher_pid"] = parent["pid"]
        # IDs and paths are observations, not proofs of argv or of intent.
        # A shell builtin, a short-lived child and an idle shell can look identical.
        for p in children[pid]:
            if (not p["path"] or not p["start"] or not shell["start"]
                    or p["start"] <= shell["start"] or not p.get("file_id")
                    or p.get("isolation") != shell.get("isolation")
                    or len(chain["commands"]) >= MAX_COMMANDS):
                chain["unresolved"] += 1
                continue
            path = image(p, platform)
            if len(path) > 256:
                chain["unresolved"] += 1
                continue
            chain["commands"].append(dict(image=path, file_id=p["file_id"], pid=p["pid"],
                                           start=p["start"]))
        chain["commands"].sort(key=lambda x: (x["start"], x["pid"]))
        result[pid] = chain
    return result


def command_label(event):
    if "unexpected_shell" not in event.get("reasons", ()):
        return ""
    chain = event.get("launch")
    if not chain:
        return "No launch sample"
    commands = chain["commands"]
    names = [p["image"].rsplit("/", 1)[-1][:64] for p in commands]
    if chain["unresolved"]:
        names.append("incomplete")
    return ", ".join(names) if names else "No command observed"


def shell_only(event):
    return (event.get("event") == "anomaly" and event.get("severity") == "high"
            and not event.get("source") and not event.get("details_truncated")
            and event.get("reasons") in (["new_image", "unexpected_shell"],
                                         ["new_parent", "unexpected_shell"]))


def display_group(event, status):
    """Navigation only. Never use this as a review key or for authorization."""
    if status == "open" and shell_only(event) and event.get("scope"):
        return event["scope"]
    return None


def same_launch(old, new):
    """A short monitor restart can rediscover a still-live shell. Never join new runs."""
    if not shell_only(old) or not shell_only(new):
        return False
    launch = new.get("launch")
    ctx = new.get("context", {})
    if (not launch or not launch.get("lifetime") or launch.get("unresolved") or not launch.get("launcher_pid")
            or not new.get("start") or not new.get("parent_start")
            or not ctx.get("covered") or not ctx.get("file_id") or not ctx.get("parent_file_id")
            or not new.get("run") or not new.get("scope")):
        return False
    # Scope binds privilege, account, policy and every endpoint. Compare full
    # launch evidence as well, including each command PID and creation time.
    return all(old.get(k) == new.get(k) for k in (
        "pid", "start", "run", "scope", "parent_start", "launch", "context", "evidence"))
