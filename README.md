# Process anomaly monitor

Watch a Linux or Windows machine for changes in how programs run. The monitor reports evidence for review. It never quarantines files, changes privileges or stops the programs it observes.

The [v1.0 architecture proposal](docs/architecture-proposal.md) and [release checklist](ROADMAP.md) are under review. The instructions below cover the current implementation.

A C++20 collector reads process metadata and prints one JSON snapshot per line. A Python observer starts the collector locally or over SSH, compares snapshots with a trusted baseline and writes a rotating event log. Optional [ntfy](https://docs.ntfy.sh/publish/) phone alerts contain only predefined messages and counts.

**For a server, run the observer on a different, always-on machine.** That keeps the baseline, log and notification credentials separate from the server. The collector is visible in the process list. A dropped connection, invalid data or stalled collector triggers an alert. A compromised host can still provide misleading data.

## Quick start

Use a patched C++20 toolchain and CMake 3.24 or newer. The observer uses Python 3.11+ and its standard library. Prefer the latest patched stable releases. See [security and testing](SECURITY.md) for the build and runtime checks.

### Linux

Run these commands from the project root. The short learning run is for checking the installation.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
python3 scripts/monitor.py learn state/demo.baseline.json --interval 1 --samples 4
python3 scripts/monitor.py watch state/demo.baseline.json
```

### Windows

From PowerShell with Visual Studio C++ tools, CMake and Python on your path, use the multi-configuration build.

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
$collector = ".\build\Release\process-anomaly-monitor.exe"
python scripts/monitor.py learn state/demo.baseline.json --collector $collector --interval 1 --samples 4
python scripts/monitor.py watch state/demo.baseline.json --collector $collector
```

Press Ctrl+C to stop. Add `--once` to watch mode for one snapshot. CPU changes need at least four snapshots. For a single raw snapshot, run the collector with `--once`. Its output includes private process metadata.

## Watch a Linux server over SSH

1. Build the Linux collector on the server or a compatible Linux builder. Only the collector executable is needed on the server. Use a dedicated, unprivileged monitoring account and an executable path that other users cannot change.
2. On the observer, configure an OpenSSH alias such as `monitor-server`. Verify the server's host key through a trusted channel. Confirm that key-based, non-interactive access works. Each SSH session starts the collector in the foreground.
3. Learn during a known-good period that includes routine workloads such as backups. At five seconds per sample, 17,280 samples cover about a day. Shorter learning periods usually produce more review events.
4. Review the baseline, then start watching with the same alias and executable path.

```sh
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes monitor-server /opt/monitor/process-anomaly-monitor --once
python3 scripts/monitor.py learn state/server.baseline.json --ssh monitor-server --collector /opt/monitor/process-anomaly-monitor --samples 17280
python3 scripts/monitor.py watch state/server.baseline.json --ssh monitor-server --collector /opt/monitor/process-anomaly-monitor
```

Use `python` on a Windows observer. Remote executable paths must be simple paths without spaces or shell syntax. To update the baseline, learn into a new file, review the differences and switch to that file explicitly. Watching never updates the baseline. An existing baseline cannot be overwritten by learning.

## What triggers a report?

| Observation | Default outcome |
| --- | --- |
| Unfamiliar executable path or a new name where the path is unavailable | Review |
| Known program with a new observable parent or different Linux effective user | Review |
| New executable under a common temporary directory | High |
| A shell with an unfamiliar parent, or a known program first observed running as root | High |
| Linux executable with the kernel's deleted-file suffix | High |
| CPU exceeds the learned threshold for three consecutive intervals | High |
| Fewer than half the learned minimum readable paths for three scans | High |
| Stream interruption, invalid snapshot, missed deadline or alert overflow | High |

CPU is measured per process. One fully occupied logical core is 100%. The threshold is the larger of 80% and 1.5 times the highest sustained CPU observed for that image plus 10 percentage points. A new PID, creation time or image resets the CPU history. A parent that started later than the child is ignored.

Each event is written as one JSON line to stdout and to `<baseline>.events.jsonl` on the observer. The file rotates at 5 MB with three backups. Look for `reasons`, `image`, `parent`, `pid` and `euid` when investigating. A health event reports visible, skipped and limited processes roughly once per minute.

The default interval is five seconds. A silent connection times out after three intervals or 15 seconds, whichever is longer. A closed connection is reported immediately. Reconnection delays grow from 5 to 60 seconds. Recovery emits `monitor_restored`. Identical findings are suppressed for ten minutes, subject to a bounded cache. At most 100 findings per snapshot are logged, high priority first. Overflow is reported separately.

## Phone alerts

Use an access-controlled HTTPS topic with a publish-only token. Subscribe on your phone with a separate read credential. Public topics can disclose that an incident occurred. The observer cannot verify the topic's access policy.

Set `MONITOR_NTFY_URL` and `MONITOR_NTFY_TOKEN` on the observer only. Supply the token from a secret manager or an interactive prompt. For example, in Bash with a private topic already configured, run the following.

```bash
export MONITOR_NTFY_URL='https://notify.example.org/private-topic'
read -rs -p 'Publish token? ' MONITOR_NTFY_TOKEN
export MONITOR_NTFY_TOKEN
python3 scripts/monitor.py watch state/server.baseline.json --ssh monitor-server --collector /opt/monitor/process-anomaly-monitor --ntfy
unset MONITOR_NTFY_TOKEN
```

Only high-priority events and recovery notices go to the phone. Delivery runs separately from collection. The observer groups bursts and retries failures about once a minute while running. A failed delivery appears as `notification_failed` in the local log. Pending notifications are held in memory. Test delivery using a disposable setup before relying on alerts.

## Coverage limits

- Snapshots can miss short-lived processes or activity between samples. For stronger coverage, combine this monitor with OS process-creation auditing and independent log forwarding.
- Permissions can limit process details. Names are weaker evidence than full paths. A missing path does not establish that a process is safe.
- File contents, command lines, process memory and network connections are outside the collector's scope. Replacing a binary at the same path may go unnoticed.
- A trusted baseline can still contain unwanted activity. A high-priority finding is a reason to investigate. A clean log does not prove a machine is uncompromised.
- The observer must stay running. Use a separate availability check for the observer itself if unattended coverage matters.
