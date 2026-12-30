# Process Anomaly Monitor

[![Tests on main](https://github.com/i1rr/process-anomaly-monitor/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/i1rr/process-anomaly-monitor/actions/workflows/test.yml)
[Release candidate 1.0.0-rc.14](CHANGELOG.md) · [Test results](docs/testing.md) · [MIT license](LICENSE)

A read-only process monitor for **Linux and Windows**. It compares running programs with a baseline you approve and records changes in a local HTML report. It never stops programs or opens a listening port.

| Severity | Finding | Example evidence |
| --- | --- | --- |
| **High** | Unexpected shell | `/bin/sh` ran under a new parent, `/usr/bin/worker`. |
| **High** | Sustained CPU | `worker` used 90% of one core for three intervals. Its baseline was 10%. |
| **Suspicious** | New listener | `worker` started listening on `127.0.0.1:8080`. |
| **Review** | New executable | The baseline lists `/usr/bin/worker`. This run used `/opt/worker`. |

## Quick start

1. Sign in to GitHub and open a successful [build on `main`](https://github.com/i1rr/process-anomaly-monitor/actions/workflows/test.yml). Under **Artifacts**, download the x64 package for Windows, Ubuntu 24.04, or Ubuntu 26.04.
2. [Verify the checksums and build provenance](docs/release.md#verify-a-download), then extract the package. You can also [build from source](docs/release.md#build-inputs).
3. From the extracted directory, take one snapshot as a regular user.

**Windows** · PowerShell with the bundled Python runtime

```powershell
.\python\python.exe -I -B .\scripts\agent.py run --once
```

**Linux** · Python 3.11 or later with SQLite and TLS

```sh
python3 -I -B scripts/agent.py run --once
```

In your home directory, open `.process-anomaly-monitor/report.html` in a browser. **Stopped** is expected after one snapshot.

For continuous monitoring, omit `--once`. Refresh the page for new findings and press **Ctrl+C** in the terminal to stop.

## Read the report

- In **Inventory only** mode, most programs appear unfamiliar until you approve a baseline. [Collect and review a baseline](docs/operations.md#review-a-baseline) while your usual applications and scheduled jobs run.
- Under **Recent incidents**, expand **Evidence** on a high-priority finding. For an unexpected shell, check what launched it and [which child programs were visible](docs/review.md#shell-launches).
- Open **[Resource averages](docs/review.md#resource-averages)** to see which programs used the most CPU, memory, or I/O by hour of day (UTC).

> [!NOTE]
> The default five-second interval can miss short processes and connections. Check **Last checkpoint**, **Limited paths**, and **Skipped** before interpreting a quiet report. [Linux Audit and Windows Security events](docs/event-sources.md) can capture short launches.

## Run in the background

| Setup | From the verified package |
| --- | --- |
| [Windows at sign-in](https://github.com/i1rr/process-anomaly-monitor/blob/main/docs/windows-user.md) | Set up Process Review and a scheduled task for your account. |
| [Windows service](docs/windows.md#install) | Run `.\install.ps1 -Action Install` in elevated PowerShell. |
| [Linux user service (systemd)](docs/linux.md#choose-one-installation) | `sh packaging/linux/install.sh --user install` |
| [Linux system service (systemd)](docs/linux.md#choose-one-installation) | `sudo sh packaging/linux/install.sh install` |

On Windows, open [Journal](docs/review.md#find-an-older-alert) in Process Review to search past alerts. On Linux, use the [command-line inbox](docs/review.md#open-the-inbox).

Reports stay local by default. [Optional notifications](docs/operations.md#optional-delivery) send summaries by email, Telegram, or HTTPS webhook.

[Detection rules](docs/detection.md) · [Troubleshooting](docs/operations.md#troubleshooting) · [Security](SECURITY.md) · [Threat model](docs/threat-model.md)
