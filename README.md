# Process Anomaly Monitor

A read-only process monitor for Linux and Windows. Run it on one machine with **no account, cloud service or open network port**. It records changes locally, writes a private HTML report and optionally sends summaries. It never stops, suspends or quarantines monitored programs.

Open **Journal** in Process Review to [search all retained highs, check command evidence and open individual IDs](docs/review.md#find-an-older-alert).

**1.0.0-rc.13 is a release candidate.** Read the [test evidence and open checks](docs/testing.md) before relying on the monitor. This is a behavioral warning system. A quiet report cannot establish that a machine is clean.

**[Review activity](docs/review.md)** with the Windows Process Review window or the Linux inbox. Learning runs locally, future rules need a human decision and optional AI advice is off by default.

Use **[Repeat review](docs/review.md#repeat-review)** to check an example and confirm matching routine runs. **Individual only** explains missing evidence. Batches require [verified package references](docs/review.md#package-checks). Sensitive findings and new behavior need individual review.

## Get started

The [release records](https://github.com/i1rr/process-anomaly-monitor/tree/main/docs/releases) link tested packages and their SHA-256 checksums. Choose the record matching your exact version.

Use the package for your OS and CPU from a successful [main workflow run](https://github.com/i1rr/process-anomaly-monitor/actions/workflows/test.yml). Download the matching artifact and extract its outer ZIP. Verify the archive against a trusted SHA-256 before extracting it. For Linux choose the Ubuntu release matching the target's system libraries. See [building and verifying packages](docs/release.md).

| Platform | Install from the extracted package | Read the report |
| --- | --- | --- |
| [Linux with systemd](docs/linux.md) | `sudo sh packaging/linux/install.sh install` | `sudo -u process-monitor /usr/local/bin/process-monitor report` |
| [Linux for one account](docs/linux.md) | `sh packaging/linux/install.sh install --user` | Open `~/.local/state/process-anomaly-monitor/report.html` |
| [Windows x64](docs/windows.md) | In elevated PowerShell run `.\install.ps1 -Action Install` | The private report is under `%ProgramData%\ProcessAnomalyMonitor\state\report.html` |

**Try it without installation.** From the extracted package run one of these in an ordinary terminal. Press Ctrl+C to stop. Reopen or refresh the HTML file to see updated incidents.

~~~sh
# Linux, with a supported Python 3.11+ including SQLite and TLS
python3 -I -B scripts/agent.py run --state "$HOME/.process-anomaly-monitor"
~~~

~~~powershell
# Windows, using the included private runtime
.\python\python.exe -I -B .\scripts\agent.py run --state "$HOME\.process-anomaly-monitor"
~~~

### First day

1. Open `report.html` in the selected state directory. Check the checkpoint time, readable paths, network coverage and skipped processes. A report is a snapshot. Check `status` for current freshness.
2. Start with inventory and fixed rules. Unfamiliar programs generate review items. The monitor never trusts observed behavior by itself.
3. [Learn, review and approve](docs/operations.md) a candidate during a known-good period. Include normal backups, builds and other scheduled tasks. Review new images, relationships, user identities, file IDs, listeners and statistics before accepting the digest. Restart only the monitor after approval.
4. Read high-priority findings first. Validate recent updates and check the source health. A detection indicates a reason to investigate. It does not determine intent.
5. Open [Resource averages](docs/review.md#resource-averages) in the report or **Resources** in Process Review to compare CPU, resident memory and I/O by program and hour of day.

## What changes are visible?

| Signal | Examples | Limitation |
| --- | --- | --- |
| Execution | Unfamiliar images, unexpected shells or parents, identity changes, temporary or deleted images, changed file metadata | A name or file identifier cannot verify contents |
| Resources | Sustained and gradual CPU shifts, memory growth, threads, file descriptors or handles, read and write rates | Requires multiple comparable samples. Windows I/O includes more than disk traffic |
| Service and timing | Missing required images, observed replacement bursts, unusual execution times and lifetimes | Disappearance alone cannot establish a crash |
| Network | New TCP listeners, UDP bindings, first activity and unfamiliar connected peers | Sampling cannot establish every short flow, transfer volume, ownership or direction |
| Monitor health | Missing or partial sources, stalled progress, collector recovery, journal overflow, delivery backlog | Complete host failure requires an independent observer to report it |

The default is a five-second sampler. Existing Linux Audit or Windows Security events can cover short executions where enabled and readable. The Linux system installation also offers an isolated, optional metadata sampler for cross-account path visibility. Check [source prerequisites](docs/event-sources.md) and the [security boundaries](SECURITY.md) before opting in. Installation does not change audit policy.

## Use the features you need

For a Windows desktop, the [standard-account sign-in and daily report guide](https://github.com/i1rr/process-anomaly-monitor/blob/main/docs/windows-user.md) explains how to review Windows and an optional Linux agent in one private report.

- **Local only** is the default. Use the offline HTML report, terminal summary or filtered JSON. No messages leave the host.
- **Optional reports** can use authenticated HTTPS webhooks, email over TLS or Telegram. Configure only the channels you choose. See [delivery settings and retries](docs/operations.md).
- **Independent observation** can run on a separate always-on machine over SSH. It reads redacted records, checks progress and retains a separate history. Neither host requires a new network listener.
- The earlier `scripts/monitor.py` interface remains available for [diagnostics](docs/operations.md). Use `agent.py` for persistent state, reviewed approvals and durable delivery.

## Documentation

[Rule reference](docs/detection.md) · [Operations and troubleshooting](docs/operations.md) · [Failure modes](docs/failure-modes.md) · [Threat model](docs/threat-model.md) · [Engineering checklist](ROADMAP.md) · [Design alternatives](docs/architecture-proposal.md) · [Changelog](CHANGELOG.md)
