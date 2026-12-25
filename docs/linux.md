# Linux installation and operations

Use a verified Linux release archive built for the target CPU and compatible system libraries. Check its digest against a trusted release checksum, extract the archive in a private directory and change into its root. Keep a copy outside the installation directory. The installer is offline and never downloads dependencies or changes audit policy.

The service needs systemd and a supported, patched Python 3.11 or newer at `/usr/bin/python3` with SQLite, TLS and the standard library. Keep the distribution's security updates current. System installation also requires the usual `useradd` tools. Check the release on a test machine first.

```sh
/usr/bin/python3 -I -B -c 'import sys, sqlite3, ssl; print(sys.version, sqlite3.sqlite_version, ssl.OPENSSL_VERSION)'
./process-anomaly-monitor --help
/usr/bin/python3 -I -B scripts/agent.py --version
```

## Choose one installation

| Setting | System service | User service |
| --- | --- | --- |
| Identity | Dedicated non-login account `process-monitor` | Current login account |
| Executables | `/opt/process-anomaly-monitor/current` | `~/.local/lib/process-anomaly-monitor/current` |
| Command | `/usr/local/bin/process-monitor` | `~/.local/bin/process-monitor` |
| Private state | `/var/lib/process-anomaly-monitor` | `~/.local/state/process-anomaly-monitor` |
| Unit | `/etc/systemd/system/process-anomaly-monitor.service` | `~/.config/systemd/user/process-anomaly-monitor.service` |
| Availability | Starts at boot | Follows the user's systemd manager. Check whether this account already has lingering enabled |

For unattended operation, prefer the system service. Run the installer from a trusted directory. Never give the service account an interactive shell or administrative privileges.

```sh
sudo sh packaging/linux/install.sh install
sudo systemctl status process-anomaly-monitor.service --no-pager
sudo -u process-monitor -- /usr/local/bin/process-monitor status
sudo -u process-monitor -- /usr/local/bin/process-monitor report --format text
```

For a user service, run the following from that account's session. It does not require administrator rights. The installer never enables lingering. If the user manager stops at logout, monitoring stops too. A user service shares the login account's permissions and is easier for another process under that account to modify.

```sh
sh packaging/linux/install.sh --user install
systemctl --user status process-anomaly-monitor.service --no-pager
loginctl show-user "$USER" -p Linger
"$HOME/.local/bin/process-monitor" status
"$HOME/.local/bin/process-monitor" report --format html
```

The installer rejects links and writable-by-others directories along its managed paths. Private state must be a real directory with mode 0700 owned by the service identity. Inspect conflicting paths instead of changing unrelated directory permissions. For disposable staging only, `--no-start` skips **all** systemctl operations including stop and disable. Never use it on an active installation. System mode still creates its service identity and state directory.

## First run and baseline

Initially, status can return a warning and exit with code 1 because only inventory is available. Examine the visible process, permission and network coverage before trusting any baseline. A dedicated account may have few readable paths across other users or containers. The service operates without elevated tracing rights and cannot attest to hidden workloads.

Use the installed command under the service identity. Here is an example for a user installation. A 24-hour candidate at five seconds per sample covers a day of representative activity. A longer period can be necessary for scheduled jobs. Learning can run alongside monitoring.

```sh
monitor="$HOME/.local/bin/process-monitor"
"$monitor" learn --samples 17280 --interval 5
"$monitor" review
```

Review executable, account, parent, resource and network changes locally. Do not forward the output to a public issue or shared log. If the candidate is correct, supply the exact digest printed at the end of review and a non-sensitive reason, then restart the service. To reject it, move `candidate.json` to protected storage for investigation before collecting another candidate.

```sh
read -r digest
"$monitor" approve --digest "$digest" --reason "Reviewed routine workloads and backups"
systemctl --user restart process-anomaly-monitor.service
"$monitor" status
```

For a system service, use `sudo -u process-monitor -- /usr/local/bin/process-monitor` in place of the user command, and `sudo systemctl restart process-anomaly-monitor.service`. The service restarts with the newly approved baseline. The previous version and approval record reside in private state.

## Reports, settings and health

Use `report --format text`, `report --format json` or `report --format html` through the installed command. The HTML report is a private local file, with no web listener. Keep it in a protected directory. For a system service, the owning account can produce a restricted report over an authorized administrator session.

The default service uses local snapshots only. To select an [existing event source](event-sources.md) or a private delivery configuration, run `sudo systemctl edit process-anomaly-monitor.service` and add a drop-in similar to this example. Include only options actually required and accessible to the service identity. Never put tokens or passwords in the unit or its environment.

```ini
[Service]
Environment="MONITOR_OPTIONS=--events audit:/var/log/audit/audit.log --routes /var/lib/process-anomaly-monitor/routes.json"
```

Keep settings files private, mode 0600, owned by the service identity. For a user service, use `systemctl --user edit` and an absolute path to that user's configuration. Restart after editing and verify the resulting source and delivery health. A missing or unreadable route file can prevent startup. Unavailable event access leaves degraded coverage.

Optional SSH observation runs separately. On an independent machine with an already verified SSH alias, use a separate private state directory for each monitored host. For example, when observing a user installation through its own authorized account, run the following on the observer.

```sh
"$HOME/.local/bin/process-monitor" observe --ssh monitor-server \
    --remote .local/bin/process-monitor --state "$HOME/.local/state/observer-server"
```

The observer invokes `export --after` on the remote installation to obtain redacted summaries. Do not enable login for a system service account. Any delegated access for a system installation should be separately reviewed and narrowly restricted to the export command. A stopped observer cannot send alerts.

The unit starts automatically, restarts its own failed processes after ten seconds, and has a 60-second watchdog tied to successful monitoring progress. It limits CPU, memory, tasks, open files and journal volume. User-manager cgroup limits depend on delegation. Inspect `systemctl status` and `journalctl -u process-anomaly-monitor.service --since today` for failures, adding `--user` for a user service. Check disk free space, file ownership, route permissions and the latest durable checkpoint. The incident database has its own retention policy. Journald follows the host's existing rotation and retention settings.

## Upgrade, rollback and removal

Before upgrading, stop **only this service** and make a private consistent backup of the state directory, including delivery state and the baseline. Verify the backup before proceeding. Do not copy an active SQLite file by itself. Run the installer from the new verified release. It stages the full version, checks managed files, switches `current` atomically, and keeps the previous release. Changed content under an existing version is refused. A failed activation attempts to restore the prior service.

```sh
sudo sh packaging/linux/install.sh install
sudo -u process-monitor -- /usr/local/bin/process-monitor status
```

To revert a compatible application upgrade or remove the service, use **one** of the following operations. Add `--user` and omit `sudo` for a user installation.

| Action | Command |
| --- | --- |
| Switch to the previous release and restart | `sudo sh packaging/linux/install.sh rollback` |
| Disable and stop the service, remove its unit, command and managed releases | `sudo sh packaging/linux/install.sh uninstall` |

Rollback changes code and the service unit only. It does not reverse database migrations or discard evidence. If state is damaged or incompatible, keep the service stopped, preserve the affected directory separately and restore a verified compatible backup with its original owner and private permissions. Check for missing intervals and possible duplicate sends after restoration.

Uninstallation preserves private state, the system account, and operator-created drop-ins. Retire credentials separately. Keep the protected account and files while preserving evidence. If the managed release was modified, investigate before attempting cleanup or replacement.
