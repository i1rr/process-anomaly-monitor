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

## Optional system-wide executable paths

The default installation grants no extra capabilities. A dedicated service account may see many processes but few executable paths across accounts. Check `status` first. Subtract `limited` from `visible` to count processes with readable paths. If coverage is insufficient and cross-account observation is authorized, a system installation can use a separate native sampler. This option requires seccomp support in systemd and the kernel. It is unavailable with `--user`.

From the verified package, run the following to enable the sampler on a new or existing installation.

```sh
sudo sh packaging/linux/install.sh install --system-scope
sudo systemctl status process-anomaly-monitor-collector.socket --no-pager
sudo -u process-monitor -- /usr/local/bin/process-monitor status
```

The service and the installed `run` and `learn` commands use `--socket /run/process-anomaly-monitor/collector.sock`. The socket is owned by `process-monitor` with mode 0600 in a root-owned directory. Systemd starts one sampler per connection, with up to two concurrent streams so learning can run alongside monitoring. The sampler takes a snapshot every five seconds and accepts no commands. Stopping the main service also stops the socket and active samplers, interrupting any learning session.

Only the native sampler receives `CAP_SYS_PTRACE` under a dynamic user. The Python service retains no capabilities. The sampler's unit hides home directories and the service state directory, including route files kept there. It blocks socket creation, signal delivery to other processes, `ptrace` and `process_vm_*` system calls. **The capability still grants sensitive access through procfs.** A compromised sampler could expose cross-account data. Keep the binary and units under administrator control. Never set file capabilities on the executable.

Compare path counts before and after enabling the sampler. Check `network_visible`, `file_identity_visible` and `skipped` separately. The default system sampler receives no discretionary file access override.

### Optional socket ownership

For protected descriptor directories use `sudo sh packaging/linux/install.sh install --system-scope --socket-owners` after reviewing the additional access. This grants only the native dynamic sampler `CAP_DAC_READ_SEARCH` in addition to `CAP_SYS_PTRACE`. At startup the sampler creates a single child and drops the directory override from its own permitted, effective and inheritable sets. The worker stacks a second seccomp filter that blocks opening regular files and communicates only through anonymous pipes. It receives numeric process IDs and returns socket inodes and counts. The service requires working seccomp and fails closed if the worker fails. Cross-account procfs metadata remains sensitive. Reinstall with just `--system-scope` to remove the directory override. Supply the desired flags explicitly on every upgrade and rollback.

Socket links are read as metadata. The sampler never opens another process's descriptors, connects to Docker or enters a namespace. Network tables are read once per observed namespace per snapshot. Additional scopes are bounded to 32 network and 32 mount namespaces. `isolated` counts processes with a distinct namespace context, `scoped_network` counts visible owners among them and `docker` counts recognizable Docker cgroups. Docker detection is best effort. Namespace identifiers can change on restart. Container and host paths cannot share a repeat approval. Unavailable evidence stays unknown. Use the [package checks](review.md#package-checks) to verify ordinary host tools.

To return to the default scope, run `sudo sh packaging/linux/install.sh install` from the same verified release. This stops the sampler and removes its units. After either scope change, collect and review a new candidate before approving a replacement baseline.

## First run and baseline

The sampler reads TCP listeners in its network namespace even where it cannot enumerate another account's sockets. Compare the `tcp_listeners` count with expected services. A null count means the table was unavailable. When fewer than half of visible processes have socket attribution or a file identity, status explicitly warns about that limitation. Check the exact counts even without a warning. The Linux file check accepts only selected local filesystem types from the sampler and PID 1 mount tables. Private mount namespaces and container filesystems can still limit coverage.

Initially, status can return a warning and exit with code 1 because only inventory is available. Examine the visible process, permission and network coverage before trusting any baseline.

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

Before upgrading, finish any learning session, stop the monitor service and make a private consistent backup of the state directory, including delivery state and the baseline. Verify the backup before proceeding. Do not copy an active SQLite file by itself. Run the installer from the new verified release. It stages the full version, checks managed files, switches `current` atomically, and keeps the previous release. Changed content under an existing version is refused. A failed activation attempts to restore the prior service.

**Repeat `--system-scope` on every upgrade or rollback that should use the optional sampler.** The selected release must support it. The commands below use the default scope.

```sh
sudo sh packaging/linux/install.sh install
sudo -u process-monitor -- /usr/local/bin/process-monitor status
```

To revert a compatible application upgrade or remove the service, use **one** of the following operations. Add `--user` and omit `sudo` for a user installation.

| Action | Command |
| --- | --- |
| Switch to the previous release and restart | `sudo sh packaging/linux/install.sh rollback` |
| Stop and disable the service, remove its units, command and managed releases | `sudo sh packaging/linux/install.sh uninstall` |

Rollback changes code and managed units only. It does not reverse database migrations or discard evidence. If state is damaged or incompatible, keep the service stopped, preserve the affected directory separately and restore a verified compatible backup with its original owner and private permissions. Check for missing intervals and possible duplicate sends after restoration.

Uninstallation preserves private state, the system account, and operator-created drop-ins. Retire credentials separately. Keep the protected account and files while preserving evidence. If the managed release was modified, investigate before attempting cleanup or replacement.
