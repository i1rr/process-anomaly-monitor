# Changelog

## 1.0.0-rc.14 · December 2026

- Record each unclean restart separately. Rapid restarts now retain their own checkpoint, count toward the correct day and queue individual urgent notices when delivery is enabled.
- Earlier versions could combine several restart gaps within ten minutes. Historical entries remain unchanged. A combined entry retains only the most recent checkpoint.

## 1.0.0-rc.13 · December 2026

- Ship Windows Resources with hourly histories and the private review client.
- Browse all retained highs and records by host, search for an exact ID or review note, and expand matching shell activity while keeping every high decision individual.
- Show child risk changes, optional local job evidence, Linux service and script hints, listener scope and sample peer ports. Keep raw arguments out of the monitor.
- Sign and verify provenance of the three tested main archives. Keep qualification independent of grouping.

## 1.0.0-rc.12 · December 2026

- Save minute repeats and the current sample in one durable transaction. Avoid rewriting unchanged evidence and fingerprint indexes.
- Limit routine HTML rebuilds during launch bursts, keep urgent updates prompt and reduce evidence reads on large journals.
- Add a disposable write benchmark and tests for full storage, abrupt writer exit, container replacement, priority ordering and repeat counts.

## 1.0.0-rc.11 · December 2026

- Under journal pressure, retain recent activity and prioritize older high incidents over lower priorities. The row limit and 30-day expiry stay unchanged.
- Report high incidents evicted by capacity since tracking began, including outside a valid field window. Earlier evictions cannot be reconstructed. Existing decisions and pending deliveries stay independent of incident rotation.

## 1.0.0-rc.10 · December 2026

- Show the launcher, shell and directly observed executable in private reports and Process Review. Search by command name. No command arguments are collected.
- Reuse an identical open shell incident on a short agent restart. A different observed command, changed context or earlier decision keeps the new alert separate.
- Reserve space for distinct high findings before shell repeats. Daily flags and HTML group matching shell-only records while keeping individual IDs, decisions and full incident counts.

## 1.0.0-rc.9 · December 2026

- Added a separate opt-in Linux descriptor reader mode with a directory-only seccomp worker. The main service keeps its empty capability set. Sampling isolates network tables and executable evidence by namespace.
- Verify local file and parent identities against a private SHA-256 reference list. Recheck files before repeat confirmations. Browser test tools, container workloads and incomplete evidence stay individual.
- Count distinct runs in repeat previews and fold unchanged routine observations across short agent restarts. Show five evidence checks and an **Individual only** view for one decision at a time.

## 1.0.0-rc.8 · December 2026

- Added **Repeat review** to the Windows client and CLI. Preview and confirm up to 20 matching routine occurrences after reviewing a first example. Recheck identities, evidence, history and eligibility before saving all decisions together. Each can be undone separately.
- Added local snapshot deadline diagnostics and preserved collector outage tracking across service restarts. Recovery requires two valid frames.

## 1.0.0-rc.7 · December 2026

- Record continuous sample coverage and agent memory, thread and handle measurements on both platforms. Check manually classified high incidents against the first seven days of a frozen run.
- Add a private two-host field report. Short runs, missing evidence and unresolved highs block qualification. The field check alone cannot authorize a release.

## 1.0.0-rc.6 · December 2026

- Replaced the PowerShell review window with a compiled C# client. Each host loads independently. The inbox renders visible rows, groups repeated contexts and requests evidence on selection. Decisions remain per incident.
- Added a read-only seven-day trends command with aggregate counts, health and retention indicators.
- Added public source checks for private files, accidental identifiers and secrets in Git history.

## 1.0.0-rc.5 · December 2026

- Prioritize the last day's high and suspicious incidents before limiting report or inbox size. Show full-day journal totals when the combined report reaches its display limit. Keep independent observer exports in cursor order.

## 1.0.0-rc.4 · December 2026

- Added manual occurrence review, expiring workload decisions, revocation and history to the Windows personal installation and cross-platform CLI.
- Added continuous local workload statistics, independent-run checks and joined privilege and file evidence in new baseline candidates. Update remote observers before streaming the new collector field.
- Added opt-in, read-only AI selection of predefined checks. No cloud configuration or automatic approvals are included.

## 1.0.0-rc.3 · December 2026

- Fixed a race in which an intentional service stop could produce a collector outage alert. Unexpected stream loss still generates an incident and schedules delivery.
- Displayed per-signal coverage and the Linux TCP listener count on the private report overview. Existing RC2 profiles and incident history remain compatible.

## 1.0.0-rc.2 · December 2026

- Improved file identity and descriptor counts across Linux service sandboxes without adding privileges.
- Added Linux TCP listener comparison in the sampler's network namespace, independent of socket ownership. Reports show partial identity and ownership coverage.
- Existing approvals remain usable. Review a new candidate to enable namespace listener comparisons. Upgrade the observer first when streaming from a newer collector to a separate observer.

## 1.0.0-rc.1 · December 2026

The first packaged candidate for standalone Linux and Windows monitoring. [Release evidence and remaining checks](docs/testing.md) track readiness for v1.0.0.

- Added an offline service, health checkpoints, a private HTML report and JSON and terminal output. Local operation requires no remote host.
- Added v2 snapshots with process identity, resource counters, file metadata and available network endpoints. Added optional readers for existing Linux Audit and Windows Security events.
- Added frozen behavioral profiles, digest-based approval, previous profile recovery and explainable resource, execution, service and network findings.
- Added a bounded SQLite incident journal and durable per-channel delivery. HTTPS webhook, TLS email, Telegram and a separate SSH observer are opt-in.
- Added Linux systemd user and system installations, an optional isolated system sampler and a Windows service host with a private interpreter. Installers support upgrade, rollback and uninstall while retaining evidence.
- Added strict native CI, sanitizer checks, parser and recovery fixtures, synthetic load measurements, disposable service tests, package inventories and verification hashes.

### Moving from the earlier scripts

The original direct collector and watch interface remains available. Preserve old logs separately. The service uses a new state directory and its own approval receipt. Start in inventory mode, review a fresh candidate, and configure routes explicitly. The service does not import the old in-memory notification queue. Stop any redundant watcher after verifying the new service to avoid duplicate notifications.
