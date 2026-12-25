# Changelog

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
