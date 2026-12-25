# Roadmap and v1.0 release checks

**Architecture approved · [1.0.0-rc.6 in qualification](https://github.com/i1rr/process-anomaly-monitor/blob/main/docs/releases/1.0.0-rc.6.md).** [Review the proposal and decisions](docs/architecture-proposal.md). Current operation and limits are in the [README](README.md) and [security guide](SECURITY.md). This checklist tracks evidence. A target is pending until a linked result supports it.

## Starting evidence

- [x] Reviewed the history, source, tests, configuration and documentation at [ddec220](https://github.com/i1rr/process-anomaly-monitor/commit/ddec220ea0674875a433ed5b4038f49c165ea8f6). The last change there touched only documentation. The [workflow](https://github.com/i1rr/process-anomaly-monitor/actions/workflows/test.yml) now checks every push to main and pull request targeting main.
- [x] Reviewed the failed [SSH fixture run](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761295923), the [private-directory fix](https://github.com/i1rr/process-anomaly-monitor/commit/1692501b8078425a592d5a108b079a3c80f06ce4) and the [passing follow-up](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761471757). SSH refused the fixture's parent directory permissions.
- [x] Verified [all four jobs at 9fa5be2](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667). Ubuntu Release and Windows Release each passed five CTest entries. Ubuntu also passed two loopback SSH and HTTPS tests. The Linux sanitizer job passed five entries and the GCC native job passed two.
- [x] Rebuilt the unchanged Windows x64 Release locally with strict warnings and required Python tests. Five CTest entries passed. Independently reviewed security and QA gaps, including restart loss, shared-parent allocation growth and missed CPU drift. No server or phone validation is implied.
- [x] Accepted the [local-first design](docs/architecture-proposal.md). No phone dependency, mandatory SSH connection or automatic external delivery. An existing OS event source and an independent observer are optional. Keep operator information and raw evidence private.

### What existing measurements mean

The native check in [snapshot_tests.cpp](https://github.com/i1rr/process-anomaly-monitor/blob/main/tests/snapshot_tests.cpp) collects and serializes 100 snapshots after warm-up. These are elapsed times from the linked CI run. They exclude the Python observer, services, storage, event sources and delivery. Runner workloads differ.

| Runner | Process rows over 100 scans | Wall time | Descriptors or handles before → after |
| --- | ---: | ---: | ---: |
| [Ubuntu Release](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667/job/160017888962) | 3,900 | 263 ms | 7 → 7 |
| [Windows Release](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667/job/160017889005) | 14,800 | 722 ms | 45 → 45 |
| [Ubuntu with sanitizers](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667/job/160017889045) | 3,900 | 806 ms | 7 → 7 |

A preliminary synthetic replay on Windows measured the current Python JSON decode, validation, detector and watcher. Inputs used one parent, repeated known worker images, unique PIDs, short paths, unchanged counters and a no-op output. Five warm-up frames preceded 100 timed frames. For 100, 500 and 2,000 rows the medians were 0.47, 2.38 and 9.75 ms and the 95th percentiles were 0.52, 2.78 and 15.19 ms. These single-run observations guide sizing. They exclude OS collection, real event churn and durable writes.

## Proposed acceptance criteria

Test the local service on both platforms. Apply the event-source and receiver gates separately to their optional profiles. Explicitly report disabled capabilities. Qualification of standalone operation does not establish unattended delivery.

Use each supported platform's release package. Record CPU model, OS, kernel, storage class, build flags, source settings, process counts and event rates in sanitized reports. Report cold start, idle, representative load, bursts and recovery separately. Include the cost of required helpers and measure incremental OS provider overhead against a control. Publish raw aggregate measurements and methodology.

### Resource budget per monitored host

For initial sizing, assume 500 visible processes, a 5-second snapshot interval, up to 5 process events per second, 100 incidents per day, 60-second heartbeats and healthy delivery. On modest hardware expect sub-percent to low single-digit utilization of one logical core and tens of MiB of working memory. Confirm the following stricter release targets on the reference machines before claiming them.

| Metric | Proposed gate |
| --- | --- |
| CPU | 30-minute mean ≤1% of one logical core at rest, ≤2% under the reference workload. One percent permits 50 ms of CPU per 5 s across all components. Record p95 and peak in 1 s windows |
| Memory | Combined resident set on Linux or working set on Windows ≤96 MiB at p95. Report private bytes and kernel buffer cost separately. Stay within 192 MiB combined process memory in the burst test |
| Startup and cadence | First valid snapshot within 5 s of service start at p95. Steady scan plus evaluation ≤250 ms p95. Every missed deadline is visible |
| Network | ≤5 MiB/day of ordinary application payload to the receiver, including heartbeats. Measure actual wire traffic separately. At 1 KiB per heartbeat, 1,440/day costs about 1.4 MiB. Sending 500 rows of 200 bytes every 5 s would cost 1.73 GB/day before transport overhead |
| Disk | ≤5 MiB/day net ordinary growth before expiry. Cap local incident history at 30 days or 192 MiB, whichever comes first. Reserve a separate 64 MiB budget for pending work and emergency records. Budget for baseline, journals, logs, rotation and temporary copies separately. Measure bytes written including sync and recovery. Expiry must never remove pending urgent work |
| Stability | At least 72 h per platform with repeated steady, burst and recovery cycles. No unexplained increase in live allocations, threads, handles or descriptors after warm-up. Compare equivalent final and initial steady windows, investigate sustained growth or >5 MiB drift and require an explained bound |

### Functional gates

| Check | Pass condition |
| --- | --- |
| Observation and privacy | No writes, control requests, suspension or termination affecting monitored processes. No secrets from synthetic canaries in storage, logs, crash diagnostics, exports or alerts. Verify permissions on clean installs and upgrades |
| Short-lived starts | Compare against an independent launcher ledger of 10,000 successful benign executable launches lasting under 1 s at 20 starts/s per event profile. Exclude only verified fixture failures. Count unique correctly attributed launches, require ≥99% recall and report duplicates. Wrong attribution counts as a miss. Linux fork without exec is a separate test. Repeat beyond capacity and require visible source loss or degradation. Measure snapshot-only recall separately |
| Detection quality | Exercise every agreed rule and a benign counterpart. Detect the 1% to sustained 35% worker shift within 60 s on a stable trained profile, ignore a single spike and test gradual increases. On a frozen, held-out seven-day workload per OS, catch all designated critical scenarios and allow ≤1 false high-priority incident per host-week. Report precision, recall and review volume by rule |
| Local latency | From event occurrence to durable incident, p95 ≤2 s for live starts and ≤10 s for persistent snapshot-visible changes without a required observation window. For sustained rules, measure separately from the end of that window |
| Delivery and health | With healthy connectivity and no throttling, provider accepts the first eligible urgent summary within 30 s p95 of local commit. Check real receipt for any enabled destination separately. A stalled pipeline opens a receiver incident within 180 s of the last fresh progress plus ≤5 s scheduling tolerance. Verify secondary escalation, receiver failure and a single recovery summary |
| Outages and bursts | Replay a 24 h outage at the reference rate with restarts, then a burst of 10,000 distinct findings in a minute. Account for all inputs as retained, coalesced or explicitly lost. Preserve committed pending urgent records without expiry. Verify bounded retry rate and concurrency, storm summaries, receiver deduplication and fair service across hosts. Test overflow beyond budget separately |
| Release integrity | Reproduce builds, verify checksums and package contents, review dependency advisories and vendor backports, close release blockers and document remaining risks. Require clean installation, upgrade, rollback and removal on each supported OS |

## Engineering checklist

### 2 · Detection and delivery

- [x] Implement [process, resource, timing and network detection](docs/detection.md) with bounded v2 snapshots, source health and stable process identity where available.
- [x] Add optional [event inputs](docs/event-sources.md), frozen profiles, candidate review, approval and rollback. No automatic promotion or blanket maintenance suppression.
- [x] Add the [local journal, reports, independent SSH checks and optional delivery](docs/operations.md) with per-channel retry and explicit overflow. External escalation requires a provider policy.
- [ ] Measure live event recall and false alarms. No direction or byte-volume inference from connection tables. File replacement checks use metadata and do not attest binary contents.

### 3 · Security engineering

- [x] Record the [threat model](docs/threat-model.md), service privilege boundaries, [dependency review](SECURITY.md), runtime inventory, hardening and artifact checks.
- [x] Exercise private state, install ACLs, malformed data, credential redaction, digest approval, TLS trust and restricted SSH in the [automated suites](docs/testing.md).
- [ ] Recheck target vendor advisories, service permissions and archived package provenance before each production promotion. Third-party routes require private recipient and credential verification.

### 4 · Reliability and recovery

- [x] Maintain the [failure catalogue](docs/failure-modes.md). Exercise recovery, concurrency, retention, stale progress and fault injection with temporary state.
- [ ] Validate physical power loss, reboot, filesystem exhaustion, prolonged receiver outages and sleep on disposable qualification machines.

### 5 · Verification

- [x] Check [private incident review](docs/review.md), aggregate trends, repeat grouping, independent host loading and public source checks in the [RC6 workflow](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51783016236).
- [x] Exercise [strict builds, sanitizers, parser cases, queue replay, 100/500/2,000-row synthetic load and burst accounting](docs/testing.md). Run the Windows accelerated 51,840-frame replay.
- [ ] Record 72 elapsed hours per platform, held-out week per platform and the reference CPU, disk, wire and latency distributions. Do not substitute a time-compressed replay.

### 6 · Field validation

- [x] Complete the read-only Linux compatibility and visibility assessment and local Windows test run. Keep site-specific results outside the repository.
- [x] Verify Linux startup, scope, private state, upgrade, restart continuity and detection through a private report with a temporary loopback listener. Keep the operational report private.
- [ ] Establish sustained resource cost. No unrelated policy changes or forced production reboots.
- [ ] Where enabled, verify an independent physical observer and actual provider receipt during a planned connectivity interruption.

### 7 · Proposed v1.0.0

- [x] Provide [installation and operation](README.md), [release builds and checksums](docs/release.md), [changelog](CHANGELOG.md), SBOM generation and upgrade and recovery instructions.
- [ ] Before final promotion verify both service lifecycles, final CI, clean source, artifact review, field evidence and resolution of any remaining release blockers. Keep candidate and stable versions distinct.
