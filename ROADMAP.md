# Roadmap and v1.0 release checks

**Phase 1 · awaiting architecture agreement.** [Review the proposal and decisions](docs/architecture-proposal.md). Current operation and limits are in the [README](README.md) and [security guide](SECURITY.md). This checklist tracks evidence. A target is pending until a linked result supports it.

## Starting evidence

- [x] Reviewed the history, source, tests, configuration and documentation at [4167da5](https://github.com/i1rr/process-anomaly-monitor/commit/4167da551794832e86ae0e4c5b5ab39f64ec1419). The last change there touched only documentation. The [workflow](.github/workflows/test.yml) filters documentation-only pushes.
- [x] Reviewed the failed [SSH fixture run](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761295923), the [private-directory fix](https://github.com/i1rr/process-anomaly-monitor/commit/de71fcdf59bb7e0f337ee6ba5148fb201b19e377) and the [passing follow-up](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761471757). SSH refused the fixture's parent directory permissions.
- [x] Verified [all four jobs at 9fa5be2](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667). Ubuntu Release and Windows Release each passed five CTest entries. Ubuntu also passed two loopback SSH and HTTPS tests. The Linux sanitizer job passed five entries and the GCC native job passed two.
- [x] Rebuilt the unchanged Windows x64 Release locally with strict warnings and required Python tests. Five CTest entries passed. Independently reviewed security and QA gaps, including restart loss, shared-parent allocation growth and missed CPU drift. No server or phone validation is implied.
- [ ] Record architecture approval, source and privilege limits, independently available infrastructure, phone route, privacy limits and performance targets. Keep actual host identifiers, addresses, secrets and evidence containing process metadata outside this repository.

### What existing measurements mean

The native check in [snapshot_tests.cpp](tests/snapshot_tests.cpp) collects and serializes 100 snapshots after warm-up. These are elapsed times from the linked CI run. They exclude the Python observer, services, storage, event sources and delivery. Runner workloads differ.

| Runner | Process rows over 100 scans | Wall time | Descriptors or handles before → after |
| --- | ---: | ---: | ---: |
| [Ubuntu Release](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667/job/160017888962) | 3,900 | 263 ms | 7 → 7 |
| [Windows Release](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667/job/160017889005) | 14,800 | 722 ms | 45 → 45 |
| [Ubuntu with sanitizers](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51761605667/job/160017889045) | 3,900 | 806 ms | 7 → 7 |

A preliminary synthetic replay on Windows measured the current Python JSON decode, validation, detector and watcher. Inputs used one parent, repeated known worker images, unique PIDs, short paths, unchanged counters and a no-op output. Five warm-up frames preceded 100 timed frames. For 100, 500 and 2,000 rows the medians were 0.47, 2.38 and 9.75 ms and the 95th percentiles were 0.52, 2.78 and 15.19 ms. These single-run observations guide sizing. They exclude OS collection, real event churn and durable writes.

## Proposed acceptance criteria

Test the local service on both platforms. For the recommended release, qualify at least one process event source per OS and the independent receiver with its approved phone route. Apply event, receiver and secondary-channel gates only to profiles offering those capabilities. Report disabled capabilities and the resulting blind spots explicitly. A local-only pass cannot qualify the unattended profile.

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
| Delivery and health | With healthy connectivity and no throttling, provider accepts the first eligible urgent summary within 30 s p95 of local commit. Test actual phone receipt on mobile data separately. A stalled pipeline opens a receiver incident within 180 s of the last fresh progress plus ≤5 s scheduling tolerance. Verify secondary escalation, receiver failure and a single recovery summary |
| Outages and bursts | Replay a 24 h outage at the reference rate with restarts, then a burst of 10,000 distinct findings in a minute. Account for all inputs as retained, coalesced or explicitly lost. Preserve committed pending urgent records without expiry. Verify bounded retry rate and concurrency, storm summaries, receiver deduplication and fair service across hosts. Test overflow beyond budget separately |
| Release integrity | Reproduce builds, verify checksums and package contents, review dependency advisories and vendor backports, close release blockers and document remaining risks. Require clean installation, upgrade, rollback and removal on each supported OS |

## Engineering checklist

For every phase, link the change and evidence, obtain an independent review, address findings, rerun affected tests and verify CI on main. Do not mark a skipped or unsupported scenario as passed.

### 2 · Detection and delivery

- [ ] Define supported OS versions and source capabilities. Implement versioned frames, per-source health, stable process identity, bounded state, event reconciliation and explicit coverage reporting.
- [ ] Implement the agreed process, privilege, service, resource, file and network rules with evidence, confidence, latency windows and benign controls. Document unavailable fields for each source.
- [ ] Add candidate learning, known-good validation, scoped review, expiry and rollback. Keep the running detector unable to promote behavior automatically.
- [ ] Implement local transactions, replay, independent progress checks, privacy controls, deduplication, escalation, recovery and the approved notification routes.

### 3 · Security engineering

- [ ] Threat-model the sampler, any privileged reader, observer, receiver, IPC, storage, transport, configuration, update chain and notification providers. Document attacker privileges and residual risk for each.
- [ ] Verify least privilege, installation ACLs, service sandboxing, file identity and race safety, input and work bounds, secret isolation and rotation, transport trust, receiver authorization and audit retention.
- [ ] Record supported compiler, build, runtime, TLS, SSH and database revisions. Check vendor advisories and backports, automate dependency checks, generate an SBOM and verify build hardening and artifact integrity.

### 4 · Reliability and recovery

- [ ] Maintain a failure catalogue mapping each case to expected behavior, health signal, automated test and recovery. Cover PID reuse, exec, churn, protected processes, containers, namespaces, missing rights, ambiguous ownership and malformed or very large inputs.
- [ ] Cover link races, interrupted writes, state corruption, storage exhaustion, clock changes, sleep, counter reset or wrap, concurrent instances, stale cursors, source loss, upgrades and configuration changes.
- [ ] Test hung readers, blocked output, process and observer failure, SSH disconnect, TLS and credential errors, DNS and provider outages, duplicate acknowledgement, partial delivery, queue pressure, multi-host fairness and receiver failure.

### 5 · Verification before deployment

- [ ] Run unit, integration, end-to-end, regression, property, boundary, parser fuzz, load, concurrency and fault-injection suites. Use synthetic workloads and disposable environments for power loss, reboot and destructive fault simulations.
- [ ] Run strict builds, static analysis, applicable address, leak, undefined behavior and thread sanitizer jobs separately as needed, plus native Windows resource profiling. Investigate every finding. Verify test and source coverage on both platforms.
- [ ] Benchmark 100, 500 and 2,000 processes, high fan-out, 10,000-row bursts and slow sinks. Complete the stability and accuracy gates. Publish results and record platform-specific exclusions.
- [ ] Test packages, boot, shutdown, supervision, secure defaults, upgrades, rollback and uninstall in clean test machines. Require a reviewed pre-deployment report.

### 6 · Field validation

- [ ] After agreement and pre-deployment checks, perform a read-only Linux assessment of OS, kernel, resources, existing workloads, monitoring, service manager, permissions, available telemetry and dependencies. Reconcile observed coverage with requirements before installation.
- [ ] Install with reversible service management. Verify startup, recovery, limits, retention, operational health and sustained cost. Do not reboot the production host, disrupt unrelated services or change unrelated policy without specific approval.
- [ ] Verify the Windows installation and the complete notification path, including away-from-home receipt, desktop off, delayed delivery, monitored service failure and receiver health. Keep private deployment records separate.

### 7 · Proposed v1.0.0

- [ ] Publish installation, configuration, architecture, security, rule, troubleshooting, upgrade, rollback, recovery and removal guides with sanitized examples and known limitations.
- [ ] Produce release builds and packages, repeatable build instructions, release CI, version and changelog, checksums, SBOM, performance and test reports. Scan packages and documentation for private details, local state, keys and debug data.
- [ ] Verify the release commit, CI, clean tree, artifact provenance, resolved blockers and the recorded decisions. Propose v1.0.0 with explicit residual risks and untested scenarios.
