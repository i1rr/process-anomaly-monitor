# Process Anomaly Monitor v1.0 architecture proposal

**Architecture approved with a local-first default.** This document preserves the original design discussion. Each Linux or Windows installation works independently. The [implemented service](../README.md) writes a private report and offers optional HTTPS, email and Telegram delivery. A separate observer can pull redacted journal pages over SSH. There is no required phone, relay or cloud service. The observer checks progress independently. Provider escalation policies remain external. The [threat model](threat-model.md) shows the implemented boundaries and the [roadmap](../ROADMAP.md) tracks qualification.

[Decisions](#decisions-to-record-before-implementation) · [Sources and alternatives](#collection-choices) · [Languages and permissions](#runtime-and-trust-boundaries) · [Detection](#detection-and-review) · [Notifications](#evidence-and-notification-design) · [Failure behavior](#failure-behavior)

## Recommendation

Run a visible, read-only service on each machine. Every five seconds it samples long-lived processes. Where an approved OS event source exists, it also follows process starts and exits between samples. Detect and store incidents locally even during a network outage. Send minimal incident records and progress reports to an independently administered receiver that can alert a phone while the desktop is off.

Make three capabilities visible separately in status and in every coverage report.

| Capability | What the operator can rely on | Remaining gap |
| --- | --- | --- |
| Local snapshots | Resource trends and changes visible at sample time, including offline operation | A short process or connection can come and go between scans |
| Process events | Starts, executions or exits actually supplied by the selected source, with source health | Permissions, filters, overruns and restart gaps still matter. A start event alone gives no precise lifetime |
| Independent reporting | Previously received evidence survives loss of the client. A separate clock detects silence | An authenticated, compromised host can send plausible lies. A receiver on the same power or internet connection shares those outages |

Use all three for an unattended server. Local operation stays useful on its own. Never report full coverage based only on a running service.

```mermaid
flowchart TB
    subgraph Host["Monitored host"]
        S["Linux procfs or Windows query APIs"] --> C["C++ sampler"]
        E["Approved OS events"] --> F["Allowlisted fields and loss counters"]
        C --> D["Local Python detector"]
        F --> D
        B["Reviewed baseline · read only"] --> D
        D --> Q[("Private SQLite incidents and outbox")]
        D --> L["Local health log and optional desktop client"]
        Q --> T["Bounded delivery worker"]
        D --> H1["Fresh progress and health reports"]
    end
    subgraph Remote["Separate always-on system"]
        R["Authenticated receiver"] --> A[("Protected receipts and incident history")]
        R --> W["Progress deadlines and delivery queue"]
        W --> P["Private ntfy"]
        W --> M["Optional separate email route"]
    end
    T -->|outbound HTTPS| R
    H1 -->|separate HTTPS deadline| R
    X["Separately approved independent evidence"] -.-> A
    P --> U["Phone"]
    M --> U
    W -->|own progress| H["Separate availability check"]
```

The receiver confirms a record only after storing it and any required delivery work together. A client never accepts commands from the receiver. With no receiver, an explicitly configured local worker can publish directly to ntfy. In that mode the host holds a publish credential and cannot report its own total failure.

## What the current implementation establishes

The [collector](https://github.com/i1rr/process-anomaly-monitor/blob/4167da551794832e86ae0e4c5b5ab39f64ec1419/src/main.cpp) emits a bounded-frequency JSON stream. [Linux](https://github.com/i1rr/process-anomaly-monitor/blob/4167da551794832e86ae0e4c5b5ab39f64ec1419/src/linux.cpp) rechecks PID, start and name after reading metadata. [Windows](https://github.com/i1rr/process-anomaly-monitor/blob/4167da551794832e86ae0e4c5b5ab39f64ec1419/src/windows.cpp) checks creation time against enumeration time and requests limited query rights. The [observer](https://github.com/i1rr/process-anomaly-monitor/blob/4167da551794832e86ae0e4c5b5ab39f64ec1419/scripts/monitor.py) validates frames, pins SSH host trust to known hosts, reconnects, rotates logs and keeps the reviewed baseline frozen while watching. [Notifications](https://github.com/i1rr/process-anomaly-monitor/blob/4167da551794832e86ae0e4c5b5ab39f64ec1419/scripts/notify.py) already restrict messages to predefined categories and counts.

| Reproducible finding | Consequence for v1 |
| --- | --- |
| The observer starts the collector per local or SSH session. The [frame](https://github.com/i1rr/process-anomaly-monitor/blob/4167da551794832e86ae0e4c5b5ab39f64ec1419/src/snapshot.cpp) has elapsed time but no boot identifier, sequence or replay cursor. | A reconnect cannot recover missing snapshots. Use an autonomous service, distinguish reboot from reconnect and record gaps. |
| [Detection](https://github.com/i1rr/process-anomaly-monitor/blob/4167da551794832e86ae0e4c5b5ab39f64ec1419/scripts/detector.py) compares three intervals with a floor of 80% of one core and a learned maximum. A synthetic worker trained at 1% then held at 35% for five minutes emitted zero findings. | Add relative change and drift detection. A single learning peak or a scan with poor visibility must not weaken future checks. |
| The watcher limits output to 100 findings after building the full list. In a synthetic Windows frame with 512 new children and one long parent path, 63,827 input bytes led to about 4.36 MiB of peak traced Python allocations in detection alone. | Normalize each identity once. Bound decoded bytes, relations, processing time and examples before sorting or queuing. Measure high fan-out as well as frame length. |
| Log failures go to stderr. Push retries live in memory. One new frame can signal restoration. | Commit incidents and pending delivery together, expose write failures independently and require sustained progress before declaring recovery. |

The proposed service needs stronger filesystem protection than a pre-open path check. Bind access to the opened file or directory, reject unexpected links and reparse points, verify owner and ACL, and protect the parent directory. Apply the same policy to temporary files, journals, rotation, upgrades and recovery.

## Collection choices

Costs below are estimates for planning. They depend on process count, churn, provider filters and retention. No source on the monitored OS independently establishes that the OS is trustworthy.

| Approach | Evidence and short-lived activity | Privileges, reliability and tampering | CPU, memory, compatibility and upkeep |
| --- | --- | --- | --- |
| User session or SSH polling | Good for inspection. Misses work between scans and outside the session | Ordinary account. Logout, sleep or transport loss interrupts observation | Small install, repeated full frames over SSH, key and host trust upkeep on both platforms |
| Supervised user-space service | Continuous operation, startup and recovery. Capture still depends on its sources | Dedicated account. Service ACLs help against ordinary users. Administrators can stop it | Low supervision cost. Ship and test systemd and Windows service integration |
| [Linux procfs](https://docs.kernel.org/filesystems/proc.html) | CPU, resident memory, identity, threads, descriptor and I/O samples. Misses short runs | Visibility depends on PID namespace, mount policy and [executable link](https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html) and [I/O access](https://man7.org/linux/man-pages/man5/proc_pid_io.5.html). A dedicated account may see many names but few paths | Broad Linux support. Work scales with processes and files read. Avoid per-descriptor walks on every tick |
| [Linux Audit](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/risk_reduction_and_recovery_operations/auditing-the-system) | Existing successful execution events catch brief images. Exit and fork coverage require separate evidence | Prefer an existing filtered export. Raw records can contain arguments. Monitor [lost records](https://man7.org/linux/man-pages/man8/auditctl.8.html) and [dispatcher drops](https://man7.org/linux/man-pages/man5/auditd-plugins.5.html). Host administrators control policy | Cost and storage scale with rule volume. Broad syscall rules and synchronous plugins can affect workloads. No automatic changes to audit policy |
| [Linux eBPF tracepoints](https://docs.kernel.org/bpf/libbpf/program_types.html) | Selective execution and exit events, potentially network events with purpose-built probes | Optional narrow loader only. [Capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html), kernel settings and lockdown vary. Count [ring buffer failures](https://docs.kernel.org/bpf/ringbuf.html) | Bounded kernel buffers, per-event cost. [CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) aids portability. Kernel features, verifier behavior, packaging and updates add test burden |
| [Windows Tool Help](https://learn.microsoft.com/en-us/windows/win32/toolhelp/taking-a-snapshot-and-viewing-processes) and query APIs | Process and parent IDs, times, paths, [memory](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo), [handles](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesshandlecount) and [I/O](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getprocessiocounters) at sample time | Use [limited query access](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights). Expect protected or exiting processes. No debug privilege | Broad Windows support. Per-PID calls, bounded handles and buffers. Low additional maintenance |
| [Windows Event Log](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events) | Existing [4688 starts](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) and [4689 exits](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4689) survive short runs when enabled | Read access to the channel or a restricted export. Resume from [bookmarks](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events). Report log clear, stale bookmark and rollover | Modest filtered consumption. Audit policy, log capacity and schema versions need validation |
| [Windows ETW](https://learn.microsoft.com/en-us/windows/win32/etw/process) | Low-latency start and end events. Useful if retained logs do not cover the workload | Session and provider [permissions](https://learn.microsoft.com/en-us/windows/win32/etw/controlling-event-tracing-sessions) vary. A live trace can lose events. Check [loss statistics](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) | Buffer and decode costs grow with rate. Dedicated session ownership, schema checks and restart handling increase upkeep |
| Existing security and service telemetry | Approved [Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events), service manager failures or security alerts can corroborate launches, crashes and connections | Only where already enabled and readable. Same-host trust. Extract selected fields at the source and avoid copying raw records | Low incremental collection cost, provider-specific schemas and retention. Avoid a mandatory additional agent |
| Independent receiver and network evidence | Preserves received history and detects silence. Existing gateway flow records may show traffic absent from the host report. No reliable PID from a gateway alone | Separate access and retention. Independent network observation resists endpoint tampering better than a second local reader | Extra machine or service and credentials. Small summary traffic. Requires its own health and backup checks |
| **Recommended hybrid** | Events cover brief activity. Polls reconcile state, resource use and missed long-running processes | Least privilege per source. Report loss, disagreement and disabled inputs. A poll cannot reconstruct a missed short process | Two data paths and joining logic. Keep core dependencies small and qualify each optional adapter independently |

**Source selection.** Start with native sampling and an existing filtered Linux Audit or Windows Event Log feed. Project only required fields before the detector sees an event. Never ingest command lines, environment, process memory, packet contents, arbitrary file contents or raw event XML into application storage. If no safe projection exists, report that source as unavailable. Do not enable extra logging just to pass a coverage check.

Where the selected feed fails the short-process target, evaluate an opt-in, process-only eBPF or ETW reader against the same workload. Keep privileged setup out of the detector. Restrict the reader to a fixed schema, bounded one-way local IPC, no network credentials and no general query or control interface. Require explicit installation approval for elevated access. No custom kernel module, Windows driver, process injection, concealment or interception. The kernel stability, signing and update burden of a new driver has no demonstrated benefit for these requirements.

## Runtime and trust boundaries

| Choice | Benefit | Cost and decision |
| --- | --- | --- |
| **C++20 collector and Python standard-library observer** | Reuses tested native APIs and rules. Keeps complex untrusted parsing, state and HTTPS out of the native sampler | Two runtimes and a private pipe. C++ memory safety still needs review, fuzzing, sanitizers and hardening. Recommend for v1 if the measured package meets the budgets |
| Single C++ executable | Simple distribution, native service entry and small runtime | More memory-unsafe parsing and persistence code, external TLS and database servicing, larger shared failure domain |
| Rust executable or narrow helper | Memory safety in safe code and a compact native deployment | [Unsafe FFI](https://doc.rust-lang.org/book/ch20-01-unsafe-rust.html), bindings, build chain, audited dependencies and parity tests remain. Reconsider for a necessary privileged reader or if packaging and resource gates fail |
| Go service | One deployable service for many targets, convenient networking and memory management | Native OS integration and database choice still require review. Runtime and [garbage collection cost](https://go.dev/doc/gc-guide) need measurement. No demonstrated benefit from replacing both working paths |

Ship **one installable package per platform** with one service to manage. Prefer a supported distribution Python with [SQLite](https://docs.python.org/3/library/sqlite3.html) on Linux. For Windows, package a private, patched runtime with the service and own its update schedule. Require clean-machine tests without a developer shell. Keep the current CLI for diagnostics and explicit SSH use.

- Linux uses [systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) with a dedicated account, restart backoff, watchdog and resource limits. Windows uses a native service entry with [SCM failure actions](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw) and a progress timeout for hangs. Restart only monitor-owned components. No control handles or signals to observed processes.
- Treat all process names, provider data and client messages as hostile. Bound source reads and encoded and decoded sizes. Reject duplicate fields, invalid counters and ambiguous identities. Escape text for each display. Isolate slow sinks from collection. Keep the sampler free of credentials and outbound network access.
- Version the schema. Track enrolled host, boot or session, source, source cursor, sequence, monotonic time and UTC. Join by process instance and execution generation, never by PID alone. Revalidate a parent against start time. Mark uncertain joins, inaccessible fields, truncation, late events and missed intervals explicitly. Reconcile against a fresh snapshot after gaps, reset invalid deltas and retain the gap record.
- Track required sources and visible, resolved, denied, skipped, dropped and stale counts by source and protected workload. Report missing permissions and containers outside scope on first run. Distinguish an idle event source from a disconnected subscription. Use a harmless periodic test event in verification. Fail a required coverage check if the designated services cannot be identified.
- Use one writer and a private local SQLite database. Commit incident state, source checkpoint and pending sends in one [atomic transaction](https://www.sqlite.org/atomiccommit.html). Start with rollback journaling and [EXTRA synchronization](https://www.sqlite.org/pragma.html#pragma_synchronous). Batch routine updates, flush urgent records promptly and verify power-loss behavior in disposable tests. Keep the approved baseline separate and read-only to the running detector.

## Detection and review

| Question | Proposed evidence and decision |
| --- | --- |
| Did execution change? | Compare executable path, stable file identity, service, parent, account and observable privilege level. Check uncommon directories, new shells, deleted images, file replacement, changed execution times and service expectations. Keep a name-only match low confidence. Where allowed, verify changes with a bounded digest of a validated local executable file handle. Distinguish an on-disk replacement from the running image |
| Did process behavior change? | Count starts per image and parent in short and long windows. Compare lifetimes and restart bursts. Require exit status or service evidence for a crash label. A missing process alone is an observation of disappearance |
| Did resource demand change? | Track CPU per logical core, resident memory and sustained growth, threads, open descriptors or handles, and I/O deltas. Separate process and service totals. Windows process I/O can include activity beyond disk access. Reset on counter decreases, sleep gaps and identity changes |
| Did network behavior change? | Detect new TCP listeners, UDP binds, first network activity and unusual peers. Resolve Linux [socket ownership](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html) within the correct [network namespace](https://man7.org/linux/man-pages/man5/proc_pid_net.5.html) and use Windows [TCP](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_pid) and [UDP](https://learn.microsoft.com/en-us/windows/win32/api/udpmib/ns-udpmib-mib_udprow_owner_pid) owner tables. Only call a connection outbound with direction evidence. Require appropriate event or accounting data for short flows and per-process byte rates. Report shared or unknown owners and missing counters |

Build per-host profiles by image and workload, with time-of-week buckets only when there is sufficient history. Require a minimum sample count and a meaningful absolute change alongside a relative change. Compare robust medians, [median absolute deviation](https://www.itl.nist.gov/div898/handbook/eda/section3/eda356.htm) and high quantiles with consecutive windows. Compare an [exponentially weighted moving average](https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc324.htm) against the frozen reference for gradual drift. Test zero variance, load shifts and seasonality on held-out traces. Defer learned classifiers until they beat these rules on recall, nuisance alerts and cost.

Keep **normal**, **review**, **suspicious**, **high priority** and **monitoring failure** distinct. An unfamiliar upgrade can merit review. A sustained CPU shift is suspicious. Correlated unexpected shell execution and a new outbound destination from the same service merit urgent investigation. A broken input is a health incident. Show observed value, expected range, duration, source, confidence, missing evidence and a safe next check, such as verifying the change against an approved deployment.

Learning produces a candidate on a known-good workload. Exclude intervals with missing coverage, unresolved incidents and maintenance from the trusted reference. Require an operator to review the identity and threshold diff, scope and expiry, record a reason, approve a version and retain rollback history. Repetition never grants trust. Maintenance, backups, builds, gaming and updates can have their own reviewed schedules. Keep recording evidence and never suppress health failures during maintenance.

## Evidence and notification design

### When software behaves differently under observation

Assume the service is visible. Continuous observation avoids the gap before a person opens a process viewer. Keep monitoring across user logouts and use the OS event history where available. With the default metadata, an operator can manually compare a gateway observation with local records. Automatic reconciliation would require separately approved feeds with matching host, time and flow fields. Flag unexplained differences as discrepancies. Check NAT, address reassignment, sampling and clock differences before linking traffic to a process.

Store accepted incident history under separate administration. Per-host credentials may append only to their assigned stream. The receiver binds identity to the credential, enforces size and rate quotas, records its own receipt time and checks sequence gaps, unexpected restarts and source loss. Use separate read and retention roles and a protected backup or immutable retention policy for received records. A baseline can contain paths and accounts. Keep any backup of it under explicit owner control outside the reporting channel. Rehearse restoration. [Joint guidance on secure logging](https://www.cyber.gov.au/publication/best-practices-for-event-logging-and-threat-detection) and [Windows Event Forwarding](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection) describe complementary practices.

An independent copy protects evidence **after receipt**. Forwarded OS events still originate on the endpoint. A privileged compromise can suppress events, change the clock, steal a sending key, erase unsent records or simulate healthy progress. Metadata-only alerts cannot establish which executable was involved if detailed local records disappear. Richer off-host evidence requires an explicit privacy decision. A program that never performs the behavior while monitored can remain undetected.

### Channel selection

| Route | Role and trade-off |
| --- | --- |
| Private self-hosted ntfy | Recommended phone route from the receiver. Require verified HTTPS, a reachable private path while away, [deny-by-default access](https://docs.ntfy.sh/config/), publish-only sender and separate reader. Verify anonymous access fails. Limit cache retention. A private topic name alone provides no access control |
| Private hosted push | Lower operations burden and a different failure domain. Provider can observe content, timing and client metadata. Check pricing, retention and access controls before enabling |
| Email | Optional fallback through a separate provider for persistent urgent incidents or failure of the push path. Delivery delays and mailbox retention make it a poor sole route |
| Authenticated webhook or n8n | Optional routing and digest integration with [authentication](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook/) and [minimal execution history](https://docs.n8n.io/hosting/scaling/execution-data/). A workflow on the monitored host shares its failures. Do not give it raw snapshots or make it the sole watchdog |
| Desktop notifications | Optional user-session companion via [Windows app notifications](https://learn.microsoft.com/en-us/windows/apps/develop/notifications/app-notifications/) or [Linux desktop D-Bus](https://specifications.freedesktop.org/notification/latest/basic-design.html). Keep the [service separate from the desktop](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services). A powered-off desktop receives nothing immediately |
| Local logs and SSH | Restricted incident history and operator inspection. Write health transitions to the journal or Windows Event Log with rate limits. SSH remains optional, with verified host keys. Neither route can report a complete host outage by itself |
| Independent observer | A per-host inventory, receipt history, missing-progress checks and optional fleet summaries. No central remote control or mandatory web console. Requires a second trust boundary, maintenance and its own uptime check |

Check the phone platform before promising delivery. Self-hosted ntfy on iOS needs an [upstream wake-up request](https://docs.ntfy.sh/config/#ios-instant-notifications) for prompt background delivery. Without it, messages may be delayed for hours. The [Android clients](https://docs.ntfy.sh/subscribe/phone/) offer different push dependencies. Verify background behavior on the actual phone over mobile data. Keep the push endpoint independent of the monitored host when possible.

### Delivery contract

1. **Correlate locally.** Group by host, service or image identity, rule family and time window. Preserve first and last time, count, strongest evidence, bounded examples and contributing sources. Combine related signals, escalate on new evidence and attach a stable incident ID. Use a new occurrence ID after closure. Count suppressed examples and report exact loss where known.
2. **Store before sending.** Atomically enqueue a minimized record. Default off-host fields are an opaque host label, stream and sequence, incident and message IDs, source, category, severity, time, count, coverage and state. Each state transition gets its own immutable message ID. Keep paths, names, accounts, destinations and detailed evidence local. Send only host label, category, severity, count, time and incident reference to the phone. No command or action links.
3. **Authenticate and retry.** Use per-host credentials over validated HTTPS, preferably mutual TLS to the receiver. No redirects. Keep secrets in protected service credentials. Retry transient failures with jittered exponential backoff from 5 seconds to 15 minutes, respecting bounded Retry-After. Surface authentication, certificate and policy failures promptly. Never weaken trust. For at-least-once transfer, acknowledge an identical committed retry without redelivery. Reject conflicting IDs and prevent late messages from reopening a closed incident. A lost provider response can still cause a duplicate phone message. Record receiver commit and provider acceptance separately. Device receipt stays unknown without a separate confirmation.
4. **Limit interruptions.** Send the first high-priority or coverage failure promptly. Group updates for 60 seconds. Start with three routine pushes per host per ten minutes and ten across the fleet, plus a reserved health and escalation digest per minute. Apply limits across restarts. Keep review items local or in an optional daily digest. Escalate an unresolved urgent incident after 15 minutes by the approved secondary route. Deliver one recovery summary including the duration, backlog and any missing evidence.
5. **Prove progress.** Every 60 seconds send fresh collection and detector progress, latest successful durable checkpoint, per-source coverage, queue age and drops. Reserve a separate bounded send with its own deadline that works even if the outbox is blocked, backing off or unwritable. Never queue or replay heartbeats. The receiver measures time since fresh progress on its own clock. A stuck counter cannot renew health. Open an unreachable or stalled incident after 180 seconds. Report storage failure as degraded immediately. Require two fresh healthy intervals for recovery. A separate availability check watches the receiver through a different route. Without that check, receiver failure remains a blind spot.

### Failure behavior

| Situation | Expected response |
| --- | --- |
| Desktop off, user away or laptop asleep | Server monitoring and phone delivery continue independently. Define always-on and intermittent hosts separately. Bound planned absences, reconcile on resume and mark unobserved time |
| Lost internet, SSH or receiver | Continue local checks, queue incidents, track oldest pending age. Receiver outside the failed network can report lost contact. A shared network outage can delay all onsite sends. Replay incidents after reconnect without replaying stale heartbeats |
| Push provider unavailable | Receiver retries, exposes queue age and sends a separate escalation if configured. Without a second channel, delivery waits. Coalesce resolved historical events into a delayed summary |
| Monitor crash, hang or unexpected reboot | Local supervisor restarts monitor components with backoff. Resume durable work, record a new session and any evidence gap. Receiver times out if restart fails. Remote silence alone cannot distinguish a host crash from a network partition |
| Disk full, read-only or corrupt state | Stop claiming durable progress, report over the independent health path and local OS log if possible, keep bounded in-memory observation and count losses. Never silently recreate a baseline. Preserve damaged state and recover from a reviewed copy |
| Thousands of findings across hosts | Bound decoded work before fan-out, use fair per-host quotas and reserve urgent capacity. Coalesce repeat details before discarding lower-priority samples. Mark affected intervals, counts and severity. Never silently drop a committed pending urgent record. If no durable space remains, declare loss of coverage |

## Decisions to record before implementation

| Decision | Recommended starting point | Alternative and consequence |
| --- | --- | --- |
| Runtime and telemetry | One package, C++20 and Python, 5 s polls plus approved event feeds on both platforms. Qualify an isolated elevated reader only if needed and separately authorized | Snapshot-only needs fewer permissions but leaves brief activity unverified |
| Independent system | An always-on receiver with separate credentials, ideally outside the monitored site's power and network. A separate watchdog checks the receiver | Local queue and direct private push can operate without another machine. Total failure and evidence deletion before delivery remain undetectable locally |
| Phone and escalation | Private ntfy, redacted urgent and recovery summaries, independent email fallback if available. Confirm phone OS, reachability and acceptable relay use | Existing authenticated routing or local logs only. Document shared failures and expected delay |
| Privacy, coverage and cost | Metadata-only remote records, local peer and executable details, 30-day size-bounded history and the [proposed budgets](../ROADMAP.md). Identify the services requiring verified visibility before field acceptance | Broader remote evidence improves investigation after compromise at a privacy and retention cost |
