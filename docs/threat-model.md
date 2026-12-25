# Threat model for the local agent and optional observer

## Scope

Protect host availability, process metadata, the integrity of the reviewed reference, evidence of gaps, delivery credentials and incident history. Assume a local unprivileged program can choose its names, launch timing, paths, traffic and resource use. Treat all collected fields and remote responses as untrusted. An administrator, compromised kernel, compromised build system or attacker running as the monitoring account can defeat some controls. There is no claim of stealth or tamper-proof storage.

~~~text
  OS process APIs       existing event logs (optional)
        |                            |
 native sampler ----- frames ---- local detector <---- approved profile
        |                            |
    optional Linux              private SQLite --> local HTML / CLI
    system socket                    |       |
                              delivery queue | read-only SSH export
                                      |       v
                               TLS channels   independent observer
                                               (own journal and routes)
~~~

## Review by boundary

| Asset and abuse case | Prevention and evidence | Remaining risk and response |
| --- | --- | --- |
| Collector encounters hostile names, disappearing PIDs or a process storm | Documented read APIs, short-lived handles, bounded frames, OS identities, counter resets, UTF-8 replacement and escaped output. No automatic response against observed programs | Snapshot timing, name collisions, protected tasks and network namespaces limit attribution. Verify significant changes independently |
| Optional Linux cross-user access gets misused | Root-owned binary and unit, dedicated dynamic identity, fixed output to an inherited Unix socket, access restricted to the agent. Filesystem, capability, syscall, task and memory limits are set by systemd. No listener on IP | CAP_SYS_PTRACE permits substantial procfs access even with tracing calls denied. The optional descriptor worker also has CAP_DAC_READ_SEARCH with a directory-only open filter. A compromised sampler could read sensitive data. Omit this option where isolation takes priority and review the effective systemd policy after updates |
| Raw OS event feed contains secrets or false data | Select only event fields, limit parser work, track cursors and record gaps. No automatic changes to audit policy. See [input requirements](event-sources.md) | Raw Linux Audit input can contain unrelated sensitive bytes. Prefer a filtered export. A silent producer or missing rule may leave no detectable gap |
| A program tries to poison the baseline | Training is separate. Approval checks a reviewed digest, reason, host binding and schema. The service never promotes observations and a preceding reference is retained | Approval records are local checksums. The state owner can replace both files. Check against a separately protected copy. Never bulk-approve a suspect interval |
| Untrusted data reaches storage or a browser | Separate observation and manual review transactions, size limits, private state, escaped static reports with a restrictive content policy. No embedded process commands, remote resources or script execution | Local metadata can include personal names, IPs and paths. Storage and backups require OS access control and disk encryption where needed |
| Malicious process text or model output influences a decision | Optional AI receives enumerated signals and may select predefined checks only. Separate confirmation is required for a journal entry. The remote decision operation is distinct from report access | A mistaken reviewer or compromised state account could lower inbox priority. Inspect raw evidence and retain protected backups |
| Tampering, power loss or disk exhaustion | Integrity checks, rollback journal, atomic file publication, explicit overflow accounting, process supervision and optional independent progress checks | Last uncommitted samples can be lost. A full disk can prevent even a health record. Preserve the failed state, investigate and restore a verified backup |
| Compromised destination or stolen token | Opt-in TLS, certificate checks, constrained message fields, bounded retries and separate per-channel queues. Keep secrets out of source, arguments and operator logs | Providers see host aliases, timing, counts and destination data. Telegram tokens form part of the provider request path. Avoid logging proxy URLs. Rotate credentials at the provider and replace private settings |
| Forged SSH endpoint or replayed progress | Noninteractive SSH with known host checks, restricted command syntax, redacted pages, progress counters, stream IDs and local receiver time. Prefer a restricted export-only identity | A trusted SSH configuration can execute local commands. Secure its files. A compromised host may forge fresh data. Check prior receiver history and evidence from another trust domain |
| Configuration or upgrade replaces trusted code | No self-update. Versioned installation, protected application tree, hashes, CI action pins and packaging allowlist. Install only verified archives from a trusted directory | A checksum supplied by a compromised publisher is insufficient. Verify provenance separately. Previous releases and backups may still hold credentials or old vulnerable binaries |
| Watchdog, delivery worker or observer stalls | Advance health only after processing, service restart policy, local queue, optional remote freshness and recovery checks | A disconnected observer cannot send through the same failed link. Monitor observer availability independently. Spikes beyond capacity cause explicit loss |

## Operating decisions

- The normal profile needs no extra privileges beyond those of the chosen account. The agent never requests debug access to improve the path count. Use the Linux sampler only after reviewing its separate access boundary.
- The human reviewing a baseline is a security boundary. Check distribution packages or vendor signatures, expected identities, parents, listeners and workload ranges. A matching file identifier alone does not prove provenance.
- The journal is a local operational record. For stronger retention, protect exported summaries on a separately administered host and keep offline backups. The observer cannot reconstruct full private evidence.
- If compromise is suspected, preserve evidence from a trusted system, compare checkpoints, revoke affected credentials and recover from known-good packages. Treat the interval since the last verified checkpoint as uncertain.
