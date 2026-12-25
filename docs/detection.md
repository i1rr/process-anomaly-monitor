# Reading snapshot findings

The detector observes process metadata and reports changes for review. It never stops a process or updates a trusted baseline during monitoring. A finding is evidence of a change. It does not establish intent or prove a compromise.

## First checks

1. Check the source and coverage at the time of the incident. Missing paths, missing counters, stale sources or small samples lower confidence.
2. Confirm the executable path, identity, owner, parent and any recent update against an approved change. A name alone is weak evidence. Preserve the original incident before changing the baseline.
3. For CPU, memory and I/O, compare the reported value, duration and reference with a scheduled backup, build, game or workload shift. Investigate related launches, listening sockets and peer changes together.
4. Review a proposed baseline in a known-good period. Keep the prior version for rollback. A repeated finding alone is never a reason to trust a program.

The local record can contain account IDs, executable paths, process identifiers and network addresses. Keep reports, backups and baseline files private.

## Interpreting severity

- **Normal** means no applicable rule fired for the visible data.
- **Review** identifies unfamiliar behavior, such as a new image or peer. Check expected changes first.
- **Suspicious** describes a sustained shift, unusual growth, changed identity, new listener or first observed network activity.
- **High** calls for prompt review of elevated identity, temporary or deleted images, a changed file identity, an unexpected shell, a burst of launches or replacements, or extreme sustained CPU usage.
- **Monitoring failures** have distinct event names and high severity. Check sensor health before drawing conclusions from missing activity.

One anomaly can carry several reason codes. The most urgent determines severity. The fields below describe snapshot findings. Separate operating-system events may capture activity that never appeared in a snapshot.

## Executable, identity and launch rules

| Reason | Evidence and limitations |
| --- | --- |
| `new_image`, `new_name` | A new path, or an unfamiliar process name when a full path is unavailable. Windows comparisons normalize slash direction and letter case. |
| `temporary_image` | A new path under Linux `/tmp`, `/var/tmp` or `/dev/shm`, or a Windows path containing a Temp or Tmp directory. |
| `new_parent`, `unexpected_shell` | An unfamiliar observable parent, escalated for recognized shells. Both creation times must be visible and the parent cannot be younger. An absent parent leaves the relationship unknown. |
| `new_user`, `new_root`, `new_account`, `new_system` | A different Linux effective user or Windows account SID relative to an image with known identities. Linux root and Windows LocalSystem receive high priority. |
| `identity_changed` | A different visible user or SID on the same tracked process, including transitions between two accounts already in the profile. |
| `file_replaced`, `deleted_image` | A different observed file identifier at a known executable path, or a Linux executable link ending in ` (deleted)`. Upgrades can cause either. A file identifier is not a content hash. In-place edits can go unseen and an on-disk file may differ from a loaded image. |
| `launch_burst`, `launch_rate` | New observations of an image after the initial snapshot. High priority starts at 10 in 10 s and at least three times the learned 60 s p90. Suspicious starts at 15 in 60 s and twice that reference. Known images have rolling windows. A previously unseen image can trigger a same-scan burst. |
| `restart_burst` | At least five apparent replacements in 60 s and at least three times the 60 s launch reference. A replacement means a known image had one visible instance in each of two consecutive snapshots and the identity changed. This cannot establish a crash. |
| `long_lifetime` | With at least three complete observed runs during learning, the current visible duration exceeds both 60 s and three times the p90. Runs already active at the start of learning do not contribute. |
| `unusual_time` | A new observation outside the learned UTC hours, allowing one hour either side. Requires 28 days of training, at least eight launch observations in four distinct UTC weeks and an available executable path. Hour 0 is Monday 00:00 UTC, hour 167 is Sunday 23:00 UTC. |

A launch here means first visibility of a process instance between snapshots. Short runs can be missed and regained visibility can look like a launch. Counts use observation time. Long sampling intervals lower confidence in burst and lifetime estimates. The UTC rule uses observer receipt time and counts at most one launch per image per snapshot. A wall-clock discrepancy over 120 s relative to elapsed time disables timing for that observation session. Verify clock synchronization and the time zone of any scheduled job.

## Resource rules

The process key includes PID, creation time, normalized image and available file identifier. Counter decreases and unavailable samples reset the affected history. Creation time is required for tracking. CPU uses cumulative user and kernel time, with 100% corresponding to one logical core. I/O counters are converted to bytes per second. Windows process I/O can cover more than disk traffic.

Each image maintains a frozen reference for every observed metric. Let **M** be the median, **MAD** the median absolute deviation and **U** the larger of the 90th percentile and M + 6 × MAD. A shift requires at least three reference values and three consecutive observations meeting all three limits below.

- M plus the minimum increase in the table
- 1.5 × M
- U plus half the minimum increase

| Metric | Shift code | Minimum increase | Growth code and minimum increase over a rising run |
| --- | --- | ---: | --- |
| CPU | `cpu_shift` | 15 percentage points | See drift below |
| Resident memory | `memory_shift` | 64 MiB | `memory_growth` at 16 MiB |
| Threads | `thread_shift` | 8 | `thread_growth` at 6 |
| Handles or descriptors | `handle_shift` | 64 | `handle_growth` at 32 |
| Reads | `read_shift` | 4 MiB/s | — |
| Writes | `write_shift` | 4 MiB/s | — |

Growth requires at least six consecutive increases and a final value above U. A plateau or decrease ends the run.

**Gradual CPU drift** (`cpu_drift`) requires 12 intervals and an exponentially weighted moving average with 20% weight on each new value. Both the average and each of the last three intervals must reach the largest of M + 5 points, 1.25 × M and U + 2 points.

**Extreme CPU** (`sustained_cpu`) takes priority over the other CPU rules. Three intervals must each reach the larger of 80% and 1.5 times the reference plus 10 points. The reference is U after 10 learned CPU observations, otherwise the highest learned three-interval minimum, or zero for a new image. This preserves the older baseline format. A single high learning interval has less influence after sufficient training.

## Network rules

- `new_listener` records an unfamiliar local TCP listener or UDP bind, including address and port.
- `new_namespace_listener` records a new Linux TCP listening address and port in the sampler's network namespace. This suspicious finding is independent of the owning PID. The service learns up to 512 distinct addresses only from complete network samples. Review the namespace row separately from image profiles. Older baselines need a new reviewed candidate for this rule. A missing table after approval produces a coverage gap.
- `new_peer` records an unfamiliar connected peer. Comparison keeps protocol and address and ignores variable peer ports. The detector stores up to three new examples and a total per finding.
- `first_network` requires an image with previously observed, empty listener and peer sets. Missing data never establishes inactivity.

Unknown ownership, inaccessible processes, short flows, network namespaces and shared sockets limit attribution. A connected peer alone does not establish direction, transfer volume or who initiated the connection. Check the service configuration and any independently authorized flow history.

## Coverage and baseline safeguards

The detector accepts version 1 and 2 snapshots. Older records without the added measurements cannot establish a reference for those measurements. Train a fresh candidate to enable relative rules for newly available fields.

| Event | Interpretation |
| --- | --- |
| `visibility_drop` | Readable paths fell below half the learned median for three consecutive samples. Legacy baselines use the learned minimum. |
| `coverage_gap` | Check the listed reasons. A changed boot, skipped sequence, unusually late interval or truncated frame interrupts history. A partial network source limits network evidence. The event can also flag a clock discrepancy, rate-tracking limit or a required image missing for three scans. |
| `detection_overflow` | The detector retained at most 512 sample findings in severity order. It records omitted totals by severity. Later delivery and storage stages have their own limits. |

A reviewed profile can mark a continuously expected executable with `"required": true`. Absence can indicate either a stopped service or missing visibility. A visible executable does not establish service readiness. Apply this only to a trusted path that should always be present.

Learning uses up to 63 sampled values per image and metric with a shared limit of 524,288 retained values. Summaries store the observation count, median, MAD and p90. Sampling estimates can miss rare activity. The initial baseline records observed relationships, file identities and endpoint sets. Review these separately from the statistical thresholds, especially after maintenance or a software update. A compromised or unrepresentative training period can mislead every subsequent comparison.

Learning rejects interrupted or truncated snapshots, empty path coverage, large drops in readable paths after warm-up and capacity violations. Partial network frames do not train network profiles. Limits include 16,384 image profiles, 512 entries per relationship list and 4,096 active image launch histories. During monitoring the detector reports loss of launch-rate coverage if the history limit is reached. Long displayed labels are shortened with a digest suffix. The unshortened value is used for matching.
