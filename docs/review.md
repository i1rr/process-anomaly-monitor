# Review activity

## Resource averages

Choose **Resources** in Process Review or expand **Resource averages** in the private HTML report. Each host ranks up to five programs per metric, including programs with no findings. The default covers the current UTC hour and the preceding 23 clock hours. In Process Review choose **Hourly leaders** to scan for a recurring workload, then select an hour for its top five across up to seven days. In HTML, expand the matching UTC hour. Bars show the average relative to the leader in that table.

**Observed** is the time with usable measurements for that program and metric. A brief job can rank above a long-running program. Concurrent instances of the same normalized executable are summed before averaging, with each interval weighted by its length. A program's absence adds no time. Zero readings count toward the average, but programs averaging zero are omitted. A core at full load is 100% CPU. Resident memory can count shared pages multiple times. Windows read and write rates can include non-disk traffic. Neither collector measures GPU use.

The agent reuses the regular snapshots and saves totals about once a minute and at clean shutdown. Refresh the inbox or reload the generated report to see updates. History starts with the updated agent. Earlier CPU peaks remain separate. Interrupted samples, limited visibility, short runs and missing counters can hide usage. The display includes observed anomalies and has no effect on detection or review rules.

The private journal keeps up to 168 hourly buckets of 512 distinct programs each. Names are limited to 64 characters. A short identifier distinguishes duplicate names in a ranking. A partial ranking warning indicates that a program exceeded the capacity or its normalized identity exceeded 512 characters. The private JSON report includes these rankings in `resources.leaders`, with `hour` set to -1 for the recent view or 0–23 for UTC hour of day. Averages use percent, bytes or bytes per second. The redacted export and `trends` omit program rankings.

## Shell launches

Search **Process Review** by shell or child executable. The detail pane shows the launcher, shell and up to four direct child programs sampled together when the incident opened. The service compares file identities with available package receipts. This uses the existing process snapshot on either platform and needs no extra privileges or logging.

An observed child is evidence of a process relationship. It can be a helper. It does not identify a script, arguments or user intent. Shell builtins and short commands may leave no visible child. A missing path, ambiguous start time, different isolation context or unavailable identity leaves a link unresolved. Older records have no launch sample. No arguments, environments or command text are collected.

The journal keeps distinct runs and decisions. An unchanged, undecided shell can resume its earlier incident on a restart within ten minutes when its lifetime and recorded evidence still match. A newly observed command opens another incident even in the same shell. A command ending does not create a fresh alert on its own.

Shell-only repeats share a report heading when the recorded scope and command file identities match. Expand it to see individual records. The daily summary counts these repeats in `shell_repeats` and shows `occurrences` on the representative flag. High totals still count incidents. Combined network or privilege signals, health events and separate investigations retain their own flags. The inbox gives distinct high contexts space before filling the page with repeated shell records. Use **Show related** or clear **Group repeats** to navigate individual IDs. Each shell decision is manual and covers only the selected ID.

## Open the inbox

Open **Process Review** in Start on the [personal Windows installation](windows-user.md). The private window reads the local agent and, when configured, the Linux system journal over SSH. Select an incident to see its host, time, full recorded paths, parent, signal, observations, available privilege and file evidence and suggested checks. Use the filter to see suggestions, earlier decisions or all activity. **History** shows the latest 50 decisions per host. Refresh after an outage or if a preview expires. The HTML reports remain read-only.

On Linux use the installed CLI as the state owner. For a system agent the following commands open review, select one older incident by its local ID, and print the retained audit log.

~~~sh
sudo -u process-monitor /usr/local/bin/process-monitor inbox
sudo -u process-monitor /usr/local/bin/process-monitor inbox --id 42
sudo -u process-monitor /usr/local/bin/process-monitor inbox --history
~~~

For a per-user installation run `process-monitor inbox` directly. The foreground CLI on either platform accepts `scripts/agent.py inbox --state PATH` with the isolated Python runtime. The interactive list prints up to 40 items. The Windows inbox reads up to 1,000 per host. The static combined report covers the last day within that limit. Both prioritize the last day's high and suspicious items before routine activity. The report shows full-day totals if details are truncated. Counts refer to incident groups. Observations include repeated samples of one process.

## Repeat review

The Evidence column counts five requirements. Select an item for sample coverage, child and parent file identities, ordinary account and privilege, observed socket state and package checks. A full count cannot authorize a decision. Use **Individual only** to see up to 80 other recurring routine contexts per host, including those outside the normal page. Each row offers one open incident. Confirming it applies only to that ID. The next open ID appears after refresh. The CLI prints them with `inbox --repeats`.

One row per distinct process run can enter a preview. If the same run appears in multiple old incidents, earlier decisions on that run exclude its other entries. No historical records are deleted or silently approved. A new monitor episode can add samples to an unchanged, recent, undecided routine incident. Changes in identity, scope, parent start, higher severity or a review keep new episodes separate.

1. In **Process Review**, choose **Repeat review**. The count covers up to 80 groups per writable host. The agent looks across the retained journal, including routine findings outside the ordinary 1,000-item page. On Linux use `sudo -u process-monitor /usr/local/bin/process-monitor inbox --repeats`.
2. Inspect the first example. Choose **Expected this time** only if you know why it ran. Refresh after a CLI decision. A previous individual decision for this exact context within seven days can also serve as the example.
3. Select **Review matches**. Check the host, executable and parent paths, signal, account, incident numbers, times, sample counts and process IDs. Supply a reason and confirm up to 20 occurrences from the last 24 hours. Cancel if any item is unclear. The CLI asks for the word expected and the displayed count.
4. Each occurrence gets a separate history entry. The entire selection is rechecked in one transaction. A changed selection, expired five-minute preview or concurrent review requires a refresh. On an interrupted connection, check History before retrying. Use **Undo review** on each mistaken decision or open its ID from the CLI.

Groups require independent runs, matching executable and parent identities, the same ordinary account and privilege, complete evidence, and empty observed socket sets. Only routine image or parent findings qualify after individual review of an example. High and suspicious activity, shells, interpreters, sensitive tools, elevated or incomplete contexts, changed behavior and unresolved investigations remain individual. Grouped decisions cannot create future rules or serve as manual examples. **Group repeats** and **Show related** are navigation tools.

## Package checks

The owner can put a private `packages.json` beside the journal. Supply an object keyed by absolute executable path. Each value has exactly two fields, `source` (a short package and version label) and `sha256` (64 lowercase hex digits). Use forward slashes and lowercase on Windows and canonical local paths on Linux. Use mode 0600 on Linux. Keep the list, receipts and private paths out of source control.

Obtain expected digests independently from authenticated package metadata or a publisher-verified distribution. Check the package archive against the trusted index before extracting member digests. For Authenticode, verify the expected publisher and stable bytes before pinning. Never accept an unknown installed binary as its own reference. The monitor trusts the operator who provisions this list.

The service checks configured files in a background thread at startup and daily. Run `process-monitor verify-files` as the state owner for an immediate check, or use `agent.py verify-files --state PATH` on Windows. Results are stored in `verification.json`. A changed list invalidates the receipt. Checks expire in seven days. Refresh references after a verified update. A changed or missing file, a stale check or a different recorded identity prevents repeat approval and seven-day rules. The service rehashes both configured files at confirmation. A hash establishes on-disk equality at check time only. It cannot validate arguments, loaded code, or the purpose of a launch. Hashes never generate decisions.

## Decisions

- **Expected this time** records one occurrence. A new process instance or changed evidence gets a separate review. A signature on a shell cannot tell you which command ran.
- **Investigate** keeps the item visible and cancels any matching trial. Undo the investigation explicitly when resolved. An old trial stays cancelled.
- **Later** defers a review-level item for one hour. High and suspicious alerts have no defer option.
- **Remember for 7 days** lowers inbox priority for exact future matches to one low-priority new image or new parent. The preview shows how many independent matching runs were observed. The service needs at least three, separated by at least 24 hours from first to last, and a manually confirmed earlier example before the most recent run. Frequency alone never grants approval.
- **CPU for 1 hour** applies only to a live, continuous, isolated sustained CPU finding. Confirm the workload separately. The displayed ceiling rounds the highest sustained value in the episode up to the next 25 percentage points. One logical core is 100%. A higher band, interrupted evidence or a different run requires another review.
- **Undo review** clears the occurrence decision. **Revoke rule** ends a matching future rule. Expiry or revocation restores priority in the next refreshed view. A saved receipt identifies the journal revision. The running service checkpoints its observed revision with the next sample.

Future rules require a current covered checkpoint, an approved baseline, visible parent and child paths and file IDs, matching ordinary accounts, standard Windows tokens or zero Linux effective capabilities, and observed empty socket sets. Recognized shells, interpreters, temporary locations, process-event-only rows and incomplete evidence get occurrence review only. File IDs are metadata. They cannot authenticate mapped code. An active playback session cannot be inferred from CPU alone. Other detections, severity, health warnings, the baseline, observer export and delivery queue remain independent of these review labels.

## Continuous learning

For [field qualification](testing.md#field-qualification), **Expected this time** on a high alert counts as a false high. Leave uncertain findings open or use **Investigate**. Only after confirming a genuine finding, begin the investigation reason with `Confirmed: ` and add the evidence. Undo an incorrect decision before changing it. No review is performed by the measurement process.

For a private weekly summary, run `process-monitor trends` as the state owner, or `scripts/agent.py trends --state PATH` with the isolated runtime. The seven rolling 24-hour windows count retained incidents by opening time. Compare the number of snapshot findings with distinct contexts to identify repetition. Decision counts describe manual feedback. An empty window can mean missing data. Check checkpoint age, interruptions and eviction counts before interpreting changes. Output omits account names, paths, addresses, incident identifiers, free text and review notes.

The incident journal holds up to 32,768 rows and expires inactive incidents after 30 days. At capacity it reserves the 529 most recently observed rows for fresh activity. Among the rest it removes the oldest lower-priority incidents first, then the oldest highs if necessary. A large backlog can still cause loss. The cumulative `evicted` counter covers all size evictions. `high_evicted_since_tracking` counts only high incidents removed by the size limit from RC11 onward. Older losses remain unknown. A missing high still blocks qualification.

The active service records matching process runs and UTC start days from retained snapshot findings. In covered intervals it also samples workload context about every five minutes, allowing up to 512 roles per sample. High and suspicious processes are excluded from the resource reference. The bounded hourly series keeps the highest sampled CPU and corresponding memory for each observed image, parent, file and privilege relationship. The inbox displays the median and observed hours. This is sparse context for the reviewer. Gaps, sleep, capacity limits, short processes and missing permissions reduce the available evidence.

The journal keeps up to 32,768 hourly records for 30 days. It retains the most recent 8,192 decisions in a checksum chain. A failed chain check suspends decisions and surfaces a health warning. Back up stopped state privately. The state account can rewrite local checksums and decisions. The service uses OS access control and authenticated SSH. A review token only guards against stale input or selecting the wrong journal. Previews expire after five minutes. Refresh on an uncertain result and check History before retrying.

Existing baseline files remain unchanged. Newly learned full candidates preserve observed parent, account, privilege and file combinations where available. Older ambiguous profiles surface an unverified context. Full baseline replacement remains a separate [operator procedure](operations.md).

## Optional AI

No model is installed, contacted or required by default. To opt in, create a private `advisor.json` beside the Windows personal launcher, or in the state directory for the interactive CLI. Use mode 0600 as the state owner on Linux. The following example expects a separately managed, compatible local chat completions endpoint. Replace the example model ID with one supported by your provider.

~~~json
{"endpoint":"http://127.0.0.1:11434/v1/chat/completions","model":"your-local-model","token":"","cloud":false}
~~~

Local mode requires a literal loopback address. A remote provider requires HTTPS, an explicit `"cloud":true` setting and any required bearer token. Protect the configuration as a credential. Restart the review window after configuration. Choose **Ask AI** or **ai** to preview the destination and incident categories. Each request requires confirmation. The provider receives the model ID, fixed instructions and checklist, known signal codes, yes/no indicators and overlapping categories seen within five minutes on another loaded host. It may retain that information. The client omits names, paths, raw arguments, addresses, user IDs, decision notes and timestamps.

The model can only rank predefined investigation checks. The client refuses redirects, tool requests, free-form replies and unknown steps. Advice has no execution, approval, remote login or notification capability. Removing the file disables the option. A model failure has no effect on detection or decisions.
