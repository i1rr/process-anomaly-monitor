# Operating the monitor

Run one monitoring service per state directory. Use a local, access-controlled filesystem with space for the database, journal, report, approved baseline and candidate. The service does not expose an HTTP interface. The HTML report is a static file with expandable evidence and no external resources. Protect it as you would the database.

## Daily checks

These examples use the Linux system installer. For the user installation use `~/.local/bin/process-monitor` without sudo. On Windows use the private interpreter and state directory in [Windows operations](windows.md). The standalone equivalent is `python3 -I -B scripts/agent.py COMMAND --state DIRECTORY`.

~~~sh
sudo -u process-monitor /usr/local/bin/process-monitor status
sudo -u process-monitor /usr/local/bin/process-monitor report --minimum suspicious --limit 25
sudo -u process-monitor /usr/local/bin/process-monitor report --format html
sudo -u process-monitor /usr/local/bin/process-monitor report --format json --limit 50
~~~

Status prints a single JSON object. Exit 0 means current progress without reported warnings. Exit 1 means a warning, stale progress, stopped monitoring or a failed check. Verify the timestamp, counters and warnings. The default profiles use five-second samples and minute checkpoints. The default sampler can miss short activity. A readable event source does not establish that all required events are enabled.

The default report shows up to 100 incidents, with recent highs first. The service commits new findings immediately. It schedules a static HTML refresh within two seconds for a new high, within 30 seconds for other new incidents and about once a minute otherwise. Health changes can trigger earlier updates. Reload the page or use the inbox to query the journal directly. Automatic refresh can replace a filtered report saved in the same location. Export JSON to a private file for a lasting investigation.

Repeat counts measure observations. One long-running process can account for many observations. A hard stop can lose uncommitted repeats since the previous minute checkpoint. Previously committed incidents and queued notifications remain in the journal. Changing a container namespace or executable identity requires fresh evidence. The monitor does not exempt its own processes.

## Review a baseline

Inventory mode reports what is visible and applies rules that need no history. Most programs initially appear unfamiliar. The service never learns into an approved baseline. [Continuous review](review.md) uses the running service. Full candidate collection uses a separate sampler and leaves the active observer running. Avoid starting more than one candidate for the same state.

~~~sh
sudo -u process-monitor /usr/local/bin/process-monitor learn --samples 17280
sudo -u process-monitor /usr/local/bin/process-monitor review
~~~

At the default interval this collects about a day. Four samples suffice for a smoke test. Include a full normal workload cycle. Long-term execution timing requires at least 28 days of observations. Candidate collection must finish uninterrupted. Review the output locally. Each changed profile includes before and after fields. The final row includes the SHA-256 of the candidate.

1. Check that sample coverage represents the target, including important service paths. Look for unfamiliar accounts, parents, shells, temporary files, deleted images, strange peer sets or changes caused by installation. Do not approve a whole baseline just to reduce alert volume.
2. If needed, edit the private candidate as the state owner while no learning job is running. Remove untrusted profiles or relationships, preserve reviewed entries and mark continuously expected paths with `"required": true`. Review the resulting candidate again. An intentionally omitted program continues to appear for review. Archive a rejected candidate outside the state directory before relearning.
3. Keep a separately protected copy of the approved baseline and approval record. Supply a short non-sensitive reason. This example prompts for the reviewed digest.

~~~sh
read -r digest
sudo -u process-monitor /usr/local/bin/process-monitor approve --digest "$digest" --reason "Reviewed scheduled update"
sudo systemctl restart process-anomaly-monitor
sudo -u process-monitor /usr/local/bin/process-monitor status
~~~

Approval saves the previous pair, writes the new approval record and replaces the baseline. Digest mismatches stop startup. A process with write access to both files could change both. Protect independent copies. Never treat the digest as proof of authorship. Approval takes effect at restart. On Linux `--system-scope` automatically selects the same sampler for learning. Run the learner in the same visibility context as monitoring whenever possible.

For rollback stop the service. Preserve the current state directory privately. Restore the matching `baseline.json` and `approval.json` from a trusted backup, or the verified `previous.json` and `previous-approval.json` under those active names. Preserve owner and permissions. Restart and check progress. Changing the machine name invalidates the local source binding and requires a new review.

A software update can change the file identity without changing the path. Investigate before acceptance. Record expected maintenance separately. There is no blanket suppression window. A backup or compilation that occurs regularly should be part of the reviewed training workload.

## Optional delivery

No channel is configured at installation. Omit `--routes` for local-only operation. The private JSON object below is a complete disabled configuration.

~~~json
{"label":"node-1","channels":{}}
~~~

For an enabled configuration, add only the channel objects needed to `channels`. Use a neutral host label of up to 32 ASCII letters, digits, underscores, dots or hyphens. Put real credentials only in the local protected file. Never commit it, put a token in a command or paste credentials into a report.

| Channel | Required JSON fields and transport |
| --- | --- |
| `webhook` | `url` is an HTTPS URL without user info, query or fragment. `token` is a bearer credential. POST a versioned JSON summary. Redirects are rejected |
| `email` | `host`, numeric `port` (usually 465), `user`, `password`, `sender` and `recipient`. SMTP with implicit TLS and authentication. Use a dedicated restricted credential and a single mailbox |
| `telegram` | `token` and `chat_id` as strings. Use a dedicated bot and a private chat. Send only to a recipient who has authorized the integration. Provider metadata and notification previews may be visible |

Example webhook configuration using a reserved domain and an illustrative value.

~~~json
{
  "label": "node-1",
  "channels": {
    "webhook": {
      "url": "https://alerts.example.org/monitor",
      "token": "replace-with-a-private-value"
    }
  }
}
~~~

On Linux create the file in the state directory as the service owner, mode 0600. Configure a systemd drop-in using `sudo systemctl edit process-anomaly-monitor` and restart the service. For user services use the matching user directory and `systemctl --user`.

~~~ini
[Service]
Environment="MONITOR_OPTIONS=--routes /var/lib/process-anomaly-monitor/routes.json"
~~~

For Windows pass the protected file to the installer using `-Routes`. For a foreground agent use `run --routes PATH`. Check that status lists only the intended destinations. Test on a disposable endpoint before trusting real delivery. The [loopback suite](https://github.com/i1rr/process-anomaly-monitor/blob/main/tests/test_transport.py) uses temporary certificates and keys.

High-priority and recovery categories are queued, with counts and timestamps. Review and suspicious findings stay local. The webhook body has `version`, `host` and `messages`. Each message contains `id`, Unix `time` and a `counts` object. Deduplicate by host and message ID and return success only after durable acceptance. A webhook can feed an authenticated n8n workflow. Minimize stored execution data and do not echo credentials or forward process details.

The service commits pending messages with incidents. It sends up to 128 journal summaries together per channel, with a 60-second pause after acceptance. Failures back off from 5 seconds with jitter up to 15 minutes. Each channel has its own worker and 8,192-entry limit. A full queue preserves existing work and counts unscheduled summaries. A successful provider response cannot confirm human receipt. Lost responses can cause duplicates. Reconfiguring a channel redirects its pending summaries to the new destination. Drain the queue before changing recipients. Removed channels retain unsent work.

## Optional independent observer

A second trusted always-on machine can retain redacted incident categories and alert on lost progress. This mode uses the observer's OpenSSH client and existing SSH service. It does not require SSH for ordinary host monitoring. Verify the remote host key separately, use a restricted key with forwarding disabled and give it access only to the export operation. Do not grant a service account an interactive login.

For example, with a remote **user** install, a trusted SSH alias and a separate private observer directory, run the following on the observer.

~~~sh
python3 -I -B scripts/agent.py observe --state "$HOME/.monitor-observer/node-1" \
  --ssh monitor-node --remote .local/bin/process-monitor
~~~

For a system service use an administrator-managed, constrained export wrapper. It must run the installed `process-monitor export --after N` as the state owner with a validated decimal cursor. Do not grant broad sudo or remote shell capabilities. The built-in observer accepts only a simple executable path, so install any wrapper separately. Use a separate state directory and one observer process per source. Configure `--routes` on the observer to deliver alerts independently. A shared provider or power outage still affects both.

Polls normally run every 30 seconds and catch up in pages of 256. A stopped agent or 180 seconds without advancing checkpoints triggers an incident. Two advancing healthy checkpoints establish recovery. A restarted observer accounts for elapsed time since its last receipt. The export contains an opaque stream ID, progress, running and degradation flags, and new incident IDs, categories and priorities. Repeat details and paths remain local. Sequence gaps are reported. A privileged attacker can still forge future reports. An observer that stops needs a separate availability check.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| No current report | Check systemd or the Windows service, state permissions, free space and `status`. Close programs locking the HTML file. A locked report does not stop durable collection |
| Access denied or missing paths | Check OS policy and the account. Review [Linux scope](linux.md) and [event input](event-sources.md) options. Missing fields lower confidence. Do not disable system protections |
| Agent reports offline | Validate the installed collector, its architecture and the service socket if selected. Inspect service logs for start or permission failures. Check sequence gaps after recovery |
| Invalid or missing baseline | Compare reviewed files and the host binding. Restore an approved pair or explicitly start fresh inventory with a new private state directory |
| Corrupt database or exhausted storage | Stop the service, preserve the complete directory including any journal, correct storage problems and restore a verified backup. To start fresh use a new state directory and record the evidence gap. Never discard pending work silently |
| Queue age increases | Check TLS trust, expiry, endpoint access, credentials and network reachability. Inspect the provider's own delivery log. Keep sensitive provider responses private |
| State in use | Check for an existing service or foreground agent. Do not start two writers in one state directory |
| Repeated high load | Check secondary signals, timing, actual CPU share, package updates and the profile's reference count. Confirm legitimate changes through review |

For diagnostics the native binary supports `--once` and `--interval SECONDS`. Its JSON includes private metadata. The original `scripts/monitor.py learn FILE` and `watch FILE` commands retain direct and SSH snapshot operation. Their rotating JSON logs and optional ntfy retries are separate from the service's SQLite history. Direct diagnostic push retries remain memory-only.
