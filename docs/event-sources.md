# Optional local process events

The standalone service works with snapshots alone. To also observe brief processes, select **one existing local source** on the machine running the detector. The monitor does not create audit rules, change channel permissions, enable command-line logging or install a driver. Use a dedicated, already authorized account. Never grant broad administrator or debugger rights to satisfy the reader.

Append one of these options to the usual `agent.py run` invocation.

| Option | Input | What it can see |
| --- | --- | --- |
| `--events audit:/var/log/audit/audit.log` | Absolute path to an existing local Linux Audit file in raw format | Successful `execve` and `execveat` image executions and recorded `exit_group` calls |
| `--events windows` | Windows Security channel on this computer | [4688 process creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) and [4689 termination](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4689) from Microsoft-Windows-Security-Auditing |

## Choosing a source

**Linux.** Prefer a protected local export containing only the required raw SYSCALL fields. A complete [Audit log](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/risk_reduction_and_recovery_operations/auditing-the-system) can grant access to sensitive unrelated activity. Input bytes pass through bounded memory buffers. The parser ignores EXECVE argument and PROCTITLE records, never decodes their arguments and extracts only selected fields from SYSCALL records. Use a regular single-link file owned by root or the service account, without group or other write access, in directories protected from modification. The reader rejects symbolic links in every path component. Keep the file on a local filesystem. Do not combine records from several machines.

The reader recognizes x86-64, i386, AArch64 and riscv64 numeric syscall tables. It ignores failed launches, fork without execution and single-thread exit calls. A second exec in the same process counts as a new image execution. Signals, missing exit audit rules and daemon outages can leave no matching exit. Compare the source's actual [lost-record counters](https://man7.org/linux/man-pages/man8/auditctl.8.html) and effective rules with expected coverage. This reader has no audit control privileges.

**Windows.** Verify that process creation and termination auditing are already enabled for the intended activity. Access to the Security channel may be restricted even if the process snapshot works. The reader uses the Windows Event Log API to project channel headers and named fields for the two event IDs. It never requests full XML, command lines or rendered event messages. The account field uses the target SID when available and otherwise the subject SID. Treat the latter as evidence of the initiating account. Parent information can be absent in older event versions.

## Delivery and gaps

- The first poll establishes the current tail. It never replays an entire pre-existing log at enrollment. Later polls resume from the committed position. A failed transaction can be retried by passing the same cursor.
- Linux stores file identity, position, first record time and serial, and a partial-line flag. A new inode or detected truncation produces a gap and reading resumes at the start of the current file. Unread bytes in an old file may be unavailable. Replacing contents with the same first record and size may escape detection.
- Windows stores the record number and creation timestamp. Each resume uses a strict Security-channel bookmark and checks the saved header. A stale position produces a gap and a bounded replay from the earliest available record. Clearing the log or losing a bookmark can cause omissions or duplicate observations.
- Each poll processes at most 4,096 physical records and 512 projected processes. The Linux input budget is 1 MiB per poll and 64 KiB per line. Incomplete lines wait for a newline. Windows projections use a fixed 64 KiB buffer. Paths longer than 4,096 characters cannot be attributed by this adapter.
- `event_source_gap` identifies malformed input, unsupported layouts, source interruptions, stale positions or backlog. The count measures observed conditions such as skipped lines or detected gaps. It cannot establish how many events never reached the log. Backlog leaves the next record pending. Lost access raises a source error without embedding records in the diagnostic.

To verify coverage, use an authorized test machine and run a harmless known executable for less than one sampling interval after the reader has attached. Compare successful launches with original audit records and resulting findings using image, process ID and time. An already trusted image may generate no anomaly. Repeat for an unexpected test image, exits, service restarts and source interruptions. An idle reader or a successful file open alone cannot prove that the required events are being recorded.
