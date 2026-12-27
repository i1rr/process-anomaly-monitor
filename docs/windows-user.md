# Monitoring at Windows sign-in

The optional sign-in launcher runs under a standard interactive account. The report reader and [Process Review](review.md) window support this account and an optional Linux system agent. Matching helpers are included under packaging/windows in the archive. Use one package version for the runtime and helpers.

Use this setup for a PC where monitoring should follow your login. It cannot collect while the computer sleeps, is off or you are signed out. Other accounts and protected processes may hide fields. The account can change its own code and history. For startup before login and stronger separation use the [Windows service](windows.md). Avoid installing two monitors for the same workload.

## Prepare a private installation

Use PowerShell 7 on a patched Windows x64 system. From a trusted source checkout, use an empty, user-owned local NTFS directory with no links or junctions. Verify the corresponding Windows ZIP using the [release procedure](release.md). The following commands set up a new folder in LocalAppData. Keep the report directory off shared drives and cloud sync.

~~~powershell
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA 'ProcessAnomalyMonitor'
if (Test-Path -LiteralPath $base) { throw 'Existing installation. Check its state first.' }
$folder = New-Item -ItemType Directory -Path $base
$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
foreach ($sid in $me.User,([System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
[System.IO.FileSystemAclExtensions]::SetAccessControl($folder, $acl)
New-Item -ItemType Directory -Path "$base\state","$base\reports"
$archive = Read-Host 'Path to the verified Windows ZIP'
Expand-Archive -LiteralPath $archive -DestinationPath "$base\runtime"
& "$base\runtime\install.ps1" -Action Validate
foreach ($helper in 'user_monitor.py','review_hosts.py','review_window.py') {
    Copy-Item -LiteralPath "$base\runtime\packaging\windows\$helper" -Destination $base
}
Set-Content -LiteralPath "$base\review.json" -Value '{}' -Encoding utf8NoBOM
$python = "$base\runtime\python\python.exe"
$pythonw = "$base\runtime\python\pythonw.exe"
$agent = "$base\runtime\scripts\agent.py"
~~~

With the empty JSON object only Windows is reviewed. To add an already authorized Linux system agent, set the private review.json to an object with the SSH alias, for example `{"ssh":"monitor-node"}`. The built-in Windows OpenSSH client must already trust that host and be able to authenticate without interaction. The remote account must be authorized for the fixed command below. Never grant general sudo access for reports.

~~~sh
/usr/bin/sudo -n -u process-monitor /usr/local/bin/process-monitor report --format json --limit 1000
~~~

This optional report pulls private process evidence to the Windows account over SSH. The separate [independent observer](operations.md) uses redacted categories instead. Keep credentials and aliases out of the repository.

To opt into manual remote decisions, add a second field named `decision_host` with the identical trusted alias. The SSH account also needs authorization for the fixed command below. The structured decision travels on standard input. Keep the ordinary report connection read-only unless both options are intentional.

~~~sh
/usr/bin/sudo -n -u process-monitor /usr/local/bin/process-monitor decision
~~~

After verifying the helper files, create a **Process Review** shortcut in the current user's Start menu. The compiled C# window uses Windows Forms and .NET Framework 4.8. Local and remote activity load independently. The private Python worker still handles evidence and manual decisions.

~~~powershell
$link = (New-Object -ComObject WScript.Shell).CreateShortcut(
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'Process Review.lnk'))
$link.TargetPath = "$base\runtime\packaging\windows\ProcessReview.exe"
$link.WorkingDirectory = $base
$link.Save()
~~~

## Run and check

In Task Scheduler create a task for **your account**, only while logged on, without highest privileges. Trigger it at your logon. Set the action to the full path in `$pythonw`, the working directory to `$base` and the arguments to the string printed by the first line below. Disallow parallel instances, remove the execution time limit, allow battery operation if needed and set restart on failure. Start the task once for the current session.

~~~powershell
'-I -B "' + $base + '\user_monitor.py"'
& $python -I -B $agent status --state "$base\state"
& $python -I -B "$base\review_hosts.py"
~~~

The launcher waits for progress, requests graceful shutdown if the detector stalls for 60 seconds and retries after 15 seconds. It controls only the detector it started. Check the report timestamp, coverage and warnings. Status returns 1 for warnings, including an unapproved baseline. Use [candidate review](operations.md) with this account and the same state directory. Avoid approving unfamiliar programs simply to clear review items.

To pause, create an empty `state\pause` file and wait for the task to stop. Remove that file and start the task again to resume or load a newly approved baseline. Back up the stopped state privately before replacing a runtime. To remove the installation, pause it, remove only these tasks and any report shortcut, then archive private state before removing the application files.

## Combined report and daily checks

Choose **Resources** to compare [resource averages](review.md#resource-averages) by machine, metric and hour. The rankings use UTC across hosts. They reuse the most recent inbox refresh. In the combined HTML report, open **Resource averages** on each host.

In **Process Review**, search for a host, program, parent program, signal or incident number. Count shows occurrences grouped under the latest matching finding. Clear **Group repeats** or search to see individual rows. Choose **Show related** for a broader comparison across different accounts, files and destinations. Each decision targets one ID on one machine.

The Windows agent updates `state\report.html` on its own. The reader generates `reports\index.html` and `reports\summary.json` on demand. The summary contains program basenames, reasons and counts. Treat both files as private. Report times use the PC's local time. A host that cannot be reached gets an unavailable card. One unreachable host does not block the other report. The reader returns 0 for a completed refresh, 3 for partial availability and 1 for an unhandled failure. Inspect health flags even after a successful refresh.

Use the same pythonw executable and working directory for these optional actions. Print their argument strings in PowerShell.

~~~powershell
# Start menu shortcut to refresh and open the report
'-I -B "' + $base + '\review_hosts.py" --open'
# Daily Task Scheduler action to refresh without opening a browser
'-I -B "' + $base + '\review_hosts.py" --refresh'
~~~

Enable the option to run a missed daily task when possible. The reader includes up to 1,000 journal entries per machine for the past day, prioritizing high and suspicious items. The full-day totals include reviewed items. The summary lists up to 50 flagged items per host and reports how many displayed flags were left out. Check for truncation, stale checkpoints and low coverage before drawing conclusions.
