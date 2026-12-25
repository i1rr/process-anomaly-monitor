# Windows installation and operation

Use the Windows x64 package on a supported, patched Windows installation. It includes the native collector, service host and an isolated Python runtime. Updating system Python leaves that private runtime unchanged. Install a patched monitor package when its interpreter, SQLite, TLS libraries or other dependencies need updates.

## Install

1. Verify the archive's SHA-256 against an independently trusted release checksum. Use **Get-FileHash -Algorithm SHA256**. Keep the extracted files in a private directory on a fixed local NTFS volume. Setup rejects reparse points. Treat setup and all files it copies as administrator-trusted code.
2. Open an elevated 64-bit Windows PowerShell 5.1 or PowerShell 7 session. Change to the extracted directory. Keep the verified package for maintenance. Follow your script execution policy.
3. Run the following commands. Validation checks the layout, version and runtime file hashes against the included manifest. Installation configures automatic startup and starts the service immediately.

~~~powershell
.\install.ps1 -Action Validate
.\install.ps1 -Action Install
$monitor = .\install.ps1 -Action Locate
$monitor
$python = Join-Path $monitor.Runtime 'python\python.exe'
$agent = Join-Path $monitor.Runtime 'scripts\agent.py'
& $python -I -B $agent status --state $monitor.State
~~~

The default configuration is local inventory with five-second sampling, no remote delivery and no extra auditing. The first report confirms local activity. Check progress, timestamp, visibility, missing paths and coverage warnings before relying on it. A status exit code of 1 with a JSON warning list indicates issues such as a missing baseline. A startup failure may produce an error instead of JSON.

The private report is stored at **%ProgramData%\ProcessAnomalyMonitor\state\report.html**. It contains local process details. Keep the report private. To read recent incidents from the same elevated session, run the following.

~~~powershell
& $python -I -B $agent report --state $monitor.State --minimum suspicious --limit 25
~~~

## Learn and approve

Collect candidates during a known-good workload. Run the following commands one at a time. The example samples for roughly one day. Review the proposed identities and thresholds in a private console. Use the exact SHA-256 shown by the review command. Restart only after a successful approval.

~~~powershell
$collector = Join-Path $monitor.Runtime 'process-anomaly-monitor.exe'
& $python -I -B $agent learn --state $monitor.State --collector $collector --samples 17280
& $python -I -B $agent review --state $monitor.State
$digest = Read-Host 'Reviewed candidate SHA-256'
$reason = Read-Host 'Reason for accepting the change'
& $python -I -B $agent approve --state $monitor.State --digest $digest --reason $reason
if ($LASTEXITCODE -eq 0) { Restart-Service -Name ProcessAnomalyMonitor }
~~~

The CLI collects under your shell identity. Administrator visibility can exceed service visibility. Check the service's readable path counts against the candidate minimum and inspect the report after a restart. A persistent visibility warning requires review of the monitoring account and the candidate. Do not grant debugging privilege or broaden audit policy to clear a warning. Store a separately protected copy of approved baselines and incident history. The service has write access to its working state, so local data alone cannot establish integrity after a compromise.

## Optional sources and delivery

Use **-Events** to read existing Windows process events if the service can access them. The installer leaves audit policy and log permissions unchanged. When the source is unavailable or audit events are absent, brief processes can be missed. A readable event log alone does not establish short-process coverage. Confirm coverage with a benign, independently recorded launch.

Use **-Routes** with the absolute path of a private local JSON settings file. Only the path appears on the service command line. The installer accepts access rules for the installing user, administrators, SYSTEM and this monitor's service SID. Keep the original private and store no credentials in scripts or command arguments. The installer copies the settings to the protected runtime slot. A configuration with no destination can be tested with this JSON.

~~~json
{"label":"workstation","channels":{}}
~~~

For example, from the extracted package, reconfigure an existing installation as follows.

~~~powershell
$settings = Read-Host 'Absolute path to private settings JSON'
.\install.ps1 -Action Upgrade -Events -Routes $settings
~~~

The same options work on Install. Upgrade keeps the previous settings unless overridden. Use **-Events:$false** to disable event collection and **-NoRoutes** to omit routing from the new runtime. Earlier settings, including tokens, remain in the rollback slot until that slot is replaced or uninstalled. Rotate revoked credentials at the provider. Check the pending queue before changing destinations. No remote observer or independent uptime check is installed by this procedure.

## Service and recovery

The service name is **ProcessAnomalyMonitor**. It runs under [LocalService](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account) with a [per-service SID](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info). Its required privilege list contains only SeChangeNotifyPrivilege. The protected application tree under Program Files grants administrators and SYSTEM full control and the service SID read and execute access. The service can write its working state under ProgramData. Ordinary accounts receive no access through these application ACLs.

The wrapper waits for fresh progress from the agent. After 60 seconds without progress it asks the agent to stop, allows up to 15 seconds for shutdown, then closes its private job to clean up its own children. [SCM failure actions](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag) request restarts after 5 seconds, 30 seconds and then 60 seconds. An intentional successful stop leaves the service stopped. Use these commands to inspect the service and its configured recovery policy.

~~~powershell
Get-Service -Name ProcessAnomalyMonitor
sc.exe qfailure ProcessAnomalyMonitor
sc.exe qfailureflag ProcessAnomalyMonitor
~~~

For failed startup, inspect **Event Viewer → Windows Logs → System → Service Control Manager**. Check directory ownership, available space, the active package, baseline format and routing settings. Standard streams from the installed agent go to the null device. The service reports unexpected exit or a progress timeout to SCM. A damaged database or baseline requires preserving the files and restoring a trusted compatible backup. Stop the service before copying a complete state directory.

## Upgrade, rollback and removal

Keep a protected backup of the state directory before changing versions. Run Upgrade from the newly verified extracted package. Setup stages an inactive A or B runtime while the previous version remains in place, switches the service command and checks for a fresh report. If activation fails, it attempts to restore the old service. Inspect the report and delivery status after every transition.

~~~powershell
.\install.ps1 -Action Upgrade
$monitor = .\install.ps1 -Action Locate
~~~

Refresh the Python and script paths from the new location before running CLI commands. To reactivate the previous verified runtime and its own settings, run the following.

~~~powershell
.\install.ps1 -Action Rollback
~~~

Rollback reuses the same state. It cannot reverse a database migration. Only use a previous version that supports the current state format. After an interrupted operation, use Locate and inspect the service and both slots before retrying. Setup refuses unfamiliar service commands, owners and directory permissions.

To stop and remove the service, both runtime slots and installed copies of routing settings, run the following.

~~~powershell
.\install.ps1 -Action Uninstall
~~~

The private ProgramData directory remains for recovery, including history, pending work, reports and baselines. Reinstallation can reuse it. Archive or retire those files separately under your retention policy. Never attach the raw directory to a public support request.
