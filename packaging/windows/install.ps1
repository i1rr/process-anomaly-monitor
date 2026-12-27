#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'Upgrade', 'Rollback', 'Uninstall', 'Locate', 'Validate')]
    [string]$Action,
    [string]$Routes,
    [switch]$NoRoutes,
    [switch]$Events
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or ![Environment]::Is64BitProcess) {
    throw 'Use 64-bit PowerShell on Windows.'
}
$name = 'ProcessAnomalyMonitor'
$runtime = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name
$private = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name
$state = Join-Path $private 'state'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$admins = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$eventsSpecified = $PSBoundParameters.ContainsKey('Events')

function Assert-LocalPath([string]$Path) {
    if ($Path -notmatch '^[a-z]:\\' -or $Path.Substring(3) -match '[:%"*?]') {
        throw 'Use an absolute local path without wildcards or environment expansion.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') {
        throw 'Setup requires a fixed local NTFS volume.'
    }
    # Walk from the drive root so even a junction high in the path is rejected.
    $cursor = $drive.RootDirectory.FullName
    foreach ($part in $full.Substring(3).Split('\')) {
        if (!$part) { continue }
        $cursor = Join-Path $cursor $part
        if (([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Setup refuses reparse points.'
        }
    }
}

function Assert-PlainTree([string]$Path) {
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected link in runtime tree.'
    }
    foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link in runtime tree.' }
        if ($item.PSIsContainer) { Assert-PlainTree $item.FullName }
    }
}

function Test-Package([string]$Root) {
    Assert-LocalPath $Root
    foreach ($leaf in 'SHA256SUMS', 'VERSION', 'monitor-service.exe', 'process-anomaly-monitor.exe', 'python\python.exe',
                       'scripts\agent.py', 'scripts\attribution.py', 'scripts\detector.py', 'scripts\monitor.py', 'scripts\ledger.py',
                       'scripts\runtime.py', 'scripts\routes.py', 'scripts\reports.py', 'scripts\os_events.py',
                       'scripts\notify.py', 'scripts\witness.py', 'scripts\reviews.py', 'scripts\usage.py',
                       'scripts\inbox.py', 'scripts\advisor.py', 'scripts\qualification.py', 'scripts\provenance.py') {
        $path = Join-Path $Root $leaf
        Assert-LocalPath $path
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Incomplete package, missing $leaf." }
    }
    Assert-PlainTree (Join-Path $Root 'python')
    Assert-PlainTree (Join-Path $Root 'scripts')
    # The outer archive must still be authenticated independently. Refuse
    # unlisted files in import paths, missing dependencies and copy errors.
    $expected = @{}
    foreach ($line in [IO.File]::ReadLines((Join-Path $Root 'SHA256SUMS'))) {
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw 'Malformed checksum manifest.' }
        $part = $Matches[2]
        $digest = $Matches[1]
        if ($part -notmatch '^(?:VERSION|monitor-service\.exe|process-anomaly-monitor\.exe|(?:scripts|python)/[\w.-]+)$') {
            continue
        }
        if ($expected.ContainsKey($part)) { throw 'Duplicate checksum entry.' }
        $expected[$part] = $digest
    }
    $runtimeFiles = @('VERSION', 'monitor-service.exe', 'process-anomaly-monitor.exe')
    foreach ($directory in 'python', 'scripts') {
        foreach ($item in Get-ChildItem -LiteralPath (Join-Path $Root $directory) -Force) {
            if ($item.PSIsContainer) { throw 'Unexpected directory in the interpreter or scripts.' }
            $runtimeFiles += "$directory/$($item.Name)"
        }
    }
    if ($runtimeFiles.Count -ne $expected.Count) { throw 'Unexpected number of runtime files.' }
    foreach ($part in $runtimeFiles) {
        $actual = Get-FileHash -LiteralPath (Join-Path $Root $part) -Algorithm SHA256
        if ($actual.Hash -ne $expected[$part]) { throw "Checksum mismatch for $part." }
    }
    $version = [IO.File]::ReadAllText((Join-Path $Root 'VERSION')).Trim()
    if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?$') { throw 'Invalid package VERSION.' }
    return $version
}

function New-MonitorAcl([switch]$Writable) {
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($admins)
    foreach ($sid in $admins, $system) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $serviceSid, 'ReadAndExecute', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    if ($Writable) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $serviceSid, 'Write', 'None', 'None', 'Allow'))
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $serviceSid, 'Modify', 'ContainerInherit, ObjectInherit', 'InheritOnly', 'Allow'))
    }
    return $acl
}

function Assert-MonitorDirectory([string]$Path, [switch]$Writable) {
    Assert-LocalPath $Path
    $actual = Get-Acl -LiteralPath $Path
    $expected = New-MonitorAcl -Writable:$Writable
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    if ($actual.GetSecurityDescriptorSddlForm($sections) -ne $expected.GetSecurityDescriptorSddlForm($sections)) {
        throw "Unexpected directory permissions at $Path. Inspect the owner and ACL before continuing."
    }
}

function New-MonitorDirectory([string]$Path, [switch]$Writable) {
    Assert-LocalPath (Split-Path -LiteralPath $Path)
    if (!(Test-Path -LiteralPath $Path)) {
        $info = [IO.DirectoryInfo]::new($Path)
        $acl = New-MonitorAcl -Writable:$Writable
        # Apply the restricted DACL at creation, never through a later recursive rewrite.
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $info.Create($acl) }
        else { [IO.FileSystemAclExtensions]::Create($info, $acl) }
    }
    Assert-MonitorDirectory $Path -Writable:$Writable
}

function Invoke-ServiceControl([string[]]$Arguments) {
    $null = & $sc @Arguments
    if ($LASTEXITCODE -ne 0) { throw "SCM $($Arguments[0]) failed with code $LASTEXITCODE." }
}

function Get-MonitorService {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
}

function Get-MonitorCommand([string]$Slot) {
    $command = '"{0}" "{1}"' -f (Join-Path $Slot 'monitor-service.exe'), $state
    if (Test-Path -LiteralPath (Join-Path $Slot 'windows.events')) { $command += ' --events windows' }
    $settings = Join-Path $Slot 'routes.json'
    if (Test-Path -LiteralPath $settings) { $command += ' --routes "' + $settings + '"' }
    return $command
}

function Get-ActiveSlot($Service) {
    if (!$Service -or $Service.StartName -ne 'NT AUTHORITY\LocalService') {
        throw 'The monitor service is missing or has an unexpected identity.'
    }
    Assert-MonitorDirectory $runtime
    Assert-MonitorDirectory $private
    Assert-MonitorDirectory $state -Writable
    Assert-PlainTree $runtime
    foreach ($slot in $slotA, $slotB) {
        if ($Service.PathName -eq (Get-MonitorCommand $slot)) { return $slot }
    }
    throw 'The service command does not match a managed installation.'
}

function Remove-MonitorRuntime([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) { return }
    Assert-MonitorDirectory $runtime
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ($resolved -ne $Path -or $resolved -notin @($runtime, $slotA, $slotB)) {
        throw 'Refusing to remove an unexpected path.'
    }
    Assert-PlainTree $resolved
    Remove-Item -LiteralPath $resolved -Recurse -Force
}

function Copy-MonitorPackage([string]$Slot, [string]$Previous) {
    $settings = $Routes
    if ($Previous -and !$NoRoutes -and !$settings) {
        $original = Join-Path $Previous 'routes.json'
        if (Test-Path -LiteralPath $original) { $settings = $original }
    }
    if ($settings) {
        Assert-LocalPath $settings
        $file = Get-Item -LiteralPath $settings -Force
        if ($file.PSIsContainer -or $file.Length -gt 16384) { throw 'Invalid routes file.' }
        $security = Get-Acl -LiteralPath $file.FullName
        $trusted = @($admins.Value, $system.Value, $principal.Identity.User.Value)
        if ($security.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
            throw 'An administrator or SYSTEM must own the routing file.'
        }
        foreach ($rule in $security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and
                    $rule.IdentityReference.Value -ne $serviceSid.Value) {
                throw 'Use a private routing file accessible only to the operator, SYSTEM, administrators and monitor.'
            }
        }
        $routeBytes = [IO.File]::ReadAllBytes($file.FullName)
    }
    $enableEvents = $Events.IsPresent
    if (!$eventsSpecified -and $Previous) {
        $enableEvents = Test-Path -LiteralPath (Join-Path $Previous 'windows.events')
    }
    Remove-MonitorRuntime $Slot
    $null = [IO.Directory]::CreateDirectory($Slot)
    foreach ($leaf in 'SHA256SUMS', 'VERSION', 'monitor-service.exe', 'process-anomaly-monitor.exe', 'scripts', 'python') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $leaf) -Destination $Slot -Recurse -Force
    }
    $null = Test-Package $Slot
    if ($settings) { [IO.File]::WriteAllBytes((Join-Path $Slot 'routes.json'), $routeBytes) }
    if ($enableEvents) { [IO.File]::WriteAllText((Join-Path $Slot 'windows.events'), '') }
}

function Stop-MonitorService {
    $controller = Get-Service -Name $name
    try {
        if ($controller.DependentServices.Count) { throw 'Another service depends on the monitor. Inspect the dependency first.' }
        if ($controller.Status -ne 'Stopped') {
            # ServiceController.Stop() can also stop dependent services.
            if ($controller.Status -ne 'StopPending') { Invoke-ServiceControl @('stop', $name) }
            $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
    } finally { $controller.Dispose() }
}

function Set-MonitorVersion([string]$Slot) {
    $result = Invoke-CimMethod -InputObject (Get-MonitorService) -MethodName Change -Arguments @{
        PathName = Get-MonitorCommand $Slot
        StartMode = 'Automatic'
    }
    if ($result.ReturnValue) { throw "Service update failed with code $($result.ReturnValue)." }
}

function Start-MonitorService {
    $start = [DateTime]::UtcNow
    Start-Service -Name $name
    $deadline = $start.AddSeconds(30)
    $report = Join-Path $state 'report.html'
    do {
        Start-Sleep -Milliseconds 500
        $service = Get-MonitorService
        if ($service.State -eq 'Stopped') { break }
        if ($service.State -eq 'Running' -and [IO.File]::GetLastWriteTimeUtc($report) -ge $start) { return }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'The service did not produce a fresh report. Check Windows System events, settings and permissions.'
}

function Remove-MonitorService {
    Stop-MonitorService
    Invoke-ServiceControl @('config', $name, 'start=', 'disabled')
    Invoke-ServiceControl @('delete', $name)
}

if ($Action -eq 'Validate') {
    $version = Test-Package $PSScriptRoot
    Write-Output "Package layout validated for $version. Verify the archive checksum separately."
    return
}
if (($Routes -and $NoRoutes) -or (($Routes -or $NoRoutes -or $eventsSpecified) -and
        $Action -notin @('Install','Upgrade'))) {
    throw 'Use either -Routes or -NoRoutes. Options apply to Install and Upgrade only.'
}
$principal = [System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run setup in an elevated 64-bit PowerShell session.'
}
$sidText = & $sc showsid $name | Out-String
if ($LASTEXITCODE -ne 0 -or $sidText -notmatch 'S-1-5-80-(?:\d+-){4}\d+') { throw 'Service SID unavailable.' }
$serviceSid = [System.Security.Principal.SecurityIdentifier]::new($Matches[0])
$slotA = Join-Path $runtime 'A'
$slotB = Join-Path $runtime 'B'
$service = Get-MonitorService

if ($Action -eq 'Install') {
    if ($service -or (Test-Path -LiteralPath $runtime)) { throw 'Existing installation. Use Upgrade or inspect the conflict.' }
    $null = Test-Package $PSScriptRoot
    New-MonitorDirectory $private
    New-MonitorDirectory $state -Writable
    New-MonitorDirectory $runtime
    $created = $false
    try {
        Copy-MonitorPackage $slotA ''
        $result = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
            Name = $name
            DisplayName = 'Process Anomaly Monitor'
            PathName = Get-MonitorCommand $slotA
            ServiceType = [byte]16
            ErrorControl = [byte]1
            StartMode = 'Manual'
            DesktopInteract = $false
            StartName = 'NT AUTHORITY\LocalService'
        }
        if ($result.ReturnValue) { throw "Service creation failed with code $($result.ReturnValue)." }
        $created = $true
        Invoke-ServiceControl @('sidtype', $name, 'unrestricted')
        Invoke-ServiceControl @('privs', $name, 'SeChangeNotifyPrivilege')
        Invoke-ServiceControl @('failure', $name, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')
        Invoke-ServiceControl @('failureflag', $name, '1')
        Invoke-ServiceControl @('config', $name, 'start=', 'auto')
        Start-MonitorService
        [IO.File]::WriteAllText((Join-Path $slotA 'verified'), '')
    } catch {
        if ($created) { Remove-MonitorService }
        Remove-MonitorRuntime $runtime
        throw
    }
    Write-Output "Installed. Inspect $state\report.html for coverage and baseline status."
    return
}

$active = Get-ActiveSlot $service
if ($Action -eq 'Locate') {
    [pscustomobject]@{
        Runtime = $active
        State = $state
        Version = [IO.File]::ReadAllText((Join-Path $active 'VERSION')).Trim()
        Service = $service.State
    }
    return
}
if ($Action -eq 'Uninstall') {
    Remove-MonitorService
    Remove-MonitorRuntime $runtime
    Write-Output "Removed service, runtime and installed routing settings. Private data remains at $state."
    return
}
$target = if ($active -eq $slotA) { $slotB } else { $slotA }
if ($Action -eq 'Upgrade') {
    $null = Test-Package $PSScriptRoot
    Copy-MonitorPackage $target $active
} else {
    if (!(Test-Path -LiteralPath (Join-Path $target 'verified'))) { throw 'No verified rollback version.' }
    $null = Test-Package $target
}

Stop-MonitorService
try {
    Set-MonitorVersion $target
    Start-MonitorService
    [IO.File]::WriteAllText((Join-Path $target 'verified'), '')
} catch {
    $problem = $_
    Stop-MonitorService
    Set-MonitorVersion $active
    Start-MonitorService
    throw "Activation failed. Restored the previous service. $($problem.Exception.Message)"
}
Write-Output "$Action complete. Inspect $state\report.html for monitoring coverage."
