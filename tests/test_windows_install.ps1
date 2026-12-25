#requires -Version 5.1
# Run on a fresh, disposable, elevated Windows GitHub runner only.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Package)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This integration check changes services on a disposable CI machine.' }

$installer = Join-Path (Resolve-Path -LiteralPath $Package).ProviderPath 'install.ps1'
$name = 'ProcessAnomalyMonitor'
$runtime = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name
$private = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name
if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $runtime) -or (Test-Path -LiteralPath $private)) {
    throw 'Refusing to use an existing installation or data directory.'
}

function Assert-Running($Installation) {
    if ($Installation.Service -ne 'Running') { throw 'Monitor service is not running.' }
    $python = Join-Path $Installation.Runtime 'python\python.exe'
    $agent = Join-Path $Installation.Runtime 'scripts\agent.py'
    $raw = & $python -I -B $agent status --state $Installation.State
    # Inventory-only status deliberately warns until a baseline has been approved.
    if (!$raw -or $LASTEXITCODE -notin @(0,1)) { throw 'Cannot read installed agent status.' }
    $status = $raw | ConvertFrom-Json
    if (!$status.running -or $status.visible -lt 1 -or $status.progress -lt 1 -or
            $status.age -gt 30 -or $status.pending -ne 0) {
        throw 'Installed monitor did not record a current snapshot.'
    }
    if (!(Test-Path -LiteralPath (Join-Path $Installation.State 'report.html'))) { throw 'Missing report.' }
}

function Assert-PrivateTree([string]$Path, [switch]$ReadOnlyService) {
    $acl = Get-Acl -LiteralPath $Path
    if (!$acl.AreAccessRulesProtected) { throw 'Directory inherits untrusted access rules.' }
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    $serviceFound = $false
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        if ($sid -in @('S-1-5-18','S-1-5-32-544')) { continue }
        if ($sid -notlike 'S-1-5-80-*') { throw 'Unexpected account has access.' }
        $serviceFound = $true
        if ($ReadOnlyService -and ($rule.FileSystemRights -band
                [System.Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership')) {
            throw 'Monitor can change its own binaries.'
        }
    }
    if (!$serviceFound) { throw 'Missing service SID permissions.' }
}

& $installer -Action Validate
$created = $false
try {
    & $installer -Action Install
    $created = $true
    $first = & $installer -Action Locate
    Assert-Running $first
    Assert-PrivateTree $runtime -ReadOnlyService
    Assert-PrivateTree $private -ReadOnlyService
    Assert-PrivateTree $first.State
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
    if ($service.StartName -ne 'NT AUTHORITY\LocalService' -or $service.StartMode -ne 'Auto') {
        throw 'Unexpected service account or startup mode.'
    }
    $registry = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    if (!$registry.FailureActions -or !$registry.FailureActionsOnNonCrashFailures -or !$registry.ServiceSidType) {
        throw 'Service recovery or per-service SID is missing.'
    }

    $sentinel = Join-Path $first.State 'retention-test'
    [IO.File]::WriteAllText($sentinel, 'saved')
    $settings = Join-Path $private 'routes with spaces.json'
    [IO.File]::WriteAllText($settings, '{"label":"ci-test","channels":{}}')
    & $installer -Action Upgrade -Routes $settings
    $second = & $installer -Action Locate
    Assert-Running $second
    if ($first.Runtime -eq $second.Runtime -or $first.State -ne $second.State -or
            !(Test-Path -LiteralPath (Join-Path $second.Runtime 'routes.json'))) {
        throw 'Upgrade did not select a new release with its own settings.'
    }
    & $installer -Action Rollback
    $restored = & $installer -Action Locate
    Assert-Running $restored
    if ($first.Runtime -ne $restored.Runtime) { throw 'Rollback selected the wrong version.' }

    # A benign invalid config should fail startup and reactivate the old slot.
    [IO.File]::WriteAllText($settings, '{}')
    $rejected = $false
    try { & $installer -Action Upgrade -Routes $settings }
    catch { $rejected = $_.Exception.Message -like 'Activation failed. Restored*' }
    if (!$rejected) { throw 'An invalid routing configuration was not rolled back.' }
    $restored = & $installer -Action Locate
    Assert-Running $restored
    if ($first.Runtime -ne $restored.Runtime) { throw 'Automatic recovery selected the wrong version.' }
} finally {
    if ($created) { & $installer -Action Uninstall }
}
if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $runtime)) {
    throw 'Monitor service or runtime still present.'
}
if ([IO.File]::ReadAllText($sentinel) -ne 'saved' -or
        !(Test-Path -LiteralPath (Join-Path $first.State 'incidents.sqlite3'))) {
    throw 'Uninstallation removed local evidence.'
}
Write-Output 'Windows install, protected directories, service progress, upgrade, rollback and removal passed.'
