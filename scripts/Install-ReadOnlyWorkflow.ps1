#Requires -RunAsAdministrator
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $BuildDirectory,
    [switch] $VerifyOnce
)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell to install the x64 workflow.'
}

$productName = 'TE Windows Optimizer'
$taskName = 'TE Windows Optimizer Read-Only Scan'
$installPath = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $productName
$statePath = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $productName
$executables = @('te-optimizer.exe', 'te-optimizer-worker.exe')

# This developer harness only provisions a fresh install. The release MSI will own upgrades.
foreach ($path in @($installPath, $statePath)) {
    if (Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue) {
        throw "The installation path already exists: $path"
    }
}
if (Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue) {
    throw "The scheduled task already exists: $taskName"
}
$source = (Resolve-Path -LiteralPath $BuildDirectory).ProviderPath
foreach ($name in $executables) {
    if (-not [IO.File]::Exists((Join-Path $source $name))) {
        throw "Build output is missing: $name"
    }
}

$administrators = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')

function New-ProtectedDirectory([string] $Path, [switch] $ReadableByUsers) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($administrators)
    $security.SetAccessRuleProtection($true, $false)
    $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($identity in @($administrators, $system)) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', $inheritance, 'None', 'Allow'))
    }
    if ($ReadableByUsers) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $users, 'ReadAndExecute', $inheritance, 'None', 'Allow'))
    }
    [void][IO.Directory]::CreateDirectory($Path, $security)
    # CreateDirectory can return an existing directory. Validate before writing into it.
    $item = Get-Item -LiteralPath $Path -Force
    $actual = Get-Acl -LiteralPath $Path
    $sections = [Security.AccessControl.AccessControlSections]'Owner, Access'
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $actual.GetSecurityDescriptorSddlForm($sections) -ne $security.GetSecurityDescriptorSddlForm($sections)) {
        throw "Unexpected ownership, permissions, or reparse point: $Path"
    }
}

New-ProtectedDirectory $installPath -ReadableByUsers
New-ProtectedDirectory $statePath -ReadableByUsers
New-ProtectedDirectory (Join-Path $statePath 'Worker')
foreach ($name in $executables) {
    [IO.File]::Copy((Join-Path $source $name), (Join-Path $installPath $name), $false)
}

$worker = Join-Path $installPath 'te-optimizer-worker.exe'
$action = New-ScheduledTaskAction -Execute $worker -Argument 'scan' -WorkingDirectory $installPath
$settingsOptions = @{
    MultipleInstances = 'IgnoreNew'
    DontStopOnIdleEnd = $true
    DontStopIfGoingOnBatteries = $true
    ExecutionTimeLimit = [TimeSpan]::Zero
}
$taskOptions = @{}
if (-not $VerifyOnce) {
    $settingsOptions.RunOnlyIfIdle = $true
    $settingsOptions.IdleDuration = New-TimeSpan -Minutes 10
    $settingsOptions.IdleWaitTimeout = New-TimeSpan -Hours 23
    $settingsOptions.StartWhenAvailable = $true
    $taskOptions.Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At '03:00'
}
$settings = New-ScheduledTaskSettingsSet @settingsOptions
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action `
    -Settings $settings -Principal $principal -Description 'Runs read-only SFC, CHKDSK and DISM checks.' @taskOptions

# Allow the unelevated dashboard to read task metadata. Execute, modify, and
# delete rights remain with the administrator/SYSTEM task principals.
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$registered = $scheduler.GetFolder('\').GetTask($taskName)
$access = [Security.AccessControl.AccessControlSections]::Access
$descriptor = [Security.AccessControl.CommonSecurityDescriptor]::new($false, $false, $registered.GetSecurityDescriptor(4))
$read = [int]([Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Synchronize)
$descriptor.DiscretionaryAcl.AddAccess(
    [Security.AccessControl.AccessControlType]::Allow, $users, $read,
    [Security.AccessControl.InheritanceFlags]::None, [Security.AccessControl.PropagationFlags]::None)
# TASK_DONT_ADD_PRINCIPAL_ACE preserves the existing principal access rules.
$registered.SetSecurityDescriptor($descriptor.GetSddlForm($access), 0x10)

if ($VerifyOnce) {
    Start-ScheduledTask -TaskName $taskName -TaskPath '\'
}
