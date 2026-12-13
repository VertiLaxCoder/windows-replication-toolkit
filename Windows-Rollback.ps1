#Requires -Version 5.1
<#
.SYNOPSIS
    Rolls back changes made by Windows-Replication.ps1 using its backup manifest.

.DESCRIPTION
    Reads the manifest.json written by Windows-Replication.ps1 and restores:
      * registry values (or removes values that did not exist before)
      * service start types and delayed-auto flags
      * scheduled task enabled/disabled state
      * the active power scheme and hibernation/fast-startup values
      * individual GUID-based power settings, including hidden processor values
      * optional Windows features (PowerShell 2.0 and Internet Explorer 11)
      * firewall profile enabled state

    AppX removals are reported but cannot be restored automatically because the
    package payload is deleted by Windows. Reinstall those apps from the Store.

    Modes:
      Audit     Read-only. Shows what the manifest contains and whether the
                current system still matches the recorded post-change state.
      DryRun    Shows exactly what would be restored. No system changes.
      Rollback  Restores the recorded values. Requires admin.

    A pre-rollback safety snapshot is written next to the manifest so the
    rollback itself can be reversed manually if necessary.

.PARAMETER BackupPath
    Folder created by Windows-Replication.ps1 (contains manifest.json).
    If omitted, the newest folder under .\ReplicationBackup is used.

.PARAMETER Mode
    Audit (default), DryRun or Rollback.

.PARAMETER Force
    Skip the interactive confirmation in Rollback mode. Required for
    non-interactive use.

.EXAMPLE
    .\Windows-Rollback.ps1 -Mode Audit

.EXAMPLE
    .\Windows-Rollback.ps1 -BackupPath .\ReplicationBackup\PC-20261213-120000 -Mode DryRun

.EXAMPLE
    .\Windows-Rollback.ps1 -Mode Rollback
#>
[CmdletBinding()]
param(
    [string]$BackupPath,

    [ValidateSet('Audit', 'DryRun', 'Rollback')]
    [string]$Mode = 'Audit',

    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:ToolName = 'Windows-Rollback'
$script:ToolVersion = '2.0.0'
$script:RunStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:LogFile = $null
$script:ExitCode = 0
$script:Manifest = $null
$script:ManifestPath = $null
$script:BackupDir = $null

function Write-Log {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK', 'DEBUG')][string]$Level = 'INFO'
    )

    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogFile) {
        try {
            Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
        }
        catch { }
    }

    $color = switch ($Level) {
        'ERROR' { 'Red' }
        'WARN' { 'Yellow' }
        'OK' { 'Green' }
        'DEBUG' { 'DarkGray' }
        default { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin {
    if (-not (Test-IsAdmin)) {
        throw 'Rollback requires an elevated Windows PowerShell session (Run as administrator).'
    }
}

function Initialize-Log {
    $logRoot = Join-Path -Path $PSScriptRoot -ChildPath 'Logs'
    if (-not (Test-Path -LiteralPath $logRoot)) {
        New-Item -ItemType Directory -Path $logRoot -Force | Out-Null
    }
    $script:LogFile = Join-Path $logRoot ('Rollback-{0}.log' -f $script:RunStamp)
}

function Resolve-BackupPath {
    if ($BackupPath) {
        $resolved = Resolve-Path -LiteralPath $BackupPath -ErrorAction Stop
        return $resolved.Path
    }

    $root = Join-Path -Path $PSScriptRoot -ChildPath 'ReplicationBackup'
    if (-not (Test-Path -LiteralPath $root)) {
        throw ("No backup folder was supplied and {0} does not exist." -f $root)
    }

    $latest = Get-ChildItem -LiteralPath $root -Directory -ErrorAction Stop |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1

    if ($null -eq $latest) {
        throw ("No run folders were found under {0}." -f $root)
    }
    return $latest.FullName
}

function ConvertFrom-ManifestValue {
    param(
        $Value,
        [string]$Kind
    )

    if ($null -eq $Value) { return $null }

    switch ($Kind) {
        'Binary' {
            return [byte[]]@($Value | ForEach-Object { [byte]$_ })
        }
        'MultiString' {
            return [string[]]@($Value)
        }
        'DWord' {
            return [int]$Value
        }
        'QWord' {
            return [long]$Value
        }
        default {
            return [string]$Value
        }
    }
}

function Get-RegistryValue {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $result = [pscustomobject]@{
        Existed = $false
        Value   = $null
        Kind    = $null
    }

    if (-not (Test-Path -LiteralPath $Path)) { return $result }

    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($key.GetValueNames() -contains $Name) {
            $result.Existed = $true
            $result.Kind = $key.GetValueKind($Name)
            $result.Value = $key.GetValue(
                $Name,
                $null,
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
            )
        }
    }
    catch { }

    return $result
}

function Test-RegistryValueEqual {
    param($Left, $Right, [string]$Kind)

    if ($null -eq $Left -and $null -eq $Right) { return $true }
    if ($null -eq $Left -or $null -eq $Right) { return $false }

    if ($Kind -eq 'Binary') {
        $leftBytes = [byte[]]$Left
        $rightBytes = [byte[]]$Right
        if ($leftBytes.Length -ne $rightBytes.Length) { return $false }
        for ($i = 0; $i -lt $leftBytes.Length; $i++) {
            if ($leftBytes[$i] -ne $rightBytes[$i]) { return $false }
        }
        return $true
    }

    if ($Kind -eq 'MultiString') {
        $leftArray = @($Left)
        $rightArray = @($Right)
        if ($leftArray.Count -ne $rightArray.Count) { return $false }
        for ($i = 0; $i -lt $leftArray.Count; $i++) {
            if ([string]$leftArray[$i] -ne [string]$rightArray[$i]) { return $false }
        }
        return $true
    }

    return ([string]$Left -eq [string]$Right)
}

function Get-DelayedAutoStart {
    param([string]$ServiceName)

    $keyPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\{0}' -f $ServiceName
    $value = Get-ItemProperty -LiteralPath $keyPath -Name 'DelayedAutoStart' -ErrorAction SilentlyContinue
    if ($null -eq $value) { return $false }
    return ([int]$value.DelayedAutoStart -eq 1)
}

function Get-NormalizedTaskPath {
    param([string]$TaskPath)

    if ([string]::IsNullOrWhiteSpace($TaskPath)) { return '\' }
    if (-not $TaskPath.StartsWith('\')) { $TaskPath = '\' + $TaskPath }
    if (-not $TaskPath.EndsWith('\')) { $TaskPath = $TaskPath + '\' }
    return $TaskPath
}

function Set-ServiceStartType {
    param(
        [string]$Name,
        [string]$StartType,
        [bool]$Delayed
    )

    Set-Service -Name $Name -StartupType $StartType -ErrorAction Stop

    if ($Delayed -and $StartType -eq 'Automatic') {
        & sc.exe config $Name start= delayed-auto *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-Log ("Could not set delayed auto-start for {0}; the service is still Automatic." -f $Name) 'WARN'
        }
    }
}

function Get-ActivePowerSchemeGuid {
    $output = @(& powercfg.exe /getactivescheme)
    $match = [regex]::Match(($output -join ' '), '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})')
    if ($match.Success) { return $match.Groups[1].Value }
    return $null
}

function Get-PowerSettingPath {
    param(
        [string]$SchemeGuid,
        [string]$SubgroupGuid,
        [string]$SettingGuid
    )

    return ('HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\{0}\{1}\{2}' -f $SchemeGuid, $SubgroupGuid, $SettingGuid)
}

function Get-PowerSettingIndices {
    param(
        [string]$SchemeGuid,
        [string]$SubgroupGuid,
        [string]$SettingGuid
    )

    $path = Get-PowerSettingPath -SchemeGuid $SchemeGuid -SubgroupGuid $SubgroupGuid -SettingGuid $SettingGuid
    return [pscustomobject]@{
        Path = $path
        AC   = Get-RegistryValue -Path $path -Name 'ACSettingIndex'
        DC   = Get-RegistryValue -Path $path -Name 'DCSettingIndex'
    }
}

function Read-Manifest {
    $script:ManifestPath = Join-Path $script:BackupDir 'manifest.json'
    if (-not (Test-Path -LiteralPath $script:ManifestPath)) {
        throw ("manifest.json was not found in {0}." -f $script:BackupDir)
    }

    $script:Manifest = Get-Content -LiteralPath $script:ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
    if (-not $script:Manifest.PSObject.Properties['SchemaVersion']) {
        throw 'The manifest does not contain a SchemaVersion.'
    }
    if ([string]$script:Manifest.SchemaVersion -ne '1.0') {
        Write-Log ("Manifest schema {0} is not 1.0; attempting a best-effort restore." -f $script:Manifest.SchemaVersion) 'WARN'
    }

    # Normalize optional properties so a partial or older manifest cannot trip StrictMode.
    foreach ($name in @('CreatedUtc', 'ComputerName', 'Mode', 'Profile')) {
        $property = $script:Manifest.PSObject.Properties[$name]
        if (-not $property -or $null -eq $property.Value) {
            $script:Manifest | Add-Member -NotePropertyName $name -NotePropertyValue '' -Force
        }
    }
    foreach ($name in @('RegistryExports', 'Registry', 'Services', 'Tasks', 'Power', 'OptionalFeatures', 'Appx', 'Firewall', 'Results')) {
        $property = $script:Manifest.PSObject.Properties[$name]
        if (-not $property -or $null -eq $property.Value) {
            $script:Manifest | Add-Member -NotePropertyName $name -NotePropertyValue @() -Force
        }
    }

    Write-Log ("Manifest: {0}" -f $script:ManifestPath) 'INFO'
    Write-Log ("Created: {0} | computer: {1} | mode: {2} | profile: {3}" -f $script:Manifest.CreatedUtc, $script:Manifest.ComputerName, $script:Manifest.Mode, $script:Manifest.Profile) 'INFO'
}

function Get-ManifestCounts {
    $registry = @($script:Manifest.Registry).Count
    $services = @($script:Manifest.Services).Count
    $tasks = @($script:Manifest.Tasks).Count
    $power = @($script:Manifest.Power).Count
    $features = @($script:Manifest.OptionalFeatures).Count
    $firewall = @($script:Manifest.Firewall).Count
    $appx = @($script:Manifest.Appx).Count

    return [pscustomobject]@{
        Registry = $registry
        Services = $services
        Tasks    = $tasks
        Power    = $power
        Features = $features
        Firewall = $firewall
        Appx     = $appx
        Total    = $registry + $services + $tasks + $power + $features + $firewall + $appx
    }
}

function Invoke-Audit {
    $counts = Get-ManifestCounts

    Write-Log ("Registry entries: {0}" -f $counts.Registry) 'INFO'
    Write-Log ("Service entries : {0}" -f $counts.Services) 'INFO'
    Write-Log ("Task entries    : {0}" -f $counts.Tasks) 'INFO'
    Write-Log ("Power entries   : {0}" -f $counts.Power) 'INFO'
    Write-Log ("Feature entries : {0}" -f $counts.Features) 'INFO'
    Write-Log ("Firewall entries: {0}" -f $counts.Firewall) 'INFO'
    Write-Log ("AppX entries    : {0} (not automatically restorable)" -f $counts.Appx) 'INFO'

    if ($counts.Registry -gt 0) {
        Write-Log 'Registry values recorded in the manifest:' 'INFO'
        @($script:Manifest.Registry) |
            Select-Object ItemId, Path, Name, Existed, OldValue |
            Format-Table -AutoSize -Wrap |
            Out-String -Width 220 |
            Write-Host
    }

    if ($counts.Services -gt 0) {
        Write-Log 'Services recorded in the manifest:' 'INFO'
        @($script:Manifest.Services) |
            Select-Object ItemId, Name, OldStartType, OldStatus, OldDelayed |
            Format-Table -AutoSize |
            Out-String -Width 160 |
            Write-Host
    }

    if ($counts.Tasks -gt 0) {
        Write-Log 'Scheduled tasks recorded in the manifest:' 'INFO'
        @($script:Manifest.Tasks) |
            Select-Object ItemId, TaskPath, TaskName, OldState |
            Format-Table -AutoSize -Wrap |
            Out-String -Width 200 |
            Write-Host
    }

    if ($counts.Power -gt 0) {
        Write-Log 'Power settings recorded in the manifest:' 'INFO'
        @($script:Manifest.Power) | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
    }

    if ($counts.Features -gt 0) {
        Write-Log 'Optional features recorded in the manifest:' 'INFO'
        @($script:Manifest.OptionalFeatures) |
            Select-Object ItemId, FeatureName, OldState, NewState |
            Format-Table -AutoSize |
            Out-String -Width 160 |
            Write-Host
    }

    if ($counts.Appx -gt 0) {
        Write-Log 'AppX packages removed (reinstall from the Store if needed):' 'WARN'
        @($script:Manifest.Appx) | Select-Object ItemId, PackageName, Provisioned | Format-Table -AutoSize | Out-String -Width 160 | Write-Host
    }

    Write-Log 'Audit only; no changes were made.' 'OK'
}

function Invoke-DryRun {
    $counts = Get-ManifestCounts
    Write-Log ("Would restore {0} recorded change(s)." -f $counts.Total) 'INFO'

    $rows = New-Object System.Collections.ArrayList

    foreach ($entry in @($script:Manifest.Registry)) {
        $current = Get-RegistryValue -Path $entry.Path -Name $entry.Name
        $currentText = if ($current.Existed) { [string]$current.Value } else { '(not set)' }
        $targetText = if ($entry.Existed) { [string]$entry.OldValue } else { '(remove value)' }
        [void]$rows.Add([pscustomobject]@{
            Kind    = 'Registry'
            Id      = $entry.ItemId
            Target  = ('{0}\{1}' -f $entry.Path, $entry.Name)
            Current = $currentText
            Restore = $targetText
        })
    }

    foreach ($entry in @($script:Manifest.Services)) {
        $service = Get-Service -Name $entry.Name -ErrorAction SilentlyContinue
        $currentText = if ($null -eq $service) { '(missing)' } else { [string]$service.StartType }
        [void]$rows.Add([pscustomobject]@{
            Kind    = 'Service'
            Id      = $entry.ItemId
            Target  = $entry.Name
            Current = $currentText
            Restore = [string]$entry.OldStartType
        })
    }

    foreach ($entry in @($script:Manifest.Tasks)) {
        $taskPath = Get-NormalizedTaskPath ([string]$entry.TaskPath)
        $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $entry.TaskName -ErrorAction SilentlyContinue
        $currentText = if ($null -eq $task) { '(missing)' } else { [string]$task.State }
        [void]$rows.Add([pscustomobject]@{
            Kind    = 'Task'
            Id      = $entry.ItemId
            Target  = ('{0}{1}' -f $taskPath, $entry.TaskName)
            Current = $currentText
            Restore = [string]$entry.OldState
        })
    }

    foreach ($entry in @($script:Manifest.Power)) {
        if ($entry.Kind -eq 'PowerPlan') {
            [void]$rows.Add([pscustomobject]@{
                Kind    = 'PowerPlan'
                Id      = $entry.ItemId
                Target  = 'Active power scheme'
                Current = [string](Get-ActivePowerSchemeGuid)
                Restore = [string]$entry.OldSchemeGuid
            })
        }
        elseif ($entry.Kind -eq 'Hibernate') {
            [void]$rows.Add([pscustomobject]@{
                Kind    = 'Hibernate'
                Id      = $entry.ItemId
                Target  = 'HibernateEnabled'
                Current = 'see registry'
                Restore = [string]$entry.OldHibernate
            })
        }
        elseif ($entry.Kind -eq 'PowerSetting') {
            $scheme = [string]$entry.SchemeGuid
            if ([string]::IsNullOrWhiteSpace($scheme)) { $scheme = Get-ActivePowerSchemeGuid }
            $indices = Get-PowerSettingIndices -SchemeGuid $scheme -SubgroupGuid ([string]$entry.SubgroupGuid) -SettingGuid ([string]$entry.SettingGuid)
            $currentText = 'AC={0}; DC={1}' -f $(if ($indices.AC.Existed) { [string]$indices.AC.Value } else { '(not set)' }), $(if ($indices.DC.Existed) { [string]$indices.DC.Value } else { '(not set)' })
            $restoreText = 'AC={0}; DC={1}' -f $(if ($entry.OldAcExisted) { [string]$entry.OldAc } else { '(remove)' }), $(if ($entry.OldDcExisted) { [string]$entry.OldDc } else { '(remove)' })
            [void]$rows.Add([pscustomobject]@{
                Kind    = 'PowerSetting'
                Id      = $entry.ItemId
                Target  = ('{0}\{1}' -f $entry.SubgroupGuid, $entry.SettingGuid)
                Current = $currentText
                Restore = $restoreText
            })
        }
    }

    foreach ($entry in @($script:Manifest.OptionalFeatures)) {
        $feature = $null
        try { $feature = Get-WindowsOptionalFeature -Online -FeatureName ([string]$entry.FeatureName) -ErrorAction Stop } catch { }
        $currentText = if ($null -eq $feature) { '(missing)' } else { [string]$feature.State }
        [void]$rows.Add([pscustomobject]@{
            Kind    = 'OptionalFeature'
            Id      = $entry.ItemId
            Target  = [string]$entry.FeatureName
            Current = $currentText
            Restore = [string]$entry.OldState
        })
    }

    foreach ($entry in @($script:Manifest.Firewall)) {
        [void]$rows.Add([pscustomobject]@{
            Kind    = 'Firewall'
            Id      = $entry.ItemId
            Target  = 'Firewall profiles'
            Current = 'see current profiles'
            Restore = (($entry.OldProfiles | ForEach-Object { '{0}={1}' -f $_.Name, $_.Enabled }) -join '; ')
        })
    }

    foreach ($entry in @($script:Manifest.Appx)) {
        [void]$rows.Add([pscustomobject]@{
            Kind    = 'Appx'
            Id      = $entry.ItemId
            Target  = $entry.PackageName
            Current = 'removed'
            Restore = 'manual reinstall (not automatic)'
        })
    }

    $rows | Select-Object Kind, Id, Target, Current, Restore | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    Write-Log 'Dry run only; no changes were made.' 'OK'
}

function Save-SafetySnapshot {
    $snapshot = [ordered]@{
        SchemaVersion = '1.0'
        Tool          = $script:ToolName
        ToolVersion   = $script:ToolVersion
        CreatedUtc    = (Get-Date).ToUniversalTime().ToString('o')
        SourceManifest = $script:ManifestPath
        Registry      = @()
        Services      = @()
        Tasks         = @()
        Power         = [ordered]@{
            ActiveScheme    = Get-ActivePowerSchemeGuid
            Hibernate       = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name 'HibernateEnabled'
            FastStartup     = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled'
            PowerSettings   = @()
        }
        OptionalFeatures = @()
        Firewall      = @()
    }

    $registryRows = New-Object System.Collections.ArrayList
    foreach ($entry in @($script:Manifest.Registry)) {
        $current = Get-RegistryValue -Path $entry.Path -Name $entry.Name
        [void]$registryRows.Add([pscustomobject]@{
            Path     = $entry.Path
            Name     = $entry.Name
            Existed  = [bool]$current.Existed
            Value    = $current.Value
            Kind     = [string]$current.Kind
        })
    }
    $snapshot.Registry = @($registryRows.ToArray())

    $serviceRows = New-Object System.Collections.ArrayList
    foreach ($entry in @($script:Manifest.Services)) {
        $service = Get-Service -Name $entry.Name -ErrorAction SilentlyContinue
        if ($null -ne $service) {
            [void]$serviceRows.Add([pscustomobject]@{
                Name       = $entry.Name
                StartType  = [string]$service.StartType
                Status     = [string]$service.Status
                Delayed    = (Get-DelayedAutoStart -ServiceName $entry.Name)
            })
        }
    }
    $snapshot.Services = @($serviceRows.ToArray())

    $taskRows = New-Object System.Collections.ArrayList
    foreach ($entry in @($script:Manifest.Tasks)) {
        $taskPath = Get-NormalizedTaskPath ([string]$entry.TaskPath)
        $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $entry.TaskName -ErrorAction SilentlyContinue
        if ($null -ne $task) {
            [void]$taskRows.Add([pscustomobject]@{
                TaskPath = $taskPath
                TaskName = $entry.TaskName
                State    = [string]$task.State
            })
        }
    }
    $snapshot.Tasks = @($taskRows.ToArray())

    $powerRows = New-Object System.Collections.ArrayList
    foreach ($entry in @($script:Manifest.Power)) {
        if ($entry.Kind -ne 'PowerSetting') { continue }
        $scheme = [string]$entry.SchemeGuid
        if ([string]::IsNullOrWhiteSpace($scheme)) { $scheme = Get-ActivePowerSchemeGuid }
        $indices = Get-PowerSettingIndices -SchemeGuid $scheme -SubgroupGuid ([string]$entry.SubgroupGuid) -SettingGuid ([string]$entry.SettingGuid)
        [void]$powerRows.Add([pscustomobject]@{
            SchemeGuid   = $scheme
            SubgroupGuid = [string]$entry.SubgroupGuid
            SettingGuid  = [string]$entry.SettingGuid
            AC           = if ($indices.AC.Existed) { [int]$indices.AC.Value } else { $null }
            ACExisted    = [bool]$indices.AC.Existed
            DC           = if ($indices.DC.Existed) { [int]$indices.DC.Value } else { $null }
            DCExisted    = [bool]$indices.DC.Existed
        })
    }
    $snapshot.Power.PowerSettings = @($powerRows.ToArray())

    $featureRows = New-Object System.Collections.ArrayList
    foreach ($entry in @($script:Manifest.OptionalFeatures)) {
        $feature = $null
        try { $feature = Get-WindowsOptionalFeature -Online -FeatureName ([string]$entry.FeatureName) -ErrorAction Stop } catch { }
        if ($null -ne $feature) {
            [void]$featureRows.Add([pscustomobject]@{
                FeatureName = [string]$entry.FeatureName
                State       = [string]$feature.State
            })
        }
    }
    $snapshot.OptionalFeatures = @($featureRows.ToArray())

    $firewallRows = New-Object System.Collections.ArrayList
    try {
        foreach ($profile in @(Get-NetFirewallProfile -ErrorAction Stop)) {
            [void]$firewallRows.Add([pscustomobject]@{
                Name    = [string]$profile.Name
                Enabled = [bool]$profile.Enabled
            })
        }
    }
    catch { }
    $snapshot.Firewall = @($firewallRows.ToArray())

    $file = Join-Path $script:BackupDir ('PreRollback-{0}.json' -f $script:RunStamp)
    $snapshot | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $file -Encoding UTF8
    Write-Log ("Pre-rollback safety snapshot written: {0}" -f $file) 'OK'
}

function Restore-RegistryEntry {
    param($Entry)

    if ($Entry.Existed) {
        if (-not (Test-Path -LiteralPath $Entry.Path)) {
            New-Item -Path $Entry.Path -Force | Out-Null
        }
        $value = ConvertFrom-ManifestValue -Value $Entry.OldValue -Kind ([string]$Entry.Kind)
        Set-ItemProperty -LiteralPath $Entry.Path -Name $Entry.Name -Value $value -Type ([string]$Entry.Kind) -ErrorAction Stop
    }
    else {
        $current = Get-RegistryValue -Path $Entry.Path -Name $Entry.Name
        if ($current.Existed) {
            Remove-ItemProperty -LiteralPath $Entry.Path -Name $Entry.Name -ErrorAction Stop
        }
    }
}

function Test-RegistryEntryRestored {
    param($Entry)

    $current = Get-RegistryValue -Path $Entry.Path -Name $Entry.Name
    if ($Entry.Existed) {
        return [bool]($current.Existed -and (Test-RegistryValueEqual -Left $current.Value -Right (ConvertFrom-ManifestValue -Value $Entry.OldValue -Kind ([string]$Entry.Kind)) -Kind ([string]$Entry.Kind)))
    }
    return (-not $current.Existed)
}

function Invoke-Rollback {
    Assert-Admin

    $counts = Get-ManifestCounts
    if ($counts.Total -eq 0) {
        Write-Log 'The manifest contains no changes to restore.' 'WARN'
        return
    }

    if (-not $Force) {
        try {
            $answer = Read-Host ("Restore {0} recorded change(s) from {1}? [y/N]" -f $counts.Total, $script:BackupDir)
        }
        catch {
            throw 'Confirmation could not be read. Re-run with -Force for non-interactive use.'
        }
        if ($answer -notmatch '^(y|yes)$') {
            Write-Log 'Rollback cancelled by the user.' 'WARN'
            return
        }
    }

    Save-SafetySnapshot

    $results = New-Object System.Collections.ArrayList

    foreach ($entry in @($script:Manifest.Registry)) {
        try {
            Restore-RegistryEntry -Entry $entry
            $ok = Test-RegistryEntryRestored -Entry $entry
            if (-not $ok) { throw 'Verification failed after restoring the registry value.' }
            [void]$results.Add([pscustomobject]@{ Kind = 'Registry'; Id = $entry.ItemId; Target = ('{0}\{1}' -f $entry.Path, $entry.Name); Status = 'Restored'; Detail = '' })
            Write-Log ("Restored registry {0}\{1}" -f $entry.Path, $entry.Name) 'OK'
        }
        catch {
            [void]$results.Add([pscustomobject]@{ Kind = 'Registry'; Id = $entry.ItemId; Target = ('{0}\{1}' -f $entry.Path, $entry.Name); Status = 'Failed'; Detail = $_.Exception.Message })
            Write-Log ("Failed to restore registry {0}\{1}: {2}" -f $entry.Path, $entry.Name, $_.Exception.Message) 'ERROR'
            $script:ExitCode = 1
        }
    }

    foreach ($entry in @($script:Manifest.Services)) {
        try {
            $service = Get-Service -Name $entry.Name -ErrorAction SilentlyContinue
            if ($null -eq $service) {
                [void]$results.Add([pscustomobject]@{ Kind = 'Service'; Id = $entry.ItemId; Target = $entry.Name; Status = 'NotApplicable'; Detail = 'Service no longer exists.' })
                Write-Log ("Service {0} no longer exists; skipped." -f $entry.Name) 'WARN'
                continue
            }

            Set-ServiceStartType -Name $entry.Name -StartType ([string]$entry.OldStartType) -Delayed ([bool]$entry.OldDelayed)
            if ([string]$entry.OldStatus -eq 'Running') {
                Start-Service -Name $entry.Name -ErrorAction SilentlyContinue
            }

            $after = Get-Service -Name $entry.Name -ErrorAction Stop
            if ($after.StartType -ne [string]$entry.OldStartType) {
                throw ("Start type is {0}, expected {1}." -f $after.StartType, $entry.OldStartType)
            }

            [void]$results.Add([pscustomobject]@{ Kind = 'Service'; Id = $entry.ItemId; Target = $entry.Name; Status = 'Restored'; Detail = '' })
            Write-Log ("Restored service {0} to {1}" -f $entry.Name, $entry.OldStartType) 'OK'
        }
        catch {
            [void]$results.Add([pscustomobject]@{ Kind = 'Service'; Id = $entry.ItemId; Target = $entry.Name; Status = 'Failed'; Detail = $_.Exception.Message })
            Write-Log ("Failed to restore service {0}: {1}" -f $entry.Name, $_.Exception.Message) 'ERROR'
            $script:ExitCode = 1
        }
    }

    foreach ($entry in @($script:Manifest.Tasks)) {
        try {
            $taskPath = Get-NormalizedTaskPath ([string]$entry.TaskPath)
            $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $entry.TaskName -ErrorAction SilentlyContinue
            if ($null -eq $task) {
                [void]$results.Add([pscustomobject]@{ Kind = 'Task'; Id = $entry.ItemId; Target = ('{0}{1}' -f $taskPath, $entry.TaskName); Status = 'NotApplicable'; Detail = 'Task no longer exists.' })
                Write-Log ("Task {0}{1} no longer exists; skipped." -f $taskPath, $entry.TaskName) 'WARN'
                continue
            }

            if ([string]$entry.OldState -eq 'Disabled') {
                Disable-ScheduledTask -TaskPath $taskPath -TaskName $entry.TaskName -ErrorAction Stop | Out-Null
            }
            else {
                Enable-ScheduledTask -TaskPath $taskPath -TaskName $entry.TaskName -ErrorAction Stop | Out-Null
            }

            $after = Get-ScheduledTask -TaskPath $taskPath -TaskName $entry.TaskName -ErrorAction Stop
            if ([string]$entry.OldState -eq 'Disabled' -and $after.State -ne 'Disabled') {
                throw 'Task is not disabled.'
            }
            if ([string]$entry.OldState -ne 'Disabled' -and $after.State -eq 'Disabled') {
                throw 'Task is still disabled.'
            }

            [void]$results.Add([pscustomobject]@{ Kind = 'Task'; Id = $entry.ItemId; Target = ('{0}{1}' -f $taskPath, $entry.TaskName); Status = 'Restored'; Detail = '' })
            Write-Log ("Restored task {0}{1}" -f $taskPath, $entry.TaskName) 'OK'
        }
        catch {
            [void]$results.Add([pscustomobject]@{ Kind = 'Task'; Id = $entry.ItemId; Target = ('{0}{1}' -f $entry.TaskPath, $entry.TaskName); Status = 'Failed'; Detail = $_.Exception.Message })
            Write-Log ("Failed to restore task {0}{1}: {2}" -f $entry.TaskPath, $entry.TaskName, $_.Exception.Message) 'ERROR'
            $script:ExitCode = 1
        }
    }

    foreach ($entry in @($script:Manifest.Power)) {
        try {
            if ($entry.Kind -eq 'PowerPlan') {
                if ($entry.OldSchemeGuid) {
                    & powercfg.exe /setactive $entry.OldSchemeGuid
                    if ($LASTEXITCODE -ne 0) { throw 'powercfg /setactive failed.' }
                    $active = Get-ActivePowerSchemeGuid
                    if ($active -ne [string]$entry.OldSchemeGuid) { throw 'Active power scheme did not change.' }
                }
                [void]$results.Add([pscustomobject]@{ Kind = 'PowerPlan'; Id = $entry.ItemId; Target = 'Active power scheme'; Status = 'Restored'; Detail = [string]$entry.OldSchemeGuid })
                Write-Log ("Restored power scheme {0}" -f $entry.OldSchemeGuid) 'OK'
            }
            elseif ($entry.Kind -eq 'Hibernate') {
                if ($null -ne $entry.OldHibernate) {
                    if ([int]$entry.OldHibernate -eq 1) {
                        & powercfg.exe /hibernate on
                        if ($LASTEXITCODE -ne 0) { throw 'powercfg /hibernate on failed.' }
                    }
                    else {
                        & powercfg.exe /hibernate off
                        if ($LASTEXITCODE -ne 0) { throw 'powercfg /hibernate off failed.' }
                    }
                }

                if ($null -ne $entry.OldFastStartup -and $entry.OldFastStartupKind) {
                    Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -Value ([int]$entry.OldFastStartup) -Type ([string]$entry.OldFastStartupKind) -ErrorAction Stop
                }

                [void]$results.Add([pscustomobject]@{ Kind = 'Hibernate'; Id = $entry.ItemId; Target = 'Hibernate/fast startup'; Status = 'Restored'; Detail = '' })
                Write-Log 'Restored hibernation and fast-startup values.' 'OK'
            }
            elseif ($entry.Kind -eq 'PowerSetting') {
                $scheme = [string]$entry.SchemeGuid
                if ([string]::IsNullOrWhiteSpace($scheme)) { $scheme = Get-ActivePowerSchemeGuid }
                if ([string]::IsNullOrWhiteSpace($scheme)) { throw 'No power scheme is available for the restore.' }

                $path = Get-PowerSettingPath -SchemeGuid $scheme -SubgroupGuid ([string]$entry.SubgroupGuid) -SettingGuid ([string]$entry.SettingGuid)

                if ([bool]$entry.OldAcExisted) {
                    & powercfg.exe /setacvalueindex $scheme ([string]$entry.SubgroupGuid) ([string]$entry.SettingGuid) ([int]$entry.OldAc) *> $null
                    if ($LASTEXITCODE -ne 0) { throw 'powercfg /setacvalueindex failed during rollback.' }
                }
                else {
                    $currentAc = Get-RegistryValue -Path $path -Name 'ACSettingIndex'
                    if ($currentAc.Existed) { Remove-ItemProperty -LiteralPath $path -Name 'ACSettingIndex' -ErrorAction Stop }
                }

                if ([bool]$entry.OldDcExisted) {
                    & powercfg.exe /setdcvalueindex $scheme ([string]$entry.SubgroupGuid) ([string]$entry.SettingGuid) ([int]$entry.OldDc) *> $null
                    if ($LASTEXITCODE -ne 0) { throw 'powercfg /setdcvalueindex failed during rollback.' }
                }
                else {
                    $currentDc = Get-RegistryValue -Path $path -Name 'DCSettingIndex'
                    if ($currentDc.Existed) { Remove-ItemProperty -LiteralPath $path -Name 'DCSettingIndex' -ErrorAction Stop }
                }

                & powercfg.exe /setactive $scheme *> $null
                if ($LASTEXITCODE -ne 0) { throw 'powercfg /setactive failed during rollback.' }

                $after = Get-PowerSettingIndices -SchemeGuid $scheme -SubgroupGuid ([string]$entry.SubgroupGuid) -SettingGuid ([string]$entry.SettingGuid)
                if ([bool]$entry.OldAcExisted) {
                    if (-not $after.AC.Existed -or [int]$after.AC.Value -ne [int]$entry.OldAc) { throw 'AC power value did not restore.' }
                }
                elseif ($after.AC.Existed) { throw 'AC power value should have been removed.' }
                if ([bool]$entry.OldDcExisted) {
                    if (-not $after.DC.Existed -or [int]$after.DC.Value -ne [int]$entry.OldDc) { throw 'DC power value did not restore.' }
                }
                elseif ($after.DC.Existed) { throw 'DC power value should have been removed.' }

                [void]$results.Add([pscustomobject]@{ Kind = 'PowerSetting'; Id = $entry.ItemId; Target = ('{0}\{1}' -f $entry.SubgroupGuid, $entry.SettingGuid); Status = 'Restored'; Detail = '' })
                Write-Log ("Restored power setting {0}\{1}" -f $entry.SubgroupGuid, $entry.SettingGuid) 'OK'
            }
        }
        catch {
            [void]$results.Add([pscustomobject]@{ Kind = 'Power'; Id = $entry.ItemId; Target = 'Power setting'; Status = 'Failed'; Detail = $_.Exception.Message })
            Write-Log ("Failed to restore power setting: {0}" -f $_.Exception.Message) 'ERROR'
            $script:ExitCode = 1
        }
    }

    foreach ($entry in @($script:Manifest.OptionalFeatures)) {
        try {
            $feature = $null
            try { $feature = Get-WindowsOptionalFeature -Online -FeatureName ([string]$entry.FeatureName) -ErrorAction Stop } catch { }
            if ($null -eq $feature) {
                [void]$results.Add([pscustomobject]@{ Kind = 'OptionalFeature'; Id = $entry.ItemId; Target = [string]$entry.FeatureName; Status = 'NotApplicable'; Detail = 'Optional feature no longer exists.' })
                Write-Log ("Optional feature {0} no longer exists; skipped." -f $entry.FeatureName) 'WARN'
                continue
            }

            $oldState = [string]$entry.OldState
            if ($oldState -eq 'Enabled') {
                Enable-WindowsOptionalFeature -Online -FeatureName ([string]$entry.FeatureName) -All -NoRestart -ErrorAction Stop | Out-Null
            }
            elseif ($oldState -eq 'Disabled') {
                Disable-WindowsOptionalFeature -Online -FeatureName ([string]$entry.FeatureName) -NoRestart -ErrorAction Stop | Out-Null
            }
            else {
                [void]$results.Add([pscustomobject]@{ Kind = 'OptionalFeature'; Id = $entry.ItemId; Target = [string]$entry.FeatureName; Status = 'Manual'; Detail = ("Original state was {0}; restore it manually." -f $oldState) })
                Write-Log ("Optional feature {0} had state {1}; restore it manually." -f $entry.FeatureName, $oldState) 'WARN'
                continue
            }

            $after = Get-WindowsOptionalFeature -Online -FeatureName ([string]$entry.FeatureName) -ErrorAction Stop
            if ($after.State -ne $oldState -and $after.State -notmatch 'Pending') {
                throw ("Feature state is {0}, expected {1}." -f $after.State, $oldState)
            }

            [void]$results.Add([pscustomobject]@{ Kind = 'OptionalFeature'; Id = $entry.ItemId; Target = [string]$entry.FeatureName; Status = 'Restored'; Detail = '' })
            Write-Log ("Restored optional feature {0} to {1}" -f $entry.FeatureName, $oldState) 'OK'
        }
        catch {
            [void]$results.Add([pscustomobject]@{ Kind = 'OptionalFeature'; Id = $entry.ItemId; Target = [string]$entry.FeatureName; Status = 'Failed'; Detail = $_.Exception.Message })
            Write-Log ("Failed to restore optional feature {0}: {1}" -f $entry.FeatureName, $_.Exception.Message) 'ERROR'
            $script:ExitCode = 1
        }
    }

    foreach ($entry in @($script:Manifest.Firewall)) {
        try {
            foreach ($profile in @($entry.OldProfiles)) {
                Set-NetFirewallProfile -Profile ([string]$profile.Name) -Enabled ([bool]$profile.Enabled) -ErrorAction Stop
            }
            [void]$results.Add([pscustomobject]@{ Kind = 'Firewall'; Id = $entry.ItemId; Target = 'Firewall profiles'; Status = 'Restored'; Detail = '' })
            Write-Log 'Restored firewall profile states.' 'OK'
        }
        catch {
            [void]$results.Add([pscustomobject]@{ Kind = 'Firewall'; Id = $entry.ItemId; Target = 'Firewall profiles'; Status = 'Failed'; Detail = $_.Exception.Message })
            Write-Log ("Failed to restore firewall profiles: {0}" -f $_.Exception.Message) 'ERROR'
            $script:ExitCode = 1
        }
    }

    foreach ($entry in @($script:Manifest.Appx)) {
        [void]$results.Add([pscustomobject]@{
            Kind   = 'Appx'
            Id     = $entry.ItemId
            Target = $entry.PackageName
            Status = 'Manual'
            Detail = 'Windows deleted the package payload. Reinstall from the Microsoft Store if required.'
        })
        Write-Log ("AppX {0} was removed and is not restorable automatically." -f $entry.PackageName) 'WARN'
    }

    $report = [ordered]@{
        SchemaVersion = '1.0'
        Tool          = $script:ToolName
        ToolVersion   = $script:ToolVersion
        CreatedUtc    = (Get-Date).ToUniversalTime().ToString('o')
        SourceManifest = $script:ManifestPath
        Results       = @($results.ToArray())
    }
    $reportPath = Join-Path $script:BackupDir ('Rollback-Report-{0}.json' -f $script:RunStamp)
    $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $reportPath -Encoding UTF8

    $failed = @($results | Where-Object { $_.Status -eq 'Failed' })
    $manual = @($results | Where-Object { $_.Status -eq 'Manual' })
    $level = if ($failed.Count -gt 0) { 'ERROR' } else { 'OK' }
    Write-Log ("Rollback summary: restored={0}, manual={1}, failed={2}" -f @($results | Where-Object { $_.Status -eq 'Restored' }).Count, $manual.Count, $failed.Count) $level
    Write-Log ("Rollback report written: {0}" -f $reportPath) 'INFO'
    if ($failed.Count -gt 0) { $script:ExitCode = 1 }
}

# ============================================================================
# Entry point
# ============================================================================

try {
    Initialize-Log
    $script:BackupDir = Resolve-BackupPath
    Read-Manifest

    switch ($Mode) {
        'Audit' { Invoke-Audit }
        'DryRun' { Invoke-DryRun }
        'Rollback' { Invoke-Rollback }
    }
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    Write-Log $_.ScriptStackTrace 'DEBUG'
    $script:ExitCode = 2
}

exit $script:ExitCode
