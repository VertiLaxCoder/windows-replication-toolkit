#Requires -Version 5.1
<#
.SYNOPSIS
    Replicates a reviewed, portable subset of a Windows 10 configuration.

.DESCRIPTION
    Applies privacy, shell, task, service, network and performance settings taken
    from a read-only audit of a Windows 10 Pro 22H2 reference machine. The script
    is idempotent, backs up every value it changes, and deliberately excludes
    security-degrading, hardware-specific and personal configuration.

    Power replication uses the Windows power-setting GUIDs rather than localized
    names. It reproduces the active plan's processor, core-parking, storage, PCIe,
    USB, sleep, display and button values, including settings hidden from the
    Control Panel. Laptop power changes require -Force. Voltage, current, thermal
    limits and overclocking are never touched.

    Modes:
      Audit   Read-only. Reports current state, target state, security checks and
              startup/task/component inventories.
      DryRun  Shows exactly what would change. Writes no system configuration.
      Apply   Backs up, applies and verifies the selected settings. Requires admin.
      Verify  Re-reads the selected settings and reports matches/mismatches.
      List    Lists available settings and categories. Makes no system changes.

    Profiles:
      Safe      Privacy, search, shell, telemetry tasks and safe service trims.
      Balanced  Safe + appearance, power plan, hidden power values, hibernation
                off, HAGS, GameDVR, diagnostics services and longer paths.
      Full      Balanced + extended service/task trims and optional
                OneDrive/location/RDP hardening. Debloat still requires
                -IncludeDebloat.

.PARAMETER Mode
    Audit (default), DryRun, Apply, Verify or List.

.PARAMETER Profile
    Safe, Balanced or Full. Ignored when -Categories, -All or -Interactive is used.

.PARAMETER Categories
    One or more category names: Privacy, Shell, Storage, Network, Performance,
    Services, Tasks, Developer, Debloat, Repair. Selecting Debloat or Repair
    explicitly overrides the normal safety exclusions, but Apply still requires
    -Force.

.PARAMETER All
    Select every replicable category for the current profile scope. Debloat is
    excluded unless -IncludeDebloat is also supplied; Repair is always excluded.

.PARAMETER Complete
    Select every category, including Debloat and Repair, in one run. This is the
    broadest selection the toolkit offers. Apply still requires -Force and should
    only be used after reviewing -Mode DryRun -Complete.

.PARAMETER Interactive
    Prompt once per category before selecting items.

.PARAMETER IncludeDebloat
    Add the Debloat category (removes a small list of consumer AppX packages).

.PARAMETER Repair
    Add the Repair category. This fixes known harmful settings (Defender real-time
    protection, Windows Update auto-update, UAC and firewall) instead of copying
    the reference machine. Requires -Force when applying.

.PARAMETER SkipRestorePoint
    Do not attempt Checkpoint-Computer before applying changes.

.PARAMETER Force
    Required for Debloat/Repair in Apply mode. Also permits the power plan and
    hibernation changes on laptops (normally skipped).

.PARAMETER BackupRoot
    Root folder for per-run backup manifests. Default: .\ReplicationBackup

.PARAMETER LogRoot
    Folder for logs and audit/verify reports. Default: .\Logs

.EXAMPLE
    .\Windows-Replication.ps1 -Mode Audit

.EXAMPLE
    .\Windows-Replication.ps1 -Mode DryRun -Profile Balanced

.EXAMPLE
    .\Windows-Replication.ps1 -Mode Apply -Profile Safe

.EXAMPLE
    .\Windows-Replication.ps1 -Mode Apply -Categories Privacy,Services -Force

.EXAMPLE
    .\Windows-Replication.ps1 -Mode Verify -Profile Safe

.NOTES
    Version : 2.0.0
    Target  : Windows 10 2004+ / Windows 11, Windows PowerShell 5.1
    Safety  : Never changes Defender, firewall, UAC or Windows Update during a
              normal replication run. Those are handled only by the opt-in Repair
              category, which restores protective defaults.

    Rollback: .\Windows-Rollback.ps1 -BackupPath <folder created by Apply>
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Audit', 'DryRun', 'Apply', 'Verify', 'List')]
    [string]$Mode = 'Audit',

    [ValidateSet('Safe', 'Balanced', 'Full')]
    [string]$Profile = 'Safe',

    [string[]]$Categories = @(),

    [switch]$All,
    [switch]$Complete,
    [switch]$Interactive,
    [switch]$IncludeDebloat,
    [switch]$Repair,
    [switch]$SkipRestorePoint,
    [switch]$Force,

    [string]$BackupRoot = '',
    [string]$LogRoot = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# $PSScriptRoot is not populated while CmdletBinding parameter defaults are
# evaluated, so resolve the default folders here instead.
if ([string]::IsNullOrWhiteSpace($BackupRoot)) {
    $BackupRoot = Join-Path -Path $PSScriptRoot -ChildPath 'ReplicationBackup'
}
if ([string]::IsNullOrWhiteSpace($LogRoot)) {
    $LogRoot = Join-Path -Path $PSScriptRoot -ChildPath 'Logs'
}

# -File invocation passes "A,B" as one string; normalize comma-separated
# category lists so both PowerShell and cmd.exe callers behave the same.
if ($Categories.Count -gt 0) {
    $Categories = @($Categories |
        ForEach-Object { [string]$_ -split ',' } |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ })
}

$script:ToolName = 'Windows-Replication'
$script:ToolVersion = '2.0.0'
$script:RunStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:LogFile = $null
$script:BackupDir = $null
$script:OS = $null
$script:Hardware = $null
$script:RestorePoint = $null
$script:ExitCode = 0
$script:ForceRequested = [bool]$Force
$script:ExportedKeys = @{}
$script:RegistryExports = New-Object System.Collections.ArrayList
$script:BackupRegistry = New-Object System.Collections.ArrayList
$script:BackupServices = New-Object System.Collections.ArrayList
$script:BackupTasks = New-Object System.Collections.ArrayList
$script:BackupPower = New-Object System.Collections.ArrayList
$script:BackupFeatures = New-Object System.Collections.ArrayList
$script:BackupAppx = New-Object System.Collections.ArrayList
$script:BackupFirewall = New-Object System.Collections.ArrayList
$script:Results = New-Object System.Collections.ArrayList
$script:ProvisionedPackages = @()
$script:ProvisionedPackagesLoaded = $false

$script:CategoryOrder = @('Privacy', 'Shell', 'Storage', 'Network', 'Performance', 'Services', 'Tasks', 'Developer', 'Debloat', 'Repair')

# ============================================================================
# Logging and platform helpers
# ============================================================================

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
        catch {
            # Logging must never abort the run.
        }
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
        throw 'This mode requires an elevated Windows PowerShell session (Run as administrator).'
    }
}

function Initialize-Log {
    if (-not (Test-Path -LiteralPath $LogRoot)) {
        New-Item -ItemType Directory -Path $LogRoot -Force | Out-Null
    }
    $script:LogFile = Join-Path $LogRoot ('Replication-{0}.log' -f $script:RunStamp)
}

function Get-OSInfo {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop

    return [pscustomobject]@{
        Caption          = [string]$os.Caption
        Version          = [string]$os.Version
        Build            = [int]$os.BuildNumber
        UBR              = [int]$cv.UBR
        DisplayVersion   = [string]$cv.DisplayVersion
        EditionID        = [string]$cv.EditionID
        InstallationType = [string]$cv.InstallationType
        Architecture     = [string]$os.OSArchitecture
        PSVersion        = $PSVersionTable.PSVersion.ToString()
        IsAdmin          = Test-IsAdmin
    }
}

function Get-HardwareContext {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $battery = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue)
    $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty Name)

    return [pscustomobject]@{
        Manufacturer = [string]$cs.Manufacturer
        Model        = [string]$cs.Model
        TotalRAMGB   = [math]::Round(($cs.TotalPhysicalMemory / 1GB), 1)
        IsLaptop     = [bool]($cs.PCSystemType -eq 2 -or $battery.Count -gt 0)
        DomainJoined = [bool]$cs.PartOfDomain
        GPUs         = $gpus
    }
}

function Format-SettingValue {
    param($Value)

    if ($null -eq $Value) { return '(not set)' }
    if ($Value -is [byte[]]) {
        return (($Value | ForEach-Object { $_.ToString('X2') }) -join ' ')
    }
    if ($Value -is [array]) { return ($Value -join '; ') }
    return [string]$Value
}

# ============================================================================
# Setting definitions
# ============================================================================

function New-Setting {
    param([hashtable]$Definition)

    $defaults = @{
        Id             = ''
        Category       = ''
        Kind           = 'Registry'
        Path           = ''
        Name           = ''
        ValueType      = 'DWord'
        Value          = $null
        TaskPath       = ''
        TaskName       = ''
        SubgroupGuid   = ''
        SettingGuid    = ''
        ACValue        = $null
        DCValue        = $null
        FeatureName    = ''
        Risk           = 'Low'
        Profiles       = @('Safe', 'Balanced', 'Full')
        Title          = ''
        Reboot         = $false
        StopIfRunning  = $false
        Action         = 'Set'
    }

    foreach ($key in $Definition.Keys) {
        if (-not $defaults.ContainsKey($key)) {
            throw "Unknown setting property '$key' in setting definition."
        }
        $defaults[$key] = $Definition[$key]
    }

    if (-not $defaults.Id) { throw 'A setting definition is missing Id.' }
    if (-not $defaults.Category) { throw "Setting $($defaults.Id) is missing Category." }
    if ($defaults.Kind -eq 'PowerSetting' -and (-not $defaults.SubgroupGuid -or -not $defaults.SettingGuid)) {
        throw "Power setting $($defaults.Id) is missing a subgroup or setting GUID."
    }
    if ($defaults.Kind -eq 'OptionalFeature' -and -not $defaults.FeatureName) {
        throw "Optional feature $($defaults.Id) is missing FeatureName."
    }

    return [pscustomobject]$defaults
}

function New-PowerSetting {
    param(
        [string]$Id,
        [string]$SubgroupGuid,
        [string]$SettingGuid,
        [int]$ACValue,
        [int]$DCValue,
        [string]$Risk,
        [string]$Title
    )

    return New-Setting @{
        Id           = $Id
        Category     = 'Performance'
        Kind         = 'PowerSetting'
        SubgroupGuid = $SubgroupGuid
        SettingGuid  = $SettingGuid
        ACValue      = $ACValue
        DCValue      = $DCValue
        Profiles     = @('Balanced', 'Full')
        Risk         = $Risk
        Title        = $Title
    }
}

$script:Settings = @(

    # ---------------------------------------------------------------- Privacy
    New-Setting @{ Id = 'PRIV-01'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'AllowTelemetry'; Value = 0; Title = 'Set diagnostic data to the minimum allowed level' }
    New-Setting @{ Id = 'PRIV-02'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection'; Name = 'AllowTelemetry'; Value = 0; Title = 'Set legacy diagnostic data policy to minimum' }
    New-Setting @{ Id = 'PRIV-03'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo'; Name = 'Enabled'; Value = 0; Title = 'Disable advertising ID' }
    New-Setting @{ Id = 'PRIV-04'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy'; Name = 'TailoredExperiencesWithDiagnosticDataEnabled'; Value = 0; Title = 'Disable tailored experiences based on diagnostic data' }
    New-Setting @{ Id = 'PRIV-05'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Siuf\Rules'; Name = 'NumberOfSIUFInPeriod'; Value = 0; Title = 'Disable feedback prompts' }
    New-Setting @{ Id = 'PRIV-06'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'DoNotShowFeedbackNotifications'; Value = 1; Title = 'Suppress feedback notifications (policy)' }
    New-Setting @{ Id = 'PRIV-07'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SilentInstalledAppsEnabled'; Value = 0; Title = 'Stop silent installation of suggested apps' }
    New-Setting @{ Id = 'PRIV-08'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SystemPaneSuggestionsEnabled'; Value = 0; Title = 'Disable Start menu suggestions' }
    New-Setting @{ Id = 'PRIV-09'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SoftLandingEnabled'; Value = 0; Title = 'Disable Windows tips and soft landing content' }
    New-Setting @{ Id = 'PRIV-10'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'PreInstalledAppsEnabled'; Value = 0; Title = 'Stop automatic installation of pre-installed apps' }
    New-Setting @{ Id = 'PRIV-11'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'OemPreInstalledAppsEnabled'; Value = 0; Title = 'Stop automatic installation of OEM apps' }
    New-Setting @{ Id = 'PRIV-12'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'RotatingLockScreenEnabled'; Value = 0; Title = 'Disable Windows Spotlight rotating lock screen' }
    New-Setting @{ Id = 'PRIV-13'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'RotatingLockScreenOverlayEnabled'; Value = 0; Title = 'Disable Spotlight lock screen overlay' }
    New-Setting @{ Id = 'PRIV-14'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338388Enabled'; Value = 0; Title = 'Disable subscribed content: Start suggestions' }
    New-Setting @{ Id = 'PRIV-15'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338389Enabled'; Value = 0; Title = 'Disable subscribed content: settings tips' }
    New-Setting @{ Id = 'PRIV-16'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338393Enabled'; Value = 0; Title = 'Disable subscribed content: lock screen tips' }
    New-Setting @{ Id = 'PRIV-17'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353694Enabled'; Value = 0; Title = 'Disable subscribed content: welcome tips' }
    New-Setting @{ Id = 'PRIV-18'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353696Enabled'; Value = 0; Title = 'Disable subscribed content: additional tips' }
    New-Setting @{ Id = 'PRIV-19'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'ShowSyncProviderNotifications'; Value = 0; Title = 'Disable sync provider notifications in Explorer' }
    New-Setting @{ Id = 'PRIV-20'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableWindowsConsumerFeatures'; Value = 1; Title = 'Disable Windows consumer features' }
    New-Setting @{ Id = 'PRIV-21'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableCloudOptimizedContent'; Value = 1; Title = 'Disable cloud-optimized content' }
    New-Setting @{ Id = 'PRIV-22'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableConsumerAccountStateContent'; Value = 1; Title = 'Disable consumer account state content' }
    New-Setting @{ Id = 'PRIV-23'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableSoftLanding'; Value = 1; Title = 'Disable Windows soft landing content (policy)' }
    New-Setting @{ Id = 'PRIV-24'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'AllowCortana'; Value = 0; Title = 'Disable Cortana' }
    New-Setting @{ Id = 'PRIV-25'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'ConnectedSearchUseWeb'; Value = 0; Title = 'Disable web results in Start and Search' }
    New-Setting @{ Id = 'PRIV-26'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'AllowCloudSearch'; Value = 0; Title = 'Disable cloud search' }
    New-Setting @{ Id = 'PRIV-27'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search'; Name = 'BingSearchEnabled'; Value = 0; Title = 'Disable Bing search in the Start menu' }
    New-Setting @{ Id = 'PRIV-28'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'EnableActivityFeed'; Value = 0; Title = 'Disable activity feed' }
    New-Setting @{ Id = 'PRIV-29'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'PublishUserActivities'; Value = 0; Title = 'Stop publishing user activities' }
    New-Setting @{ Id = 'PRIV-30'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'UploadUserActivities'; Value = 0; Title = 'Stop uploading user activities' }
    New-Setting @{ Id = 'PRIV-31'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'AllowCrossDeviceClipboard'; Value = 0; Title = 'Disable cross-device clipboard sync' }
    New-Setting @{ Id = 'PRIV-32'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\InputPersonalization'; Name = 'RestrictImplicitTextCollection'; Value = 1; Title = 'Restrict implicit text collection' }
    New-Setting @{ Id = 'PRIV-33'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\InputPersonalization'; Name = 'RestrictImplicitInkCollection'; Value = 1; Title = 'Restrict implicit ink collection' }
    New-Setting @{ Id = 'PRIV-34'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\InputPersonalization\TrainedDataStore'; Name = 'HarvestContacts'; Value = 0; Title = 'Stop contact harvesting for input personalization' }
    New-Setting @{ Id = 'PRIV-35'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Personalization\Settings'; Name = 'AcceptedPrivacyPolicy'; Value = 0; Title = 'Decline input personalization privacy policy' }
    New-Setting @{ Id = 'PRIV-36'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'; Name = 'Value'; ValueType = 'String'; Value = 'Deny'; Profiles = @('Balanced', 'Full'); Title = 'Deny location access for the current user' }
    New-Setting @{ Id = 'PRIV-37'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive'; Name = 'DisableFileSyncNGSC'; Value = 1; Profiles = @('Full'); Title = 'Block OneDrive file sync (policy)' }
    New-Setting @{ Id = 'PRIV-38'; Category = 'Privacy'; Path = 'HKCU:\Software\Policies\Microsoft\Windows\Explorer'; Name = 'DisableSearchBoxSuggestions'; Value = 1; Title = 'Disable web suggestions in the search box (policy)' }
    New-Setting @{ Id = 'PRIV-39'; Category = 'Privacy'; Path = 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications'; Name = 'NoTileApplicationNotification'; Value = 1; Profiles = @('Balanced', 'Full'); Title = 'Disable application tile notifications (policy)' }
    New-Setting @{ Id = 'PRIV-40'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'DisableOneSettingsDownloads'; Value = 1; Title = 'Stop OneSettings configuration downloads' }
    New-Setting @{ Id = 'PRIV-41'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'LimitDiagnosticLogCollection'; Value = 1; Title = 'Limit diagnostic log collection' }
    New-Setting @{ Id = 'PRIV-42'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'LimitDumpCollection'; Value = 1; Title = 'Limit diagnostic dump collection' }
    New-Setting @{ Id = 'PRIV-43'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableLocation'; Value = 1; Profiles = @('Balanced', 'Full'); Title = 'Disable the location capability (policy)' }
    New-Setting @{ Id = 'PRIV-44'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat'; Name = 'AITEnable'; Value = 0; Title = 'Disable Application Impact Telemetry' }
    New-Setting @{ Id = 'PRIV-45'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat'; Name = 'DisableInventory'; Value = 1; Title = 'Disable application inventory collection' }
    New-Setting @{ Id = 'PRIV-46'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows'; Name = 'CEIPEnabled'; Value = 0; Title = 'Disable Customer Experience Improvement Program (policy)' }
    New-Setting @{ Id = 'PRIV-47'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo'; Name = 'DisabledByGroupPolicy'; Value = 1; Title = 'Disable the advertising ID machine-wide (policy)' }
    New-Setting @{ Id = 'PRIV-48'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy'; Name = 'HasAccepted'; Value = 0; Title = 'Decline online speech recognition privacy consent' }
    New-Setting @{ Id = 'PRIV-49'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Input\TIPC'; Name = 'Enabled'; Value = 0; Title = 'Disable input telemetry' }
    New-Setting @{ Id = 'PRIV-50'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338387Enabled'; Value = 0; Title = 'Disable subscribed content: Windows tips' }
    New-Setting @{ Id = 'PRIV-51'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353698Enabled'; Value = 0; Title = 'Disable subscribed content: additional suggestions' }
    New-Setting @{ Id = 'PRIV-52'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'FeatureManagementEnabled'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Disable feature experiment management' }
    New-Setting @{ Id = 'PRIV-53'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\SearchSettings'; Name = 'IsMSACloudSearchEnabled'; Value = 0; Title = 'Disable Microsoft-account cloud search' }
    New-Setting @{ Id = 'PRIV-54'; Category = 'Privacy'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\SearchSettings'; Name = 'IsAADCloudSearchEnabled'; Value = 0; Title = 'Disable work-or-school-account cloud search' }
    New-Setting @{ Id = 'PRIV-55'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam'; Name = 'Value'; ValueType = 'String'; Value = 'Deny'; Profiles = @('Full'); Risk = 'Medium'; Title = 'Deny webcam access machine-wide' }
    New-Setting @{ Id = 'PRIV-56'; Category = 'Privacy'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'; Name = 'Value'; ValueType = 'String'; Value = 'Deny'; Profiles = @('Balanced', 'Full'); Title = 'Deny location access machine-wide' }

    # ------------------------------------------------------------------ Shell
    New-Setting @{ Id = 'SHELL-01'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'HideFileExt'; Value = 0; Title = 'Show known file extensions' }
    New-Setting @{ Id = 'SHELL-02'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'ShowTaskViewButton'; Value = 0; Title = 'Hide the Task View button' }
    New-Setting @{ Id = 'SHELL-03'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Feeds'; Name = 'ShellFeedsTaskbarViewMode'; Value = 2; Title = 'Hide News and Interests from the taskbar' }
    New-Setting @{ Id = 'SHELL-04'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'ShowCortanaButton'; Value = 0; Title = 'Hide the Cortana taskbar button' }
    New-Setting @{ Id = 'SHELL-05'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'; Name = 'AppsUseLightTheme'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Use dark mode for apps' }
    New-Setting @{ Id = 'SHELL-06'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'; Name = 'SystemUsesLightTheme'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Use dark mode for Windows' }
    New-Setting @{ Id = 'SHELL-07'; Category = 'Shell'; Path = 'HKCU:\Control Panel\Desktop'; Name = 'UserPreferencesMask'; ValueType = 'Binary'; Value = [byte[]](158, 30, 7, 128, 18, 0, 0, 0); Profiles = @('Balanced', 'Full'); Title = 'Apply the reference visual-effects mask' }
    New-Setting @{ Id = 'SHELL-08'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'Hidden'; Value = 2; Title = 'Show hidden files and folders' }
    New-Setting @{ Id = 'SHELL-09'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'ShowStatusBar'; Value = 1; Title = 'Show the Explorer status bar' }
    New-Setting @{ Id = 'SHELL-10'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'OnboardUnpinCortana'; Value = 1; Title = 'Keep Cortana unpinned from the taskbar' }
    New-Setting @{ Id = 'SHELL-11'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'Start_TrackProgs'; Value = 0; Title = 'Stop tracking launched programs for Start' }
    New-Setting @{ Id = 'SHELL-12'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search'; Name = 'SearchboxTaskbarMode'; Value = 2; Title = 'Show Search as an icon on the taskbar' }
    New-Setting @{ Id = 'SHELL-13'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\People'; Name = 'PeopleBand'; Value = 0; Title = 'Hide the People band from the taskbar' }
    New-Setting @{ Id = 'SHELL-14'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel'; Name = '{018D5C66-4533-4307-9B53-224DE2ED1FE6}'; Value = 1; Title = 'Hide the 3D Objects desktop icon' }
    New-Setting @{ Id = 'SHELL-15'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings'; Name = 'NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Mute notification sounds' }
    New-Setting @{ Id = 'SHELL-16'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings'; Name = 'NOC_GLOBAL_SETTING_ALLOW_CRITICAL_TOASTS_ABOVE_LOCK'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Hide critical toast notifications above the lock screen' }
    New-Setting @{ Id = 'SHELL-17'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\PushNotifications'; Name = 'LockScreenToastEnabled'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Disable toast notifications on the lock screen' }
    New-Setting @{ Id = 'SHELL-18'; Category = 'Shell'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh'; Name = 'AllowNewsAndInterests'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Disable News and Interests (policy)' }
    New-Setting @{ Id = 'SHELL-19'; Category = 'Shell'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings'; Name = 'NOC_GLOBAL_SETTING_ALLOW_TOASTS_ABOVE_LOCK'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Hide toast notifications above the lock screen' }

    # ------------------------------------------------------- Storage / Network
    New-Setting @{ Id = 'STOR-01'; Category = 'Storage'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows Search'; Name = 'UseLowPriorityConfiguration'; Value = 1; Profiles = @('Balanced', 'Full'); Title = 'Run Windows Search indexing at low priority' }
    New-Setting @{ Id = 'STOR-02'; Category = 'Storage'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows Search'; Name = 'DisableAutomaticRemovableDriveIndexing'; Value = 1; Title = 'Stop indexing removable drives automatically' }
    New-Setting @{ Id = 'NET-01'; Category = 'Network'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\Config'; Name = 'DODownloadMode'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Restrict Delivery Optimization to HTTP without peer-to-peer' }
    New-Setting @{ Id = 'NET-02'; Category = 'Network'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections'; Value = 1; Profiles = @('Full'); Risk = 'Medium'; Title = 'Deny Remote Desktop connections' }

    # ------------------------------------------------------------ Performance
    New-Setting @{ Id = 'PERF-01'; Category = 'Performance'; Kind = 'PowerPlan'; Name = 'Ultimate Performance'; Value = $true; Profiles = @('Balanced', 'Full'); Title = 'Activate the Ultimate Performance power plan' }
    New-Setting @{ Id = 'PERF-02'; Category = 'Performance'; Kind = 'Hibernate'; Value = 'Off'; Profiles = @('Balanced', 'Full'); Title = 'Disable hibernation (desktop default)' }
    New-Setting @{ Id = 'PERF-03'; Category = 'Performance'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers'; Name = 'HwSchMode'; Value = 2; Reboot = $true; Profiles = @('Balanced', 'Full'); Title = 'Enable hardware-accelerated GPU scheduling' }
    New-Setting @{ Id = 'PERF-04'; Category = 'Performance'; Path = 'HKCU:\System\GameConfigStore'; Name = 'GameDVR_Enabled'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Disable GameDVR background recording' }
    New-Setting @{ Id = 'PERF-05'; Category = 'Performance'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR'; Name = 'AllowGameDVR'; Value = 0; Profiles = @('Balanced', 'Full'); Title = 'Disable GameDVR (policy)' }
    New-PowerSetting 'PWR-01' '0012ee47-9041-4b5d-9b77-535fba8b1442' '0b2d69d7-a2a1-449c-9680-f91c70521c60' 0 1 'Low' 'Set AHCI HIPM/DIPM to active'
    New-PowerSetting 'PWR-02' '0012ee47-9041-4b5d-9b77-535fba8b1442' '6738e2c4-e8a5-4a42-b16a-e040e769756e' 0 0 'Low' 'Disable hard-disk power-down timeout'
    New-PowerSetting 'PWR-03' '0012ee47-9041-4b5d-9b77-535fba8b1442' '80e3c60e-bb94-4ad8-bbe0-0d3195efc663' 0 30 'Low' 'Set hard-disk burst ignore time'
    New-PowerSetting 'PWR-04' '0012ee47-9041-4b5d-9b77-535fba8b1442' 'd639518a-e56d-4345-8af2-b9f32fb26109' 200 100 'Low' 'Set primary NVMe idle timeout'
    New-PowerSetting 'PWR-05' '0012ee47-9041-4b5d-9b77-535fba8b1442' 'd3d55efd-c1ff-424e-9dc3-441be7833010' 2000 1000 'Low' 'Set secondary NVMe idle timeout'
    New-PowerSetting 'PWR-06' '0012ee47-9041-4b5d-9b77-535fba8b1442' 'fc7372b6-ab2d-43ee-8797-15e9841f2cca' 1 0 'Low' 'Set NVMe NOPPME'
    New-PowerSetting 'PWR-07' '0012ee47-9041-4b5d-9b77-535fba8b1442' 'dab60367-53fe-4fbc-825e-521d069d2456' 0 100 'Low' 'Set AHCI adaptive link power management'
    New-PowerSetting 'PWR-08' '0012ee47-9041-4b5d-9b77-535fba8b1442' 'fc95af4d-40e7-4b6d-835a-56d131dbc80e' 0 50 'Low' 'Set primary NVMe transition latency tolerance'
    New-PowerSetting 'PWR-09' '0012ee47-9041-4b5d-9b77-535fba8b1442' 'dbc9e238-6de9-49e3-92cd-8c2b4946b472' 0 100 'Low' 'Set secondary NVMe transition latency tolerance'
    New-PowerSetting 'PWR-10' '501a4d13-42af-4429-9fd1-a8218c268e20' 'ee12f906-d277-404b-b6da-e5fa1a576df5' 0 2 'Low' 'Set PCIe link state power management'
    New-PowerSetting 'PWR-11' '2a737441-1930-4402-8d77-b2bebba308a3' '48e6b7a6-50f5-4782-a5d4-53bb8f07e226' 1 1 'Low' 'Enable USB selective suspend'
    New-PowerSetting 'PWR-12' '2a737441-1930-4402-8d77-b2bebba308a3' '0853a681-27c8-4100-a2fd-82013e970683' 50 50 'Low' 'Set USB hub selective suspend timeout'
    New-PowerSetting 'PWR-13' '2a737441-1930-4402-8d77-b2bebba308a3' 'd4e98f31-5ffe-4ce1-be31-1b38b384c009' 2 2 'Low' 'Set USB 3 link power management'
    New-PowerSetting 'PWR-14' '54533251-82be-4824-96c1-47b60b740d00' '893dee8e-2bef-41e0-89c6-b55d0929964c' 100 5 'Medium' 'Set processor minimum state to 100% AC / 5% DC'
    New-PowerSetting 'PWR-15' '54533251-82be-4824-96c1-47b60b740d00' 'bc5038f7-23e0-4960-96da-33abaf5935ec' 100 100 'Low' 'Set processor maximum state to 100%'
    New-PowerSetting 'PWR-16' '54533251-82be-4824-96c1-47b60b740d00' 'be337238-0d82-4146-a960-4f3749d470c7' 2 2 'Medium' 'Enable processor performance boost mode'
    New-PowerSetting 'PWR-17' '54533251-82be-4824-96c1-47b60b740d00' '45bcc044-d885-43e2-8605-ee0ec6e96b59' 100 40 'Medium' 'Set processor performance boost policy'
    New-PowerSetting 'PWR-18' '54533251-82be-4824-96c1-47b60b740d00' '36687f9e-e3a5-4dbf-b1dc-15eb381c6863' 0 50 'Medium' 'Set processor energy performance preference'
    New-PowerSetting 'PWR-19' '54533251-82be-4824-96c1-47b60b740d00' '0cc5b647-c1df-4637-891a-dec35c318583' 100 100 'Low' 'Set core parking minimum cores to 100%'
    New-PowerSetting 'PWR-20' '54533251-82be-4824-96c1-47b60b740d00' 'ea062031-0e34-4ff1-9b6d-eb1059334028' 100 100 'Low' 'Set core parking maximum cores to 100%'
    New-PowerSetting 'PWR-21' '54533251-82be-4824-96c1-47b60b740d00' '06cadf0e-64ed-448a-8927-ce7bf90eb35d' 30 90 'Low' 'Set processor performance increase threshold'
    New-PowerSetting 'PWR-22' '54533251-82be-4824-96c1-47b60b740d00' '12a0ab44-fe28-4fa9-b3bd-4b64f44960a6' 10 30 'Low' 'Set processor performance decrease threshold'
    New-PowerSetting 'PWR-23' '54533251-82be-4824-96c1-47b60b740d00' '984cf492-3bed-4488-a8f9-4286c97bf5aa' 1 1 'Low' 'Set processor performance increase time'
    New-PowerSetting 'PWR-24' '54533251-82be-4824-96c1-47b60b740d00' 'd8edeb9b-95cf-4f95-a73c-b061973693c8' 1 1 'Low' 'Set processor performance decrease time'
    New-PowerSetting 'PWR-25' '54533251-82be-4824-96c1-47b60b740d00' '465e1f50-b610-473a-ab58-00d1077dc418' 2 0 'Low' 'Set processor performance increase policy'
    New-PowerSetting 'PWR-26' '54533251-82be-4824-96c1-47b60b740d00' '40fbefc7-2e9d-4d25-a185-0cfd8574bac6' 1 0 'Low' 'Set processor performance decrease policy'
    New-PowerSetting 'PWR-27' '54533251-82be-4824-96c1-47b60b740d00' '5d76a2ca-e8c0-402f-a133-2158492d58ad' 0 0 'Low' 'Keep processor idle enabled'
    New-PowerSetting 'PWR-28' '54533251-82be-4824-96c1-47b60b740d00' '4b92d758-5a24-4851-a470-815d78aee119' 40 20 'Low' 'Set processor idle demote threshold'
    New-PowerSetting 'PWR-29' '54533251-82be-4824-96c1-47b60b740d00' '7b224883-b3cc-4d79-819f-8374152cbe7c' 60 40 'Low' 'Set processor idle promote threshold'
    New-PowerSetting 'PWR-30' '54533251-82be-4824-96c1-47b60b740d00' '4d2b0152-7d5c-498b-88e2-34345392a2c5' 15 30 'Low' 'Set processor performance time-check interval'
    New-PowerSetting 'PWR-31' '54533251-82be-4824-96c1-47b60b740d00' '7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5' 4 4 'Low' 'Set heterogeneous processor policy'
    New-PowerSetting 'PWR-32' '54533251-82be-4824-96c1-47b60b740d00' '93b8b6dc-0698-4d1c-9ee4-0644e900c85d' 5 5 'Low' 'Set heterogeneous thread scheduling policy'
    New-PowerSetting 'PWR-33' '54533251-82be-4824-96c1-47b60b740d00' 'bae08b81-2d5e-4688-ad6a-13243356654b' 5 5 'Low' 'Set heterogeneous short-running thread policy'
    New-PowerSetting 'PWR-34' '54533251-82be-4824-96c1-47b60b740d00' '2430ab6f-a520-44a2-9601-f7f23b5134b1' 97 97 'Low' 'Set core parking concurrency threshold'
    New-PowerSetting 'PWR-35' '54533251-82be-4824-96c1-47b60b740d00' '2ddd5a84-5a71-437e-912a-db0b8c788732' 7 3 'Low' 'Set core parking increase time'
    New-PowerSetting 'PWR-36' '54533251-82be-4824-96c1-47b60b740d00' 'dfd10d17-d5eb-45dd-877a-9a34ddd15c82' 20 10 'Low' 'Set core parking decrease time'
    New-PowerSetting 'PWR-37' '54533251-82be-4824-96c1-47b60b740d00' '943c8cb6-6f93-4227-ad87-e9a3feec08d1' 60 85 'Low' 'Set core parking over-utilization threshold'
    New-PowerSetting 'PWR-38' '54533251-82be-4824-96c1-47b60b740d00' '4bdaf4e9-d103-46d7-a5f0-6280121616ef' 90 90 'Low' 'Set core parking distribution threshold'
    New-PowerSetting 'PWR-39' '54533251-82be-4824-96c1-47b60b740d00' 'f735a673-2066-4f80-a0c5-ddee0cf1bf5d' 20 20 'Low' 'Set core parking concurrency headroom'
    New-PowerSetting 'PWR-40' '54533251-82be-4824-96c1-47b60b740d00' '616cdaa5-695e-4545-97ad-97dc2d1bdd88' 50 50 'Low' 'Set latency-sensitivity minimum unparked cores'
    New-PowerSetting 'PWR-41' '54533251-82be-4824-96c1-47b60b740d00' '619b7505-003b-4e82-b7a6-4dd29c300971' 99 99 'Low' 'Set latency-sensitivity performance hint'
    New-PowerSetting 'PWR-43' '54533251-82be-4824-96c1-47b60b740d00' '8baa4a8a-14c6-4451-8e8b-14bdbd197537' 1 1 'Low' 'Enable processor performance autonomous mode'
    New-PowerSetting 'PWR-44' '54533251-82be-4824-96c1-47b60b740d00' 'cfeda3d0-7697-4566-a922-a9086cd49dfa' 30000 30000 'Low' 'Set processor autonomous activity window'
    New-PowerSetting 'PWR-45' '54533251-82be-4824-96c1-47b60b740d00' '7d24baa7-0b84-480f-840c-1b0743c00f5f' 1 1 'Low' 'Set processor performance history count'
    New-PowerSetting 'PWR-46' '54533251-82be-4824-96c1-47b60b740d00' 'c4581c31-89ab-4597-8e2b-9c9cab440e6b' 50000 50000 'Low' 'Set processor idle time-check interval'
    New-PowerSetting 'PWR-47' '54533251-82be-4824-96c1-47b60b740d00' '6c2993b0-8f48-481f-bcc6-00dd2742aa06' 0 0 'Low' 'Set processor idle threshold scaling'
    New-PowerSetting 'PWR-48' '54533251-82be-4824-96c1-47b60b740d00' '9943e905-9a30-4ec1-9b99-44dd3b76f7a2' 0 0 'Low' 'Set processor idle state maximum'
    New-PowerSetting 'PWR-50' '54533251-82be-4824-96c1-47b60b740d00' '97cfac41-2217-47eb-992d-618b1977c907' 0 0 'Low' 'Set core parking soft-park latency'
    New-PowerSetting 'PWR-51' '54533251-82be-4824-96c1-47b60b740d00' '447235c7-6a8d-4cc0-8e24-9eaf70b96e2b' 0 0 'Low' 'Set core parking parked performance state'
    New-PowerSetting 'PWR-53' '54533251-82be-4824-96c1-47b60b740d00' '1facfc65-a930-4bc5-9f38-504ec097bbc0' 50 50 'Low' 'Set initial class-1 processor performance'
    New-PowerSetting 'PWR-54' '54533251-82be-4824-96c1-47b60b740d00' 'fddc842b-8364-4edc-94cf-c17f60de1c80' 100 100 'Low' 'Set class-0 performance floor when class-1 is unparked'
    New-PowerSetting 'PWR-55' '54533251-82be-4824-96c1-47b60b740d00' '06cadf0e-64ed-448a-8927-ce7bf90eb35e' 60 90 'Low' 'Set class-1 processor increase threshold'
    New-PowerSetting 'PWR-56' '54533251-82be-4824-96c1-47b60b740d00' '12a0ab44-fe28-4fa9-b3bd-4b64f44960a7' 20 30 'Low' 'Set class-1 processor decrease threshold'
    New-PowerSetting 'PWR-57' '54533251-82be-4824-96c1-47b60b740d00' '465e1f50-b610-473a-ab58-00d1077dc419' 3 3 'Low' 'Set class-1 processor increase policy'
    New-PowerSetting 'PWR-58' '54533251-82be-4824-96c1-47b60b740d00' '40fbefc7-2e9d-4d25-a185-0cfd8574bac7' 0 0 'Low' 'Set class-1 processor decrease policy'
    New-PowerSetting 'PWR-59' '54533251-82be-4824-96c1-47b60b740d00' '984cf492-3bed-4488-a8f9-4286c97bf5ab' 1 1 'Low' 'Set class-1 processor increase time'
    New-PowerSetting 'PWR-60' '54533251-82be-4824-96c1-47b60b740d00' 'd8edeb9b-95cf-4f95-a73c-b061973693c9' 2 2 'Low' 'Set class-1 processor decrease time'
    New-PowerSetting 'PWR-61' '54533251-82be-4824-96c1-47b60b740d00' '36687f9e-e3a5-4dbf-b1dc-15eb381c6864' 0 50 'Medium' 'Set class-1 energy performance preference'
    New-PowerSetting 'PWR-62' '54533251-82be-4824-96c1-47b60b740d00' '893dee8e-2bef-41e0-89c6-b55d0929964d' 100 5 'Medium' 'Set class-1 processor minimum state'
    New-PowerSetting 'PWR-63' '54533251-82be-4824-96c1-47b60b740d00' 'bc5038f7-23e0-4960-96da-33abaf5935ed' 100 100 'Low' 'Set class-1 processor maximum state'
    New-PowerSetting 'PWR-64' '54533251-82be-4824-96c1-47b60b740d00' '0cc5b647-c1df-4637-891a-dec35c318584' 0 0 'Low' 'Set class-1 core parking minimum'
    New-PowerSetting 'PWR-65' '54533251-82be-4824-96c1-47b60b740d00' 'ea062031-0e34-4ff1-9b6d-eb1059334029' 100 100 'Low' 'Set class-1 core parking maximum'
    New-PowerSetting 'PWR-66' '54533251-82be-4824-96c1-47b60b740d00' '447235c7-6a8d-4cc0-8e24-9eaf70b96e2c' 0 0 'Low' 'Set class-1 parked performance state'
    New-PowerSetting 'PWR-67' '54533251-82be-4824-96c1-47b60b740d00' '616cdaa5-695e-4545-97ad-97dc2d1bdd89' 0 0 'Low' 'Set class-1 latency-sensitivity minimum unparked cores'
    New-PowerSetting 'PWR-68' '54533251-82be-4824-96c1-47b60b740d00' '619b7505-003b-4e82-b7a6-4dd29c300972' 50 50 'Low' 'Set class-1 latency-sensitivity performance hint'
    New-PowerSetting 'PWR-69' '54533251-82be-4824-96c1-47b60b740d00' '7d24baa7-0b84-480f-840c-1b0743c00f60' 1 1 'Low' 'Set class-1 processor performance history count'
    New-PowerSetting 'PWR-70' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' '29f6c1db-86da-48c5-9fdb-f2b67b1f44da' 0 900 'Low' 'Set system standby timeout'
    New-PowerSetting 'PWR-71' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' '9d7815a6-7ee4-497e-8888-515a05f02364' 0 0 'Low' 'Set system hibernation timeout'
    New-PowerSetting 'PWR-72' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' '7bc4a2f9-d8fc-4469-b07b-33eb785aaca0' 120 120 'Low' 'Set unattended sleep timeout'
    New-PowerSetting 'PWR-73' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' 'abfc2519-3608-4c2a-94ea-171b0ed546ab' 1 1 'Low' 'Allow standby states'
    New-PowerSetting 'PWR-74' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' '25dfa149-5dd1-4736-b5ab-e8a37b5b8187' 1 0 'Low' 'Set away-mode policy'
    New-PowerSetting 'PWR-75' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' 'a4b195f5-8225-47d8-8012-9d41369786e2' 1 1 'Low' 'Allow system-required policy'
    New-PowerSetting 'PWR-76' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' 'bd3b718a-0680-4d9d-8ab2-e1d2b4ac806d' 1 0 'Low' 'Allow automatic wake from sleep'
    New-PowerSetting 'PWR-77' '238C9FA8-0AAD-41ED-83F4-97BE242C8F20' 'd4c1d4c8-d5cc-43d3-b83e-fc51215cb04d' 0 1 'Low' 'Set sleep with remote opens'
    New-PowerSetting 'PWR-78' '7516b95f-f776-4464-8c53-06167f40cc99' '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e' 600 300 'Low' 'Set video power-down timeout'
    New-PowerSetting 'PWR-79' '7516b95f-f776-4464-8c53-06167f40cc99' '17aaa29b-8b43-4b94-aafe-35f64daaf1ee' 885 285 'Low' 'Set dim-display timeout'
    New-PowerSetting 'PWR-80' '7516b95f-f776-4464-8c53-06167f40cc99' '8ec4b3a5-6868-48c2-be75-4f3044be88a7' 60 60 'Low' 'Set console-lock display timeout'
    New-PowerSetting 'PWR-81' '7516b95f-f776-4464-8c53-06167f40cc99' 'fbd9aa66-9553-4097-ba44-ed6e9d65eab8' 0 0 'Low' 'Disable adaptive brightness'
    New-PowerSetting 'PWR-82' '4f971e89-eebd-4455-a8de-9e59040e7347' '7648efa3-dd9c-4e3e-b566-50f929386280' 3 3 'Low' 'Set power button action to shut down'
    New-PowerSetting 'PWR-83' '4f971e89-eebd-4455-a8de-9e59040e7347' '96996bc0-ad50-47ec-923b-6f41874dd9eb' 1 1 'Low' 'Set sleep button action to sleep'
    New-PowerSetting 'PWR-84' '4f971e89-eebd-4455-a8de-9e59040e7347' '5ca83367-6e45-459f-a27b-476b1d01c936' 1 1 'Low' 'Set lid-close action to sleep'
    New-PowerSetting 'PWR-85' '4f971e89-eebd-4455-a8de-9e59040e7347' '833a6b62-dfa4-46d1-82f8-e09e34d029d6' 0 0 'Low' 'Disable forced shutdown'
    New-PowerSetting 'PWR-86' '9596FB26-9850-41fd-AC3E-F7C3C00AFD4B' '03680956-93bc-4294-bba6-4e0f09bb717f' 1 0 'Low' 'Set media-sharing sleep behavior'
    New-PowerSetting 'PWR-87' '9596FB26-9850-41fd-AC3E-F7C3C00AFD4B' '10778347-1370-4ee0-8bbd-33bdacaade49' 1 0 'Low' 'Set video playback quality bias'
    New-PowerSetting 'PWR-88' '9596FB26-9850-41fd-AC3E-F7C3C00AFD4B' '34c7b99f-9a6d-4b3c-8dc7-b6693b78cef4' 0 1 'Low' 'Set video playback sleep behavior'


    # --------------------------------------------------------------- Services
    New-Setting @{ Id = 'SERV-01'; Category = 'Services'; Kind = 'Service'; Name = 'DiagTrack'; Value = 'Disabled'; StopIfRunning = $true; Title = 'Disable Connected User Experiences and Telemetry' }
    New-Setting @{ Id = 'SERV-02'; Category = 'Services'; Kind = 'Service'; Name = 'dmwappushservice'; Value = 'Disabled'; StopIfRunning = $true; Title = 'Disable WAP push message routing service' }
    New-Setting @{ Id = 'SERV-03'; Category = 'Services'; Kind = 'Service'; Name = 'MapsBroker'; Value = 'Disabled'; Title = 'Disable downloaded maps manager' }
    New-Setting @{ Id = 'SERV-04'; Category = 'Services'; Kind = 'Service'; Name = 'lfsvc'; Value = 'Disabled'; Title = 'Disable Geolocation Service' }
    New-Setting @{ Id = 'SERV-05'; Category = 'Services'; Kind = 'Service'; Name = 'RetailDemo'; Value = 'Disabled'; Title = 'Disable Retail Demo service' }
    New-Setting @{ Id = 'SERV-06'; Category = 'Services'; Kind = 'Service'; Name = 'Fax'; Value = 'Disabled'; Title = 'Disable Fax service' }
    New-Setting @{ Id = 'SERV-07'; Category = 'Services'; Kind = 'Service'; Name = 'RemoteRegistry'; Value = 'Disabled'; Title = 'Disable Remote Registry' }
    New-Setting @{ Id = 'SERV-08'; Category = 'Services'; Kind = 'Service'; Name = 'WalletService'; Value = 'Disabled'; Title = 'Disable Wallet service' }
    New-Setting @{ Id = 'SERV-09'; Category = 'Services'; Kind = 'Service'; Name = 'CDPSvc'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Connected Devices Platform Service' }
    New-Setting @{ Id = 'SERV-10'; Category = 'Services'; Kind = 'Service'; Name = 'PcaSvc'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Program Compatibility Assistant' }
    New-Setting @{ Id = 'SERV-11'; Category = 'Services'; Kind = 'Service'; Name = 'WerSvc'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Windows Error Reporting' }
    New-Setting @{ Id = 'SERV-12'; Category = 'Services'; Kind = 'Service'; Name = 'WdiServiceHost'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Diagnostic Service Host' }
    New-Setting @{ Id = 'SERV-13'; Category = 'Services'; Kind = 'Service'; Name = 'WdiSystemHost'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Diagnostic System Host' }
    New-Setting @{ Id = 'SERV-14'; Category = 'Services'; Kind = 'Service'; Name = 'AppVClient'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Microsoft App-V Client' }
    New-Setting @{ Id = 'SERV-15'; Category = 'Services'; Kind = 'Service'; Name = 'WMPNetworkSvc'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Windows Media Player network sharing' }
    New-Setting @{ Id = 'SERV-16'; Category = 'Services'; Kind = 'Service'; Name = 'PhoneSvc'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Phone service' }
    New-Setting @{ Id = 'SERV-17'; Category = 'Services'; Kind = 'Service'; Name = 'TroubleshootingSvc'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Troubleshooting service' }
    New-Setting @{ Id = 'SERV-18'; Category = 'Services'; Kind = 'Service'; Name = 'diagnosticshub.standardcollector.service'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Diagnostics Hub collector' }
    New-Setting @{ Id = 'SERV-19'; Category = 'Services'; Kind = 'Service'; Name = 'XblAuthManager'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Xbox Live Auth Manager' }
    New-Setting @{ Id = 'SERV-20'; Category = 'Services'; Kind = 'Service'; Name = 'XblGameSave'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Xbox Live Game Save' }
    New-Setting @{ Id = 'SERV-21'; Category = 'Services'; Kind = 'Service'; Name = 'XboxGipSvc'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Xbox Accessory Management' }
    New-Setting @{ Id = 'SERV-22'; Category = 'Services'; Kind = 'Service'; Name = 'XboxNetApiSvc'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Xbox Live Networking Service' }
    New-Setting @{ Id = 'SERV-23'; Category = 'Services'; Kind = 'Service'; Name = 'RemoteAccess'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Routing and Remote Access' }
    New-Setting @{ Id = 'SERV-24'; Category = 'Services'; Kind = 'Service'; Name = 'WslInstaller'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable WSL installer helper' }
    New-Setting @{ Id = 'SERV-25'; Category = 'Services'; Kind = 'Service'; Name = 'UevAgentService'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable User Experience Virtualization agent' }
    New-Setting @{ Id = 'SERV-26'; Category = 'Services'; Kind = 'Service'; Name = 'MsKeyboardFilter'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Keyboard Filter' }
    New-Setting @{ Id = 'SERV-27'; Category = 'Services'; Kind = 'Service'; Name = 'DialogBlockingService'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Dialog Blocking service' }
    New-Setting @{ Id = 'SERV-28'; Category = 'Services'; Kind = 'Service'; Name = 'shpamsvc'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Shared PC Account Manager' }
    New-Setting @{ Id = 'SERV-29'; Category = 'Services'; Kind = 'Service'; Name = 'ssh-agent'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable OpenSSH Authentication Agent' }

    # ------------------------------------------------------------------ Tasks
    New-Setting @{ Id = 'TASK-01'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Application Experience'; TaskName = 'Microsoft Compatibility Appraiser'; Value = 'Disabled'; Title = 'Disable compatibility appraiser telemetry' }
    New-Setting @{ Id = 'TASK-02'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Application Experience'; TaskName = 'ProgramDataUpdater'; Value = 'Disabled'; Title = 'Disable Program Data Updater telemetry' }
    New-Setting @{ Id = 'TASK-03'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Customer Experience Improvement Program'; TaskName = 'Consolidator'; Value = 'Disabled'; Title = 'Disable CEIP consolidator' }
    New-Setting @{ Id = 'TASK-04'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Customer Experience Improvement Program'; TaskName = 'UsbCeip'; Value = 'Disabled'; Title = 'Disable USB CEIP telemetry' }
    New-Setting @{ Id = 'TASK-05'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Feedback\Siuf'; TaskName = 'DmClient'; Value = 'Disabled'; Title = 'Disable feedback download client' }
    New-Setting @{ Id = 'TASK-06'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Feedback\Siuf'; TaskName = 'DmClientOnScenarioDownload'; Value = 'Disabled'; Title = 'Disable feedback scenario download client' }
    New-Setting @{ Id = 'TASK-07'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Flighting\FeatureConfig'; TaskName = 'UsageDataFlushing'; Value = 'Disabled'; Title = 'Disable usage data flushing' }
    New-Setting @{ Id = 'TASK-08'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Flighting\FeatureConfig'; TaskName = 'UsageDataReporting'; Value = 'Disabled'; Title = 'Disable usage data reporting' }
    New-Setting @{ Id = 'TASK-09'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Flighting\OneSettings'; TaskName = 'RefreshCache'; Value = 'Disabled'; Title = 'Disable OneSettings cache refresh' }
    New-Setting @{ Id = 'TASK-10'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\DiskDiagnostic'; TaskName = 'Microsoft-Windows-DiskDiagnosticDataCollector'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable disk diagnostic data collector' }
    New-Setting @{ Id = 'TASK-11'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\DiskDiagnostic'; TaskName = 'Microsoft-Windows-DiskDiagnosticResolver'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable disk diagnostic resolver' }
    New-Setting @{ Id = 'TASK-12'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Windows Error Reporting'; TaskName = 'QueueReporting'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Windows Error Reporting queue' }
    New-Setting @{ Id = 'TASK-13'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Maps'; TaskName = 'MapsToastTask'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Maps toast task' }
    New-Setting @{ Id = 'TASK-14'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Maps'; TaskName = 'MapsUpdateTask'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable Maps update task' }
    New-Setting @{ Id = 'TASK-15'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Device Information'; TaskName = 'Device'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable device information collection' }
    New-Setting @{ Id = 'TASK-16'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Device Information'; TaskName = 'Device User'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable per-user device information collection' }
    New-Setting @{ Id = 'TASK-17'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Application Experience'; TaskName = 'StartupAppTask'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable startup application tracking task' }
    New-Setting @{ Id = 'TASK-18'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Autochk'; TaskName = 'Proxy'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable the autochk proxy task' }
    New-Setting @{ Id = 'TASK-19'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\CloudExperienceHost'; TaskName = 'CreateObjectTask'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable the CloudExperienceHost object task' }
    New-Setting @{ Id = 'TASK-20'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\ConsentUX\UnifiedConsent'; TaskName = 'UnifiedConsentSyncTask'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable unified consent synchronization' }
    New-Setting @{ Id = 'TASK-21'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Diagnosis'; TaskName = 'RecommendedTroubleshootingScanner'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable recommended troubleshooting scanner' }
    New-Setting @{ Id = 'TASK-22'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Input'; TaskName = 'LocalUserSyncDataAvailable'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable local input synchronization trigger' }
    New-Setting @{ Id = 'TASK-23'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Input'; TaskName = 'MouseSyncDataAvailable'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable mouse input synchronization trigger' }
    New-Setting @{ Id = 'TASK-24'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Input'; TaskName = 'PenSyncDataAvailable'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable pen input synchronization trigger' }
    New-Setting @{ Id = 'TASK-25'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Input'; TaskName = 'TouchpadSyncDataAvailable'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable touchpad input synchronization trigger' }
    New-Setting @{ Id = 'TASK-26'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\MemoryDiagnostic'; TaskName = 'RunFullMemoryDiagnostic'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable automatic full memory diagnostics' }
    New-Setting @{ Id = 'TASK-27'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\SettingSync'; TaskName = 'NetworkStateChangeTask'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable settings sync on network state change' }
    New-Setting @{ Id = 'TASK-28'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\Shell'; TaskName = 'ThemesSyncedImageDownload'; Value = 'Disabled'; Profiles = @('Balanced', 'Full'); Title = 'Disable synced theme image downloads' }
    New-Setting @{ Id = 'TASK-29'; Category = 'Tasks'; Kind = 'Task'; TaskPath = '\Microsoft\XblGameSave'; TaskName = 'XblGameSaveTask'; Value = 'Disabled'; Profiles = @('Full'); Title = 'Disable Xbox Live game save task' }

    # -------------------------------------------------------------- Developer
    New-Setting @{ Id = 'DEV-01'; Category = 'Developer'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'; Name = 'LongPathsEnabled'; Value = 1; Reboot = $true; Profiles = @('Balanced', 'Full'); Title = 'Enable Win32 long paths' }

    # ---------------------------------------------------------------- Debloat
    New-Setting @{ Id = 'DEBLOAT-01'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.GetHelp'; Value = 'Remove'; Profiles = @(); Title = 'Remove Get Help app' }
    New-Setting @{ Id = 'DEBLOAT-02'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.Getstarted'; Value = 'Remove'; Profiles = @(); Title = 'Remove Tips app' }
    New-Setting @{ Id = 'DEBLOAT-03'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.Microsoft3DViewer'; Value = 'Remove'; Profiles = @(); Title = 'Remove 3D Viewer' }
    New-Setting @{ Id = 'DEBLOAT-04'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.MicrosoftOfficeHub'; Value = 'Remove'; Profiles = @(); Title = 'Remove Office Hub' }
    New-Setting @{ Id = 'DEBLOAT-05'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.MixedReality.Portal'; Value = 'Remove'; Profiles = @(); Title = 'Remove Mixed Reality Portal' }
    New-Setting @{ Id = 'DEBLOAT-06'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.Office.OneNote'; Value = 'Remove'; Profiles = @(); Title = 'Remove OneNote for Windows 10' }
    New-Setting @{ Id = 'DEBLOAT-07'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.People'; Value = 'Remove'; Profiles = @(); Title = 'Remove People app' }
    New-Setting @{ Id = 'DEBLOAT-08'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.SkypeApp'; Value = 'Remove'; Profiles = @(); Title = 'Remove consumer Skype app' }
    New-Setting @{ Id = 'DEBLOAT-09'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.Wallet'; Value = 'Remove'; Profiles = @(); Title = 'Remove Wallet app' }
    New-Setting @{ Id = 'DEBLOAT-10'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.WindowsFeedbackHub'; Value = 'Remove'; Profiles = @(); Title = 'Remove Feedback Hub' }
    New-Setting @{ Id = 'DEBLOAT-11'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.YourPhone'; Value = 'Remove'; Profiles = @(); Title = 'Remove Your Phone app' }
    New-Setting @{ Id = 'DEBLOAT-12'; Category = 'Debloat'; Kind = 'Appx'; Name = 'microsoft.windowscommunicationsapps'; Value = 'Remove'; Profiles = @(); Title = 'Remove Mail and Calendar' }
    New-Setting @{ Id = 'DEBLOAT-13'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.549981C3F5F10'; Value = 'Remove'; Profiles = @(); Title = 'Remove Cortana' }
    New-Setting @{ Id = 'DEBLOAT-14'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.Copilot'; Value = 'Remove'; Profiles = @(); Title = 'Remove Copilot' }
    New-Setting @{ Id = 'DEBLOAT-15'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.Edge.GameAssist'; Value = 'Remove'; Profiles = @(); Title = 'Remove Edge Game Assist' }
    New-Setting @{ Id = 'DEBLOAT-16'; Category = 'Debloat'; Kind = 'Appx'; Name = 'Microsoft.Windows.Ai.Copilot.Provider'; Value = 'Remove'; Profiles = @(); Title = 'Remove Copilot AI provider' }

    # ----------------------------------------------------------------- Repair
    New-Setting @{ Id = 'REPAIR-01'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; Name = 'NoAutoUpdate'; Profiles = @(); Risk = 'Medium'; Title = 'Re-enable automatic Windows Update' }
    New-Setting @{ Id = 'REPAIR-02'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableRealtimeMonitoring'; Profiles = @(); Risk = 'High'; Title = 'Remove Defender real-time protection policy disable' }
    New-Setting @{ Id = 'REPAIR-03'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableRealtimeMonitoring'; Profiles = @(); Risk = 'High'; Title = 'Remove Defender real-time protection non-policy disable' }
    New-Setting @{ Id = 'REPAIR-04'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableLUA'; Value = 1; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Ensure User Account Control is enabled' }
    New-Setting @{ Id = 'REPAIR-05'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorAdmin'; Value = 5; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Restore UAC consent prompt behavior' }
    New-Setting @{ Id = 'REPAIR-06'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'PromptOnSecureDesktop'; Value = 1; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Require secure desktop for UAC prompts' }
    New-Setting @{ Id = 'REPAIR-07'; Category = 'Repair'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend'; Name = 'Start'; Value = 2; Profiles = @(); Risk = 'High'; Reboot = $true; Title = 'Ensure Windows Defender service is automatic' }
    New-Setting @{ Id = 'REPAIR-08'; Category = 'Repair'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\mpssvc'; Name = 'Start'; Value = 2; Profiles = @(); Risk = 'High'; Reboot = $true; Title = 'Ensure Windows Firewall service is automatic' }
    New-Setting @{ Id = 'REPAIR-09'; Category = 'Repair'; Kind = 'Firewall'; Value = 'Enable'; Profiles = @(); Risk = 'High'; Title = 'Ensure all firewall profiles are enabled' }
    New-Setting @{ Id = 'REPAIR-10'; Category = 'Repair'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\SystemRestore'; TaskName = 'SR'; Value = 'Ready'; Profiles = @(); Risk = 'Medium'; Title = 'Re-enable System Restore task' }
    New-Setting @{ Id = 'REPAIR-11'; Category = 'Repair'; Kind = 'Task'; TaskPath = '\Microsoft\Windows\WaaSMedic'; TaskName = 'MaintenanceWork'; Value = 'Ready'; Profiles = @(); Risk = 'Medium'; Title = 'Re-enable Windows Update Medic maintenance' }
    New-Setting @{ Id = 'REPAIR-12'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; Name = 'DisableAntiSpyware'; Profiles = @(); Risk = 'High'; Title = 'Remove Defender anti-spyware policy disable' }
    New-Setting @{ Id = 'REPAIR-13'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'; Name = 'SpynetReporting'; Value = 2; Profiles = @(); Risk = 'Medium'; Title = 'Restore Defender cloud protection policy to advanced' }
    New-Setting @{ Id = 'REPAIR-14'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'; Name = 'SubmitSamplesConsent'; Value = 1; Profiles = @(); Risk = 'Medium'; Title = 'Restore Defender safe sample submission policy' }
    New-Setting @{ Id = 'REPAIR-15'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Spynet'; Name = 'SpyNetReporting'; Value = 2; Profiles = @(); Risk = 'Medium'; Title = 'Restore Defender cloud protection to advanced' }
    New-Setting @{ Id = 'REPAIR-16'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Spynet'; Name = 'SubmitSamplesConsent'; Value = 1; Profiles = @(); Risk = 'Medium'; Title = 'Restore Defender safe sample submission' }
    New-Setting @{ Id = 'REPAIR-17'; Category = 'Repair'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'; Name = 'CrashDumpEnabled'; Value = 7; Profiles = @(); Risk = 'Medium'; Title = 'Enable automatic memory dumps for crash diagnosis' }
    New-Setting @{ Id = 'REPAIR-18'; Category = 'Repair'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'RequireSecuritySignature'; Value = 1; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Require SMB server signing' }
    New-Setting @{ Id = 'REPAIR-19'; Category = 'Repair'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'RequireSecuritySignature'; Value = 1; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Require SMB client signing' }
    New-Setting @{ Id = 'REPAIR-20'; Category = 'Repair'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; Name = 'EnableMulticast'; Value = 0; Profiles = @(); Risk = 'Low'; Title = 'Disable LLMNR' }
    New-Setting @{ Id = 'REPAIR-21'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'; Name = 'TargetReleaseVersion'; Profiles = @(); Risk = 'Medium'; Title = 'Remove the per-user feature-update pin' }
    New-Setting @{ Id = 'REPAIR-22'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'; Name = 'TargetReleaseVersionInfo'; Profiles = @(); Risk = 'Medium'; Title = 'Remove the per-user feature-update version pin' }
    New-Setting @{ Id = 'REPAIR-23'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name = 'TargetReleaseVersion'; Profiles = @(); Risk = 'Medium'; Title = 'Remove the policy feature-update pin' }
    New-Setting @{ Id = 'REPAIR-24'; Category = 'Repair'; Kind = 'RegistryDelete'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name = 'TargetReleaseVersionInfo'; Profiles = @(); Risk = 'Medium'; Title = 'Remove the policy feature-update version pin' }
    New-Setting @{ Id = 'REPAIR-25'; Category = 'Repair'; Kind = 'OptionalFeature'; FeatureName = 'MicrosoftWindowsPowerShellV2'; Value = 'Disabled'; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Disable the Windows PowerShell 2.0 engine' }
    New-Setting @{ Id = 'REPAIR-26'; Category = 'Repair'; Kind = 'OptionalFeature'; FeatureName = 'MicrosoftWindowsPowerShellV2Root'; Value = 'Disabled'; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Disable the Windows PowerShell 2.0 root feature' }
    New-Setting @{ Id = 'REPAIR-27'; Category = 'Repair'; Kind = 'OptionalFeature'; FeatureName = 'Internet-Explorer-Optional-amd64'; Value = 'Disabled'; Profiles = @(); Risk = 'Medium'; Reboot = $true; Title = 'Disable Internet Explorer 11' }
)

# ============================================================================
# Registry helpers
# ============================================================================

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
        $names = $key.GetValueNames()
        if ($names -contains $Name) {
            $result.Existed = $true
            $result.Kind = $key.GetValueKind($Name)
            $result.Value = $key.GetValue(
                $Name,
                $null,
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
            )
        }
    }
    catch {
        # Unreadable keys are reported as not existing; callers verify afterwards.
    }

    return $result
}

function Test-RegistryValueEqual {
    param(
        $Left,
        $Right,
        [string]$Kind
    )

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

function Backup-RegistryKey {
    param([string]$Path)

    if (-not $script:BackupDir) { return }
    if ($script:ExportedKeys.ContainsKey($Path)) { return }
    $script:ExportedKeys[$Path] = $true

    $regPath = $Path -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\'
    $safeName = ($regPath -replace '[\\/:*?"<>|]', '_')
    $file = Join-Path $script:BackupDir ('Registry-{0}.reg' -f $safeName)

    try {
        & reg.exe export $regPath $file /y *> $null
        if ($LASTEXITCODE -eq 0) {
            [void]$script:RegistryExports.Add($file)
        }
    }
    catch {
        Write-Log ("Could not export registry key {0}: {1}" -f $regPath, $_.Exception.Message) 'WARN'
    }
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

function Get-ProvisionedPackageList {
    if (-not $script:ProvisionedPackagesLoaded) {
        $script:ProvisionedPackagesLoaded = $true
        if (Test-IsAdmin) {
            try {
                $script:ProvisionedPackages = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop |
                    Select-Object DisplayName, PackageName)
            }
            catch {
                $script:ProvisionedPackages = @()
            }
        }
    }
    return $script:ProvisionedPackages
}

# ============================================================================
# Power helpers
# ============================================================================

function Get-PowerSchemeList {
    $schemes = New-Object System.Collections.ArrayList
    $output = @(& powercfg.exe /list)

    foreach ($line in $output) {
        $match = [regex]::Match(
            $line,
            '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+\((.*)\)'
        )
        if ($match.Success) {
            [void]$schemes.Add([pscustomobject]@{
                Guid = $match.Groups[1].Value
                Name = $match.Groups[2].Value.Trim()
            })
        }
    }

    return $schemes.ToArray()
}

function Get-ActivePowerSchemeGuid {
    $output = @(& powercfg.exe /getactivescheme)
    $match = [regex]::Match(($output -join ' '), '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})')
    if ($match.Success) { return $match.Groups[1].Value }
    return $null
}

function Get-ActivePowerSchemeName {
    $output = @(& powercfg.exe /getactivescheme)
    $match = [regex]::Match(($output -join ' '), '\(([^)]+)\)')
    if ($match.Success) { return $match.Groups[1].Value.Trim() }
    return ($output -join ' ').Trim()
}

function Test-PowerSettingAvailable {
    param(
        [string]$SubgroupGuid,
        [string]$SettingGuid
    )

    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerSettings\{0}\{1}' -f $SubgroupGuid, $SettingGuid
    return (Test-Path -LiteralPath $path)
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

# ============================================================================
# State inspection
# ============================================================================

function Get-SettingState {
    param([Parameter(Mandatory = $true)][pscustomobject]$Item)

    $state = [pscustomobject]@{
        Applicable = $true
        Current    = ''
        Expected   = ''
        Match      = $false
    }

    try {
        switch ($Item.Kind) {
            'Registry' {
                $state.Expected = Format-SettingValue $Item.Value
                $info = Get-RegistryValue -Path $Item.Path -Name $Item.Name
                $state.Current = if ($info.Existed) { Format-SettingValue $info.Value } else { '(not set)' }
                $state.Match = [bool]($info.Existed -and (Test-RegistryValueEqual -Left $info.Value -Right $Item.Value -Kind $Item.ValueType))
            }

            'RegistryDelete' {
                $state.Expected = '(absent)'
                $info = Get-RegistryValue -Path $Item.Path -Name $Item.Name
                $state.Current = if ($info.Existed) { Format-SettingValue $info.Value } else { '(not set)' }
                $state.Match = -not $info.Existed
            }

            'Service' {
                $state.Expected = 'Disabled'
                $service = Get-Service -Name $Item.Name -ErrorAction SilentlyContinue
                if ($null -eq $service) {
                    $state.Applicable = $false
                    $state.Current = '(service not installed)'
                }
                else {
                    $state.Current = [string]$service.StartType
                    $state.Match = ($service.StartType -eq 'Disabled')
                }
            }

            'Task' {
                $wantDisabled = ($Item.Value -eq 'Disabled')
                $state.Expected = if ($wantDisabled) { 'Disabled' } else { 'Enabled' }
                $taskPath = Get-NormalizedTaskPath $Item.TaskPath
                $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $Item.TaskName -ErrorAction SilentlyContinue
                if ($null -eq $task) {
                    $state.Applicable = $false
                    $state.Current = '(task not installed)'
                }
                else {
                    $state.Current = [string]$task.State
                    $state.Match = if ($wantDisabled) { $task.State -eq 'Disabled' } else { $task.State -ne 'Disabled' }
                }
            }

            'PowerPlan' {
                $state.Expected = 'Ultimate Performance'
                $state.Current = Get-ActivePowerSchemeName
                $state.Match = ($state.Current -match 'Ultimate Performance')
            }

            'Hibernate' {
                $state.Expected = 'Disabled (0)'
                $info = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name 'HibernateEnabled'
                if ($info.Existed) {
                    $state.Current = if ([int]$info.Value -eq 0) { 'Disabled (0)' } else { 'Enabled (1)' }
                    $state.Match = ([int]$info.Value -eq 0)
                }
                else {
                    $state.Current = '(not set)'
                }
            }

            'Appx' {
                $state.Expected = 'Absent'
                $packages = @(Get-AppxPackage -Name $Item.Name -ErrorAction SilentlyContinue)
                $provisioned = @(Get-ProvisionedPackageList | Where-Object { $_.DisplayName -eq $Item.Name })
                $state.Current = if ($packages.Count -gt 0) { 'Installed' } elseif ($provisioned.Count -gt 0) { 'Provisioned only' } else { 'Absent' }
                $state.Match = ($packages.Count -eq 0 -and $provisioned.Count -eq 0)
            }

            'Firewall' {
                $state.Expected = 'All profiles enabled'
                $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
                $disabled = @($profiles | Where-Object { -not $_.Enabled })
                $state.Current = if ($disabled.Count -eq 0) { 'All profiles enabled' } else { 'Disabled profile(s): ' + (($disabled | ForEach-Object { $_.Name }) -join ', ') }
                $state.Match = ($disabled.Count -eq 0)
            }

            'PowerSetting' {
                $state.Expected = 'AC={0}; DC={1}' -f $Item.ACValue, $Item.DCValue

                if (-not (Test-PowerSettingAvailable -SubgroupGuid $Item.SubgroupGuid -SettingGuid $Item.SettingGuid)) {
                    $state.Applicable = $false
                    $state.Current = '(power setting not available on this build)'
                    break
                }

                $scheme = Get-ActivePowerSchemeGuid
                if (-not $scheme) {
                    $state.Applicable = $false
                    $state.Current = '(no active power scheme)'
                    break
                }

                $indices = Get-PowerSettingIndices -SchemeGuid $scheme -SubgroupGuid $Item.SubgroupGuid -SettingGuid $Item.SettingGuid
                $acText = if ($indices.AC.Existed) { [string]([int]$indices.AC.Value) } else { '(not set)' }
                $dcText = if ($indices.DC.Existed) { [string]([int]$indices.DC.Value) } else { '(not set)' }
                $state.Current = 'AC={0}; DC={1}' -f $acText, $dcText

                $match = $true
                if ($null -ne $Item.ACValue) {
                    $match = $match -and $indices.AC.Existed -and ([int]$indices.AC.Value -eq [int]$Item.ACValue)
                }
                if ($null -ne $Item.DCValue) {
                    $match = $match -and $indices.DC.Existed -and ([int]$indices.DC.Value -eq [int]$Item.DCValue)
                }
                $state.Match = [bool]$match
            }

            'OptionalFeature' {
                $state.Expected = [string]$Item.Value

                if (-not (Test-IsAdmin)) {
                    $state.Applicable = $false
                    $state.Current = '(requires elevation)'
                    break
                }

                $feature = $null
                try {
                    $feature = Get-WindowsOptionalFeature -Online -FeatureName $Item.FeatureName -ErrorAction Stop
                }
                catch {
                    $feature = $null
                }

                if ($null -eq $feature) {
                    $state.Applicable = $false
                    $state.Current = '(optional feature not present)'
                    break
                }

                $state.Current = [string]$feature.State
                $state.Match = ($feature.State -eq $Item.Value)
            }

            default {
                $state.Applicable = $false
                $state.Current = "Unsupported setting kind: $($Item.Kind)"
            }
        }
    }
    catch {
        $state.Applicable = $false
        $state.Current = 'ERROR: ' + $_.Exception.Message
        $state.Match = $false
    }

    return $state
}

function Get-SecurityChecks {
    $checks = New-Object System.Collections.ArrayList

    function Add-Check {
        param($Id, $Check, $Status, $Severity, $Detail)
        [void]$checks.Add([pscustomobject]@{
            Id       = $Id
            Check    = $Check
            Status   = $Status
            Severity = $Severity
            Detail   = $Detail
        })
    }

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($mp.RealTimeProtectionEnabled) {
            Add-Check 'DEF-RTP' 'Defender real-time protection' 'OK' 'Info' 'Enabled'
        }
        else {
            Add-Check 'DEF-RTP' 'Defender real-time protection' 'WARN' 'Critical' 'Real-time protection is disabled.'
        }
        if ($mp.IsTamperProtected) {
            Add-Check 'DEF-TP' 'Defender tamper protection' 'OK' 'Info' 'Enabled'
        }
        else {
            Add-Check 'DEF-TP' 'Defender tamper protection' 'WARN' 'Low' 'Tamper protection is not enabled or not reported.'
        }
    }
    catch {
        Add-Check 'DEF-RTP' 'Defender real-time protection' 'UNKNOWN' 'Info' 'Could not query Defender status: ' + $_.Exception.Message
    }

    try {
        $pref = Get-MpPreference -ErrorAction Stop
        if ([int]$pref.SubmitSamplesConsent -eq 2) {
            Add-Check 'DEF-SAMPLES' 'Defender sample submission' 'WARN' 'Low' 'Samples are never submitted (reduced cloud protection).'
        }
        else {
            Add-Check 'DEF-SAMPLES' 'Defender sample submission' 'OK' 'Info' ("SubmitSamplesConsent={0}." -f $pref.SubmitSamplesConsent)
        }
    }
    catch {
        Add-Check 'DEF-SAMPLES' 'Defender sample submission' 'UNKNOWN' 'Info' 'Could not read the sample submission preference.'
    }

    try {
        $svc = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
        if ($null -eq $svc) {
            Add-Check 'DEF-SVC' 'Defender service' 'WARN' 'High' 'WinDefend service not found.'
        }
        elseif ($svc.StartType -eq 'Disabled') {
            Add-Check 'DEF-SVC' 'Defender service' 'WARN' 'Critical' 'WinDefend is disabled.'
        }
        else {
            Add-Check 'DEF-SVC' 'Defender service' 'OK' 'Info' ("Start type: {0}; status: {1}" -f $svc.StartType, $svc.Status)
        }
    }
    catch { }

    try {
        $au = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate'
        if ($au.Existed -and [int]$au.Value -eq 1) {
            Add-Check 'WU-AUTO' 'Windows Update automatic updates' 'WARN' 'High' 'NoAutoUpdate=1 blocks automatic updates.'
        }
        else {
            Add-Check 'WU-AUTO' 'Windows Update automatic updates' 'OK' 'Info' 'Automatic updates are not policy-disabled.'
        }
    }
    catch { }

    try {
        $uac = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA'
        if ($uac.Existed -and [int]$uac.Value -eq 1) {
            Add-Check 'UAC' 'User Account Control' 'OK' 'Info' 'EnableLUA=1'
        }
        else {
            Add-Check 'UAC' 'User Account Control' 'WARN' 'Critical' 'UAC is disabled or not configured.'
        }
    }
    catch { }

    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        $disabled = @($profiles | Where-Object { -not $_.Enabled })
        if ($disabled.Count -eq 0) {
            Add-Check 'FW' 'Windows Firewall' 'OK' 'Info' 'All profiles enabled.'
        }
        else {
            Add-Check 'FW' 'Windows Firewall' 'WARN' 'High' ('Disabled profile(s): ' + (($disabled | ForEach-Object { $_.Name }) -join ', '))
        }
    }
    catch { }

    try {
        $sb = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'
        if ($sb.Existed -and [int]$sb.Value -eq 1) {
            Add-Check 'SB' 'Secure Boot' 'OK' 'Info' 'Enabled.'
        }
        elseif ($sb.Existed) {
            Add-Check 'SB' 'Secure Boot' 'WARN' 'Medium' 'Secure Boot is disabled.'
        }
        else {
            Add-Check 'SB' 'Secure Boot' 'UNKNOWN' 'Info' 'Secure Boot state not readable (legacy BIOS or permissions).'
        }
    }
    catch { }

    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        if ($smb.EnableSMB1Protocol) {
            Add-Check 'SMB1' 'SMBv1 protocol' 'WARN' 'High' 'SMBv1 is enabled.'
        }
        else {
            Add-Check 'SMB1' 'SMBv1 protocol' 'OK' 'Info' 'SMBv1 is disabled.'
        }
        if (-not $smb.RequireSecuritySignature) {
            Add-Check 'SMB-SIGN' 'SMB server signing' 'WARN' 'Low' 'Signing is not required.'
        }
        else {
            Add-Check 'SMB-SIGN' 'SMB server signing' 'OK' 'Info' 'Signing is required.'
        }
    }
    catch { }

    try {
        $rdp = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections'
        if ($rdp.Existed -and [int]$rdp.Value -eq 0) {
            Add-Check 'RDP' 'Remote Desktop' 'INFO' 'Info' 'RDP connections are allowed.'
        }
        else {
            Add-Check 'RDP' 'Remote Desktop' 'OK' 'Info' 'RDP connections are denied.'
        }
    }
    catch { }

    try {
        $ps2 = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='MicrosoftWindowsPowerShellV2'" -ErrorAction SilentlyContinue
        if ($ps2 -and [int]$ps2.InstallState -eq 1) {
            Add-Check 'PS2' 'PowerShell 2.0 engine' 'WARN' 'Medium' 'Legacy PowerShell 2.0 is enabled.'
        }
        else {
            Add-Check 'PS2' 'PowerShell 2.0 engine' 'OK' 'Info' 'Legacy engine is not enabled.'
        }
    }
    catch { }

    try {
        $llmnr = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast'
        if ($llmnr.Existed -and [int]$llmnr.Value -eq 0) {
            Add-Check 'LLMNR' 'LLMNR' 'OK' 'Info' 'LLMNR is policy-disabled.'
        }
        else {
            Add-Check 'LLMNR' 'LLMNR' 'WARN' 'Low' 'LLMNR is enabled (default). Consider disabling it.'
        }
    }
    catch { }

    return $checks.ToArray()
}

# ============================================================================
# Selection
# ============================================================================

function Resolve-Selection {
    param([switch]$ForAudit)

    if ($ForAudit -and $Categories.Count -eq 0 -and -not $All -and -not $Interactive) {
        return @($script:Settings)
    }

    if ($Complete) {
        $selected = @($script:Settings)
    }
    elseif ($Categories.Count -gt 0) {
        $known = @($script:Settings | Select-Object -ExpandProperty Category -Unique)
        $unknown = @($Categories | Where-Object { $known -notcontains $_ })
        if ($unknown.Count -gt 0) {
            throw ("Unknown categor(y/ies): {0}. Known categories: {1}" -f ($unknown -join ', '), ($known -join ', '))
        }
        $selected = @($script:Settings | Where-Object { $Categories -contains $_.Category })
    }
    elseif ($Interactive) {
        $selected = New-Object System.Collections.ArrayList
        $categoryList = @($script:Settings | Select-Object -ExpandProperty Category -Unique)
        $ordered = @()
        foreach ($category in $script:CategoryOrder) {
            if ($categoryList -contains $category) { $ordered += $category }
        }
        foreach ($category in ($categoryList | Sort-Object)) {
            if ($ordered -notcontains $category) { $ordered += $category }
        }

        foreach ($category in $ordered) {
            $items = @($script:Settings | Where-Object { $_.Category -eq $category })
            $maxRisk = @($items | Select-Object -ExpandProperty Risk -Unique) -join '/'
            $defaultAnswer = if ($category -in @('Debloat', 'Repair')) { 'N' } else { 'Y' }
            $prompt = "Include {0} ({1} item(s), max risk: {2})? [Y/N] (default {3})" -f $category, $items.Count, $maxRisk, $defaultAnswer
            $answer = Read-Host $prompt
            if ([string]::IsNullOrWhiteSpace($answer)) { $answer = $defaultAnswer }
            if ($answer -match '^(y|yes)$') {
                foreach ($item in $items) { [void]$selected.Add($item) }
            }
        }
        $selected = @($selected.ToArray())
    }
    elseif ($All) {
        $selected = @($script:Settings | Where-Object { $_.Category -ne 'Repair' })
    }
    else {
        $selected = @($script:Settings | Where-Object {
            $_.Category -ne 'Repair' -and $_.Profiles -contains $Profile
        })
    }

    if ($IncludeDebloat -and -not ($selected | Where-Object { $_.Category -eq 'Debloat' })) {
        $selected = @($selected) + @($script:Settings | Where-Object { $_.Category -eq 'Debloat' })
    }
    if ($Repair -and -not ($selected | Where-Object { $_.Category -eq 'Repair' })) {
        $selected = @($selected) + @($script:Settings | Where-Object { $_.Category -eq 'Repair' })
    }

    if (-not $IncludeDebloat -and $Categories -notcontains 'Debloat' -and -not $Interactive -and -not $Complete) {
        $selected = @($selected | Where-Object { $_.Category -ne 'Debloat' })
    }
    if (-not $Repair -and $Categories -notcontains 'Repair' -and -not $Interactive -and -not $Complete) {
        $selected = @($selected | Where-Object { $_.Category -ne 'Repair' })
    }

    return @($selected | Sort-Object Category, Id)
}

# ============================================================================
# Apply
# ============================================================================

function New-Result {
    param(
        [pscustomobject]$Item,
        [string]$Status,
        [string]$Current,
        [string]$Target,
        [string]$Detail = ''
    )

    return [pscustomobject]@{
        ItemId   = $Item.Id
        Category = $Item.Category
        Title    = $Item.Title
        Kind     = $Item.Kind
        Status   = $Status
        Current  = $Current
        Target   = $Target
        Detail   = $Detail
    }
}

function Apply-Setting {
    param([Parameter(Mandatory = $true)][pscustomobject]$Item)

    $state = Get-SettingState -Item $Item
    if (-not $state.Applicable) {
        return New-Result -Item $Item -Status 'NotApplicable' -Current $state.Current -Target $state.Expected -Detail 'Object is not present on this system.'
    }
    if ($state.Match) {
        return New-Result -Item $Item -Status 'Skipped' -Current $state.Current -Target $state.Expected -Detail 'Already in the desired state.'
    }

    switch ($Item.Kind) {
        'Registry' {
            $info = Get-RegistryValue -Path $Item.Path -Name $Item.Name
            $keyExisted = Test-Path -LiteralPath $Item.Path
            Backup-RegistryKey -Path $Item.Path
            [void]$script:BackupRegistry.Add([pscustomobject]@{
                ItemId     = $Item.Id
                Path       = $Item.Path
                Name       = $Item.Name
                Kind       = [string]$info.Kind
                Existed    = [bool]$info.Existed
                OldValue   = $info.Value
                NewValue   = $Item.Value
                Action     = 'Set'
                KeyExisted = [bool]$keyExisted
            })

            if (-not $keyExisted) {
                New-Item -Path $Item.Path -Force | Out-Null
            }
            Set-ItemProperty -LiteralPath $Item.Path -Name $Item.Name -Value $Item.Value -Type $Item.ValueType -ErrorAction Stop

            $after = Get-RegistryValue -Path $Item.Path -Name $Item.Name
            if (-not ($after.Existed -and (Test-RegistryValueEqual -Left $after.Value -Right $Item.Value -Kind $Item.ValueType))) {
                throw 'Verification failed after writing the registry value.'
            }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'RegistryDelete' {
            $info = Get-RegistryValue -Path $Item.Path -Name $Item.Name
            Backup-RegistryKey -Path $Item.Path
            [void]$script:BackupRegistry.Add([pscustomobject]@{
                ItemId     = $Item.Id
                Path       = $Item.Path
                Name       = $Item.Name
                Kind       = [string]$info.Kind
                Existed    = [bool]$info.Existed
                OldValue   = $info.Value
                NewValue   = $null
                Action     = 'Delete'
                KeyExisted = $true
            })

            Remove-ItemProperty -LiteralPath $Item.Path -Name $Item.Name -ErrorAction Stop
            $after = Get-RegistryValue -Path $Item.Path -Name $Item.Name
            if ($after.Existed) { throw 'Verification failed: the registry value still exists.' }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'Service' {
            $service = Get-Service -Name $Item.Name -ErrorAction Stop
            [void]$script:BackupServices.Add([pscustomobject]@{
                ItemId        = $Item.Id
                Name          = $Item.Name
                Existed       = $true
                OldStartType  = [string]$service.StartType
                OldStatus     = [string]$service.Status
                OldDelayed    = (Get-DelayedAutoStart -ServiceName $Item.Name)
                NewStartType  = 'Disabled'
            })

            if ($Item.StopIfRunning -and $service.Status -eq 'Running') {
                $runningDependents = @($service.DependentServices | Where-Object { $_.Status -eq 'Running' })
                if ($runningDependents.Count -eq 0) {
                    Stop-Service -Name $Item.Name -Force -ErrorAction Stop
                }
                else {
                    Write-Log ("Not stopping {0}; running dependent service(s): {1}" -f $Item.Name, (($runningDependents | ForEach-Object { $_.Name }) -join ', ')) 'WARN'
                }
            }

            Set-Service -Name $Item.Name -StartupType Disabled -ErrorAction Stop
            $after = Get-Service -Name $Item.Name -ErrorAction Stop
            if ($after.StartType -ne 'Disabled') { throw 'Verification failed: service start type is not Disabled.' }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'Task' {
            $taskPath = Get-NormalizedTaskPath $Item.TaskPath
            $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $Item.TaskName -ErrorAction Stop
            $wantDisabled = ($Item.Value -eq 'Disabled')
            [void]$script:BackupTasks.Add([pscustomobject]@{
                ItemId    = $Item.Id
                TaskPath  = $taskPath
                TaskName  = $Item.TaskName
                Existed   = $true
                OldState  = [string]$task.State
                NewState  = if ($wantDisabled) { 'Disabled' } else { 'Ready' }
            })

            if ($wantDisabled) {
                Disable-ScheduledTask -TaskPath $taskPath -TaskName $Item.TaskName -ErrorAction Stop | Out-Null
            }
            else {
                Enable-ScheduledTask -TaskPath $taskPath -TaskName $Item.TaskName -ErrorAction Stop | Out-Null
            }

            $after = Get-ScheduledTask -TaskPath $taskPath -TaskName $Item.TaskName -ErrorAction Stop
            if ($wantDisabled -and $after.State -ne 'Disabled') { throw 'Verification failed: task is not disabled.' }
            if (-not $wantDisabled -and $after.State -eq 'Disabled') { throw 'Verification failed: task is still disabled.' }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'PowerPlan' {
            if ($script:Hardware.IsLaptop -and -not $script:ForceRequested) {
                return New-Result -Item $Item -Status 'NotApplicable' -Current $state.Current -Target $state.Expected -Detail 'Laptop detected; use -Force to apply a high-performance power plan.'
            }

            $oldGuid = Get-ActivePowerSchemeGuid
            $schemes = @(Get-PowerSchemeList)
            $target = $schemes | Where-Object { $_.Name -match 'Ultimate Performance' } | Select-Object -First 1

            if ($null -eq $target) {
                $template = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
                $output = @(& powercfg.exe /duplicatescheme $template)
                if ($LASTEXITCODE -ne 0) {
                    throw ("powercfg /duplicatescheme failed: {0}" -f ($output -join ' '))
                }
                $match = [regex]::Match(($output -join ' '), '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})')
                if (-not $match.Success) { throw 'Could not parse the duplicated power scheme GUID.' }
                $target = [pscustomobject]@{ Guid = $match.Groups[1].Value; Name = 'Ultimate Performance' }
            }

            [void]$script:BackupPower.Add([pscustomobject]@{
                ItemId        = $Item.Id
                Kind          = 'PowerPlan'
                OldSchemeGuid = $oldGuid
                NewSchemeGuid = $target.Guid
            })

            & powercfg.exe /setactive $target.Guid
            if ($LASTEXITCODE -ne 0) { throw 'powercfg /setactive failed.' }

            $active = Get-ActivePowerSchemeGuid
            if ($active -ne $target.Guid) { throw 'Verification failed: the power scheme was not activated.' }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'Hibernate' {
            if ($script:Hardware.IsLaptop -and -not $script:ForceRequested) {
                return New-Result -Item $Item -Status 'NotApplicable' -Current $state.Current -Target $state.Expected -Detail 'Laptop detected; hibernation is left enabled unless -Force is used.'
            }

            $oldHibernate = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name 'HibernateEnabled'
            $oldFastStartup = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled'

            [void]$script:BackupPower.Add([pscustomobject]@{
                ItemId            = $Item.Id
                Kind              = 'Hibernate'
                OldHibernate      = $oldHibernate.Value
                OldHibernateKind  = [string]$oldHibernate.Kind
                OldFastStartup    = $oldFastStartup.Value
                OldFastStartupKind = [string]$oldFastStartup.Kind
            })

            & powercfg.exe /hibernate off
            if ($LASTEXITCODE -ne 0) { throw 'powercfg /hibernate off failed.' }

            $after = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name 'HibernateEnabled'
            if (-not ($after.Existed -and [int]$after.Value -eq 0)) {
                throw 'Verification failed: hibernation is still enabled.'
            }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'Appx' {
            $packages = @(Get-AppxPackage -Name $Item.Name -ErrorAction SilentlyContinue)
            $provisioned = @($script:ProvisionedPackages | Where-Object { $_.DisplayName -eq $Item.Name })

            foreach ($package in $packages) {
                [void]$script:BackupAppx.Add([pscustomobject]@{
                    ItemId           = $Item.Id
                    PackageName      = $package.Name
                    PackageFullName  = $package.PackageFullName
                    InstallLocation  = $package.InstallLocation
                    Provisioned      = $false
                })
                Remove-AppxPackage -Package $package.PackageFullName -ErrorAction Stop
            }

            foreach ($package in $provisioned) {
                [void]$script:BackupAppx.Add([pscustomobject]@{
                    ItemId           = $Item.Id
                    PackageName      = $package.DisplayName
                    PackageFullName  = $package.PackageName
                    InstallLocation  = ''
                    Provisioned      = $true
                })
                Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction Stop | Out-Null
            }

            $remaining = @(Get-AppxPackage -Name $Item.Name -ErrorAction SilentlyContinue)
            if ($remaining.Count -gt 0) { throw 'Verification failed: the AppX package is still installed for this user.' }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'Firewall' {
            $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
            $script:BackupFirewall.Add([pscustomobject]@{
                ItemId      = $Item.Id
                OldProfiles = @($profiles | ForEach-Object {
                    [pscustomobject]@{ Name = [string]$_.Name; Enabled = [bool]$_.Enabled }
                })
            }) | Out-Null

            Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
            $after = @(Get-NetFirewallProfile -ErrorAction Stop)
            if (@($after | Where-Object { -not $_.Enabled }).Count -gt 0) {
                throw 'Verification failed: at least one firewall profile is still disabled.'
            }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'PowerSetting' {
            if ($script:Hardware.IsLaptop -and -not $script:ForceRequested) {
                return New-Result -Item $Item -Status 'NotApplicable' -Current $state.Current -Target $state.Expected -Detail 'Laptop detected; processor and power-policy changes require -Force.'
            }

            $scheme = Get-ActivePowerSchemeGuid
            if (-not $scheme) { throw 'No active power scheme could be determined.' }

            $indices = Get-PowerSettingIndices -SchemeGuid $scheme -SubgroupGuid $Item.SubgroupGuid -SettingGuid $Item.SettingGuid
            [void]$script:BackupPower.Add([pscustomobject]@{
                ItemId        = $Item.Id
                Kind          = 'PowerSetting'
                SchemeGuid    = $scheme
                SubgroupGuid  = $Item.SubgroupGuid
                SettingGuid   = $Item.SettingGuid
                OldAc         = if ($indices.AC.Existed) { [int]$indices.AC.Value } else { $null }
                OldAcExisted  = [bool]$indices.AC.Existed
                OldDc         = if ($indices.DC.Existed) { [int]$indices.DC.Value } else { $null }
                OldDcExisted  = [bool]$indices.DC.Existed
            })

            if ($null -ne $Item.ACValue) {
                & powercfg.exe /setacvalueindex $scheme $Item.SubgroupGuid $Item.SettingGuid ([int]$Item.ACValue) *> $null
                if ($LASTEXITCODE -ne 0) { throw ("powercfg /setacvalueindex failed for {0}." -f $Item.Id) }
            }
            if ($null -ne $Item.DCValue) {
                & powercfg.exe /setdcvalueindex $scheme $Item.SubgroupGuid $Item.SettingGuid ([int]$Item.DCValue) *> $null
                if ($LASTEXITCODE -ne 0) { throw ("powercfg /setdcvalueindex failed for {0}." -f $Item.Id) }
            }

            & powercfg.exe /setactive $scheme *> $null
            if ($LASTEXITCODE -ne 0) { throw 'powercfg /setactive failed while refreshing the active scheme.' }

            $after = Get-PowerSettingIndices -SchemeGuid $scheme -SubgroupGuid $Item.SubgroupGuid -SettingGuid $Item.SettingGuid
            if ($null -ne $Item.ACValue -and (-not $after.AC.Existed -or [int]$after.AC.Value -ne [int]$Item.ACValue)) {
                throw 'Verification failed: the AC power value did not persist.'
            }
            if ($null -ne $Item.DCValue -and (-not $after.DC.Existed -or [int]$after.DC.Value -ne [int]$Item.DCValue)) {
                throw 'Verification failed: the DC power value did not persist.'
            }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        'OptionalFeature' {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName $Item.FeatureName -ErrorAction Stop
            [void]$script:BackupFeatures.Add([pscustomobject]@{
                ItemId      = $Item.Id
                FeatureName = $Item.FeatureName
                OldState    = [string]$feature.State
                NewState    = [string]$Item.Value
            })

            if ($Item.Value -eq 'Disabled') {
                Disable-WindowsOptionalFeature -Online -FeatureName $Item.FeatureName -NoRestart -ErrorAction Stop | Out-Null
            }
            else {
                Enable-WindowsOptionalFeature -Online -FeatureName $Item.FeatureName -All -NoRestart -ErrorAction Stop | Out-Null
            }

            $after = Get-WindowsOptionalFeature -Online -FeatureName $Item.FeatureName -ErrorAction Stop
            $pending = ($after.State -match 'Pending')
            if ($after.State -ne $Item.Value -and -not $pending) {
                throw ("Verification failed: optional feature state is {0}, expected {1}." -f $after.State, $Item.Value)
            }

            return New-Result -Item $Item -Status 'Applied' -Current $state.Current -Target $state.Expected
        }

        default {
            throw "Unsupported setting kind: $($Item.Kind)"
        }
    }
}

function Write-Manifest {
    param([switch]$Quiet)

    if (-not $script:BackupDir) { return }

    $manifest = [ordered]@{
        SchemaVersion  = '1.0'
        Tool           = $script:ToolName
        ToolVersion    = $script:ToolVersion
        CreatedUtc     = (Get-Date).ToUniversalTime().ToString('o')
        ComputerName   = $env:COMPUTERNAME
        UserName       = $env:USERNAME
        OS             = $script:OS
        Hardware       = $script:Hardware
        Mode           = $Mode
        Profile        = $Profile
        Categories     = @($Categories)
        RestorePoint   = $script:RestorePoint
        RegistryExports = @($script:RegistryExports.ToArray())
        Registry       = @($script:BackupRegistry.ToArray())
        Services       = @($script:BackupServices.ToArray())
        Tasks          = @($script:BackupTasks.ToArray())
        Power          = @($script:BackupPower.ToArray())
        OptionalFeatures = @($script:BackupFeatures.ToArray())
        Appx           = @($script:BackupAppx.ToArray())
        Firewall       = @($script:BackupFirewall.ToArray())
        Results        = @($script:Results.ToArray())
    }

    $path = Join-Path $script:BackupDir 'manifest.json'
    $manifest | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $path -Encoding UTF8
    if (-not $Quiet) {
        Write-Log ("Backup manifest written: {0}" -f $path) 'OK'
    }
}

function Invoke-Apply {
    param([object[]]$Selected)

    Assert-Admin

    if ($Selected.Count -eq 0) { throw 'No settings were selected.' }

    $highRisk = @($Selected | Where-Object { $_.Category -in @('Debloat', 'Repair') })
    if ($highRisk.Count -gt 0 -and -not $script:ForceRequested) {
        throw 'Debloat and Repair are destructive or security-sensitive. Re-run Apply with -Force after reviewing -Mode DryRun.'
    }

    if ($script:OS.Build -lt 19041) {
        Write-Log ("Build {0} is older than Windows 10 2004 (19041). Some paths may not exist." -f $script:OS.Build) 'WARN'
    }
    if ($script:Hardware.DomainJoined) {
        Write-Log 'The computer is domain-joined. Domain policy may override user settings.' 'WARN'
    }

    $script:BackupDir = Join-Path -Path $BackupRoot -ChildPath ('{0}-{1}' -f $env:COMPUTERNAME, $script:RunStamp)
    New-Item -ItemType Directory -Path $script:BackupDir -Force | Out-Null
    [void](Get-ProvisionedPackageList)

    Write-Log ("OS: {0} {1} build {2}.{3}" -f $script:OS.Caption, $script:OS.DisplayVersion, $script:OS.Build, $script:OS.UBR)
    Write-Log ("Hardware: {0} {1}; RAM {2} GB; laptop={3}" -f $script:Hardware.Manufacturer, $script:Hardware.Model, $script:Hardware.TotalRAMGB, $script:Hardware.IsLaptop)
    Write-Log ("Selected {0} setting(s). Backup: {1}" -f $Selected.Count, $script:BackupDir)

    if (-not $SkipRestorePoint) {
        $description = 'Windows-Replication {0}' -f $script:RunStamp
        try {
            Checkpoint-Computer -Description $description -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
            $script:RestorePoint = [pscustomobject]@{
                Attempted   = $true
                Created     = $true
                Description = $description
                Error       = $null
            }
            Write-Log 'System restore point created.' 'OK'
        }
        catch {
            $script:RestorePoint = [pscustomobject]@{
                Attempted   = $true
                Created     = $false
                Description = $description
                Error       = $_.Exception.Message
            }
            Write-Log ("Restore point could not be created: {0}" -f $_.Exception.Message) 'WARN'
            Write-Log 'Continuing because the JSON/registry backups are still available.' 'WARN'
        }
    }
    else {
        $script:RestorePoint = [pscustomobject]@{
            Attempted   = $false
            Created     = $false
            Description = ''
            Error       = 'Skipped by -SkipRestorePoint.'
        }
        Write-Log 'Restore point skipped by request.' 'WARN'
    }

    $index = 0
    foreach ($item in $Selected) {
        $index++
        $prefix = '[{0}/{1}] {2}' -f $index, $Selected.Count, $item.Id
        try {
            $result = Apply-Setting -Item $item
            [void]$script:Results.Add($result)

            switch ($result.Status) {
                'Applied' { Write-Log ("{0} {1} -> {2}" -f $prefix, $item.Title, $result.Target) 'OK' }
                'Skipped' { Write-Log ("{0} already satisfied" -f $prefix) 'DEBUG' }
                'NotApplicable' { Write-Log ("{0} not applicable: {1}" -f $prefix, $result.Detail) 'WARN' }
                default { Write-Log ("{0} {1}" -f $prefix, $result.Status) 'INFO' }
            }

            if ($result.Status -in @('Applied', 'Failed')) {
                try { Write-Manifest -Quiet } catch { Write-Log ("Could not update the manifest: {0}" -f $_.Exception.Message) 'WARN' }
            }
        }
        catch {
            $failure = New-Result -Item $item -Status 'Failed' -Current '(unknown)' -Target (Format-SettingValue $item.Value) -Detail $_.Exception.Message
            [void]$script:Results.Add($failure)
            Write-Log ("{0} FAILED: {1}" -f $prefix, $_.Exception.Message) 'ERROR'
            $script:ExitCode = 1
            try { Write-Manifest -Quiet } catch { Write-Log ("Could not update the manifest: {0}" -f $_.Exception.Message) 'WARN' }
        }
    }

    Write-Manifest

    $applied = @($script:Results | Where-Object { $_.Status -eq 'Applied' })
    $skipped = @($script:Results | Where-Object { $_.Status -eq 'Skipped' })
    $failed = @($script:Results | Where-Object { $_.Status -eq 'Failed' })
    $na = @($script:Results | Where-Object { $_.Status -eq 'NotApplicable' })

    $summaryLevel = if ($failed.Count -gt 0) { 'ERROR' } else { 'OK' }
    Write-Log ("Summary: applied={0}, skipped={1}, not-applicable={2}, failed={3}" -f $applied.Count, $skipped.Count, $na.Count, $failed.Count) $summaryLevel

    $rebootItems = @($Selected | Where-Object { $_.Reboot })
    if ($rebootItems.Count -gt 0) {
        Write-Log ("Restart recommended for: {0}" -f (($rebootItems | ForEach-Object { $_.Id }) -join ', ')) 'WARN'
    }
    Write-Log 'AppX removals may require signing out and back in. Power and service changes are active immediately where possible.' 'INFO'
}

# ============================================================================
# Audit / dry-run / verify / list
# ============================================================================

function Invoke-Audit {
    $selected = @(Resolve-Selection -ForAudit)
    $rows = New-Object System.Collections.ArrayList

    foreach ($item in $selected) {
        $state = Get-SettingState -Item $item
        [void]$rows.Add([pscustomobject]@{
            Id       = $item.Id
            Category = $item.Category
            Title    = $item.Title
            Kind     = $item.Kind
            Current  = $state.Current
            Expected = $state.Expected
            Match    = if ($state.Applicable) { $state.Match } else { 'N/A' }
            Risk     = $item.Risk
            Profiles = ($item.Profiles -join ',')
        })
    }

    $checks = @(Get-SecurityChecks)

    Write-Log 'Security posture checks:' 'INFO'
    $checks | Select-Object Severity, Status, Check, Detail | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host

    Write-Log 'Setting audit:' 'INFO'
    $rows | Select-Object Id, Category, Current, Expected, Match, Risk | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

    $report = [ordered]@{
        SchemaVersion = '1.0'
        Tool          = $script:ToolName
        ToolVersion   = $script:ToolVersion
        GeneratedUtc  = (Get-Date).ToUniversalTime().ToString('o')
        Mode          = 'Audit'
        OS            = $script:OS
        Hardware      = $script:Hardware
        SecurityChecks = $checks
        Settings      = @($rows.ToArray())
    }

    $path = Join-Path $LogRoot ('Audit-{0}.json' -f $script:RunStamp)
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Log ("Audit report written: {0}" -f $path) 'OK'
}

function Invoke-DryRun {
    $selected = @(Resolve-Selection)
    if ($selected.Count -eq 0) { throw 'No settings were selected.' }

    $rows = New-Object System.Collections.ArrayList
    foreach ($item in $selected) {
        $state = Get-SettingState -Item $item
        $status = if (-not $state.Applicable) { 'NotApplicable' } elseif ($state.Match) { 'NoChange' } else { 'WouldChange' }
        [void]$rows.Add([pscustomobject]@{
            Id       = $item.Id
            Category = $item.Category
            Status   = $status
            Current  = $state.Current
            Target   = $state.Expected
            Risk     = $item.Risk
        })
    }

    $rows | Select-Object Id, Category, Status, Current, Target, Risk | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    $changes = @($rows | Where-Object { $_.Status -eq 'WouldChange' })
    Write-Log ("Dry run: {0} change(s), {1} already satisfied, {2} not applicable." -f $changes.Count, @($rows | Where-Object { $_.Status -eq 'NoChange' }).Count, @($rows | Where-Object { $_.Status -eq 'NotApplicable' }).Count) 'INFO'
    Write-Log 'No system configuration was changed.' 'OK'
}

function Invoke-Verify {
    $selected = @(Resolve-Selection)
    if ($selected.Count -eq 0) { throw 'No settings were selected.' }

    $rows = New-Object System.Collections.ArrayList
    foreach ($item in $selected) {
        $state = Get-SettingState -Item $item
        $status = if (-not $state.Applicable) { 'NotApplicable' } elseif ($state.Match) { 'Verified' } else { 'Mismatch' }
        [void]$rows.Add([pscustomobject]@{
            Id       = $item.Id
            Category = $item.Category
            Status   = $status
            Current  = $state.Current
            Expected = $state.Expected
            Risk     = $item.Risk
        })
    }

    $rows | Select-Object Id, Category, Status, Current, Expected | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host

    $mismatches = @($rows | Where-Object { $_.Status -eq 'Mismatch' })
    if ($mismatches.Count -gt 0) {
        $script:ExitCode = 1
        Write-Log ("Verification found {0} mismatch(es)." -f $mismatches.Count) 'ERROR'
    }
    else {
        Write-Log 'All applicable selected settings are in the expected state.' 'OK'
    }

    $report = [ordered]@{
        SchemaVersion = '1.0'
        Tool          = $script:ToolName
        ToolVersion   = $script:ToolVersion
        GeneratedUtc  = (Get-Date).ToUniversalTime().ToString('o')
        Mode          = 'Verify'
        OS            = $script:OS
        Results       = @($rows.ToArray())
    }
    $path = Join-Path $LogRoot ('Verify-{0}.json' -f $script:RunStamp)
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Log ("Verification report written: {0}" -f $path) 'INFO'
}

function Invoke-List {
    $script:Settings |
        Sort-Object Category, Id |
        Select-Object Id, Category, Kind, Title, Risk, @{ Name = 'Profiles'; Expression = { $_.Profiles -join ',' } } |
        Format-Table -AutoSize -Wrap |
        Out-String -Width 220 |
        Write-Host
    Write-Log ("{0} settings in {1} categories." -f $script:Settings.Count, @($script:Settings.Category | Select-Object -Unique).Count) 'INFO'
}

# ============================================================================
# Entry point
# ============================================================================

try {
    Initialize-Log
    $script:OS = Get-OSInfo
    $script:Hardware = Get-HardwareContext

    Write-Log ("{0} {1} (build {2}.{3}) | PowerShell {4} | admin={5}" -f $script:OS.Caption, $script:OS.DisplayVersion, $script:OS.Build, $script:OS.UBR, $script:OS.PSVersion, $script:OS.IsAdmin) 'INFO'

    if ($WhatIfPreference -and $Mode -eq 'Apply') {
        $Mode = 'DryRun'
        Write-Log '-WhatIf was supplied; switching to DryRun. No system changes will be made.' 'WARN'
    }

    switch ($Mode) {
        'List' { Invoke-List }
        'Audit' { Invoke-Audit }
        'DryRun' { Invoke-DryRun }
        'Verify' { Invoke-Verify }
        'Apply' {
            $selected = @(Resolve-Selection)
            if ($PSCmdlet.ShouldProcess(('{0} selected setting(s)' -f $selected.Count), 'Apply Windows replication')) {
                Invoke-Apply -Selected $selected
            }
            else {
                Write-Log 'Apply was not approved; no changes were made.' 'WARN'
            }
        }
    }
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    Write-Log $_.ScriptStackTrace 'DEBUG'
    $script:ExitCode = 2
}
finally {
    if ($script:BackupDir -and $Mode -eq 'Apply') {
        # Manifest is normally written inside Invoke-Apply; this is a final safety net.
        if (-not (Test-Path -LiteralPath (Join-Path $script:BackupDir 'manifest.json'))) {
            try { Write-Manifest } catch { }
        }
    }
}

exit $script:ExitCode
