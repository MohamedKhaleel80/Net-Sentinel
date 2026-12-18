# Install-NetSentinel.ps1
#
# Installs the Windows-first NetSentinel IDS components:
#   - validates Npcap and Suricata 8.x (or installs them from local media)
#   - copies the published NetSentinel.WindowsAgent
#   - generates suricata.yaml from the repository template
#   - protects the Agent API key with DPAPI (LocalMachine)
#   - applies restricted ACLs under ProgramData
#   - registers NetSentinelWindowsAgent with automatic start and recovery
#
# Run from an elevated 64-bit PowerShell. Use -ValidateOnly for a read-only
# prerequisite check that does not require elevation.
#
# This script never installs firewall rules, enables blocking, or changes
# Suricata rules to drop/reject traffic. IDS remains detection-only.

[CmdletBinding()]
param(
    [string]$BackendBaseUrl,

    [Security.SecureString]$ApiKey,

    [string]$SensorId = $env:COMPUTERNAME.ToLowerInvariant(),

    [string]$SensorName = $env:COMPUTERNAME,

    [ValidateSet('HostMonitoring', 'NetworkWide')]
    [string]$MonitoringMode = 'HostMonitoring',

    [string]$InterfaceId,

    [string]$AgentSourcePath,

    [string]$SuricataMsiPath,

    [string]$NpcapInstallerPath,

    [string]$SuricataExePath,

    [string]$InstallRoot = (Join-Path $env:ProgramFiles 'NetSentinel'),

    [string]$DataRoot = (Join-Path $env:ProgramData 'NetSentinel'),

    [string]$SourceRoot = (Split-Path -Parent $PSScriptRoot),

    [switch]$AllowHttpOnLoopback,

    [switch]$SkipPrerequisiteInstall,

    [switch]$SkipServiceStart,

    [switch]$Force,

    [switch]$ValidateOnly
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'NetSentinel.Common.ps1')

function Test-SensorId {
    param([string]$Value)
    return ($Value -match '^[A-Za-z0-9._-]{1,100}$')
}

function Install-NpcapIfNeeded {
    param(
        [string]$InstallerPath,
        [switch]$SkipInstall
    )

    $state = Get-NetSentinelNpcapState

    if ($state.Installed) {
        Write-NetSentinelPass 'Npcap is installed.'
        return
    }

    if ($SkipInstall) {
        throw 'Npcap is not installed and prerequisite installation was skipped. Install Npcap in WinPcap API-compatible mode, then re-run.'
    }

    if ([string]::IsNullOrWhiteSpace($InstallerPath)) {
        throw 'Npcap is not installed. Supply -NpcapInstallerPath with the official Npcap installer, or install Npcap manually in WinPcap API-compatible mode.'
    }

    if (-not (Test-Path -LiteralPath $InstallerPath)) {
        throw "Npcap installer not found: $InstallerPath"
    }

    Write-NetSentinelInfo "Installing Npcap silently from $InstallerPath ..."
    $process = Start-Process -FilePath $InstallerPath `
        -ArgumentList '/S /winpcap_mode=yes' `
        -PassThru `
        -Wait

    if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
        throw "Npcap installation failed with exit code $($process.ExitCode)."
    }

    if ($process.ExitCode -eq 3010) {
        Write-NetSentinelWarn 'Npcap requested a reboot. Reboot before starting the Agent service.'
    }

    Start-Sleep -Seconds 3
    $state = Get-NetSentinelNpcapState

    if (-not $state.Installed) {
        throw 'Npcap installation completed but the driver or wpcap.dll was not detected. Reboot and re-run the installer.'
    }

    Write-NetSentinelPass 'Npcap was installed.'
}

function Install-SuricataIfNeeded {
    param(
        [string]$MsiPath,
        [string]$ExplicitExePath,
        [string]$MsiLogPath,
        [switch]$SkipInstall
    )

    $exe = Find-NetSentinelSuricataExe -ExplicitPath $ExplicitExePath

    if ($null -ne $exe) {
        Write-NetSentinelPass "Suricata executable found: $exe"
        return $exe
    }

    if ($SkipInstall) {
        throw 'Suricata is not installed and prerequisite installation was skipped. Install Suricata 8.x, then re-run.'
    }

    if ([string]::IsNullOrWhiteSpace($MsiPath)) {
        throw 'Suricata is not installed. Supply -SuricataMsiPath with the official Suricata 8.x x64 MSI, or install it manually.'
    }

    if (-not (Test-Path -LiteralPath $MsiPath)) {
        throw "Suricata MSI not found: $MsiPath"
    }

    Write-NetSentinelInfo "Installing Suricata silently from $MsiPath ..."
    $arguments = '/i "{0}" /qn /norestart /l*v "{1}"' -f $MsiPath, $MsiLogPath
    $process = Start-Process -FilePath 'msiexec.exe' `
        -ArgumentList $arguments `
        -PassThru `
        -Wait

    if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
        throw "Suricata MSI installation failed with exit code $($process.ExitCode). See $MsiLogPath."
    }

    if ($process.ExitCode -eq 3010) {
        Write-NetSentinelWarn 'The Suricata MSI requested a reboot. Reboot before starting the Agent service.'
    }

    $exe = Find-NetSentinelSuricataExe -ExplicitPath $ExplicitExePath

    if ($null -eq $exe) {
        throw "Suricata was installed but suricata.exe was not found. See $MsiLogPath."
    }

    Write-NetSentinelPass "Suricata was installed: $exe"
    return $exe
}

function New-SuricataConfiguration {
    param(
        [string]$TemplatePath,
        [string]$ConfigPath,
        [string]$RulesDirectory,
        [string]$LogDirectory,
        [string]$ConfigDirectory
    )

    $template = Get-Content -Raw -LiteralPath $TemplatePath

    $escapedRules = $RulesDirectory.Replace("'", "''")
    $escapedLogs = $LogDirectory.Replace("'", "''")
    $escapedConfig = $ConfigDirectory.Replace("'", "''")

    $yaml = $template.Replace('__RULES_DIR__', $escapedRules)
    $yaml = $yaml.Replace('__DEFAULT_LOG_DIR__', $escapedLogs)
    $yaml = $yaml.Replace('__CONFIG_DIR__', $escapedConfig)

    $encoding = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($ConfigPath, $yaml, $encoding)
}

try {
    Assert-NetSentinelPlatform

    $paths = Get-NetSentinelPaths -InstallRoot $InstallRoot -DataRoot $DataRoot

    if ([string]::IsNullOrWhiteSpace($BackendBaseUrl)) {
        throw 'BackendBaseUrl is required, for example https://netsentinel.example.local:7264.'
    }

    $backendUri = $null

    if (-not [Uri]::TryCreate(
        $BackendBaseUrl,
        [UriKind]::Absolute,
        [ref]$backendUri)) {
        throw "BackendBaseUrl is not an absolute URL: $BackendBaseUrl"
    }

    if ($backendUri.Scheme -ne 'https' -and $backendUri.Scheme -ne 'http') {
        throw 'BackendBaseUrl must use https, or http only for an explicit loopback development backend.'
    }

    if (-not [string]::IsNullOrEmpty($backendUri.Query) -or
        -not [string]::IsNullOrEmpty($backendUri.Fragment)) {
        throw 'BackendBaseUrl must not contain a query string or fragment.'
    }

    $isLoopbackHttp = ($backendUri.Scheme -eq 'http' -and $backendUri.IsLoopback)

    if ($backendUri.Scheme -eq 'http' -and
        (-not $isLoopbackHttp -or -not $AllowHttpOnLoopback)) {
        throw 'Plain HTTP is allowed only for an explicit loopback development backend. Use HTTPS, or pass -AllowHttpOnLoopback with http://127.0.0.1 or http://localhost.'
    }

    $normalizedBaseUrl = $BackendBaseUrl.TrimEnd('/')

    if ([string]::IsNullOrWhiteSpace($SensorId) -or -not (Test-SensorId $SensorId)) {
        throw "SensorId must be 1-100 characters using letters, digits, '.', '_' or '-'."
    }

    if ([string]::IsNullOrWhiteSpace($SensorName)) {
        $SensorName = $SensorId
    }

    if ($MonitoringMode -eq 'NetworkWide') {
        Write-NetSentinelWarn 'MonitoringMode=NetworkWide is a label only. This installer configures one capture interface and does not create a SPAN/TAP, mirror port, or network-wide capture fabric. Leave the default HostMonitoring unless that scope is genuinely deployed.'
    }

    if (-not [string]::IsNullOrWhiteSpace($InterfaceId) -and
        -not $InterfaceId.StartsWith('\Device\NPF_', [StringComparison]::OrdinalIgnoreCase)) {
        Write-NetSentinelWarn "InterfaceId does not look like an Npcap device name: $InterfaceId. The Agent will validate it against its own interface list."
    }

    Write-NetSentinelStep 'Resolving installation sources'

    $resolvedAgentSource = Resolve-NetSentinelAgentSource `
        -ExplicitPath $AgentSourcePath `
        -ScriptRoot $PSScriptRoot

    if ($null -eq $resolvedAgentSource) {
        throw 'The published Agent was not found. Publish NetSentinel.WindowsAgent and pass -AgentSourcePath, or place the published files in IDS\Scripts\Agent or IDS\Deploy\Agent.'
    }

    Write-NetSentinelInfo "Agent source: $resolvedAgentSource"

    $templatePath = Join-Path $SourceRoot 'Suricata\Configuration\suricata.template.yaml'
    $starterRulesPath = Join-Path $SourceRoot 'Suricata\Rules\netsentinel.rules'
    $managedRulesTemplatePath = Join-Path $SourceRoot 'Suricata\Rules\netsentinel-managed.rules'
    $classificationSource = Join-Path $SourceRoot 'Suricata\Configuration\classification.config'
    $referenceSource = Join-Path $SourceRoot 'Suricata\Configuration\reference.config'
    $thresholdSource = Join-Path $SourceRoot 'Suricata\Configuration\threshold.config'

    foreach ($required in @(
        $templatePath,
        $starterRulesPath,
        $managedRulesTemplatePath,
        $classificationSource,
        $referenceSource,
        $thresholdSource)) {
        if (-not (Test-Path -LiteralPath $required)) {
            throw "Required source file not found: $required"
        }
    }

    if ([string]::IsNullOrWhiteSpace($SuricataMsiPath)) {
        $SuricataMsiPath = Find-NetSentinelNewestFile `
            -Directory (Join-Path $SourceRoot 'Downloads') `
            -Filter 'Suricata-*-64bit.msi'
    }

    if ([string]::IsNullOrWhiteSpace($NpcapInstallerPath)) {
        $NpcapInstallerPath = Find-NetSentinelNewestFile `
            -Directory (Join-Path $SourceRoot 'Downloads') `
            -Filter 'npcap-*.exe'
    }

    $existingSuricata = Find-NetSentinelSuricataExe -ExplicitPath $SuricataExePath
    $npcapState = Get-NetSentinelNpcapState

    $validationFailures = New-Object System.Collections.Generic.List[string]
    $validationWarnings = New-Object System.Collections.Generic.List[string]

    if ($null -eq $existingSuricata -and
        ([string]::IsNullOrWhiteSpace($SuricataMsiPath) -or
         -not (Test-Path -LiteralPath $SuricataMsiPath))) {
        $validationFailures.Add(
            'Suricata is not installed and no Suricata MSI was found. Pass -SuricataMsiPath or -SuricataExePath.')
    }

    if (-not $npcapState.Installed -and
        ([string]::IsNullOrWhiteSpace($NpcapInstallerPath) -or
         -not (Test-Path -LiteralPath $NpcapInstallerPath))) {
        $validationFailures.Add(
            'Npcap is not installed and no Npcap installer was found. Install Npcap in WinPcap API-compatible mode.')
    }

    $freeBytes = Get-NetSentinelFreeSpaceBytes -Path $paths.DataRoot

    if ($freeBytes -lt 1GB) {
        $validationFailures.Add(
            "Only $(Format-NetSentinelSize $freeBytes) is free on the data volume. At least 1 GB is required for the queue and logs. Use -DataRoot on a volume with sufficient space.")
    }
    elseif ($freeBytes -lt 5GB) {
        $validationWarnings.Add(
            "Only $(Format-NetSentinelSize $freeBytes) is free on the data volume. The durable queue can grow to 512 MB, and rotated EVE/log files add more. Use -DataRoot on a larger volume.")
    }

    $installFreeBytes = Get-NetSentinelFreeSpaceBytes -Path $paths.InstallRoot

    if ($installFreeBytes -lt 50MB) {
        $validationFailures.Add(
            "Only $(Format-NetSentinelSize $installFreeBytes) is free on the install volume ($($paths.InstallRoot)). Pass -InstallRoot on a volume with sufficient free space.")
    }
    elseif ($installFreeBytes -lt 250MB) {
        $validationWarnings.Add(
            "Only $(Format-NetSentinelSize $installFreeBytes) is free on the install volume ($($paths.InstallRoot)). Consider passing -InstallRoot on a volume with more space (e.g., D:\NetSentinel\Program).")
    }

    if (-not (Test-NetSentinelAdministrator)) {
        $validationWarnings.Add(
            'The current session is not elevated. Installation and service registration require an elevated session.')
    }

    if ($null -ne $existingSuricata) {
        try {
            $suricataVersion = Get-NetSentinelSuricataVersion -Exe $existingSuricata

            if ([int]($suricataVersion.Split('.')[0]) -lt 7) {
                $validationFailures.Add(
                    "Suricata $suricataVersion is too old. Suricata 7.x or 8.x is required; 8.0.x is the tested target.")
            }
            elseif ([int]($suricataVersion.Split('.')[0]) -ne 8) {
                $validationWarnings.Add(
                    "Suricata $suricataVersion is installed. The tested target is 8.0.x.")
            }
        }
        catch {
            $validationFailures.Add($_.Exception.Message)
        }
    }

    if (-not (Test-Path -LiteralPath $paths.AgentData)) {
        Write-NetSentinelInfo "Data directory will be created: $($paths.DataRoot)"
    }

    if ($ValidateOnly) {
        Write-NetSentinelStep 'Validation summary'

        foreach ($warning in $validationWarnings) {
            Write-NetSentinelWarn $warning
        }

        foreach ($failure in $validationFailures) {
            Write-NetSentinelFail $failure
        }

        if ($validationFailures.Count -gt 0) {
            Write-Host ''
            Write-Host 'Validation failed. No changes were made.' -ForegroundColor Red
            exit 1
        }

        Write-NetSentinelPass 'Agent source, Suricata configuration sources, backend URL, Npcap state, and disk space are acceptable.'
        Write-Host ''
        Write-Host 'Validation complete. No changes were made.' -ForegroundColor Green
        exit 0
    }

    Assert-NetSentinelAdministrator

    if ($validationFailures.Count -gt 0) {
        foreach ($failure in $validationFailures) {
            Write-NetSentinelFail $failure
        }

        throw 'Resolve the validation failures above, then re-run the installer.'
    }

    foreach ($warning in $validationWarnings) {
        Write-NetSentinelWarn $warning
    }

    Write-NetSentinelStep 'Installing prerequisites'

    New-Item -ItemType Directory -Path (Join-Path $paths.DataRoot 'logs') -Force | Out-Null

    Install-NpcapIfNeeded `
        -InstallerPath $NpcapInstallerPath `
        -SkipInstall:$SkipPrerequisiteInstall

    $suricataExe = Install-SuricataIfNeeded `
        -MsiPath $SuricataMsiPath `
        -ExplicitExePath $SuricataExePath `
        -MsiLogPath (Join-Path $paths.DataRoot 'logs\suricata-msi.log') `
        -SkipInstall:$SkipPrerequisiteInstall

    $suricataVersion = Get-NetSentinelSuricataVersion -Exe $suricataExe

    if ([int]($suricataVersion.Split('.')[0]) -lt 7) {
        throw "Suricata $suricataVersion is too old. Suricata 7.x or 8.x is required."
    }

    Write-NetSentinelInfo "Suricata version: $suricataVersion"

    Write-NetSentinelStep 'Creating directories'

    foreach ($directory in @(
        $paths.DataRoot,
        (Join-Path $paths.DataRoot 'logs'),
        $paths.AgentData,
        $paths.AgentLogs,
        $paths.SuricataData,
        $paths.RulesDirectory,
        $paths.SuricataLogs,
        $paths.AgentInstall)) {
        if (-not (Test-Path -LiteralPath $directory)) {
            New-Item -ItemType Directory -Path $directory -Force | Out-Null
        }
    }

    Write-NetSentinelPass 'Directory layout is ready.'

    Write-NetSentinelStep 'Installing Suricata configuration and rules'

    foreach ($filePair in @(
        @($classificationSource, (Join-Path $paths.SuricataData 'classification.config')),
        @($referenceSource, (Join-Path $paths.SuricataData 'reference.config')),
        @($thresholdSource, (Join-Path $paths.SuricataData 'threshold.config')))) {
        $source = $filePair[0]
        $destination = $filePair[1]

        if (-not (Test-Path -LiteralPath $destination) -or $Force) {
            Copy-Item -LiteralPath $source -Destination $destination -Force
        }
    }

    $starterRulesDestination = Join-Path $paths.RulesDirectory 'netsentinel.rules'

    if (-not (Test-Path -LiteralPath $starterRulesDestination) -or $Force) {
        Copy-Item -LiteralPath $starterRulesPath -Destination $starterRulesDestination -Force
    }

    $managedRulesDestination = Join-Path $paths.RulesDirectory 'netsentinel-managed.rules'

    if (-not (Test-Path -LiteralPath $managedRulesDestination)) {
        Copy-Item -LiteralPath $managedRulesTemplatePath -Destination $managedRulesDestination -Force
    }

    if (Test-Path -LiteralPath $paths.SuricataConfig) {
        if ($Force) {
            $backupName = 'suricata.yaml.bak-{0}' -f (Get-Date -Format 'yyyyMMddHHmmss')
            Copy-Item -LiteralPath $paths.SuricataConfig `
                -Destination (Join-Path $paths.SuricataData $backupName) `
                -Force
            Write-NetSentinelInfo "Existing Suricata configuration backed up as $backupName."
        }
        else {
            Write-NetSentinelInfo "Keeping existing Suricata configuration: $($paths.SuricataConfig). Use -Force to regenerate it."
        }
    }

    if (-not (Test-Path -LiteralPath $paths.SuricataConfig) -or $Force) {
        New-SuricataConfiguration `
            -TemplatePath $templatePath `
            -ConfigPath $paths.SuricataConfig `
            -RulesDirectory $paths.RulesDirectory `
            -LogDirectory $paths.SuricataLogs `
            -ConfigDirectory $paths.SuricataData
    }

    $validation = Test-NetSentinelSuricataConfig `
        -Exe $suricataExe `
        -ConfigPath $paths.SuricataConfig

    if ($validation.ExitCode -ne 0) {
        throw "Suricata configuration validation failed. Output: $($validation.Output)"
    }

    Write-NetSentinelPass 'Suricata configuration validated.'

    Write-NetSentinelStep 'Installing the Windows Agent'

    Copy-Item -Path (Join-Path $resolvedAgentSource '*') `
        -Destination $paths.AgentInstall `
        -Recurse `
        -Force

    if (Test-Path -LiteralPath $paths.AgentDevConfig) {
        Remove-Item -LiteralPath $paths.AgentDevConfig -Force
    }

    if (-not (Test-Path -LiteralPath $paths.AgentExe)) {
        throw "The Agent executable was not copied to $($paths.AgentExe)."
    }

    $productionConfig = [ordered]@{
        Agent = [ordered]@{
            SensorId                     = $SensorId
            Name                         = $SensorName
            MonitoringMode               = $MonitoringMode
            DataRoot                     = $paths.DataRoot
            StateDirectory               = $paths.AgentData
            PreferredInterfaceId         = $(if ([string]::IsNullOrWhiteSpace($InterfaceId)) { '' } else { $InterfaceId })
            HeartbeatIntervalSeconds     = 15
            InterfaceRefreshSeconds      = 60
            EnginePollIntervalSeconds    = 2
            EvePollIntervalMilliseconds  = 500
            Suricata                     = [ordered]@{
                ExecutablePath                = $suricataExe
                ConfigPath                    = $paths.SuricataConfig
                RulesDirectory                = $paths.RulesDirectory
                LogDirectory                  = $paths.SuricataLogs
                EveJsonPath                   = $paths.EveJsonPath
                PidFilePath                   = $paths.SuricataPid
                StartFromBeginningOnFirstRun  = $false
                ValidationTimeoutSeconds      = 90
                StopGraceSeconds              = 10
                BaseRestartBackoffSeconds     = 5
                MaxRestartBackoffSeconds      = 120
                InvalidConfigurationRetrySeconds = 300
            }
            Backend = [ordered]@{
                BaseUrl                   = $normalizedBaseUrl
                ApiKey                    = ''
                ApiKeyProtectedFile       = $paths.SecretFile
                ApiKeyProtectionScope     = 'LocalMachine'
                AllowHttpOnLoopback       = [bool]$AllowHttpOnLoopback
                RequestTimeoutSeconds     = 20
                ConnectTimeoutSeconds     = 10
                BatchSize                 = 100
                BaseRetryDelaySeconds     = 3
                MaxRetryDelaySeconds      = 300
            }
            Queue = [ordered]@{
                Path                     = $paths.QueuePath
                MaxPendingEvents         = 100000
                MaxDatabaseBytes         = 536870912
                DeliveredRetentionHours  = 24
                DeadLetterRetentionDays  = 30
                CleanupIntervalMinutes   = 60
            }
            Logging = [ordered]@{
                FilePath          = $paths.AgentLog
                MaxFileSizeBytes  = 10485760
                RetainedFiles     = 7
                MinimumLevel      = 'Information'
            }
        }
        Logging = [ordered]@{
            LogLevel = [ordered]@{
                Default                          = 'Information'
                'Microsoft.Hosting.Lifetime'     = 'Information'
                'System.Net.Http.HttpClient'     = 'Warning'
            }
        }
    }

    if (Test-Path -LiteralPath $paths.AgentConfig) {
        $configBackup = '{0}.bak-{1}' -f $paths.AgentConfig, (Get-Date -Format 'yyyyMMddHHmmss')
        Copy-Item -LiteralPath $paths.AgentConfig -Destination $configBackup -Force
    }

    Write-NetSentinelJson -Path $paths.AgentConfig -Object $productionConfig
    Write-NetSentinelPass "Agent configuration written: $($paths.AgentConfig)"

    Write-NetSentinelStep 'Protecting the Agent API key'

    $secureKey = $ApiKey

    if ($null -eq $secureKey) {
        $secureKey = Read-Host -AsSecureString 'Enter the IDS Agent API key (input is hidden)'
    }

    $plainKeyLength = 0
    $plainKey = ConvertFrom-NetSentinelSecureString -SecureString $secureKey

    try {
        $plainKeyLength = $plainKey.Length
    }
    finally {
        $plainKey = $null
    }

    if ($plainKeyLength -lt 16) {
        throw 'The IDS Agent API key must be at least 16 characters. Use a randomly generated value shared with the backend IdsSettings:ApiKey.'
    }

    Protect-NetSentinelApiKey `
        -ApiKey $secureKey `
        -Path $paths.SecretFile `
        -Scope 'LocalMachine'

    Set-NetSentinelSecretAcl -Path $paths.SecretFile
    Write-NetSentinelPass 'API key protected with DPAPI LocalMachine and restricted to SYSTEM/Administrators.'

    Write-NetSentinelStep 'Applying file system ACLs'

    Set-NetSentinelDirectoryAcl -Path $paths.AgentInstall
    Set-NetSentinelDirectoryAcl -Path $paths.DataRoot
    Set-NetSentinelDirectoryAcl -Path $paths.AgentData -AdministratorsOnly
    Set-NetSentinelDirectoryAcl -Path $paths.AgentLogs -AdministratorsOnly
    Set-NetSentinelDirectoryAcl -Path $paths.SuricataData
    Set-NetSentinelDirectoryAcl -Path $paths.RulesDirectory
    Set-NetSentinelDirectoryAcl -Path $paths.SuricataLogs -AdministratorsOnly
    Write-NetSentinelPass 'ProgramData and install ACLs applied.'

    Write-NetSentinelStep 'Registering the Windows service'

    New-NetSentinelEventSource

    $serviceName = $script:NetSentinelServiceName
    $service = Get-NetSentinelService

    if ($null -ne $service) {
        if ($service.Status -ne 'Stopped') {
            Write-NetSentinelInfo 'Stopping the existing service before updating its configuration ...'
            Stop-Service -Name $serviceName -Force
            $null = Wait-NetSentinelServiceStatus -Status 'Stopped' -TimeoutSeconds 30
        }

        $cimService = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"

        if ($null -eq $cimService) {
            throw "The service $serviceName exists in the SCM but could not be read through CIM."
        }

        $change = Invoke-CimMethod -InputObject $cimService -MethodName Change -Arguments @{
            PathName    = ('"{0}"' -f $paths.AgentExe)
            StartMode   = 'Automatic'
            DisplayName = $script:NetSentinelServiceDisplayName
        }

        if ($change.ReturnValue -ne 0) {
            throw "Updating the existing service failed with WMI return code $($change.ReturnValue)."
        }

        Write-NetSentinelInfo 'Existing service configuration updated.'
    }
    else {
        New-Service `
            -Name $serviceName `
            -BinaryPathName ('"{0}"' -f $paths.AgentExe) `
            -DisplayName $script:NetSentinelServiceDisplayName `
            -StartupType Automatic | Out-Null

        Write-NetSentinelPass 'Service registered.'
    }

    & sc.exe description $serviceName 'NetSentinel Windows Agent: Suricata EVE ingestion, durable queue, authenticated backend delivery, and heartbeat. Detection-only.' | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-NetSentinelWarn "The service description could not be set (sc.exe exit code $LASTEXITCODE)."
    }

    Set-NetSentinelServiceRecovery -ServiceName $serviceName
    Write-NetSentinelPass 'Service recovery configured: restart at 5s, 15s, then 60s.'

    if (-not $SkipServiceStart) {
        Write-NetSentinelStep 'Starting the service'

        try {
            Start-Service -Name $serviceName
            $started = Wait-NetSentinelServiceStatus -Status 'Running' -TimeoutSeconds 30

            if ($null -eq $started -or $started.Status -ne 'Running') {
                throw 'The service did not reach the Running state within 30 seconds.'
            }

            Write-NetSentinelPass 'NetSentinelWindowsAgent is running.'
        }
        catch {
            Write-NetSentinelFail $_.Exception.Message

            foreach ($entry in Get-NetSentinelRecentServiceErrors -Count 5) {
                Write-NetSentinelInfo ("{0} [{1}] {2}" -f $entry.TimeGenerated, $entry.EntryType, $entry.Message)
            }

            if (Test-Path -LiteralPath $paths.AgentLog) {
                Write-NetSentinelInfo "Last Agent log lines ($($paths.AgentLog)):"
                Get-Content -LiteralPath $paths.AgentLog -Tail 20 | ForEach-Object {
                    Write-NetSentinelInfo $_
                }
            }

            throw 'Service start failed. Review the event log and Agent log, fix the cause, then run Repair-NetSentinelService.ps1.'
        }
    }
    else {
        Write-NetSentinelInfo "Service registration completed. Start it with: Start-Service $serviceName"
    }

    Write-NetSentinelStep 'Installation complete'

    Write-NetSentinelInfo "Install root : $($paths.InstallRoot)"
    Write-NetSentinelInfo "Data root    : $($paths.DataRoot)"
    Write-NetSentinelInfo "Suricata     : $suricataExe ($suricataVersion)"
    Write-NetSentinelInfo "Config       : $($paths.SuricataConfig)"
    Write-NetSentinelInfo "Rules        : $($paths.RulesDirectory)"
    Write-NetSentinelInfo "Queue        : $($paths.QueuePath)"
    Write-NetSentinelInfo "Backend      : $normalizedBaseUrl"
    Write-NetSentinelInfo "Sensor ID    : $SensorId"

    Write-Host ''
    Write-Host 'Next steps:' -ForegroundColor Cyan
    Write-Host '  1. Run Test-NetSentinelEnvironment.ps1.'
    Write-Host '  2. Run Test-NetSentinelCapture.ps1 with a reported interface.'
    Write-Host '  3. Sign in to the backend and confirm GET /api/ids/status reports Running.'
    Write-Host '  4. IDS is detection-only. No firewall or blocking changes were made.'
}
catch {
    Write-Host ''
    Write-NetSentinelFail $_.Exception.Message
    exit 1
}
