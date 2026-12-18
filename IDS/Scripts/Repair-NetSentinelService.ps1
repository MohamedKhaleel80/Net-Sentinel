# Repair-NetSentinelService.ps1
#
# Repairs an existing NetSentinel Windows Agent installation without
# reinstalling the Agent binaries or changing the Suricata rule set:
#   - verifies the production config and Suricata configuration
#   - re-applies ProgramData/secret ACLs
#   - optionally re-protects the DPAPI API key (or verifies the existing one)
#   - re-creates the Application event log source
#   - repairs the service binary path, start mode, and recovery actions
#   - optionally restarts the service and waits for Running
#
# Run from an elevated 64-bit PowerShell.

[CmdletBinding()]
param(
    [Security.SecureString]$ApiKey,

    [string]$InstallRoot = (Join-Path $env:ProgramFiles 'NetSentinel'),

    [string]$DataRoot = (Join-Path $env:ProgramData 'NetSentinel'),

    [string]$SuricataExePath,

    [switch]$NoRestart,

    [switch]$SkipConfigValidation
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'NetSentinel.Common.ps1')

try {
    Assert-NetSentinelPlatform
    Assert-NetSentinelAdministrator

    $paths = Get-NetSentinelPaths -InstallRoot $InstallRoot -DataRoot $DataRoot

    Write-NetSentinelStep 'Checking the existing installation'

    foreach ($required in @(
        $paths.AgentExe,
        $paths.AgentDll,
        $paths.AgentConfig,
        $paths.SuricataConfig)) {
        if (-not (Test-Path -LiteralPath $required)) {
            throw "Required file is missing: $required. Run Install-NetSentinel.ps1 instead of repair."
        }
    }

    Write-NetSentinelPass 'Agent binaries and production config are present.'

    $agentConfig = Get-Content -Raw -LiteralPath $paths.AgentConfig | ConvertFrom-Json

    if ([string]::IsNullOrWhiteSpace($agentConfig.Agent.Backend.BaseUrl)) {
        throw "Agent:Backend:BaseUrl is missing from $($paths.AgentConfig)."
    }

    if ($agentConfig.Agent.Suricata.ConfigPath -ne $paths.SuricataConfig) {
        Write-NetSentinelWarn "The Agent config points at $($agentConfig.Agent.Suricata.ConfigPath), but repair validates $($paths.SuricataConfig)."
    }

    if ($agentConfig.Agent.Queue.Path -ne $paths.QueuePath) {
        Write-NetSentinelWarn "The Agent queue is configured at $($agentConfig.Agent.Queue.Path), not $($paths.QueuePath)."
    }

    Write-NetSentinelStep 'Checking the API key'

    if ($null -ne $ApiKey) {
        Protect-NetSentinelApiKey `
            -ApiKey $ApiKey `
            -Path $paths.SecretFile `
            -Scope 'LocalMachine'

        Write-NetSentinelPass 'The supplied API key was protected with DPAPI LocalMachine.'
    }
    elseif (Test-Path -LiteralPath $paths.SecretFile) {
        try {
            $existingKey = Unprotect-NetSentinelApiKey `
                -Path $paths.SecretFile `
                -Scope 'LocalMachine'

            Protect-NetSentinelApiKey `
                -ApiKey $existingKey `
                -Path $paths.SecretFile `
                -Scope 'LocalMachine'

            Write-NetSentinelPass 'The existing DPAPI key was decrypted and re-protected successfully.'
        }
        catch {
            throw "The DPAPI key file could not be decrypted: $($_.Exception.Message). Re-run Install-NetSentinel.ps1 with -ApiKey, or run repair with -ApiKey."
        }
    }
    else {
        throw "The DPAPI key file is missing: $($paths.SecretFile). Re-run Install-NetSentinel.ps1 with -ApiKey, or run repair with -ApiKey."
    }

    Set-NetSentinelSecretAcl -Path $paths.SecretFile

    Write-NetSentinelStep 'Re-applying ACLs'

    foreach ($directory in @(
        $paths.AgentInstall,
        $paths.DataRoot,
        $paths.SuricataData,
        $paths.RulesDirectory)) {
        if (Test-Path -LiteralPath $directory) {
            Set-NetSentinelDirectoryAcl -Path $directory
        }
    }

    foreach ($directory in @(
        $paths.AgentData,
        $paths.AgentLogs,
        $paths.SuricataLogs)) {
        if (Test-Path -LiteralPath $directory) {
            Set-NetSentinelDirectoryAcl -Path $directory -AdministratorsOnly
        }
    }

    Write-NetSentinelPass 'ACLs re-applied.'

    New-NetSentinelEventSource

    if (-not $SkipConfigValidation) {
        Write-NetSentinelStep 'Validating the Suricata configuration'

        $suricataExe = Find-NetSentinelSuricataExe -ExplicitPath $SuricataExePath

        if ($null -eq $suricataExe -and
            -not [string]::IsNullOrWhiteSpace($agentConfig.Agent.Suricata.ExecutablePath)) {
            $suricataExe = Find-NetSentinelSuricataExe `
                -ExplicitPath $agentConfig.Agent.Suricata.ExecutablePath
        }

        if ($null -eq $suricataExe) {
            throw 'suricata.exe was not found. Pass -SuricataExePath or repair the Agent production config.'
        }

        $validation = Test-NetSentinelSuricataConfig `
            -Exe $suricataExe `
            -ConfigPath $paths.SuricataConfig

        if ($validation.ExitCode -ne 0) {
            throw "Suricata configuration validation failed. Output: $($validation.Output)"
        }

        Write-NetSentinelPass 'Suricata configuration validated.'
    }

    Write-NetSentinelStep 'Repairing the Windows service'

    $serviceName = $script:NetSentinelServiceName
    $service = Get-NetSentinelService

    if ($null -ne $service -and $service.Status -ne 'Stopped') {
        Write-NetSentinelInfo 'Stopping the service before updating its registration ...'
        Stop-Service -Name $serviceName -Force
        $stopped = Wait-NetSentinelServiceStatus -Status 'Stopped' -TimeoutSeconds 30

        if ($null -eq $stopped -or $stopped.Status -ne 'Stopped') {
            throw 'The service did not stop within 30 seconds.'
        }
    }

    if ($null -eq $service) {
        New-Service `
            -Name $serviceName `
            -BinaryPathName ('"{0}"' -f $paths.AgentExe) `
            -DisplayName $script:NetSentinelServiceDisplayName `
            -StartupType Automatic | Out-Null

        Write-NetSentinelPass 'The missing service was registered.'
    }
    else {
        $cimService = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"

        if ($null -eq $cimService) {
            throw "The service $serviceName exists but could not be read through CIM."
        }

        $change = Invoke-CimMethod -InputObject $cimService -MethodName Change -Arguments @{
            PathName    = ('"{0}"' -f $paths.AgentExe)
            StartMode   = 'Automatic'
            DisplayName = $script:NetSentinelServiceDisplayName
        }

        if ($change.ReturnValue -ne 0) {
            throw "Updating the service failed with WMI return code $($change.ReturnValue)."
        }

        Write-NetSentinelPass 'The service registration was repaired.'
    }

    & sc.exe description $serviceName 'NetSentinel Windows Agent: Suricata EVE ingestion, durable queue, authenticated backend delivery, and heartbeat. Detection-only.' | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-NetSentinelWarn "The service description could not be set (sc.exe exit code $LASTEXITCODE)."
    }

    Set-NetSentinelServiceRecovery -ServiceName $serviceName
    Write-NetSentinelPass 'Service recovery actions were reset.'

    if ($NoRestart) {
        Write-NetSentinelInfo "NoRestart was supplied. Start the service manually with: Start-Service $serviceName"
    }
    else {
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

            throw 'Service start failed after repair. Review the event log and Agent log.'
        }
    }

    Write-NetSentinelStep 'Repair complete'
    Write-Host 'Configuration, rules, and the backend database were not modified.' -ForegroundColor Cyan
}
catch {
    Write-Host ''
    Write-NetSentinelFail $_.Exception.Message
    exit 1
}
