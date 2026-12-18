# Test-NetSentinelEnvironment.ps1
#
# Read-only environment check for a NetSentinel Windows IDS host. This script
# does not require elevation and does not change any configuration.
#
# Checks: Windows/PowerShell platform, Npcap, Suricata version and config,
# rule files, Agent installation and production config, service registration,
# DPAPI secret ACLs, queue/log paths, disk space, backend reachability, and
# optional authenticated /api/ids/status.
#
# Exit code 0: no FAIL results. Exit code 1: at least one FAIL result.

[CmdletBinding()]
param(
    [string]$BackendBaseUrl,

    [Security.SecureString]$BearerToken,

    [string]$SuricataExePath,

    [string]$ConfigPath,

    [string]$InstallRoot = (Join-Path $env:ProgramFiles 'NetSentinel'),

    [string]$DataRoot = (Join-Path $env:ProgramData 'NetSentinel'),

    [switch]$AllowHttpOnLoopback,

    [int]$TimeoutSeconds = 15
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'NetSentinel.Common.ps1')

$results = New-Object System.Collections.Generic.List[object]
$failCount = 0

function Add-Result {
    param(
        [ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')]
        [string]$Status,
        [string]$Check,
        [string]$Detail
    )

    $results.Add([pscustomobject]@{
        Status = $Status
        Check  = $Check
        Detail = $Detail
    })

    switch ($Status) {
        'PASS' { Write-NetSentinelPass "$Check - $Detail" }
        'WARN' { Write-NetSentinelWarn "$Check - $Detail" }
        'FAIL' {
            $script:failCount++
            Write-NetSentinelFail "$Check - $Detail"
        }
        default { Write-NetSentinelInfo "$Check - $Detail" }
    }
}

function Resolve-ReportedAgentPath {
    param(
        [string]$Path,
        [string]$Root
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $null
    }

    $expanded = [Environment]::ExpandEnvironmentVariables($Path)

    if ([IO.Path]::IsPathRooted($expanded)) {
        return [IO.Path]::GetFullPath($expanded)
    }

    return [IO.Path]::GetFullPath((Join-Path $Root $expanded))
}

try {
    Write-NetSentinelStep 'Platform'

    if ([Environment]::Is64BitOperatingSystem) {
        Add-Result PASS '64-bit OS' ([Environment]::OSVersion.VersionString)
    }
    else {
        Add-Result FAIL '64-bit OS' 'NetSentinel requires 64-bit Windows.'
    }

    if ([Environment]::Is64BitProcess) {
        Add-Result PASS '64-bit PowerShell' 'The current process is 64-bit.'
    }
    else {
        Add-Result FAIL '64-bit PowerShell' 'Run the 64-bit PowerShell executable.'
    }

    $osVersion = [Environment]::OSVersion.Version

    if ($osVersion.Major -ge 10) {
        Add-Result PASS 'Windows version' "Build $($osVersion.Build)"
    }
    else {
        Add-Result FAIL 'Windows version' "Windows $osVersion is not supported. Windows 10/Server 2016 or later is required."
    }

    Add-Result INFO 'PowerShell' $PSVersionTable.PSVersion.ToString()

    if (Test-NetSentinelAdministrator) {
        Add-Result INFO 'Elevation' 'The current session is elevated.'
    }
    else {
        Add-Result INFO 'Elevation' 'The current session is not elevated. Read-only checks continue; install/repair requires elevation.'
    }

    $paths = Get-NetSentinelPaths -InstallRoot $InstallRoot -DataRoot $DataRoot

    # Prefer the DataRoot recorded by the installed production configuration
    # unless the operator explicitly supplied -DataRoot.
    if (-not $PSBoundParameters.ContainsKey('DataRoot') -and
        (Test-Path -LiteralPath $paths.AgentConfig)) {
        try {
            $earlyConfig = Get-Content -Raw -LiteralPath $paths.AgentConfig | ConvertFrom-Json
            $configuredDataRoot = $earlyConfig.Agent.DataRoot

            if (-not [string]::IsNullOrWhiteSpace($configuredDataRoot)) {
                $DataRoot = [Environment]::ExpandEnvironmentVariables($configuredDataRoot)
                $paths = Get-NetSentinelPaths -InstallRoot $InstallRoot -DataRoot $DataRoot
            }
        }
        catch {
            Add-Result WARN 'Agent DataRoot detection' "Could not read $($paths.AgentConfig): $($_.Exception.Message)"
        }
    }

    Write-NetSentinelStep 'Npcap'

    $npcap = Get-NetSentinelNpcapState

    if ($npcap.Installed) {
        $serviceText = if ($npcap.Services.Count -gt 0) {
            ($npcap.Services | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ', '
        }
        else {
            'no npcap/npf service found'
        }

        Add-Result PASS 'Npcap installed' "Services: $serviceText; wpcap: $(if ($npcap.WpcapPath) { $npcap.WpcapPath } else { 'not found' })"

        $running = @($npcap.Services | Where-Object { $_.Status -eq 'Running' })

        if ($npcap.Services.Count -gt 0 -and $running.Count -eq 0) {
            Add-Result WARN 'Npcap driver state' 'The Npcap/NPF service is present but not running. Start it or reboot.'
        }
    }
    else {
        Add-Result FAIL 'Npcap installed' 'Npcap was not detected. Install it in WinPcap API-compatible mode.'
    }

    Write-NetSentinelStep 'Suricata'

    $suricataExe = Find-NetSentinelSuricataExe -ExplicitPath $SuricataExePath

    if ($null -eq $suricataExe) {
        Add-Result FAIL 'Suricata executable' 'suricata.exe was not found. Pass -SuricataExePath or install Suricata 8.x.'
    }
    else {
        Add-Result PASS 'Suricata executable' $suricataExe

        try {
            $version = Get-NetSentinelSuricataVersion -Exe $suricataExe
            $major = [int]($version.Split('.')[0])

            if ($major -eq 8) {
                Add-Result PASS 'Suricata version' $version
            }
            elseif ($major -ge 7) {
                Add-Result WARN 'Suricata version' "$version is supported but the tested target is 8.0.x."
            }
            else {
                Add-Result FAIL 'Suricata version' "$version is too old. Suricata 7.x or 8.x is required."
            }
        }
        catch {
            Add-Result FAIL 'Suricata version' $_.Exception.Message
        }
    }

    if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
        $ConfigPath = $paths.SuricataConfig
    }

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Add-Result FAIL 'Suricata configuration' "Not found: $ConfigPath"
    }
    else {
        Add-Result PASS 'Suricata configuration' $ConfigPath

        if ($null -ne $suricataExe) {
            try {
                $validation = Test-NetSentinelSuricataConfig `
                    -Exe $suricataExe `
                    -ConfigPath $ConfigPath `
                    -TimeoutSeconds 90

                if ($validation.ExitCode -eq 0) {
                    Add-Result PASS 'Suricata config validation' 'suricata -T loaded the configuration successfully.'
                }
                else {
                    Add-Result FAIL 'Suricata config validation' "suricata -T exited with $($validation.ExitCode). $($validation.Output)"
                }
            }
            catch {
                Add-Result FAIL 'Suricata config validation' $_.Exception.Message
            }
        }
    }

    $rulesDirectory = $paths.RulesDirectory

    if (Test-Path -LiteralPath $rulesDirectory) {
        $ruleFiles = @(Get-ChildItem -LiteralPath $rulesDirectory -Filter '*.rules' -File -ErrorAction SilentlyContinue)

        if ($ruleFiles.Count -gt 0) {
            Add-Result PASS 'Rule files' "$($ruleFiles.Count) .rules file(s) in $rulesDirectory"
        }
        else {
            Add-Result FAIL 'Rule files' "No .rules files in $rulesDirectory"
        }

        $managedRules = Join-Path $rulesDirectory 'netsentinel-managed.rules'

        if (Test-Path -LiteralPath $managedRules) {
            Add-Result PASS 'Managed rule file' $managedRules
        }
        else {
            Add-Result WARN 'Managed rule file' 'netsentinel-managed.rules is missing. Update-NetSentinelRules.ps1 will create it, but the current suricata.yaml may not validate.'
        }

        if ((Test-Path -LiteralPath $ConfigPath) -and
            -not (Select-String -LiteralPath $ConfigPath -Pattern 'netsentinel-managed.rules' -Quiet)) {
            Add-Result WARN 'Managed rules in config' 'suricata.yaml does not reference netsentinel-managed.rules. Managed updates will not load until it does.'
        }
    }
    else {
        Add-Result FAIL 'Rules directory' "Not found: $rulesDirectory"
    }

    Write-NetSentinelStep 'Windows Agent'

    $agentSource = Resolve-NetSentinelAgentSource -ExplicitPath $paths.AgentInstall -ScriptRoot $PSScriptRoot

    if ($null -eq $agentSource) {
        Add-Result FAIL 'Agent installation' "NetSentinel.WindowsAgent.exe was not found under $($paths.AgentInstall)."
    }
    else {
        Add-Result PASS 'Agent installation' $agentSource

        try {
            $versionInfo = (Get-Item -LiteralPath $paths.AgentExe).VersionInfo
            Add-Result INFO 'Agent file version' $versionInfo.FileVersion
        }
        catch {
            Add-Result WARN 'Agent file version' $_.Exception.Message
        }
    }

    $agentConfig = $null

    if (Test-Path -LiteralPath $paths.AgentConfig) {
        try {
            $agentConfig = Get-Content -Raw -LiteralPath $paths.AgentConfig | ConvertFrom-Json
            Add-Result PASS 'Agent production config' $paths.AgentConfig
        }
        catch {
            Add-Result FAIL 'Agent production config' "Could not parse $($paths.AgentConfig): $($_.Exception.Message)"
        }
    }
    else {
        Add-Result FAIL 'Agent production config' "Not found: $($paths.AgentConfig)"
    }

    if ($null -ne $agentConfig) {
        $configuredDataRoot = $agentConfig.Agent.DataRoot

        if ([string]::IsNullOrWhiteSpace($configuredDataRoot)) {
            $configuredDataRoot = $paths.DataRoot
            Add-Result WARN 'Agent DataRoot' 'Agent:DataRoot is not set in the production config. Regenerate the configuration with Install-NetSentinel.ps1.'
        }
        else {
            $configuredDataRoot = [Environment]::ExpandEnvironmentVariables($configuredDataRoot)
            Add-Result INFO 'Agent DataRoot' $configuredDataRoot
        }

        $dataRootFull = [IO.Path]::GetFullPath($configuredDataRoot).TrimEnd('\', '/')

        if (-not [string]::Equals(
            $dataRootFull,
            [IO.Path]::GetFullPath($paths.DataRoot).TrimEnd('\', '/'),
            [StringComparison]::OrdinalIgnoreCase)) {
            Add-Result WARN 'Agent DataRoot mismatch' "Agent DataRoot is $dataRootFull, but this check used $($paths.DataRoot). Pass -DataRoot to check the installed location."
        }

        $configuredBackend = $agentConfig.Agent.Backend.BaseUrl
        $configuredQueue = Resolve-ReportedAgentPath -Path $agentConfig.Agent.Queue.Path -Root $dataRootFull
        $configuredConfig = Resolve-ReportedAgentPath -Path $agentConfig.Agent.Suricata.ConfigPath -Root $dataRootFull
        $configuredEve = Resolve-ReportedAgentPath -Path $agentConfig.Agent.Suricata.EveJsonPath -Root $dataRootFull

        if ([string]::IsNullOrWhiteSpace($BackendBaseUrl)) {
            $BackendBaseUrl = $configuredBackend
        }

        Add-Result INFO 'Agent backend URL' $configuredBackend
        Add-Result INFO 'Agent queue path' $configuredQueue

        if ($configuredConfig -ne $ConfigPath) {
            Add-Result WARN 'Agent Suricata config' "Agent points at $configuredConfig, but this check validated $ConfigPath."
        }

        if ($null -ne $configuredQueue) {
            if (-not $configuredQueue.StartsWith(
                $dataRootFull + [IO.Path]::DirectorySeparatorChar,
                [StringComparison]::OrdinalIgnoreCase)) {
                Add-Result FAIL 'Agent queue containment' "Queue path $configuredQueue is outside DataRoot $dataRootFull."
            }
            elseif (-not (Test-Path -LiteralPath $configuredQueue)) {
                Add-Result WARN 'Agent queue database' "Not created yet: $configuredQueue"
            }
            else {
                $queueItem = Get-Item -LiteralPath $configuredQueue -ErrorAction SilentlyContinue

                if ($null -ne $queueItem) {
                    Add-Result PASS 'Agent queue database' "$configuredQueue ($(Format-NetSentinelSize $queueItem.Length))"
                }
            }
        }

        if ($null -ne $configuredEve -and
            -not $configuredEve.StartsWith(
                $dataRootFull + [IO.Path]::DirectorySeparatorChar,
                [StringComparison]::OrdinalIgnoreCase)) {
            Add-Result FAIL 'Agent EVE containment' "EVE path $configuredEve is outside DataRoot $dataRootFull."
        }

        $runtimeDiagnosticsPath = Join-Path $dataRootFull 'runtime-paths.json'

        if (Test-Path -LiteralPath $runtimeDiagnosticsPath) {
            try {
                $runtimePaths = Get-Content -Raw -LiteralPath $runtimeDiagnosticsPath | ConvertFrom-Json
                Add-Result PASS 'Runtime path diagnostics' $runtimeDiagnosticsPath
                Add-Result INFO 'Effective queue path' $runtimePaths.QueuePath
                Add-Result INFO 'Effective EVE path' $runtimePaths.EveJsonPath
                Add-Result INFO 'Effective checkpoint path' $runtimePaths.CheckpointPath
                Add-Result INFO 'Effective Agent log path' $runtimePaths.AgentLogPath
                Add-Result INFO 'Effective Suricata log path' $runtimePaths.SuricataLogDirectory
                Add-Result INFO 'Effective dead-letter store' $runtimePaths.DeadLetterStore
                Add-Result INFO 'Effective interface state' $runtimePaths.InterfaceSelectionPath

                if (-not [string]::Equals(
                    [IO.Path]::GetFullPath([string]$runtimePaths.DataRoot).TrimEnd('\', '/'),
                    $dataRootFull,
                    [StringComparison]::OrdinalIgnoreCase)) {
                    Add-Result WARN 'Runtime DataRoot mismatch' "runtime-paths.json reports $($runtimePaths.DataRoot), but the configured DataRoot is $dataRootFull."
                }
            }
            catch {
                Add-Result WARN 'Runtime path diagnostics' "Could not parse ${runtimeDiagnosticsPath}: $($_.Exception.Message)"
            }
        }
        else {
            Add-Result INFO 'Runtime path diagnostics' "Not written yet: $runtimeDiagnosticsPath (the Agent writes it during startup)."
        }
    }

    $service = Get-NetSentinelService

    if ($null -eq $service) {
        Add-Result FAIL 'Windows service' "$($script:NetSentinelServiceName) is not registered."
    }
    else {
        $cimService = Get-CimInstance Win32_Service -Filter "Name='$($script:NetSentinelServiceName)'" -ErrorAction SilentlyContinue

        if ($service.Status -eq 'Running') {
            Add-Result PASS 'Windows service' "Running; start mode $($cimService.StartMode)"
        }
        else {
            Add-Result WARN 'Windows service' "Status $($service.Status); start mode $($cimService.StartMode)"
        }

        if ($null -ne $cimService -and $cimService.PathName -notmatch [regex]::Escape($paths.AgentExe)) {
            Add-Result WARN 'Service binary path' "Service points at $($cimService.PathName), expected $($paths.AgentExe)."
        }

        $errors = @(Get-NetSentinelRecentServiceErrors -Count 3)

        if ($errors.Count -gt 0) {
            Add-Result WARN 'Recent service errors' "$($errors.Count) error/warning event(s) in the Application log. Review with Get-EventLog -LogName Application -Source $($script:NetSentinelEventSource) -Newest 10."
        }
    }

    Write-NetSentinelStep 'Secrets and data'

    $secretAcl = Test-NetSentinelSecretAcl -Path $paths.SecretFile

    if (-not $secretAcl.FileExists) {
        Add-Result FAIL 'DPAPI secret file' "Not found: $($paths.SecretFile)"
    }
    else {
        if ($secretAcl.BroadReadIdentities.Count -gt 0) {
            Add-Result FAIL 'DPAPI secret ACL' "Readable by broad identities: $($secretAcl.BroadReadIdentities -join ', ')"
        }
        elseif ($secretAcl.InheritanceProtected) {
            Add-Result PASS 'DPAPI secret ACL' 'Inheritance disabled; no broad read access detected.'
        }
        else {
            Add-Result WARN 'DPAPI secret ACL' 'Inheritance is not disabled. Run Repair-NetSentinelService.ps1 to reapply ACLs.'
        }

        if ($null -ne $secretAcl.Error) {
            Add-Result WARN 'DPAPI secret ACL' $secretAcl.Error
        }
    }

    if (Test-Path -LiteralPath $paths.AgentData) {
        Add-Result PASS 'Agent data directory' $paths.AgentData
    }
    else {
        Add-Result FAIL 'Agent data directory' "Not found: $($paths.AgentData)"
    }

    if (Test-Path -LiteralPath $paths.SuricataLogs) {
        Add-Result PASS 'Suricata log directory' $paths.SuricataLogs
    }
    else {
        Add-Result WARN 'Suricata log directory' "Not found: $($paths.SuricataLogs)"
    }

    try {
        $freeBytes = Get-NetSentinelFreeSpaceBytes -Path $paths.DataRoot

        if ($freeBytes -lt 1GB) {
            Add-Result FAIL 'Free disk space' "$(Format-NetSentinelSize $freeBytes) free on the data volume."
        }
        elseif ($freeBytes -lt 5GB) {
            Add-Result WARN 'Free disk space' "$(Format-NetSentinelSize $freeBytes) free on the data volume. The queue can grow to 512 MB."
        }
        else {
            Add-Result PASS 'Free disk space' "$(Format-NetSentinelSize $freeBytes) free on the data volume."
        }
    }
    catch {
        Add-Result WARN 'Free disk space' $_.Exception.Message
    }

    Write-NetSentinelStep 'Backend'

    if ([string]::IsNullOrWhiteSpace($BackendBaseUrl)) {
        Add-Result WARN 'Backend URL' 'No backend URL was supplied and no Agent production config was found.'
    }
    else {
        $backendUri = $null

        if (-not [Uri]::TryCreate($BackendBaseUrl, [UriKind]::Absolute, [ref]$backendUri)) {
            Add-Result FAIL 'Backend URL' "Not an absolute URL: $BackendBaseUrl"
        }
        elseif ($backendUri.Scheme -eq 'http' -and
            (-not $backendUri.IsLoopback -or
             (-not $AllowHttpOnLoopback -and
              ($null -eq $agentConfig -or
               -not $agentConfig.Agent.Backend.AllowHttpOnLoopback)))) {
            Add-Result FAIL 'Backend URL' 'Plain HTTP is only allowed for an explicit loopback development backend. Use HTTPS, or pass -AllowHttpOnLoopback with a loopback URL.'
        }
        else {
            $statusUrl = '{0}/api/ids/status' -f $BackendBaseUrl.TrimEnd('/')
            $headers = @{}

            if ($null -ne $BearerToken) {
                $plainToken = ConvertFrom-NetSentinelSecureString -SecureString $BearerToken

                try {
                    $headers['Authorization'] = "Bearer $plainToken"
                }
                finally {
                    $plainToken = $null
                }
            }

            $probe = Invoke-NetSentinelHttpRequest `
                -Url $statusUrl `
                -Headers $headers `
                -TimeoutSeconds $TimeoutSeconds

            if (-not $probe.Reachable) {
                Add-Result FAIL 'Backend reachability' $probe.Error
            }
            elseif ($probe.StatusCode -eq 401 -or $probe.StatusCode -eq 403) {
                Add-Result PASS 'Backend reachability' "GET /api/ids/status returned $($probe.StatusCode); the host is reachable and JWT authorization is enforced."
            }
            elseif ($probe.StatusCode -eq 503) {
                Add-Result WARN 'Backend IDS configuration' 'The backend returned 503: IdsSettings:ApiKey is not configured.'
            }
            elseif ($probe.StatusCode -eq 200) {
                try {
                    $status = $probe.Body | ConvertFrom-Json
                    $online = $status.onlineSensorCount
                    $sensors = $status.sensorCount

                    if ($status.overallStatus -eq 'Running') {
                        Add-Result PASS 'IDS status' "overallStatus=Running; sensors=$sensors; online=$online."
                    }
                    else {
                        Add-Result WARN 'IDS status' "overallStatus=$($status.overallStatus); sensors=$sensors; online=$online. Check sensor heartbeats."
                    }
                }
                catch {
                    Add-Result WARN 'IDS status' 'The status response was not valid JSON.'
                }
            }
            elseif ($probe.StatusCode -ge 500) {
                Add-Result FAIL 'Backend health' "GET /api/ids/status returned $($probe.StatusCode). Review the backend log."
            }
            else {
                Add-Result WARN 'Backend reachability' "GET /api/ids/status returned $($probe.StatusCode)."
            }

            if ($null -ne $probe.DateHeader) {
                $serverTime = [DateTimeOffset]::MinValue
                $dateText = [string]$probe.DateHeader

                if ([DateTimeOffset]::TryParse(
                    $dateText,
                    [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::AssumeUniversal,
                    [ref]$serverTime)) {
                    $skewMinutes = [Math]::Abs(([DateTimeOffset]::UtcNow - $serverTime).TotalMinutes)

                    if ($skewMinutes -gt 5) {
                        Add-Result WARN 'Clock skew' "The backend Date header differs from local UTC by $([Math]::Round($skewMinutes, 1)) minutes. Event timestamps are accepted within a narrow window."
                    }
                    else {
                        Add-Result PASS 'Clock skew' 'Local UTC is within 5 minutes of the backend Date header.'
                    }
                }
            }
        }
    }

    Write-NetSentinelStep 'Summary'

    $results | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host

    $passCount = @($results | Where-Object { $_.Status -eq 'PASS' }).Count
    $warnCount = @($results | Where-Object { $_.Status -eq 'WARN' }).Count

    Write-Host "PASS=$passCount WARN=$warnCount FAIL=$failCount" -ForegroundColor Cyan

    if ($failCount -gt 0) {
        Write-Host 'Environment check failed. Resolve the FAIL items above.' -ForegroundColor Red
        exit 1
    }

    Write-Host 'Environment check passed. Warnings require review but do not block.' -ForegroundColor Green
    exit 0
}
catch {
    Write-Host ''
    Write-NetSentinelFail $_.Exception.Message
    exit 1
}
