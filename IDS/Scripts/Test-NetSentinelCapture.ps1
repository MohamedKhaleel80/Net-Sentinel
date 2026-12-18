# Test-NetSentinelCapture.ps1
#
# Runs Suricata for a bounded period against one Npcap interface, generates a
# small amount of deterministic validation traffic, and summarizes the EVE
# output. This proves that the engine can capture on this host without
# claiming network-wide visibility.
#
# The test uses a temporary log directory by default and does not change the
# installed configuration or the Agent service. It is detection-only: no
# blocking, firewall, or inline changes are made.
#
# Exit code 0: EVE evidence was observed. Exit code 1: capture failed.

[CmdletBinding()]
param(
    [string]$InterfaceId,

    [string]$InterfaceName,

    [string]$SuricataExePath,

    [string]$ConfigPath,

    [string]$DataRoot = (Join-Path $env:ProgramData 'NetSentinel'),

    [string]$LogDirectory,

    [int]$DurationSeconds = 35,

    [switch]$NoTraffic,

    [switch]$KeepArtifacts,

    [switch]$ListInterfaces
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'NetSentinel.Common.ps1')

function ConvertTo-NpcapDeviceName {
    param([Parameter(Mandatory = $true)][string]$InterfaceGuid)

    # Preserve the adapter GUID's original casing. Npcap device names are
    # case-sensitive on some Windows/Npcap combinations, and Guid.ToString()
    # would lowercase them.
    $trimmed = $InterfaceGuid.Trim().Trim('{', '}')
    return '\Device\NPF_{' + $trimmed + '}'
}

function Get-InterfaceTable {
    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue |
        Sort-Object Status, Name)

    $rows = foreach ($adapter in $adapters) {
        if ([string]::IsNullOrWhiteSpace($adapter.InterfaceGuid)) {
            continue
        }

        [pscustomobject]@{
            Name        = $adapter.Name
            Status      = $adapter.Status
            Description = $adapter.InterfaceDescription
            NpcapId     = (ConvertTo-NpcapDeviceName -InterfaceGuid $adapter.InterfaceGuid)
            LinkSpeed   = $adapter.LinkSpeed
        }
    }

    return $rows
}

try {
    Assert-NetSentinelPlatform

    Write-NetSentinelStep 'Capture test prerequisites'

    if (Test-NetSentinelAdministrator) {
        Write-NetSentinelInfo 'Running elevated. Npcap capture is available to this session.'
    }
    else {
        Write-NetSentinelInfo 'Running without elevation. Npcap normally permits capture for authenticated users; access-denied errors require an elevated session.'
    }

    $npcap = Get-NetSentinelNpcapState

    if (-not $npcap.Installed) {
        throw 'Npcap is not installed. Install it in WinPcap API-compatible mode.'
    }

    Write-NetSentinelPass 'Npcap is installed.'

    if ($ListInterfaces) {
        Write-NetSentinelStep 'Interfaces reported by Get-NetAdapter'
        Get-InterfaceTable | Format-Table -AutoSize | Out-String -Width 240 | Write-Host
        Write-Host 'Use -InterfaceName or -InterfaceId with a reported Npcap identifier.' -ForegroundColor Cyan
        exit 0
    }

    if ([string]::IsNullOrWhiteSpace($InterfaceId)) {
        if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
            Write-NetSentinelStep 'Available interfaces'
            Get-InterfaceTable | Format-Table -AutoSize | Out-String -Width 240 | Write-Host
            throw 'Choose a capture interface with -InterfaceName or -InterfaceId. The NpcapId column is the identifier the Agent reports.'
        }

        $adapter = Get-NetAdapter -Name $InterfaceName -ErrorAction Stop
        $InterfaceId = ConvertTo-NpcapDeviceName -InterfaceGuid $adapter.InterfaceGuid
        Write-NetSentinelInfo "Resolved '$InterfaceName' to $InterfaceId"
    }

    if (-not $InterfaceId.StartsWith('\Device\NPF_', [StringComparison]::OrdinalIgnoreCase)) {
        throw "InterfaceId must be an Npcap device name beginning with \Device\NPF_: $InterfaceId"
    }

    $service = Get-NetSentinelService

    if ($null -ne $service -and $service.Status -eq 'Running') {
        Write-NetSentinelWarn 'NetSentinelWindowsAgent is running and may already capture on this interface. This test starts a second Suricata process; stop the service first if you want a single capture owner.'
    }

    $suricataExe = Find-NetSentinelSuricataExe -ExplicitPath $SuricataExePath

    if ($null -eq $suricataExe) {
        throw 'suricata.exe was not found. Pass -SuricataExePath or install Suricata 8.x.'
    }

    $version = Get-NetSentinelSuricataVersion -Exe $suricataExe
    Write-NetSentinelInfo "Suricata version: $version"

    $paths = Get-NetSentinelPaths -DataRoot $DataRoot

    if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
        $ConfigPath = $paths.SuricataConfig

        if (-not (Test-Path -LiteralPath $ConfigPath)) {
            $developmentConfig = Join-Path (Split-Path -Parent $PSScriptRoot) 'Suricata\Configuration\suricata.dev.yaml'

            if (Test-Path -LiteralPath $developmentConfig) {
                $ConfigPath = $developmentConfig
                Write-NetSentinelWarn "Installed configuration not found; using development configuration: $ConfigPath"
            }
        }
    }

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Suricata configuration not found: $ConfigPath"
    }

    Write-NetSentinelStep 'Validating configuration'

    $validation = Test-NetSentinelSuricataConfig `
        -Exe $suricataExe `
        -ConfigPath $ConfigPath

    if ($validation.ExitCode -ne 0) {
        throw "Suricata configuration validation failed. Output: $($validation.Output)"
    }

    Write-NetSentinelPass 'Configuration validated.'

    $createdTempDirectory = $false

    if ([string]::IsNullOrWhiteSpace($LogDirectory)) {
        $LogDirectory = Join-Path $env:TEMP ('NetSentinelCapture-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
        $createdTempDirectory = $true
    }
    elseif (-not (Test-Path -LiteralPath $LogDirectory)) {
        New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
    }

    $evePath = Join-Path $LogDirectory 'eve.json'
    $pidPath = Join-Path $LogDirectory 'suricata.pid'
    $stdoutPath = Join-Path $LogDirectory 'capture-stdout.txt'
    $stderrPath = Join-Path $LogDirectory 'capture-stderr.txt'

    if (Test-Path -LiteralPath $evePath) {
        throw "The log directory already contains eve.json. Choose an empty -LogDirectory: $LogDirectory"
    }

    Write-NetSentinelStep "Starting Suricata for $DurationSeconds seconds"

    $arguments = '-c "{0}" -i "{1}" -l "{2}" --pidfile "{3}"' -f `
        $ConfigPath, `
        $InterfaceId, `
        $LogDirectory, `
        $pidPath

    $process = Start-Process -FilePath $suricataExe `
        -ArgumentList $arguments `
        -PassThru `
        -NoNewWindow `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath

    Start-Sleep -Seconds 3

    if ($process.HasExited) {
        $errorText = Get-Content -Raw -LiteralPath $stderrPath -ErrorAction SilentlyContinue
        $outputText = Get-Content -Raw -LiteralPath $stdoutPath -ErrorAction SilentlyContinue
        throw "Suricata exited during startup with code $($process.ExitCode). Output: $outputText $errorText"
    }

    Write-NetSentinelPass "Suricata started with PID $($process.Id)."

    if (-not $NoTraffic) {
        Write-NetSentinelStep 'Generating validation traffic'

        try {
            Resolve-DnsName -Name 'netsentinel-test.invalid' -Type A -ErrorAction SilentlyContinue | Out-Null
            Write-NetSentinelInfo 'Issued a DNS query for netsentinel-test.invalid.'
        }
        catch {
            Write-NetSentinelInfo "DNS validation query failed: $($_.Exception.Message)"
        }

        try {
            $gateway = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                Sort-Object RouteMetric |
                Select-Object -First 1 -ExpandProperty NextHop

            if (-not [string]::IsNullOrWhiteSpace($gateway) -and
                $gateway -ne '0.0.0.0') {
                Test-Connection -ComputerName $gateway -Count 3 -Quiet -ErrorAction SilentlyContinue | Out-Null
                Write-NetSentinelInfo "Sent ICMP echo requests to the default gateway $gateway."
            }
            else {
                Write-NetSentinelInfo 'No IPv4 default gateway was found; ICMP validation was skipped.'
            }
        }
        catch {
            Write-NetSentinelInfo "ICMP validation failed: $($_.Exception.Message)"
        }
    }
    else {
        Write-NetSentinelInfo 'Traffic generation was skipped.'
    }

    $remaining = $DurationSeconds - 3

    if ($remaining -gt 0) {
        Start-Sleep -Seconds $remaining
    }

    if ($process.HasExited) {
        $errorText = Get-Content -Raw -LiteralPath $stderrPath -ErrorAction SilentlyContinue
        throw "Suricata exited before the capture window ended with code $($process.ExitCode). Output: $errorText"
    }

    Write-NetSentinelStep 'Stopping Suricata'

    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    $null = $process.WaitForExit(10000)
    Write-NetSentinelPass 'Suricata stopped.'

    if (-not (Test-Path -LiteralPath $evePath)) {
        $errorText = Get-Content -Raw -LiteralPath $stderrPath -ErrorAction SilentlyContinue
        throw "No eve.json was produced. Suricata output: $errorText"
    }

    $eveItem = Get-Item -LiteralPath $evePath

    if ($eveItem.Length -eq 0) {
        throw "eve.json is empty: $evePath"
    }

    Write-NetSentinelStep 'EVE evidence'

    $events = New-Object System.Collections.Generic.List[object]
    $lineCount = 0

    foreach ($line in Get-Content -LiteralPath $evePath) {
        $lineCount++

        if ($lineCount -gt 200000) {
            Write-NetSentinelWarn 'Stopped reading EVE after 200000 lines.'
            break
        }

        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }

        try {
            $events.Add(($line | ConvertFrom-Json))
        }
        catch {
        }
    }

    if ($events.Count -eq 0) {
        throw "No valid EVE JSON events were parsed from $evePath."
    }

    $eventGroups = $events |
        Group-Object -Property event_type |
        Sort-Object Count -Descending

    $eventGroups | Select-Object Name, Count | Format-Table -AutoSize | Out-String -Width 120 | Write-Host

    $alerts = @($events | Where-Object { $_.event_type -eq 'alert' })
    $flowEvents = @($events | Where-Object { $_.event_type -eq 'flow' })
    $statsEvents = @($events | Where-Object { $_.event_type -eq 'stats' })
    $lastStats = $statsEvents | Select-Object -Last 1

    $kernelPackets = $null
    $kernelDrops = $null

    if ($null -ne $lastStats -and $null -ne $lastStats.stats.capture) {
        $kernelPackets = $lastStats.stats.capture.kernel_packets
        $kernelDrops = $lastStats.stats.capture.kernel_drops
    }

    Write-NetSentinelInfo "EVE events parsed: $($events.Count)"
    Write-NetSentinelInfo "Flow events: $($flowEvents.Count)"
    Write-NetSentinelInfo "Alerts: $($alerts.Count)"

    if ($null -ne $kernelPackets) {
        Write-NetSentinelInfo "Kernel packets: $kernelPackets; kernel drops: $kernelDrops"
    }

    if ($alerts.Count -gt 0) {
        Write-NetSentinelStep 'Alerts observed'
        $alerts |
            Select-Object -First 10 @{
                Name = 'Time'
                Expression = { $_.timestamp }
            }, @{
                Name = 'Signature'
                Expression = { $_.alert.signature }
            }, @{
                Name = 'Severity'
                Expression = { $_.alert.severity }
            }, @{
                Name = 'Source'
                Expression = { "$($_.src_ip):$($_.src_port)" }
            }, @{
                Name = 'Destination'
                Expression = { "$($_.dest_ip):$($_.dest_port)" }
            } |
            Format-Table -AutoSize | Out-String -Width 220 | Write-Host
    }
    else {
        Write-NetSentinelWarn 'No alerts were observed. The starter rules only match ICMP echo requests and the exact DNS name netsentinel-test.invalid. Capture can still be healthy without a matching rule.'
    }

    $protocolEvents = @($events | Where-Object {
        @('dns', 'http', 'tls', 'alert') -contains $_.event_type
    })

    $captureHealthy = (
        ($flowEvents.Count -gt 0) -or
        ($protocolEvents.Count -gt 0) -or
        ($null -ne $kernelPackets -and [long]$kernelPackets -gt 0)
    )

    Write-NetSentinelStep 'Result'

    if ($captureHealthy) {
        Write-NetSentinelPass 'Live capture produced EVE evidence on the selected interface.'
    }
    else {
        $suricataLog = Join-Path $LogDirectory 'suricata.log'

        if (Test-Path -LiteralPath $suricataLog) {
            Write-NetSentinelInfo 'Last Suricata log lines:'
            Get-Content -LiteralPath $suricataLog -Tail 15 | ForEach-Object {
                Write-NetSentinelInfo $_
            }
        }

        throw 'No flow, DNS, HTTP, TLS, alert, or packet evidence was observed. Check the interface, Npcap mode, and traffic generation.'
    }

    Write-NetSentinelInfo "Artifacts: $LogDirectory"

    if ($createdTempDirectory -and -not $KeepArtifacts) {
        Remove-Item -LiteralPath $LogDirectory -Recurse -Force -ErrorAction SilentlyContinue
        Write-NetSentinelInfo 'Temporary artifacts were removed. Use -KeepArtifacts to retain them.'
    }

    Write-Host ''
    Write-Host 'Capture test completed. This is host-interface evidence, not a claim of network-wide visibility.' -ForegroundColor Cyan
    exit 0
}
catch {
    Write-Host ''
    Write-NetSentinelFail $_.Exception.Message

    if (-not [string]::IsNullOrWhiteSpace($LogDirectory) -and
        (Test-Path -LiteralPath $LogDirectory)) {
        Write-NetSentinelInfo "Artifacts kept for diagnosis: $LogDirectory"
    }

    exit 1
}
