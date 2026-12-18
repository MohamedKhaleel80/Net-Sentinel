# Uninstall-NetSentinel.ps1
#
# Removes the NetSentinel Windows Agent service and installed binaries.
# Data, Suricata, and Npcap are preserved unless their removal switches are
# supplied explicitly. Npcap is shared by other capture tools and should not
# be removed casually.

[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:ProgramFiles 'NetSentinel'),

    [string]$DataRoot = (Join-Path $env:ProgramData 'NetSentinel'),

    [switch]$RemoveData,

    [switch]$RemoveSuricata,

    [switch]$RemoveNpcap,

    [switch]$Force
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'NetSentinel.Common.ps1')

function Assert-SafeNetSentinelPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )

    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')

    if ([string]::IsNullOrWhiteSpace($full) -or
        $full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) {
        throw "$Label is a drive root. Refusing to remove $full."
    }

    if ($full -notmatch 'NetSentinel') {
        throw "$Label does not contain 'NetSentinel'. Refusing to remove $full."
    }
}

function Get-UninstallEntry {
    param([Parameter(Mandatory = $true)][string]$DisplayNamePattern)

    $roots = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )

    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) {
            continue
        }

        $entry = Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue |
            ForEach-Object {
                Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            } |
            Where-Object {
                $_.DisplayName -like $DisplayNamePattern
            } |
            Select-Object -First 1

        if ($null -ne $entry) {
            return $entry
        }
    }

    return $null
}

try {
    Assert-NetSentinelPlatform
    Assert-NetSentinelAdministrator

    $paths = Get-NetSentinelPaths -InstallRoot $InstallRoot -DataRoot $DataRoot

    Write-NetSentinelStep 'NetSentinel uninstall plan'
    Write-NetSentinelInfo "Service      : $($script:NetSentinelServiceName)"
    Write-NetSentinelInfo "Install root : $($paths.InstallRoot)"
    Write-NetSentinelInfo "Data root    : $($paths.DataRoot) $(if ($RemoveData) { '(WILL BE REMOVED)' } else { '(preserved)' })"
    Write-NetSentinelInfo "Suricata     : $(if ($RemoveSuricata) { 'WILL BE UNINSTALLED' } else { 'preserved' })"
    Write-NetSentinelInfo "Npcap        : $(if ($RemoveNpcap) { 'WILL BE UNINSTALLED (shared component)' } else { 'preserved' })"

    if ($RemoveData) {
        Write-NetSentinelWarn 'Removing data deletes the durable outbox and any alerts that have not reached the backend.'
    }

    if (-not $Force) {
        $answer = Read-Host 'Type UNINSTALL to continue'
        if ($answer -ne 'UNINSTALL') {
            Write-NetSentinelInfo 'Uninstall cancelled. No changes were made.'
            exit 0
        }
    }

    Assert-SafeNetSentinelPath -Path $paths.InstallRoot -Label 'InstallRoot'
    Assert-SafeNetSentinelPath -Path $paths.DataRoot -Label 'DataRoot'

    Write-NetSentinelStep 'Stopping and removing the service'

    $service = Get-NetSentinelService

    if ($null -ne $service) {
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name $script:NetSentinelServiceName -Force
            $stopped = Wait-NetSentinelServiceStatus -Status 'Stopped' -TimeoutSeconds 30

            if ($null -eq $stopped -or $stopped.Status -ne 'Stopped') {
                throw 'The service did not stop within 30 seconds. Stop it manually, then re-run the uninstaller.'
            }
        }

        & sc.exe delete $script:NetSentinelServiceName | Out-Null

        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe delete failed with exit code $LASTEXITCODE."
        }

        Write-NetSentinelPass 'Service removed.'
    }
    else {
        Write-NetSentinelInfo 'Service is not registered.'
    }

    try {
        if ([Diagnostics.EventLog]::SourceExists($script:NetSentinelEventSource)) {
            [Diagnostics.EventLog]::DeleteEventSource($script:NetSentinelEventSource)
            Write-NetSentinelPass 'Application event log source removed.'
        }
    }
    catch {
        Write-NetSentinelWarn "The event log source could not be removed: $($_.Exception.Message)"
    }

    Write-NetSentinelStep 'Removing installed binaries'

    if (Test-Path -LiteralPath $paths.InstallRoot) {
        Remove-Item -LiteralPath $paths.InstallRoot -Recurse -Force
        Write-NetSentinelPass "Removed $($paths.InstallRoot)."
    }
    else {
        Write-NetSentinelInfo "Install root does not exist: $($paths.InstallRoot)"
    }

    if ($RemoveData) {
        Write-NetSentinelStep 'Removing data'

        if (Test-Path -LiteralPath $paths.DataRoot) {
            Remove-Item -LiteralPath $paths.DataRoot -Recurse -Force
            Write-NetSentinelPass "Removed $($paths.DataRoot)."
        }
        else {
            Write-NetSentinelInfo "Data root does not exist: $($paths.DataRoot)"
        }
    }
    else {
        Write-NetSentinelInfo "Preserved data at $($paths.DataRoot)."
    }

    if ($RemoveSuricata) {
        Write-NetSentinelStep 'Uninstalling Suricata'

        $entry = Get-UninstallEntry -DisplayNamePattern 'Suricata*'

        if ($null -eq $entry) {
            Write-NetSentinelWarn 'No Suricata uninstall entry was found. Remove it manually if required.'
        }
        else {
            $productCode = $entry.PSChildName

            if ($productCode -match '^\{[0-9A-Fa-f-]+\}$') {
                $process = Start-Process -FilePath 'msiexec.exe' `
                    -ArgumentList ('/x {0} /qn /norestart' -f $productCode) `
                    -PassThru `
                    -Wait

                if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
                    Write-NetSentinelWarn "Suricata MSI uninstall returned exit code $($process.ExitCode)."
                }
                else {
                    Write-NetSentinelPass 'Suricata uninstall completed.'
                }
            }
            else {
                Write-NetSentinelWarn "Suricata was not registered as an MSI product. Remove it manually from $($entry.InstallLocation)."
            }
        }
    }

    if ($RemoveNpcap) {
        Write-NetSentinelStep 'Uninstalling Npcap'

        Write-NetSentinelWarn 'Npcap may be used by Wireshark and other capture tools. Removing it can break them.'

        $entry = Get-UninstallEntry -DisplayNamePattern 'Npcap*'

        if ($null -eq $entry -or [string]::IsNullOrWhiteSpace($entry.UninstallString)) {
            Write-NetSentinelWarn 'No Npcap uninstall entry was found. Remove it manually if required.'
        }
        else {
            $uninstallCommand = $entry.UninstallString.Trim()
            $executable = $uninstallCommand

            if ($uninstallCommand.StartsWith('"')) {
                $closingQuote = $uninstallCommand.IndexOf('"', 1)

                if ($closingQuote -gt 0) {
                    $executable = $uninstallCommand.Substring(1, $closingQuote - 1)
                }
            }
            else {
                $spaceIndex = $uninstallCommand.IndexOf(' ')

                if ($spaceIndex -gt 0) {
                    $executable = $uninstallCommand.Substring(0, $spaceIndex)
                }
            }

            if (-not (Test-Path -LiteralPath $executable)) {
                Write-NetSentinelWarn "Npcap uninstaller not found: $executable"
            }
            else {
                $process = Start-Process -FilePath $executable `
                    -ArgumentList '/S' `
                    -PassThru `
                    -Wait

                if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
                    Write-NetSentinelWarn "Npcap uninstall returned exit code $($process.ExitCode). A reboot may be required."
                }
                else {
                    Write-NetSentinelPass 'Npcap uninstall completed. A reboot may be required.'
                }
            }
        }
    }

    Write-NetSentinelStep 'Uninstall complete'
    Write-Host 'The backend database and existing alert rows were not changed.' -ForegroundColor Cyan
}
catch {
    Write-Host ''
    Write-NetSentinelFail $_.Exception.Message
    exit 1
}
