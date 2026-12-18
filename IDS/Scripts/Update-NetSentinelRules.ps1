# Update-NetSentinelRules.ps1
#
# Downloads or imports a Suricata rule archive, builds the managed rule file
# referenced by suricata.yaml, validates it with "suricata -T", and restarts
# the Agent service so the new rules are loaded.
#
# The NetSentinel starter rules (netsentinel.rules) are never modified. All
# imported rules are written to netsentinel-managed.rules. Existing managed
# rules are backed up and restored automatically if validation fails.
#
# This script is detection-only. It does not add drop/reject rules, enable
# IPS mode, or change firewall policy.

[CmdletBinding()]
param(
    [string]$SourceUrl = 'https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz',

    [string]$SourceArchive,

    [string]$DataRoot,

    [string]$RulesDirectory = (Join-Path $env:ProgramData 'NetSentinel\Suricata\rules'),

    [string]$ConfigPath = (Join-Path $env:ProgramData 'NetSentinel\Suricata\suricata.yaml'),

    [string]$SuricataExePath,

    [int]$KeepBackups = 5,

    [switch]$UpdateConfigFiles,

    [switch]$SkipRestart,

    [switch]$SkipValidation,

    [switch]$Force
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'NetSentinel.Common.ps1')

function Expand-RuleArchive {
    param(
        [Parameter(Mandatory = $true)][string]$ArchivePath,
        [Parameter(Mandatory = $true)][string]$Destination
    )

    $extension = [IO.Path]::GetExtension($ArchivePath).ToLowerInvariant()

    if ($extension -eq '.zip') {
        Expand-Archive -LiteralPath $ArchivePath -DestinationPath $Destination -Force
        return
    }

    if ($extension -eq '.rules') {
        Copy-Item -LiteralPath $ArchivePath -Destination (Join-Path $Destination 'imported.rules') -Force
        return
    }

    if ($ArchivePath.ToLowerInvariant().EndsWith('.tar.gz') -or
        $ArchivePath.ToLowerInvariant().EndsWith('.tgz')) {
        $tar = Get-Command tar.exe -ErrorAction SilentlyContinue

        if ($null -eq $tar) {
            throw 'tar.exe was not found. Windows 10 1803+ includes it; otherwise extract the archive and pass the extracted rules directory.'
        }

        & tar.exe -xzf $ArchivePath -C $Destination

        if ($LASTEXITCODE -ne 0) {
            throw "tar.exe failed to extract $ArchivePath with exit code $LASTEXITCODE."
        }

        return
    }

    throw "Unsupported rule archive type: $ArchivePath. Use .tar.gz, .tgz, .zip, or a .rules file."
}

function Find-ConfigFile {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $match = Get-ChildItem -LiteralPath $Root -Recurse -File -Filter $Name -ErrorAction SilentlyContinue |
        Sort-Object FullName |
        Select-Object -First 1

    if ($null -eq $match) {
        return $null
    }

    return $match.FullName
}

try {
    Assert-NetSentinelPlatform
    Assert-NetSentinelAdministrator

    if (-not [string]::IsNullOrWhiteSpace($DataRoot)) {
        $resolvedPaths = Get-NetSentinelPaths -DataRoot $DataRoot
        if (-not $PSBoundParameters.ContainsKey('RulesDirectory')) {
            $RulesDirectory = $resolvedPaths.RulesDirectory
        }
        if (-not $PSBoundParameters.ContainsKey('ConfigPath')) {
            $ConfigPath = $resolvedPaths.SuricataConfig
        }
    }

    $workRoot = Join-Path $env:TEMP ('NetSentinelRules-' + [guid]::NewGuid().ToString('N'))
    $extractRoot = Join-Path $workRoot 'extract'
    $downloadPath = $null

    New-Item -ItemType Directory -Path $extractRoot -Force | Out-Null

    try {
        Write-NetSentinelStep 'Preparing the rule source'

        if (-not (Test-Path -LiteralPath $RulesDirectory)) {
            throw "Rules directory not found: $RulesDirectory"
        }

        if (-not (Test-Path -LiteralPath $ConfigPath)) {
            throw "Suricata configuration not found: $ConfigPath"
        }

        if (-not (Select-String -LiteralPath $ConfigPath -Pattern 'netsentinel-managed\.rules' -Quiet)) {
            throw "suricata.yaml does not reference netsentinel-managed.rules. Regenerate it with Install-NetSentinel.ps1 -Force, or add '  - netsentinel-managed.rules' under rule-files before updating."
        }

        if (-not [string]::IsNullOrWhiteSpace($SourceArchive)) {
            if (-not (Test-Path -LiteralPath $SourceArchive)) {
                throw "Source archive not found: $SourceArchive"
            }

            $archivePath = (Resolve-Path -LiteralPath $SourceArchive).Path
            Write-NetSentinelInfo "Using local archive: $archivePath"
        }
        else {
            $uri = $null

            if (-not [Uri]::TryCreate($SourceUrl, [UriKind]::Absolute, [ref]$uri) -or
                $uri.Scheme -ne 'https') {
                throw 'SourceUrl must be an absolute HTTPS URL.'
            }

            $downloadName = 'rules-download'
            $sourcePathLower = $uri.AbsolutePath.ToLowerInvariant()

            if ($sourcePathLower.EndsWith('.tar.gz')) {
                $downloadName += '.tar.gz'
            }
            elseif ($sourcePathLower.EndsWith('.tgz')) {
                $downloadName += '.tgz'
            }
            elseif ($sourcePathLower.EndsWith('.zip')) {
                $downloadName += '.zip'
            }
            elseif ($sourcePathLower.EndsWith('.rules')) {
                $downloadName += '.rules'
            }

            $downloadPath = Join-Path $workRoot $downloadName
            Write-NetSentinelInfo "Downloading $SourceUrl ..."
            Invoke-WebRequest -Uri $SourceUrl -OutFile $downloadPath -UseBasicParsing -TimeoutSec 120
            $archivePath = $downloadPath
        }

        $archiveItem = Get-Item -LiteralPath $archivePath

        if ($archiveItem.Length -eq 0) {
            throw "The rule archive is empty: $archivePath"
        }

        Write-NetSentinelInfo "Archive size: $(Format-NetSentinelSize $archiveItem.Length)"

        Expand-RuleArchive -ArchivePath $archivePath -Destination $extractRoot

        $ruleFiles = @(Get-ChildItem -LiteralPath $extractRoot -Recurse -File -Filter '*.rules' -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Name -ne 'netsentinel.rules' -and
                $_.Name -ne 'netsentinel-managed.rules' -and
                $_.Length -gt 0
            } |
            Sort-Object FullName)

        if ($ruleFiles.Count -eq 0) {
            throw 'No non-empty .rules files were found in the archive.'
        }

        Write-NetSentinelPass "$($ruleFiles.Count) rule file(s) found."

        Write-NetSentinelStep 'Building the managed rule file'

        $sourceLabel = if (-not [string]::IsNullOrWhiteSpace($SourceArchive)) {
            (Resolve-Path -LiteralPath $SourceArchive).Path
        }
        else {
            $SourceUrl
        }

        $builder = New-Object Text.StringBuilder
        [void]$builder.AppendLine('# NetSentinel managed rule set.')
        [void]$builder.AppendLine('# Generated by Update-NetSentinelRules.ps1. Do not edit by hand.')
        [void]$builder.AppendLine("# Generated at: $([DateTimeOffset]::UtcNow.ToString('O'))")
        [void]$builder.AppendLine("# Source: $sourceLabel")
        [void]$builder.AppendLine("# Source files: $($ruleFiles.Count)")

        foreach ($file in $ruleFiles) {
            [void]$builder.AppendLine('')
            [void]$builder.AppendLine("# ===== $($file.Name) =====")
            $content = [IO.File]::ReadAllText($file.FullName)
            [void]$builder.Append($content)

            if (-not $content.EndsWith("`n")) {
                [void]$builder.AppendLine()
            }
        }

        $managedPath = Join-Path $RulesDirectory 'netsentinel-managed.rules'
        $candidatePath = Join-Path $RulesDirectory 'netsentinel-managed.rules.new'
        $backupDirectory = Join-Path $RulesDirectory 'backup'
        $encoding = New-Object Text.UTF8Encoding($false)

        [IO.File]::WriteAllText($candidatePath, $builder.ToString(), $encoding)

        $candidateItem = Get-Item -LiteralPath $candidatePath
        Write-NetSentinelInfo "Candidate managed rules: $(Format-NetSentinelSize $candidateItem.Length)"

        if (-not $Force) {
            $answer = Read-Host "Replace managed rules in $RulesDirectory and restart the Agent service? Type UPDATE"
            if ($answer -ne 'UPDATE') {
                Remove-Item -LiteralPath $candidatePath -Force -ErrorAction SilentlyContinue
                Write-NetSentinelInfo 'Rule update cancelled. No changes were made.'
                exit 0
            }
        }

        New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null

        $timestamp = Get-Date -Format 'yyyyMMddHHmmss'
        $backupPath = Join-Path $backupDirectory ("managed-{0}.rules" -f $timestamp)

        if (Test-Path -LiteralPath $managedPath) {
            Copy-Item -LiteralPath $managedPath -Destination $backupPath -Force
            Write-NetSentinelInfo "Existing managed rules backed up to $backupPath"
        }

        $configBackups = @{}

        if ($UpdateConfigFiles) {
            Write-NetSentinelStep 'Updating classification/reference/threshold files'

            $configDirectory = Split-Path -Parent $ConfigPath

            foreach ($name in @('classification.config', 'reference.config', 'threshold.config')) {
                $source = Find-ConfigFile -Root $extractRoot -Name $name

                if ($null -eq $source) {
                    Write-NetSentinelWarn "$name was not found in the archive; keeping the existing file."
                    continue
                }

                $destination = Join-Path $configDirectory $name

                if (Test-Path -LiteralPath $destination) {
                    $configBackup = '{0}.bak-{1}' -f $destination, $timestamp
                    Copy-Item -LiteralPath $destination -Destination $configBackup -Force
                    $configBackups[$destination] = $configBackup
                }
                else {
                    $configBackups[$destination] = $null
                }

                Copy-Item -LiteralPath $source -Destination $destination -Force
                Write-NetSentinelInfo "Updated $destination"
            }
        }

        Write-NetSentinelStep 'Installing the candidate rules'

        Move-Item -LiteralPath $candidatePath -Destination $managedPath -Force

        if (-not $SkipValidation) {
            Write-NetSentinelStep 'Validating the updated configuration'

            $suricataExe = Find-NetSentinelSuricataExe -ExplicitPath $SuricataExePath

            if ($null -eq $suricataExe) {
                throw 'suricata.exe was not found. Pass -SuricataExePath.'
            }

            $validation = Test-NetSentinelSuricataConfig `
                -Exe $suricataExe `
                -ConfigPath $ConfigPath

            if ($validation.ExitCode -ne 0) {
                if (Test-Path -LiteralPath $backupPath) {
                    Copy-Item -LiteralPath $backupPath -Destination $managedPath -Force
                    Write-NetSentinelWarn 'Validation failed; the previous managed rules were restored.'
                }
                else {
                    Remove-Item -LiteralPath $managedPath -Force -ErrorAction SilentlyContinue
                    Write-NetSentinelWarn 'Validation failed; the candidate managed rules were removed.'
                }

                foreach ($destination in $configBackups.Keys) {
                    $configBackup = $configBackups[$destination]

                    if ($null -ne $configBackup -and (Test-Path -LiteralPath $configBackup)) {
                        Copy-Item -LiteralPath $configBackup -Destination $destination -Force
                    }
                    elseif ($null -eq $configBackup) {
                        Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
                    }
                }

                throw "Suricata configuration validation failed. Output: $($validation.Output)"
            }

            Write-NetSentinelPass 'Updated configuration validated.'
        }
        else {
            Write-NetSentinelWarn 'Validation was skipped. The service may fail to start if the new rules are incompatible.'
        }

        $backups = @(Get-ChildItem -LiteralPath $backupDirectory -Filter 'managed-*.rules' -File |
            Sort-Object LastWriteTimeUtc -Descending)

        if ($KeepBackups -lt 1) {
            $KeepBackups = 1
        }

        $backups | Select-Object -Skip $KeepBackups | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }

        Write-NetSentinelStep 'Restarting the Agent service'

        $service = Get-NetSentinelService
        $serviceWasRunning = ($null -ne $service -and $service.Status -eq 'Running')

        if ($null -eq $service) {
            Write-NetSentinelWarn 'NetSentinelWindowsAgent is not registered. Rules were updated but the engine was not restarted.'
        }
        elseif ($SkipRestart) {
            Write-NetSentinelWarn "Rules were updated. The service was left in its current state; restart it with: Restart-Service $($script:NetSentinelServiceName)"
        }
        elseif (-not $serviceWasRunning) {
            Write-NetSentinelInfo 'The service is not running. Start it to load the new rules.'
        }
        else {
            Restart-Service -Name $script:NetSentinelServiceName -Force
            $running = Wait-NetSentinelServiceStatus -Status 'Running' -TimeoutSeconds 45

            if ($null -eq $running -or $running.Status -ne 'Running') {
                foreach ($entry in Get-NetSentinelRecentServiceErrors -Count 5) {
                    Write-NetSentinelInfo ("{0} [{1}] {2}" -f $entry.TimeGenerated, $entry.EntryType, $entry.Message)
                }

                throw 'The service did not return to Running after the rule update. Restore the backup or review the Agent log.'
            }

            Write-NetSentinelPass 'Service restarted and is running.'
        }

        Write-NetSentinelStep 'Rule update complete'
        Write-NetSentinelInfo "Managed rules: $managedPath"
        Write-NetSentinelInfo "Backups      : $backupDirectory"
        Write-Host 'Detection-only: imported rules were not converted to drop/reject actions.' -ForegroundColor Cyan
    }
    finally {
        if (Test-Path -LiteralPath $workRoot) {
            Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
catch {
    Write-Host ''
    Write-NetSentinelFail $_.Exception.Message
    exit 1
}
