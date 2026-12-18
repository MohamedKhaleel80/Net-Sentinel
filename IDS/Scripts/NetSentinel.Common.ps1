# NetSentinel.Common.ps1
#
# Shared helpers for the NetSentinel Windows IDS deployment scripts.
# Compatible with Windows PowerShell 5.1 and PowerShell 7.x.
# ASCII only: Windows PowerShell 5.1 reads BOM-less files as ANSI.

$script:NetSentinelServiceName = 'NetSentinelWindowsAgent'
$script:NetSentinelServiceDisplayName = 'NetSentinel Windows Agent'
$script:NetSentinelEventSource = 'NetSentinelWindowsAgent'

function Write-NetSentinelStep {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host ''
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-NetSentinelInfo {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "    $Message"
}

function Write-NetSentinelPass {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "PASS  $Message" -ForegroundColor Green
}

function Write-NetSentinelWarn {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "WARN  $Message" -ForegroundColor Yellow
}

function Write-NetSentinelFail {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "FAIL  $Message" -ForegroundColor Red
}

function Test-NetSentinelAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-NetSentinelAdministrator {
    if (-not (Test-NetSentinelAdministrator)) {
        throw 'This operation requires an elevated PowerShell session. Right-click PowerShell and choose "Run as administrator".'
    }
}

function Assert-NetSentinelPlatform {
    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'NetSentinel requires a 64-bit Windows installation.'
    }

    if (-not [Environment]::Is64BitProcess) {
        throw 'Run the 64-bit PowerShell executable, not the x86 version. The Suricata MSI and Npcap driver are 64-bit.'
    }
}

function Get-NetSentinelPaths {
    param(
        [string]$InstallRoot = (Join-Path $env:ProgramFiles 'NetSentinel'),
        [string]$DataRoot = (Join-Path $env:ProgramData 'NetSentinel')
    )

    $InstallRoot = [Environment]::ExpandEnvironmentVariables($InstallRoot)
    $DataRoot = [Environment]::ExpandEnvironmentVariables($DataRoot)

    foreach ($root in @($InstallRoot, $DataRoot)) {
        if ($root -notmatch '^[A-Za-z]:[\\/]' -and $root -notmatch '^\\\\') {
            throw "InstallRoot and DataRoot must be absolute paths, for example D:\NetSentinel\Data. Received: $root"
        }
    }

    $InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
    $DataRoot = [IO.Path]::GetFullPath($DataRoot)

    $agentInstall = Join-Path $InstallRoot 'Agent'
    $agentData = Join-Path $DataRoot 'Agent'
    $suricataData = Join-Path $DataRoot 'Suricata'
    $suricataLogs = Join-Path $suricataData 'logs'

    return [pscustomobject]@{
        InstallRoot       = $InstallRoot
        AgentInstall      = $agentInstall
        AgentExe          = (Join-Path $agentInstall 'NetSentinel.WindowsAgent.exe')
        AgentDll          = (Join-Path $agentInstall 'NetSentinel.WindowsAgent.dll')
        AgentConfig       = (Join-Path $agentInstall 'appsettings.Production.json')
        AgentDevConfig    = (Join-Path $agentInstall 'appsettings.Development.json')
        DataRoot          = $DataRoot
        AgentData         = $agentData
        AgentLogs         = (Join-Path $agentData 'logs')
        AgentLog          = (Join-Path $agentData 'logs\agent.log')
        QueuePath         = (Join-Path $agentData 'outbox.db')
        SecretFile        = (Join-Path $agentData 'ids-api-key.bin')
        SuricataData      = $suricataData
        SuricataConfig    = (Join-Path $suricataData 'suricata.yaml')
        RulesDirectory    = (Join-Path $suricataData 'rules')
        SuricataLogs      = $suricataLogs
        EveJsonPath       = (Join-Path $suricataLogs 'eve.json')
        SuricataPid       = (Join-Path $suricataData 'suricata.pid')
    }
}

function Resolve-NetSentinelAgentSource {
    param(
        [string]$ExplicitPath,
        [string]$ScriptRoot
    )

    $candidates = New-Object System.Collections.Generic.List[string]

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $candidates.Add($ExplicitPath)
    }

    $candidates.Add((Join-Path $ScriptRoot 'Agent'))
    $candidates.Add((Join-Path (Split-Path -Parent $ScriptRoot) 'Deploy\Agent'))

    foreach ($candidate in $candidates) {
        if ([string]::IsNullOrWhiteSpace($candidate)) {
            continue
        }

        $exe = Join-Path $candidate 'NetSentinel.WindowsAgent.exe'
        $dll = Join-Path $candidate 'NetSentinel.WindowsAgent.dll'

        if ((Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $dll)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    return $null
}

function Find-NetSentinelSuricataExe {
    param([string]$ExplicitPath)

    $candidates = New-Object System.Collections.Generic.List[string]

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $candidates.Add($ExplicitPath)
    }

    if (-not [string]::IsNullOrWhiteSpace($env:SURICATA_EXE)) {
        $candidates.Add($env:SURICATA_EXE)
    }

    if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
        $candidates.Add((Join-Path $env:ProgramFiles 'Suricata\suricata.exe'))
    }

    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $candidates.Add((Join-Path ${env:ProgramFiles(x86)} 'Suricata\suricata.exe'))
    }

    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and
            (Test-Path -LiteralPath $candidate)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    return $null
}

function Find-NetSentinelNewestFile {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$Filter
    )

    if (-not (Test-Path -LiteralPath $Directory)) {
        return $null
    }

    $file = Get-ChildItem -LiteralPath $Directory -Filter $Filter -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTimeUtc -Descending |
        Select-Object -First 1

    if ($null -eq $file) {
        return $null
    }

    return $file.FullName
}

function Get-NetSentinelSuricataVersion {
    param([Parameter(Mandatory = $true)][string]$Exe)

    $output = & $Exe -V 2>&1 | Out-String

    if ($LASTEXITCODE -ne 0) {
        throw "Suricata version check failed with exit code $LASTEXITCODE. Output: $($output.Trim())"
    }

    if ($output -match 'Suricata version\s+([0-9]+\.[0-9]+\.[0-9]+[^\s]*)') {
        return $Matches[1]
    }

    throw "Could not parse the Suricata version from its output. Output: $($output.Trim())"
}

function Test-NetSentinelSuricataConfig {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [int]$TimeoutSeconds = 90
    )

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Suricata configuration not found: $ConfigPath"
    }

    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Exe
    $startInfo.Arguments = '-T -c "{0}"' -f $ConfigPath
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = New-Object Diagnostics.Process
    $process.StartInfo = $startInfo

    if (-not $process.Start()) {
        throw 'Suricata configuration validation could not be started.'
    }

    $standardOutputTask = $process.StandardOutput.ReadToEndAsync()
    $standardErrorTask = $process.StandardError.ReadToEndAsync()

    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        try {
            $process.Kill()
        }
        catch {
        }

        throw "Suricata configuration validation timed out after $TimeoutSeconds seconds."
    }

    $standardOutput = $standardOutputTask.Result
    $standardError = $standardErrorTask.Result
    $combined = (([string]$standardOutput) + [Environment]::NewLine + ([string]$standardError)).Trim()
    $exitCode = $process.ExitCode

    $process.Dispose()

    return [pscustomobject]@{
        ExitCode = $exitCode
        Output   = $combined
    }
}

function Get-NetSentinelNpcapState {
    $services = @()

    foreach ($name in @('npcap', 'npf')) {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $service) {
            $services += $service
        }
    }

    $wpcapCandidates = @()

    if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) {
        $wpcapCandidates += (Join-Path $env:SystemRoot 'System32\wpcap.dll')
        $wpcapCandidates += (Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll')
    }

    $wpcapPath = $null

    foreach ($candidate in $wpcapCandidates) {
        if (Test-Path -LiteralPath $candidate) {
            $wpcapPath = $candidate
            break
        }
    }

    return [pscustomobject]@{
        Services  = $services
        WpcapPath = $wpcapPath
        Installed = (($services.Count -gt 0) -or ($null -ne $wpcapPath))
    }
}

function Set-NetSentinelDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$AdministratorsOnly
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Cannot set an ACL on a missing directory: $Path"
    }

    $system = '*S-1-5-18'
    $administrators = '*S-1-5-32-544'
    $users = '*S-1-5-32-545'

    $grants = @(
        "${system}:(OI)(CI)F",
        "${administrators}:(OI)(CI)F"
    )

    if (-not $AdministratorsOnly) {
        $grants += "${users}:(OI)(CI)RX"
    }

    & icacls.exe $Path /inheritance:r /grant:r @grants | Out-Null

    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed for $Path with exit code $LASTEXITCODE."
    }
}

function Set-NetSentinelSecretAcl {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Cannot set an ACL on a missing file: $Path"
    }

    & icacls.exe $Path /inheritance:r /grant:r `
        '*S-1-5-18:F' `
        '*S-1-5-32-544:F' | Out-Null

    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed for $Path with exit code $LASTEXITCODE."
    }
}

function ConvertFrom-NetSentinelSecureString {
    param([Parameter(Mandatory = $true)][Security.SecureString]$SecureString)

    $bstr = [IntPtr]::Zero

    try {
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

function Protect-NetSentinelApiKey {
    param(
        [Parameter(Mandatory = $true)][Security.SecureString]$ApiKey,
        [Parameter(Mandatory = $true)][string]$Path,
        [ValidateSet('LocalMachine', 'CurrentUser')][string]$Scope = 'LocalMachine'
    )

    Add-Type -AssemblyName System.Security

    $plainText = ConvertFrom-NetSentinelSecureString -SecureString $ApiKey

    if ([string]::IsNullOrWhiteSpace($plainText)) {
        throw 'The IDS Agent API key is empty.'
    }

    $plainBytes = $null

    try {
        $plainBytes = [Text.Encoding]::UTF8.GetBytes($plainText)

        if ($Scope -eq 'CurrentUser') {
            $scopeValue = [Security.Cryptography.DataProtectionScope]::CurrentUser
        }
        else {
            $scopeValue = [Security.Cryptography.DataProtectionScope]::LocalMachine
        }

        $protectedBytes = [Security.Cryptography.ProtectedData]::Protect(
            $plainBytes,
            $null,
            $scopeValue)

        [IO.File]::WriteAllBytes($Path, $protectedBytes)
    }
    finally {
        $plainText = $null

        if ($null -ne $plainBytes) {
            [Array]::Clear($plainBytes, 0, $plainBytes.Length)
        }
    }
}

function Unprotect-NetSentinelApiKey {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [ValidateSet('LocalMachine', 'CurrentUser')][string]$Scope = 'LocalMachine'
    )

    Add-Type -AssemblyName System.Security

    $protectedBytes = [IO.File]::ReadAllBytes($Path)

    if ($Scope -eq 'CurrentUser') {
        $scopeValue = [Security.Cryptography.DataProtectionScope]::CurrentUser
    }
    else {
        $scopeValue = [Security.Cryptography.DataProtectionScope]::LocalMachine
    }

    $plainBytes = [Security.Cryptography.ProtectedData]::Unprotect(
        $protectedBytes,
        $null,
        $scopeValue)

    try {
        $plainText = [Text.Encoding]::UTF8.GetString($plainBytes)
        return ConvertTo-SecureString -String $plainText -AsPlainText -Force
    }
    finally {
        [Array]::Clear($plainBytes, 0, $plainBytes.Length)
    }
}

function Get-NetSentinelService {
    return Get-Service -Name $script:NetSentinelServiceName -ErrorAction SilentlyContinue
}

function Wait-NetSentinelServiceStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Status,
        [int]$TimeoutSeconds = 30
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $service = $null

    do {
        $service = Get-NetSentinelService

        if ($null -ne $service -and $service.Status -eq $Status) {
            return $service
        }

        Start-Sleep -Milliseconds 500
    }
    while ((Get-Date) -lt $deadline)

    return $service
}

function Set-NetSentinelServiceRecovery {
    param([string]$ServiceName = $script:NetSentinelServiceName)

    & sc.exe failure $ServiceName `
        reset= 86400 `
        actions= restart/5000/restart/15000/restart/60000 | Out-Null

    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failure failed for $ServiceName with exit code $LASTEXITCODE."
    }

    & sc.exe failureflag $ServiceName 1 | Out-Null

    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failureflag failed for $ServiceName with exit code $LASTEXITCODE."
    }
}

function New-NetSentinelEventSource {
    $source = $script:NetSentinelEventSource

    try {
        if (-not [Diagnostics.EventLog]::SourceExists($source)) {
            New-EventLog -LogName Application -Source $source
        }
    }
    catch {
        Write-NetSentinelWarn "The Application event log source '$source' could not be created: $($_.Exception.Message)"
    }
}

function Get-NetSentinelRecentServiceErrors {
    param([int]$Count = 5)

    try {
        return Get-EventLog -LogName Application `
            -Source $script:NetSentinelEventSource `
            -EntryType Error, Warning `
            -Newest $Count `
            -ErrorAction Stop
    }
    catch {
        return @()
    }
}

function Test-NetSentinelLoopbackUri {
    param([Parameter(Mandatory = $true)][Uri]$Uri)
    return $Uri.IsLoopback
}

function Invoke-NetSentinelHttpRequest {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [hashtable]$Headers = @{},
        [int]$TimeoutSeconds = 15
    )

    try {
        $response = Invoke-WebRequest `
            -Uri $Url `
            -Method Get `
            -Headers $Headers `
            -UseBasicParsing `
            -TimeoutSec $TimeoutSeconds

        return [pscustomobject]@{
            Reachable  = $true
            StatusCode = [int]$response.StatusCode
            Body       = $response.Content
            DateHeader = $response.Headers['Date']
            Error      = $null
        }
    }
    catch {
        $webResponse = $null

        if ($null -ne $_.Exception.PSObject.Properties['Response']) {
            $webResponse = $_.Exception.Response
        }

        if ($null -ne $webResponse -and $null -ne $webResponse.StatusCode) {
            return [pscustomobject]@{
                Reachable  = $true
                StatusCode = [int]$webResponse.StatusCode
                Body       = $null
                DateHeader = $webResponse.Headers['Date']
                Error      = $_.Exception.Message
            }
        }

        return [pscustomobject]@{
            Reachable  = $false
            StatusCode = $null
            Body       = $null
            DateHeader = $null
            Error      = $_.Exception.Message
        }
    }
}

function Write-NetSentinelJson {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][object]$Object
    )

    $json = $Object | ConvertTo-Json -Depth 20
    $encoding = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Path, $json + [Environment]::NewLine, $encoding)
}

function Get-NetSentinelFreeSpaceBytes {
    param([Parameter(Mandatory = $true)][string]$Path)

    $fullPath = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($fullPath)
    $drive = New-Object IO.DriveInfo($root)
    return $drive.AvailableFreeSpace
}

function Format-NetSentinelSize {
    param([long]$Bytes)

    if ($Bytes -ge 1GB) {
        return ('{0:N1} GB' -f ($Bytes / 1GB))
    }

    if ($Bytes -ge 1MB) {
        return ('{0:N1} MB' -f ($Bytes / 1MB))
    }

    if ($Bytes -ge 1KB) {
        return ('{0:N1} KB' -f ($Bytes / 1KB))
    }

    return "$Bytes bytes"
}

function Test-NetSentinelSecretAcl {
    param([Parameter(Mandatory = $true)][string]$Path)

    $result = [pscustomobject]@{
        FileExists            = (Test-Path -LiteralPath $Path)
        InheritanceProtected  = $false
        BroadReadIdentities   = @()
        Error                 = $null
    }

    if (-not $result.FileExists) {
        return $result
    }

    try {
        $acl = Get-Acl -LiteralPath $Path
        $result.InheritanceProtected = $acl.AreAccessRulesProtected
        $broadSids = @(
            'S-1-1-0',
            'S-1-5-4',
            'S-1-5-11',
            'S-1-5-32-545'
        )
        $identities = @()

        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne 'Allow') {
                continue
            }

            $sid = $rule.IdentityReference.Translate(
                [Security.Principal.SecurityIdentifier]).Value

            if ($broadSids -contains $sid) {
                $rights = [Security.AccessControl.FileSystemRights]$rule.FileSystemRights

                if (($rights -band [Security.AccessControl.FileSystemRights]::Read) -ne 0) {
                    $identities += $rule.IdentityReference.Value
                }
            }
        }

        $result.BroadReadIdentities = @($identities | Sort-Object -Unique)
    }
    catch {
        $result.Error = $_.Exception.Message
    }

    return $result
}
