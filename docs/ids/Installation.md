# Installation

## 1. Current status in the verification environment

The Windows IDS path is **implemented and development-verified**, but it is **not
installed as a Windows service in the verification environment**. The available
session was not elevated (`IsAdmin=False`), so service registration, MSI
installation, service recovery testing, and DPAPI `LocalMachine` secret creation
were not executed.

What has been verified:

- `Install-NetSentinel.ps1 -ValidateOnly` passed with a development Agent
  source, a locally extracted Suricata executable, and
  `-DataRoot <deploy-root>\Data`. The local extraction and developer-specific
  configuration used during verification are excluded from this repository.
- The same validation correctly fails when the default `C:\ProgramData` data
  root is used on a system volume with less than 1 GB free, as in the
  verification environment.
- Suricata 8.0.8 starts and captures on the selected interface in a
  non-elevated console session; see [Testing](Testing.md).
- The backend migration is applied to the development LocalDB database and the
  authenticated event path was exercised end to end.

The remaining elevated steps are listed in
[Remaining elevated installation](#11-remaining-elevated-installation).

## 2. Supported platform

| Item | Requirement |
| --- | --- |
| Windows | Windows 10 or Windows Server 2016 or later, 64-bit |
| PowerShell | 64-bit Windows PowerShell 5.1 or PowerShell 7+ |
| .NET | .NET 10 runtime for the Agent (framework-dependent publish) |
| Capture driver | Npcap, installed with **WinPcap API-compatible mode** |
| Engine | Suricata 8.0.x x64 (8.0.8 is the tested build) |
| Backend | Existing NetSentinel ASP.NET Core API with SQL Server |
| Disk | At least 1 GB free on the data volume; 5 GB or more recommended |
| Privileges | Local administrator for installation and service registration |

Npcap is a shared component. Do not remove or reconfigure it for another capture
tool. Suricata must be the 64-bit Windows build; the 32-bit build is not
supported.

## 3. Deployment layout

With default arguments, the installer uses:

```text
C:\Program Files\NetSentinel\Agent\                 published Agent binaries
C:\Program Files\NetSentinel\Agent\appsettings.Production.json
C:\ProgramData\NetSentinel\Agent\                   queue, logs, DPAPI key file
C:\ProgramData\NetSentinel\Agent\outbox.db
C:\ProgramData\NetSentinel\Agent\logs\agent.log
C:\ProgramData\NetSentinel\Agent\ids-api-key.bin
C:\ProgramData\NetSentinel\Suricata\suricata.yaml
C:\ProgramData\NetSentinel\Suricata\rules\
C:\ProgramData\NetSentinel\Suricata\logs\eve.json
```

`-InstallRoot` and `-DataRoot` override the two roots. There is no requirement
that they share a volume. The data root holds the durable queue and rotated
logs, so place it on a volume with sustained free space.

`AgentPathResolver` rebases all persistent relative Agent paths (`StateDirectory`,
`Queue.Path`, `Logging.FilePath`, `Backend.ApiKeyProtectedFile`,
`Suricata.LogDirectory`, `Suricata.EveJsonPath`, `Suricata.PidFilePath`)
against `Agent:DataRoot` at startup (and individual services resolve against
`DataRoot` as well), never against the executable directory or current working
directory. Relative `DataRoot` values and persistent paths escaping `DataRoot`
are rejected. The installer also writes explicit absolute paths in
`appsettings.Production.json`.

## 4. Prepare the backend

The backend must be running before the Agent can register a sensor.

1. Apply the IDS migration:

   ```powershell
   cd <repo>/Backend
   dotnet ef database update `
     --project .\NetSentinel.API `
     --startup-project .\NetSentinel.API
   ```

   The migration is `20261124103840_AddIdsSensorIntegration`. It creates the
   `Sensors` table, adds the IDS identity columns to `Alerts`, adds the unique
   fingerprint index, and adds the `Alerts.SensorId` foreign key.

2. Configure a strong shared Agent key. Do not commit it. For local
   development:

   ```powershell
   $env:ASPNETCORE_ENVIRONMENT = 'Development'
   $env:IdsSettings__ApiKey = '<random value of at least 16 characters>'
   $env:SnortSettings__ApiKey = '<separate random value>'
   ```

   For a deployed service, use user secrets, an environment variable, or your
   existing protected configuration store. The backend returns
   `503 Service Unavailable` for Agent endpoints while the IDS value is empty.

   The existing backend still validates `SnortSettings:ApiKey` at startup even
   though the legacy watcher does not use it. Set a separate value or startup
   fails with `SnortSettings:ApiKey is missing`. This is pre-existing behavior,
   not a new IDS requirement.

3. Publish the backend and confirm HTTPS is reachable from the planned IDS host.
   The backend development HTTPS profile listens on `https://localhost:7264`.
   Plain HTTP is intended for loopback development only.

4. Confirm the database connection and the API are healthy before installing
   the Agent. The Agent does not create or migrate backend tables.

The existing Snort watcher can remain enabled during installation. See
[Migration](Migration.md) for coexistence and cutover.

## 5. Publish the Agent

The installer expects a published Agent directory containing both
`NetSentinel.WindowsAgent.exe` and `NetSentinel.WindowsAgent.dll`. It looks in
these locations unless `-AgentSourcePath` is supplied:

```text
IDS\Scripts\Agent
IDS\Deploy\Agent
```

Publish to a staging directory on the target host or on a share that is readable
by the elevated installer account:

```powershell
cd <repo>
dotnet publish .\Agent\NetSentinel.WindowsAgent\NetSentinel.WindowsAgent.csproj `
  -c Release `
  -r win-x64 `
  --self-contained false `
  -o <deploy-root>\Deploy\Agent
```

Do not copy `appsettings.Development.json` into production. The installer
removes it from the installed directory and writes a production configuration.
Verify the publish output before installing:

```powershell
Get-ChildItem <deploy-root>\Deploy\Agent |
  Select-Object Name, Length
```

## 6. Validate prerequisites without changing the host

Run the read-only validation from a 64-bit PowerShell. Elevation is not required
for this step.

```powershell
cd <repo>
.\IDS\Scripts\Install-NetSentinel.ps1 `
  -ValidateOnly `
  -BackendBaseUrl 'https://netsentinel.example.local:7264' `
  -SensorId 'win-ids-01' `
  -AgentSourcePath '<deploy-root>\Deploy\Agent' `
  -SuricataExePath 'C:\Program Files\Suricata\suricata.exe' `
  -DataRoot '<deploy-root>\Data'
```

The locally extracted Suricata build and developer-specific configuration used
during development verification are not included in the repository. After
building the solution, a fresh local validation uses your own Suricata
executable path and the Agent debug output under the monorepo `Agent`
directory:

```powershell
cd <repo>
.\IDS\Scripts\Install-NetSentinel.ps1 `
  -ValidateOnly `
  -BackendBaseUrl 'http://127.0.0.1:5216' `
  -AllowHttpOnLoopback `
  -SensorId 'win-ids-01' `
  -AgentSourcePath '<repo>\Agent\NetSentinel.WindowsAgent\bin\Debug\net10.0' `
  -SuricataExePath '<suricata-install>\suricata.exe' `
  -DataRoot '<deploy-root>\Data'
```

Validation covers the backend URL shape, Sensor ID, Agent source, Suricata
version, Suricata configuration sources, Npcap state, and free space. It returns
exit code 1 on a failure and makes no changes.

## 7. Install with elevation

Open **Windows PowerShell (x64)** as Administrator. Run the installer with a
production HTTPS backend URL and a data root that has enough space.

```powershell
cd <repo>

$key = Read-Host -AsSecureString 'IDS Agent API key'

.\IDS\Scripts\Install-NetSentinel.ps1 `
  -BackendBaseUrl 'https://netsentinel.example.local:7264' `
  -ApiKey $key `
  -SensorId 'win-ids-01' `
  -SensorName 'Windows IDS 01' `
  -MonitoringMode 'HostMonitoring' `
  -AgentSourcePath '<deploy-root>\Deploy\Agent' `
  -SuricataMsiPath '<deploy-root>\Media\Suricata-8.0.8-1-win64.msi' `
  -NpcapInstallerPath '<deploy-root>\Media\npcap-1.80.exe' `
  -DataRoot '<deploy-root>\Data'
```

Notes:

- `-ApiKey` is a `SecureString`. If it is omitted, the installer prompts with
  hidden input. The key must be at least 16 characters. Use the same value as
  the backend `IdsSettings:ApiKey`.
- `-SuricataMsiPath` and `-NpcapInstallerPath` are used only when the component
  is not already installed. Supply official vendor media. Verify its origin and
  integrity through your normal software-distribution process.
- `-SkipPrerequisiteInstall` fails if Npcap or Suricata is missing; it never
  silently skips a required dependency.
- `-SkipServiceStart` registers the service without starting it.
- `-Force` regenerates `suricata.yaml` after creating a timestamped backup and
  overwrites the starter rules file. Existing managed rules are preserved.
- `-AllowHttpOnLoopback` permits plain HTTP only when `BackendBaseUrl` is a
  loopback address. Do not use it for a remote backend.

The installer performs these actions:

1. Verifies the 64-bit platform, administrator rights, URL, Sensor ID, Agent
   source, and disk space.
2. Installs Npcap and Suricata from the supplied media if they are missing.
3. Creates the install and data directories.
4. Copies `classification.config`, `reference.config`, `threshold.config`, the
   starter rules, and the comment-only managed rules placeholder (copied only
   when the destination is absent, so existing managed rules are preserved).
5. Generates `suricata.yaml` from `suricata.template.yaml`, replacing the
   `__RULES_DIR__`, `__DEFAULT_LOG_DIR__`, and `__CONFIG_DIR__` placeholders.
6. Validates the generated Suricata configuration with `suricata -T`.
7. Copies the published Agent, removes any Development configuration, and writes
   `appsettings.Production.json`.
8. Protects the API key with DPAPI `LocalMachine`, writes
   `ids-api-key.bin`, and restricts the file to SYSTEM and Administrators.
9. Applies restricted ACLs to the install and data directories. Agent data,
   Agent logs, and Suricata logs are restricted to Administrators.
10. Creates the `NetSentinelWindowsAgent` service with automatic startup, a
    description, and recovery actions at 5 s, 15 s, and 60 s.
11. Starts the service unless `-SkipServiceStart` is supplied and waits for the
    `Running` state.
12. On start failure, prints recent Application event log entries and the tail of
    the Agent log.

The service is registered as `LocalSystem`. That account is required for the
installer's DPAPI `LocalMachine` key and for access to the restricted data
directory. A dedicated low-privilege service account is not configured by this
installer.

## 8. Verify after installation

Run the read-only environment check with the installed layout:

```powershell
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 `
  -BackendBaseUrl 'https://netsentinel.example.local:7264' `
  -DataRoot '<deploy-root>\Data'
```

For an authenticated status check, supply a JWT:

```powershell
$token = Read-Host -AsSecureString 'Operator JWT'
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 `
  -BackendBaseUrl 'https://netsentinel.example.local:7264' `
  -BearerToken $token `
  -DataRoot '<deploy-root>\Data'
```

Then confirm:

```powershell
Get-Service NetSentinelWindowsAgent
Get-Content '<deploy-root>\Data\Agent\logs\agent.log' -Tail 100
Invoke-RestMethod 'https://netsentinel.example.local:7264/api/ids/status' `
  -Headers @{ Authorization = "Bearer $jwt" }
```

Expected healthy state:

- The service is `Running`.
- `OverallStatus` is `Running` after the first heartbeat and capture evidence.
- `Sensors[0].IsOnline` is `true`.
- `CaptureStatus` is `Capturing` once traffic is observed.
- `PendingQueueCount` is stable or draining.
- No error is reported in `LastError`.

The Flutter **Snort & Alerts** page shows the same sensor state and diagnostics.

## 9. Development run

For local development, the backend and Agent can run as console
processes. Stop the Agent service first if it was installed.

Backend (from its output directory so configuration and the connection string
are loaded):

```powershell
cd <repo>\Backend\NetSentinel.API\bin\Debug\net10.0
$env:ASPNETCORE_ENVIRONMENT = 'Development'
$env:JwtSettings__SecretKey = '<high-entropy development signing key>'
$env:IdsSettings__ApiKey = '<development key, at least 16 characters>'
$env:SnortSettings__ApiKey = '<separate development value>'
dotnet .\NetSentinel.API.dll --urls http://127.0.0.1:5216
```

Agent:

```powershell
cd <repo>\Agent\NetSentinel.WindowsAgent\bin\Debug\net10.0
$env:DOTNET_ENVIRONMENT = 'Development'
$env:NETSENTINEL_IDS_API_KEY = '<same development key>'
$env:Agent__SensorId = 'dev-sensor-01'
$env:Agent__Backend__BaseUrl = 'http://127.0.0.1:5216'
$env:Agent__Backend__AllowHttpOnLoopback = 'true'
$env:Agent__DataRoot = '<deploy-root>\Data'
$env:Agent__Suricata__ExecutablePath = '<suricata-install>\suricata.exe'
$env:Agent__Suricata__ConfigPath = '<deploy-root>\Data\Suricata\suricata.yaml'
$env:Agent__Suricata__EveJsonPath = '<deploy-root>\Data\Suricata\logs\eve.json'
$env:Agent__Queue__Path = '<deploy-root>\Data\Agent\outbox.db'
dotnet .\NetSentinel.WindowsAgent.dll
```

The Agent does not ship a machine-specific `appsettings.Development.json`.
Copy `appsettings.Development.example.json` to `appsettings.Development.json`
in `Agent\NetSentinel.WindowsAgent` (ignored by Git) before building if you
prefer file-based settings, or use the environment overrides shown above. The
committed example uses `C:\Program Files\Suricata\suricata.exe` and
`%ProgramData%\NetSentinel`; point `Agent:Suricata:ConfigPath` at a
configuration generated from
`IDS\Suricata\Configuration\suricata.template.yaml` (see
[Configuration](Configuration.md#5-suricata-configuration)). The installer
writes a validated copy to `<deploy-root>\Data\Suricata\suricata.yaml`. The
overrides above move persistent state to `<deploy-root>\Data` for the console
session.

Use the Npcap device name with its original GUID casing. The Agent validates the
configured interface against its own enumeration and falls back to an up,
capture-capable interface if the preferred one is unavailable.

## 10. Upgrade, repair, rules, and uninstall

### Upgrade the Agent

Publish the new Agent to a staging directory, then re-run the installer with
elevation and the same `-DataRoot`, `-SensorId`, backend URL, and API key. Use
`-SkipPrerequisiteInstall` if Npcap and Suricata are already installed and do not
need to be touched. The installer backs up the existing production
configuration, preserves the queue and logs, and updates the service.

### Repair a service

```powershell
.\IDS\Scripts\Repair-NetSentinelService.ps1 `
  -DataRoot '<deploy-root>\Data'
```

The repair script verifies the Agent binaries, production configuration, and
Suricata configuration; re-applies ACLs; optionally re-protects a supplied API
key; recreates the event log source; repairs the service binary path, start mode,
and recovery actions; and optionally restarts the service. Use `-NoRestart` to
avoid a restart or `-SkipConfigValidation` only when Suricata validation is
known to be unavailable.

### Update rules

```powershell
.\IDS\Scripts\Update-NetSentinelRules.ps1 `
  -RulesDirectory '<deploy-root>\Data\Suricata\rules' `
  -ConfigPath '<deploy-root>\Data\Suricata\suricata.yaml' `
  -SuricataExePath 'C:\Program Files\Suricata\suricata.exe'
```

The script downloads or imports an Emerging Threats Open archive, writes all
imported rules to `netsentinel-managed.rules`, validates the result with
`suricata -T`, restores the previous managed rules if validation fails, and
restarts the service so Suricata reloads. The starter `netsentinel.rules` file
is never modified. Imported rules are used in detection mode; the script does
not add drop/reject actions or firewall rules.

### Uninstall

```powershell
.\IDS\Scripts\Uninstall-NetSentinel.ps1 -DataRoot '<deploy-root>\Data'
```

The uninstaller stops and deletes the service and removes the install root. It
preserves the data root, Suricata, and Npcap unless `-RemoveData`,
`-RemoveSuricata`, or `-RemoveNpcap` is supplied. Removing data deletes the
durable queue and any alerts that have not reached the backend. `-Force` skips
the `UNINSTALL` confirmation; use it only in automation you control.

## 11. Remaining elevated installation

These steps are still required before production use:

1. Install Npcap in WinPcap API-compatible mode and Suricata 8.0.8 x64 from
   official media, or stage the installers and let the installer run them.
2. Publish the Agent to a staging directory and run
   `Install-NetSentinel.ps1` from an elevated 64-bit PowerShell with an HTTPS
   backend URL, a strong API key, and `-DataRoot <deploy-root>\Data`.
3. Start the service and confirm it reaches `Running`. Verify authenticated
   heartbeat, engine version, and capture evidence under the service account.
4. Run `Test-NetSentinelEnvironment.ps1` and `Test-NetSentinelCapture.ps1` on
   the installed layout.
5. Validate production HTTPS certificate trust from the IDS host. Do not
   disable validation to make a self-signed certificate work.
6. Validate Flutter Android on a physical Android device and Flutter iOS on a
   macOS/Xcode environment. Desktop and web builds are supported by the project
   but were not part of the IDS verification.

The default `C:\ProgramData` data root may be unusable when the system volume
has less free space than the installer's 1 GB minimum (as observed during
verification on 2026-11-26). Use `-DataRoot <deploy-root>\Data` on a volume with
sufficient space, and consider `-InstallRoot <deploy-root>\Program`.

## 12. Troubleshooting during installation

- **`Access is denied` / administrator assertion:** start an elevated 64-bit
  PowerShell. The x86 console cannot install the 64-bit driver or MSI.
- **Npcap installed but not detected:** Npcap must be installed in WinPcap
  API-compatible mode. Re-run the Npcap installer with that option and reboot if
  requested.
- **`suricata -T` fails:** inspect the generated
  `<DataRoot>\Suricata\suricata.yaml`, the rules directory, and the validation
  output. The template requires `netsentinel-managed.rules` and
  `netsentinel.rules` in the rules directory.
- **Service starts and stops immediately:** check the Application event log for
  source `NetSentinelWindowsAgent` and the Agent log. Common causes are a
  missing DPAPI key, a backend URL using plain HTTP without
  `AllowHttpOnLoopback`, an invalid Sensor ID, or a missing Suricata
  executable.
- **Agent gets `401`:** the API key in the DPAPI file does not match backend
  `IdsSettings:ApiKey`. Re-run repair with the correct `-ApiKey`.
- **Agent gets `503`:** `IdsSettings:ApiKey` is empty on the backend.
- **Disk space failure:** move the data root to a larger volume. Do not try to
  bypass the check; the queue can consume up to 512 MiB plus logs and rotated
  EVE files.

See [Troubleshooting](Troubleshooting.md) for runtime failures and
[Configuration](Configuration.md) for every setting.

