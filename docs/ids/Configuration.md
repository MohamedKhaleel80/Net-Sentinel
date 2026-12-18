# Configuration

This document describes the settings that affect the Windows IDS path. It does
not replace the existing backend configuration documentation; it covers only the
IDS additions and the Agent.

Configuration changes to the backend require a backend restart. Configuration
changes to the Agent require an Agent service restart. Neither component reloads
its IDS settings at runtime.

## 1. Backend settings

The backend binds the `IdsSettings` section. The current defaults are in
`appsettings.json`:

```json
"IdsSettings": {
  "ApiKey": "",
  "HeartbeatTimeoutSeconds": 90,
  "MaxBatchSize": 500,
  "MaxRawEventLength": 65536,
  "AllowRemoteInterfaceSelection": true
}
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `ApiKey` | empty | Shared secret required in `X-Ids-Api-Key` for Agent ingestion, heartbeat, and the Agent capture/offline-analysis endpoints. Empty disables Agent endpoints with `503`. |
| `HeartbeatTimeoutSeconds` | 90 | A sensor with no heartbeat inside this window is reported offline. The implementation enforces a minimum of 15 seconds. |
| `MaxBatchSize` | 500 | Maximum number of events accepted in one ingestion request. Larger batches are rejected with `400`. |
| `MaxRawEventLength` | 65536 | Maximum accepted length of `rawEvent`, in characters. The Agent has its own 1 MiB EVE line cap; this backend limit is stricter for stored raw events. |
| `AllowRemoteInterfaceSelection` | true | Allows an authorized operator to request a reported interface. When false, the heartbeat response omits the desired interface and the UI cannot change it. |

`IdsSettings:ApiKey` must be supplied outside source control. Use user secrets
for development:

```powershell
cd <repo>/Backend\NetSentinel.API
dotnet user-secrets set "IdsSettings:ApiKey" "<random value>"
```

Or use an environment variable for a deployed process:

```powershell
$env:IdsSettings__ApiKey = '<random value>'
```

Use a randomly generated value of at least 16 characters. The installer enforces
that minimum for the Agent; the backend compares whatever is configured. Rotate
the key by updating the backend and re-running the installer or repair script
with the same new value.

Do not put the key in `appsettings.json`, documentation, scripts, or source
control.

### ArtifactStorage settings

The backend also binds `ArtifactStorageOptions` from the `ArtifactStorage`
section. The defaults (from `ArtifactStorageOptions.cs`; the section is omitted
from the committed `appsettings.json`, while local gitignored
`appsettings.Development.json` can override only `RootPath`, for example to
`<deploy-root>\Data\Artifacts`) are:

```json
"ArtifactStorage": {
  "RootPath": "%ProgramData%\\NetSentinel\\Data\\Artifacts",
  "MaxUploadBytes": 268435456,
  "MaxUserStorageBytes": 2147483648,
  "RetentionDays": 30,
  "MaxCaptureDurationSeconds": 600,
  "MaxCaptureBytes": 104857600,
  "MaxConcurrentCapturesPerSensor": 1,
  "AnalysisTimeoutSeconds": 300,
  "MaxAgentAnalysisTimeoutSeconds": 3600,
  "AnalysisStaleGraceSeconds": 300,
  "MaxAnalysisResultBytes": 8388608,
  "RestrictDirectoryPermissions": true
}
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `RootPath` | `%ProgramData%\NetSentinel\Data\Artifacts` | Root for uploaded captures and capture-job artifacts. Environment variables are expanded; relative paths resolve against the backend content root. Capture/analysis job state is in SQL Server, not here. |
| `MaxUploadBytes` | 256 MiB | Per-file upload limit. A declared length above this returns `413`; a streamed body that exceeds it during storage is reported as validation failure (`400`). |
| `MaxUserStorageBytes` | 2 GiB | Per-account artifact quota. An upload that would exceed it returns `413`. |
| `RetentionDays` | 30 | `ArtifactRetentionService` deletes artifacts (and their jobs/results/files) older than this unless an active analysis job exists. `0` disables age-based artifact deletion. |
| `MaxCaptureDurationSeconds` | 600 | Maximum live capture duration; a requested `durationSeconds` above it returns `400`, and requests below 5 seconds are clamped to 5. |
| `MaxCaptureBytes` | 100 MiB | Maximum live capture size and storage cap base (`maxBytes` request value; below 64 KiB or above this returns `400`). |
| `MaxConcurrentCapturesPerSensor` | 1 | Minimum 1. Maximum `Pending`/`Running` capture jobs per sensor; another request returns `409`. |
| `AnalysisTimeoutSeconds` | 300 | Backend's nominal offline-analysis timeout baseline for stale-job calculation. |
| `MaxAgentAnalysisTimeoutSeconds` | 3600 | Maximum Suricata timeout the Agent may apply (its `OfflineAnalysis:TimeoutSeconds` is clamped to 30-3600). Used so a long valid Agent run is not failed early. |
| `AnalysisStaleGraceSeconds` | 300 | Extra grace after `max(AnalysisTimeoutSeconds, MaxAgentAnalysisTimeoutSeconds)` before an active `Pending`/`Processing` job with no progress is resolved (`Cancelled` if cancellation was requested, otherwise `Failed`). Default threshold: `max(300, 3600) + 300 = 3900` seconds. |
| `MaxAnalysisResultBytes` | 8 MiB | Maximum size of the sanitized, re-serialized stored result. Agent completion accepts a raw result object up to twice this (16 MiB). |
| `RestrictDirectoryPermissions` | true | Declared option; **not implemented or applied** by `ArtifactStorage` (no ACL/permission changes are performed by the backend). Restrict the artifact root with OS ACLs during deployment. |

Transport and queue limits:

- The backend sets global Kestrel `MaxRequestBodySize` and
  `FormOptions.MultipartBodyLengthLimit` to 320 MiB for artifact uploads and
  Agent artifact transfers. `GET /api/analysis/capabilities` exposes this as
  `maxTransportBytes=335544320`. `POST /api/ids/events` keeps its explicit
  8 MiB request limit and `SnortSettings`/existing endpoints are unaffected.
- Create/claim/cancel/complete/fail/cancelled-report operations on analysis
  jobs are serialized by one static lifecycle gate. If operator cancellation is
  accepted before completion commits, cancellation wins: the late completion
  receives `409` and no result is stored.
- `ArtifactRetentionService` runs once after a 1-minute startup delay and then
  every 30 minutes. It resolves stale jobs, removes temporary files under
  `<RootPath>\temp` older than one day, and removes artifacts older than
  `RetentionDays` (unless an active job exists) along with their jobs, results,
  and stored files; related `CaptureJobs.ArtifactId` values are cleared.
- `Queued` analysis jobs that no Agent claimed are resolved after two days
  (`Cancelled` when cancellation was requested, otherwise `Failed`). This is
  fixed behavior, not a setting.
- No database migration was added for these settings; they are configuration
  only over the existing capture/analysis tables.

### Rate limiting

The API applies a global controller policy of 100 requests per minute per
authenticated user or remote IP. Authentication endpoints use 20 requests per
minute per IP. A busy Agent should use batching; persistent `429` responses are
retried with backoff. See [API](API.md#rate-limiting).

### Existing Snort settings

The legacy watcher is controlled separately:

```json
"SnortSettings": {
  "Enabled": true,
  "AlertFilePath": "alert_json.txt",
  "PollIntervalMilliseconds": 500
}
```

`AlertFilePath` is resolved relative to the backend process working directory
when it is relative. The Snort path remains enabled until the migration cutover
is accepted. See [Migration](Migration.md).

The existing backend validates `SnortSettings:ApiKey` at startup and refuses to
start when it is empty, even if `Enabled` is false. Supply a separate random
value through user secrets or an environment variable:

```powershell
$env:SnortSettings__ApiKey = '<separate random value>'
```

The file watcher does not use this key, but `POST /api/snort/alert` does. Do not
reuse the Agent key.

### Existing ntopng settings

`appsettings.json` sets `"Ntopng": { "InterfaceId": 1 }` as a generic default.
On Windows hosts with multiple Npcap interfaces, `ifid=1` may not exist in
ntopng's interface list (`INVALID_INTERFACE`). Windows `ntopng` assigns its own
numeric interface IDs (for example, `ifid=9` for an active adapter in the
verification environment); configure the matching ID in local
`appsettings.Development.json`. Verify the live `ifid` with
`/lua/rest/v2/get/ntopng/interfaces.lua`.

## 2. Agent configuration

The Agent binds the `Agent` section from `appsettings.json`, then overlays
`appsettings.{Environment}.json`, environment variables, and command-line
arguments using the standard .NET configuration providers.

Production configuration is written by the installer to:

```text
<InstallRoot>\Agent\appsettings.Production.json
```

The default `InstallRoot` is `C:\Program Files\NetSentinel`; deployments may
place `DataRoot` at `<deploy-root>\Data` on another volume while retaining the
default or a custom install root.

### 2.1 Top-level Agent settings

| Setting | Default | Validation / notes |
| --- | --- | --- |
| `SensorId` | empty | Required. 1-100 characters: letters, digits, `.`, `_`, `-`. Must be stable across restarts and unique per sensor. |
| `Name` | empty | Display name. Falls back to the Windows machine name. |
| `MonitoringMode` | `HostMonitoring` | `HostMonitoring` or `NetworkWide`. This is a label describing deployed visibility, not a capability the software creates. |
| `DataRoot` | `%ProgramData%\NetSentinel` | Required absolute path (or env-var expanding to one, for example `<deploy-root>\Data`). All persistent relative paths resolve against `DataRoot`. |
| `StateDirectory` | `Agent` | Subdirectory under `DataRoot` for `eve-checkpoint.json` and `interface-selection.json`. |
| `PreferredInterfaceId` | empty | Npcap device name or interface ID. Empty means automatic selection of an up, capture-capable interface. |
| `HeartbeatIntervalSeconds` | 15 | 5-3600. Must be shorter than the backend heartbeat timeout. |
| `InterfaceRefreshSeconds` | 60 | How often interface inventory is refreshed. |
| `EnginePollIntervalSeconds` | 2 | 1-60. How often the engine process is checked. |
| `EvePollIntervalMilliseconds` | 500 | 100-60000. How often `eve.json` is polled for new complete lines. |

### 2.2 Suricata settings

| Setting | Default | Notes |
| --- | --- | --- |
| `ExecutablePath` | `C:\Program Files\Suricata\suricata.exe` | Resolved and checked before start. |
| `ConfigPath` | `%ProgramData%\NetSentinel\Suricata\suricata.yaml` | Required. Validated with `suricata -T` before start. |
| `RulesDirectory` | `%ProgramData%\NetSentinel\Suricata\rules` | Hashed for `RulesetVersion`. |
| `LogDirectory` | `%ProgramData%\NetSentinel\Suricata\logs` | Required. Passed to Suricata as `-l`. |
| `EveJsonPath` | `%ProgramData%\NetSentinel\Suricata\logs\eve.json` | Required. Must match the EVE output location. |
| `PidFilePath` | `%ProgramData%\NetSentinel\Suricata\suricata.pid` | Reserved for process identity/diagnostics. |
| `StartFromBeginningOnFirstRun` | false | When no checkpoint exists, start at byte 0 instead of end of file. |
| `ValidationTimeoutSeconds` | 90 | Limit for `suricata -T`. |
| `StopGraceSeconds` | 10 | Grace period before forced termination. |
| `BaseRestartBackoffSeconds` | 5 | Initial engine restart delay. |
| `MaxRestartBackoffSeconds` | 120 | Restart backoff cap. |
| `InvalidConfigurationRetrySeconds` | 300 | Delay after a failed configuration validation. |

Paths support `%ENVIRONMENT%` expansion. Relative persistent, queue, log, EVE,
PID, checkpoint, and secret paths are resolved against `Agent:DataRoot` by
`AgentPathResolver` (never against `AppContext.BaseDirectory` or the working
directory), and any persistent path resolving outside `DataRoot` is rejected at
startup. Prefer explicit absolute paths or `DataRoot`-relative paths.

### 2.3 Backend settings

| Setting | Default | Notes |
| --- | --- | --- |
| `BaseUrl` | `https://localhost:7264` | Absolute URL. HTTPS is required except explicit loopback HTTP with `AllowHttpOnLoopback=true`. Query strings and fragments are rejected. |
| `ApiKey` | empty | Inline key. Prefer `NETSENTINEL_IDS_API_KEY` or the DPAPI file. |
| `ApiKeyProtectedFile` | `%ProgramData%\NetSentinel\Agent\ids-api-key.bin` | DPAPI-protected file created by the installer. |
| `ApiKeyProtectionScope` | `LocalMachine` | `LocalMachine` or `CurrentUser`. `LocalMachine` is required for the `LocalSystem` service. |
| `AllowHttpOnLoopback` | false | Allows plain HTTP only when `BaseUrl` is loopback. TLS validation is never disabled. |
| `RequestTimeoutSeconds` | 20 | 5-300. Applies to ingestion and heartbeat requests. |
| `ConnectTimeoutSeconds` | 10 | Connection timeout. |
| `BatchSize` | 100 | 1-500. Must not exceed backend `MaxBatchSize`. |
| `BaseRetryDelaySeconds` | 3 | Initial delivery retry delay. |
| `MaxRetryDelaySeconds` | 300 | Retry delay cap. |

### 2.4 Queue settings

| Setting | Default | Notes |
| --- | --- | --- |
| `Path` | `%ProgramData%\NetSentinel\Agent\outbox.db` | SQLite durable outbox. |
| `MaxPendingEvents` | 100000 | Minimum 100. Ingestion pauses at this pending count. No pending event is dropped to make room. |
| `MaxDatabaseBytes` | 536870912 (512 MiB) | Minimum 16 MiB. Ingestion pauses at this size. |
| `DeliveredRetentionHours` | 24 | Delivered rows are cleaned after this period. |
| `DeadLetterRetentionDays` | 30 | Permanently rejected rows are retained for diagnosis. |
| `CleanupIntervalMinutes` | 60 | Cleanup cadence. |

### 2.5 Logging settings

| Setting | Default | Notes |
| --- | --- | --- |
| `FilePath` | `%ProgramData%\NetSentinel\Agent\logs\agent.log` | File log path. |
| `MaxFileSizeBytes` | 10485760 (10 MiB) | Size-based rotation threshold. |
| `RetainedFiles` | 7 | Number of rotated files retained. |
| `MinimumLevel` | `Information` | Agent file log level. |

When running as a Windows service, the Agent also writes to the Application
event log under source `NetSentinelWindowsAgent`.

### 2.6 Capture settings

The `Agent:Capture` section (`CaptureAgentOptions`) configures the live capture
worker. Relative paths resolve against `DataRoot`.

| Setting | Default | Validation / notes |
| --- | --- | --- |
| `Enabled` | true | Enables claiming and executing capture jobs. |
| `Directory` | `Captures` | Working directory under `DataRoot` for temporary capture files. |
| `PollIntervalSeconds` | 3 | How often the Agent polls `POST /api/agent/captures/claim`. |
| `ProgressIntervalSeconds` | 3 | How often a running capture reports progress (and receives stop requests). |
| `Snaplen` | 262144 (256 KiB) | Per-packet capture snapshot length. |
| `Promiscuous` | true | Requests promiscuous capture on the selected adapter. |
| `ReadTimeoutMilliseconds` | 500 | Npcap read timeout, allowing frequent progress/stop checks. |
| `RetentionHours` | 24 | Retention for leftover capture working files. |

### 2.7 OfflineAnalysis settings

The `Agent:OfflineAnalysis` section (`OfflineAnalysisOptions`) configures the
offline analysis worker. Relative paths resolve against `DataRoot`.

| Setting | Default | Validation / notes |
| --- | --- | --- |
| `Enabled` | true | Enables claiming and executing offline analysis jobs. |
| `WorkDirectory` | `AnalysisWork` | Parent directory under `DataRoot`; each job gets `<jobGuidN>\input` and `output` and is deleted in `finally`. |
| `PollIntervalSeconds` | 5 | Poll cadence, clamped 2-60 seconds. |
| `TimeoutSeconds` | 300 | Suricata offline run timeout, clamped 30-3600 seconds; timeout kills the process tree. Must be at or below backend `MaxAgentAnalysisTimeoutSeconds` (default 3600). |
| `MaxEveBytes` | 256 MiB | Maximum `eve.json` bytes read, minimum 1 MiB. Parsing stops at the limit and a note is recorded. |
| `MaxFindings` | 500 | Maximum findings projected into the result, clamped 1-5000. The backend also caps findings at 500. |
| `RetentionHours` | 24 | Leftover work directories older than this are cleaned at worker start and after each job, clamped 1-720. |

The Agent progress poll during a Suricata run defaults to every 5 seconds. The
backend active-job stale threshold must exceed the Agent timeout; the defaults
align as `max(AnalysisTimeoutSeconds=300, MaxAgentAnalysisTimeoutSeconds=3600)
+ AnalysisStaleGraceSeconds=300 = 3900` seconds. If you raise
`OfflineAnalysis:TimeoutSeconds`, keep `MaxAgentAnalysisTimeoutSeconds` at least
as large.

## 3. Secret resolution

`AgentSecretProvider` resolves the key in this order:

1. `Agent:Backend:ApiKey` from configuration (for example an environment
   variable). This is convenient for development and should not be used in a
   committed file.
2. The `NETSENTINEL_IDS_API_KEY` environment variable.
3. `Agent:Backend:ApiKeyProtectedFile`, unprotected with DPAPI using
   `LocalMachine` or `CurrentUser` according to
   `Agent:Backend:ApiKeyProtectionScope`.

If none is available, the Agent starts without a usable key and heartbeat and
delivery fail with `401`. The key is sent only in the `X-Ids-Api-Key` header and
is never logged.

A Windows service does not inherit a user's interactive environment variables.
Use the machine environment or, preferably, the DPAPI file created by the
installer. Recreating the DPAPI file under a different machine or account will
make it undecryptable; re-run repair with the correct `-ApiKey`.

## 4. Environment-variable overrides

Any Agent setting can be overridden with the standard double-underscore syntax.
Examples for a console development run:

```powershell
$env:DOTNET_ENVIRONMENT = 'Development'
$env:NETSENTINEL_IDS_API_KEY = '<development key>'
$env:Agent__SensorId = 'dev-sensor-01'
$env:Agent__Backend__BaseUrl = 'http://127.0.0.1:5216'
$env:Agent__Backend__AllowHttpOnLoopback = 'true'
$env:Agent__Suricata__ExecutablePath = '<suricata-install>\suricata.exe'
$env:Agent__Suricata__ConfigPath = '<deploy-root>\Data\Suricata\suricata.yaml'
$env:Agent__Suricata__EveJsonPath = '<deploy-root>\Data\Suricata\logs\eve.json'
$env:Agent__Queue__Path = '<deploy-root>\Data\Agent\outbox.db'
```

Boolean values use `true` or `false`. Do not use a plain HTTP URL for a remote
backend; the Agent rejects it at startup.

## 5. Suricata configuration

The source template is
`IDS\Suricata\Configuration\suricata.template.yaml`. The installer replaces
three placeholders with absolute paths:

| Placeholder | Replaced with |
| --- | --- |
| `__RULES_DIR__` | the installed rules directory |
| `__DEFAULT_LOG_DIR__` | the installed Suricata log directory |
| `__CONFIG_DIR__` | the directory containing the classification/reference/threshold files |

The resulting file is `<DataRoot>\Suricata\suricata.yaml`. The installer
generates and validates it from the template. Machine-specific development
configurations are excluded from the repository; validate any local variant the
same way before use.

Key behavior:

- **Engine mode:** IDS only. There is no inline/IPS mode, `drop` output, or
  firewall integration.
- **HOME_NET:** defaults to `192.168.0.0/16`, `10.0.0.0/8`, and
  `172.16.0.0/12`. Adjust it to the actual protected network before relying on
  rules that use `$HOME_NET`.
- **Rules:** `netsentinel.rules` contains the two starter validation rules
  (SIDs `9000001` and `9000002`) and is never modified by rule updates.
  `netsentinel-managed.rules` is the import target for
  `Update-NetSentinelRules.ps1`. The repository copy is a 284-byte **comment-only
  provenance placeholder** (not a zero-byte file); the installer copies it only
  when the destination is absent and preserves existing managed rules on
  reinstall.
- **EVE output:** `alert`, `http`, `dns`, `tls`, `flow`, and `stats` events are
  written to `eve.json`. Alert payloads, packet dumps, HTTP bodies, and tagged
  packets are disabled. `metadata`, 5-tuples, flow/community IDs, and rule
  identity remain available.
- **Other outputs:** `fast.log`, `stats.log`, and `suricata.log` are enabled.
- **Stats interval:** 30 seconds.
- **Log directory:** the Agent passes `-l <LogDirectory>`, which overrides
  `default-log-dir` at runtime. Both must be valid so `suricata -T` succeeds.

Validate any edit before restarting the Agent:

```powershell
& 'C:\Program Files\Suricata\suricata.exe' -T `
  -c '<deploy-root>\Data\Suricata\suricata.yaml'
```

Exit code 0 means the configuration loaded. Validation does not prove that the
selected interface is present or that traffic is visible.

### Rules

The starter rules are detection-only and intentionally narrow:

```text
alert icmp any any -> any any (msg:"NetSentinel validation ICMP echo request"; itype:8; sid:9000001; rev:1;)
alert dns any any -> any any (msg:"NetSentinel validation DNS query"; dns.query; content:"netsentinel-test.invalid"; nocase; sid:9000002; rev:1;)
```

Import or update managed rules with
[`Update-NetSentinelRules.ps1`](Installation.md#update-rules). The script writes
imported rules to `netsentinel-managed.rules.new`, backs up the existing
managed rules under `backup/managed-<timestamp>.rules`, installs, validates with
`suricata -T`, and restores the previous managed rules (and any optionally
updated config files) on failure, otherwise retains backups (default 5, minimum
1), restarts the service unless skipped/not installed, and does not enable
drop/reject behavior. It requires an absolute HTTPS `SourceUrl` and requires the
configured `suricata.yaml` to reference `netsentinel-managed.rules`.

The default source is ET Open:
`https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz`
(`.tar.gz`/`.tgz`, `.zip`, and `.rules` inputs are supported). It is
detection-only; rule-set licensing/attribution notes for the distributed rule
files are: ET Open SIDs 1-3464 and 100000000-100000908 are GPLv2; Emerging
Threats SIDs 2000000-2799999 carry a BSD-3-Clause-style notice; ETPRO SIDs
2800000-2900000 are proprietary and are not part of the ET Open archive. ET Open
updates are normally published weekdays and no more than hourly. Review and
approve rule sources and license obligations before redistributing or relying
on them.

If you add rules manually, keep them in managed files, validate with
`suricata -T`, and restart the Agent.

`RulesetVersion` is a deterministic hash of the local `.rules` files. It is
reported in the heartbeat so the backend can show which rule set is loaded. It
is not a signature of downloaded content beyond what is on disk.

## 6. Interface selection

The Agent captures on exactly one interface. Selection order is:

1. An explicit desired interface returned by the backend heartbeat, if remote
   selection is enabled.
2. `Agent:PreferredInterfaceId`.
3. The persisted `interface-selection.json` in `StateDirectory`.
4. Automatic selection of an up, capture-capable interface.

The backend accepts an interface request only if the ID was previously reported
by that sensor and the last reported state is up. The Agent also re-enumerates
its interfaces before applying a request and rejects missing, down, or
non-capture-capable IDs. Neither side accepts an arbitrary device path.

The requested change is applied by restarting Suricata on the validated
interface. Existing events and queue contents are not deleted. If the requested
or persisted interface disappears, the Agent falls back to another suitable
interface and reports the change in its heartbeat.

Use the exact Npcap device name reported by the Agent. GUID casing can matter on
Windows/Npcap; do not lowercase it manually.

## 7. Health thresholds

| Value | Source | Effect |
| --- | --- | --- |
| 90 s | Backend `HeartbeatTimeoutSeconds` | Sensor is offline when no heartbeat arrives in this window. |
| 90 s | Agent capture-evidence threshold | Engine is `Degraded` and capture is `Stale` when no qualifying capture evidence is seen in this window. Qualifying evidence is any non-`stats` EVE event, or an increasing Suricata kernel packet counter. |
| 15 s | Agent `HeartbeatIntervalSeconds` | Normal heartbeat cadence. |
| 30 s | Suricata `stats.interval` | Packet/drop counters arrive every 30 seconds. A stats event alone is not capture evidence unless the kernel packet counter increased. |

Do not set the Agent heartbeat interval close to or above the backend timeout.
The defaults provide six heartbeat opportunities per timeout window.

## 8. Capacity and tuning guidance

- Start with the defaults. They are sized for a host sensor with a modest alert
  rate, not a high-throughput network tap.
- The queue can hold 100,000 pending alerts and 512 MiB. When either limit is
  reached, ingestion pauses and the condition is reported. Unread EVE data stays
  on disk. Pending events are not deleted to make room.
- Delivered rows are retained for 24 hours; dead letters for 30 days. Increase
  retention only with a matching disk budget.
- The Agent sends up to `BatchSize` events per request. The backend accepts up
  to `MaxBatchSize`; keep the Agent value at or below the backend value.
- `EvePollIntervalMilliseconds` controls latency, not throughput. Lower values
  increase polling overhead. The Agent limits each cycle to 250 lines or 1 MiB
  to avoid starving other work.
- Rotate or truncate EVE output with Suricata's own rotation support or an
  external mechanism that preserves complete lines. The Agent detects file
  replacement and truncation and will replay from byte 0 when needed; backend
  fingerprints suppress duplicates.
- Measure CPU, dropped packets, queue depth, and disk growth on the target
  network before increasing scope. No production capacity claim is made.

## 9. Configuration checklist

Before starting a production sensor:

- [ ] `SensorId` is unique, stable, and matches the backend record you expect.
- [ ] `Backend.BaseUrl` uses HTTPS and a certificate the host trusts.
- [ ] The backend `IdsSettings:ApiKey` matches the Agent key.
- [ ] `Suricata.ExecutablePath`, `ConfigPath`, `LogDirectory`, and `EveJsonPath`
      point at the installed layout.
- [ ] `suricata -T` exits 0 with the installed configuration.
- [ ] `HOME_NET` reflects the protected network.
- [ ] The selected interface is up, capture-capable, and has the intended
      visibility scope.
- [ ] The data volume has at least 1 GB free, preferably 5 GB or more.
- [ ] Agent data, logs, and the DPAPI key file are restricted to
      Administrators/SYSTEM.
- [ ] `ArtifactStorage:RootPath` points at a volume with space for uploads,
      capture artifacts, and temporary files, and its ACLs are restricted (the
      declared `RestrictDirectoryPermissions` option is not applied by code).
- [ ] `ArtifactStorage:MaxUploadBytes`, `MaxUserStorageBytes`,
      `MaxAnalysisResultBytes`, and `RetentionDays` fit the data-retention and
      disk budget; the global 320 MiB transport ceiling is understood.
- [ ] `OfflineAnalysis:TimeoutSeconds` (clamped 30-3600) is at or below
      `ArtifactStorage:MaxAgentAnalysisTimeoutSeconds`, and
      `AnalysisStaleGraceSeconds` leaves enough grace above that maximum.
- [ ] Agent `OfflineAnalysis:WorkDirectory` and `Capture:Directory` are under
      `DataRoot` with sufficient free space; leftover work/capture files are
      removed by retention.
- [ ] Managed rules come from an approved HTTPS source; licensing obligations
      were reviewed and rules remain detection-only (no `drop`/`reject`).
- [ ] The Snort watcher state matches the migration plan; do not disable it
      until acceptance is complete.

