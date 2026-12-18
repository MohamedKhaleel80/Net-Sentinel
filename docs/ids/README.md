# NetSentinel Windows IDS

NetSentinel now supports a Windows-first intrusion detection path built on
Suricata, Npcap, and the .NET `NetSentinel.WindowsAgent`. The Agent captures on
a Windows interface, tails Suricata EVE JSON, queues alerts durably in SQLite,
and delivers them to the existing NetSentinel API over an authenticated channel.
The backend stores them in the existing `Alerts` table and the existing Flutter
client displays them alongside the legacy Snort ingestion path.

The same path now includes an **Analyze** workspace for operator-authorized
capture jobs, PCAP/PCAPNG artifact upload, and queued offline Suricata analysis
of stored captures. The backend validates/stores artifacts, queues jobs, and
sanitizes/stores results; the Windows Agent is the only component that runs
Suricata offline. Offline results are stored separately and never enter
`Alerts`, SignalR, FCM, or topology. See [Offline Analysis](OfflineAnalysis.md).

> **Implementation status:** code complete and development-verified.
> Production MSI/service installation has not been performed in the
> verification environment because the available session was not elevated. No
> network-wide capture or automatic blocking is implemented or claimed. See
> [Known limitations](#known-limitations) and
> [Testing](Testing.md) for the exact evidence.

## Scope

- **Platform:** Windows 10/Server 2016 or later, 64-bit.
- **Capture:** one explicitly selected Npcap interface per Agent, host-scoped by
  default (`HostMonitoring`). A SPAN/TAP or mirrored port is required for
  broader visibility; the software does not create one.
- **Detection engine:** Suricata 8.0.8 Windows x64, IDS mode only.
- **Ingestion:** EVE `alert` events only. DNS/flow/TLS/stats events are used
  locally for capture-health evidence and heartbeat counters, not stored as
  alerts.
- **Backend:** the existing ASP.NET Core API, SQL Server database, `Alert`
  entity, SignalR `AlertHub`, FCM notifications, and Flutter client.
- **Offline analysis:** operator upload or live-capture artifacts are queued in
  SQL Server and analyzed by the Windows Agent running Suricata 8.0.8 offline;
  the backend stores only a sanitized, bounded result scoped to the owning
  account. Uploads are capped at 256 MiB per file, 2 GiB per account, and a
  320 MiB transport ceiling.
- **Safety:** detection-only. No drop/reject rules, firewall changes, automatic
  blocking, or packet forwarding are configured by this work.

## Components

| Component | Location | Responsibility |
| --- | --- | --- |
| Windows Agent | `NetSentinel.WindowsAgent` | Engine lifecycle, EVE tailing, durable outbox, delivery, heartbeat, interface reporting, live capture worker, offline analysis worker/runner/analyzer |
| IDS API | `NetSentinel.API/Controllers/IdsController.cs` | Agent authentication, event ingestion, heartbeat, status, interface requests |
| IDS service | `NetSentinel.API/Services/IdsService.cs` | Validation, fingerprinting/idempotency, alert persistence, sensor status |
| Capture API/service | `CaptureController`, `CaptureService` | Authorized live-capture jobs and Agent coordination (no backend capture) |
| Agent API | `AgentController` (`/api/agent/*`) | Shared-key capture claim/progress/artifact/fail and analysis claim/progress/source/complete/fail/cancelled endpoints |
| Artifact API/storage | `ArtifactsController`, `ArtifactService`, `ArtifactStorage` | Upload header validation, generated storage names, SHA-256, per-account quotas/ownership, deletion |
| Analysis API/service | `AnalysisController`, `AnalysisService` | Analysis queue, paging/filtering, cancellation lifecycle, stale cleanup, result sanitization |
| Retention | `ArtifactRetentionService` | Stale job cleanup, 30-day artifact/result/file retention, temporary file cleanup |
| Database | `Sensors` + extended `Alerts`; `CaptureJobs`, `CaptureArtifacts`, `AnalysisJobs`, `AnalysisResults` | Sensor state, canonical alerts, capture/analysis queue and sanitized results |
| Realtime | existing `AlertHub` (`/hubs/alerts`, `NewAlert`) | Delivers stored live alerts to authenticated clients; offline results are never published |
| Flutter UI | `SnortAlertsPage` + `IdsStatus` models; Analyze workspace (`lib/features/analyze/`, `AnalyzePage`) | Sensor health, diagnostics, interface selection; capture, upload, history, result details |
| Deployment assets | `IDS/Scripts`, `IDS/Suricata` | Install, repair, test, rules update, config template |
| Documentation | `docs/ids` | Operations, API, security, offline analysis, testing, migration record |

## Verified baseline (2026-12-17)

Current verification on the development host:

| Check | Result |
| --- | --- |
| Backend tests | 106 passed, 0 failed, 0 skipped |
| Agent tests | 150 passed, 0 failed, 0 skipped |
| Flutter `flutter analyze` | No issues found |
| Flutter `flutter test` | 96 passed, 1 intentionally skipped (live-backend test requires `NETSENTINEL_LIVE_BASE_URL`, `NETSENTINEL_LIVE_EMAIL`, `NETSENTINEL_LIVE_PASSWORD`) |
| Suricata 8.0.8 configuration validation | `suricata -T` exit 0 for a placeholder-substituted configuration generated from the template (a historical local developer config, excluded from this repository, also exited 0) |
| Offline analysis E2E | 121 assertions passed against rebuilt Backend/Agent and real Suricata 8.0.8 through the temporary live-capture guard (2 completed runs, 1 processing cancellation, deletion, cleanup) |

### Historical baseline (2026-11-26)

These results were produced in the development environment on 2026-11-26 and
are retained as history; they were **not rerun** on 2026-12-17:

| Check | Result |
| --- | --- |
| Backend IDS API tests | 11 passed (76 total in `NetSentinel.API.Tests`) |
| Agent build | 0 warnings, 0 errors (Release published to `<deploy-root>\Deploy\Agent`) |
| Agent tests | 114 passed |
| Suricata 8.0.8 template validation | `suricata -T` exit 0 (plus rules update + invalid-rule rollback verified) |
| Live capture on the selected interface, non-elevated | 14 EVE events (9 DNS, 5 alerts), 0 drops in `Test-NetSentinelCapture.ps1` |
| End-to-end delivery to LocalDB & SignalR | Alerts stored in `NetSentinelDb` (`Engine="suricata"`, `EngineVersion="8.0.8"`) and `NewAlert` received live by connected SignalR client |
| Duplicate replay after restart | first request stored 1, replay returned `duplicates=1`; exactly one row (ID 177) |
| Backend outage & recovery | 5 alerts buffered in `outbox.db` (`Status=0`) during backend outage; drained to 0 pending upon backend restart |
| ntopng coexistence (`ifid=9`, selected interface) | `/api/traffic/health`, `/summary`, `/hosts`, `/flows`, `/protocols` all returned HTTP 200 with live traffic |
| Flutter analyze | no issues |
| Flutter tests | 44 passed |
| Flutter Android APK release build | succeeded (`build\app\outputs\flutter-apk\app-release.apk`, 55,175,945 bytes) |
| Flutter Android AAB build | Gradle `:app:bundleRelease` produced `app-release.aab` (53,346,322 bytes) with stripped `.so` libs; Flutter 3.47.6 CLI post-check exited 1 under AGP 9.1.0 intermediate path |

The Dec-17 temporary console Agent/Suricata/guard processes and backend were
stopped and the temporary E2E database/files were removed; no NetSentinel
process remained. The backend development process may need to be started
separately; see [Installation](Installation.md#9-development-run).

## Document map

| Document | Use it for |
| --- | --- |
| [Architecture](Architecture.md) | Components, data flow, trust boundaries, failure behavior |
| [OfflineAnalysis](OfflineAnalysis.md) | Analyze workspace, upload/quotas, job lifecycle, Agent offline execution, result sanitization, managed rules |
| [Installation](Installation.md) | Prerequisites, service install, upgrade, uninstall, remaining elevated actions |
| [Configuration](Configuration.md) | Backend settings, Agent settings, Suricata template, secrets, paths |
| [API](API.md) | Agent and operator endpoints, payloads, errors, idempotency, SignalR |
| [Troubleshooting](Troubleshooting.md) | Diagnosing service, Npcap, Suricata, EVE, queue, and API failures |
| [Migration](Migration.md) | Coexistence with the legacy Snort path, cutover and rollback |
| [Testing](Testing.md) | Reproducible commands and the evidence gathered |
| [Security](Security.md) | Threat model, authentication, TLS, DPAPI, ACLs, data handling |
| [Migration inventory](Migration/Snort-To-Suricata-Inventory.md) | Exact legacy artifacts and field mapping |
| [Migration report](Migration/Snort-To-Suricata-Report.md) | What was migrated, verified, and remains unverified |

## Quick start for developers

All components live in the Net-Sentinel monorepo. The unified solution is at the
repository root.

```powershell
cd <repo>
dotnet build .\Net-Sentinel.slnx
dotnet test .\Net-Sentinel.slnx

cd .\Backend
dotnet ef database update --project .\NetSentinel.API --startup-project .\NetSentinel.API

cd ..\Flutter
flutter analyze
flutter test
```

For a development backend using loopback HTTP, configure the required secrets
and start it from its output directory (otherwise `appsettings.json` and the
connection string are not loaded):

```powershell
cd .\Backend\NetSentinel.API\bin\Debug\net10.0
$env:ASPNETCORE_ENVIRONMENT = 'Development'
$env:JwtSettings__SecretKey = '<high-entropy development signing key>'
$env:SnortSettings__ApiKey = '<separate development value>'
$env:IdsSettings__ApiKey = '<development key, at least 16 characters>'
dotnet .\NetSentinel.API.dll --urls http://127.0.0.1:5216
```

Production must use HTTPS. The Agent accepts plain HTTP only for an explicit
loopback development backend with `AllowHttpOnLoopback=true`; it never disables
TLS certificate validation.

## Known limitations

- **Not installed as a Windows service in the verification environment.**
  Installation, MSI installation, service recovery, and DPAPI `LocalMachine`
  secret creation require an elevated session and were not executed.
- **No production TLS test.** HTTPS and certificate validation are implemented
  and enforced by configuration, but the end-to-end tests used loopback HTTP.
- **No network-wide visibility.** One host interface is captured. A switch
  SPAN, TAP, or mirrored port is an external deployment requirement.
- **No automatic blocking.** Alerts are detection records. Existing manual
  response features are outside the IDS pipeline and unchanged.
- **Legacy Snort ingestion remains enabled.** The old watcher continues to run
  until acceptance testing of the new path is complete. It should not be
  disabled merely because the new Agent is installed.
- **No legacy Snort rule/config files existed** in either repository, so no
  rule translation was possible or performed.
- **Flutter platform verification is incomplete.** The project contains Android,
  iOS, Windows, Linux, macOS, and web platform folders. This release preparation
  did not build Windows Desktop or Web artifacts, and no physical Android/iOS
  runtime verification was performed. Android APK/AAB results from 2026-11-26 are
  historical and were not rerun on 2026-12-17. iOS release validation requires
  macOS and Xcode. Live mobile E2E / FCM push testing requires a connected device,
  LAN HTTPS reachability, and Firebase client configuration (`firebase_core` /
  `firebase_messaging` + `google-services.json`).
- **No live capture rerun on 2026-12-17.** The Dec-17 offline-analysis E2E ran
  without elevated control of Npcap; its temporary guard intentionally rejected
  live `-i` starts. The 2026-11-26 live capture results remain historical.
- **Offline analysis availability does not require a live interface.** Jobs can
  be queued without an online Agent and wait in `Queued` until claimed or
  resolved after two days. Offline results contain sanitized network metadata
  (not raw packets/EVE lines) and are stored separately from alerts.
- **Large-upload surface not load-tested.** Per-file 256 MiB, per-user 2 GiB,
  and global 320 MiB upload limits are functional; sustained upload/concurrency
  throughput and multi-sensor load were not measured. `ArtifactStorage`
  artifact root ACLs must be applied by deployment
  (`RestrictDirectoryPermissions` is not applied by code).
- **Raw EVE event retention.** The Agent stores the EVE alert line (bounded to
  64 KiB). The supplied Suricata template disables payloads, packet dumps, and
  HTTP bodies. If you customize EVE output, treat stored raw events as sensitive.
- **Production capacity numbers are not established.** Measured development
  traffic is small; validate queue growth, CPU, and disk on the target network.

## Remaining elevated actions

These are the remaining actions that require elevation and/or a Windows
prerequisite installation. Exact commands are in
[Installation](Installation.md#11-remaining-elevated-installation).

1. Install Suricata 8.0.8 x64 from the verified official distribution and
   confirm Npcap is installed in WinPcap-compatible mode.
2. Run `Install-NetSentinel.ps1` from an elevated 64-bit PowerShell using the
   published Agent (`<deploy-root>\Deploy\Agent`), a trusted HTTPS backend URL,
   a strong production API key, `-DataRoot <deploy-root>\Data`, and
   `-InstallRoot <deploy-root>\Program` when the system volume lacks free space.
3. Validate the installed service startup, recovery actions, reboot persistence,
   and authenticated heartbeat under the `LocalSystem` service account.
4. Run `Test-NetSentinelEnvironment.ps1` and
   `Test-NetSentinelCapture.ps1` on the installed layout.
5. Connect a physical Android device (and use a macOS/Xcode host for iOS) to
   validate mobile HTTPS, SignalR `NewAlert`, and FCM push delivery.

## Reporting an issue

Collect the output of:

```powershell
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 -BackendBaseUrl '<url>'
Get-Service NetSentinelWindowsAgent
Get-Content "$env:ProgramData\NetSentinel\Agent\logs\agent.log" -Tail 100
```

Then include the relevant backend log entries and a redacted description. Never
include the API key, JWTs, or packet payloads in an issue report.

