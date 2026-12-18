# Snort to Suricata Migration Report

## 1. Executive summary

The Windows-first IDS path is **implemented and development-verified**. It adds:

- a .NET 10 Windows Agent that supervises Suricata, tails EVE JSON, persists
  alerts in a SQLite outbox, and delivers them over authenticated HTTPS;
- a `Sensors` model and IDS endpoints in the existing ASP.NET Core backend;
- IDS identity and idempotency fields on the existing `Alert` entity;
- a Flutter IDS sensor card, diagnostics sheet, and interface selector on the
  existing Snort & Alerts page; and
- installation, repair, test, rule-update, and uninstall scripts plus Suricata
  configuration and rules.

The existing Snort watcher, alert APIs, SignalR hub, FCM path, incident
correlation, manual response features, and Flutter alert stream were preserved.
There is no second alert store and no second realtime system.

Production service installation was **not** performed in the verification
environment because the session was not elevated. Production HTTPS was **not**
exercised. No network-wide capture or automatic blocking is implemented or
claimed. The exact evidence and unverified areas are in
[IDS Testing](../Testing.md).

## 2. Delivered by layer

### 2.1 Windows Agent

Project: `NetSentinel.WindowsAgent` (`net10.0` Worker Service, version `1.0.0`).

| Component | Responsibility |
| --- | --- |
| `Engine\SuricataProcessManager.cs` | Resolve/validate/start/stop Suricata, parse version, bounded restart backoff |
| `Events\EveJsonReader.cs` | Complete-line tailing, durable byte checkpoint, file-identity rotation, truncation handling, 1 MiB line cap |
| `Hosting\EveIngestionService.cs` | Parse EVE, record capture evidence, durably enqueue alert events, commit checkpoint after enqueue |
| `Hosting\EventDeliveryService.cs` | Batch delivery, transient retry/backoff, auth failure isolation, permanent dead-lettering, cleanup |
| `Hosting\HeartbeatService.cs` | Authenticated heartbeat, interface inventory, validate/apply operator requests |
| `Queue\SqliteEventQueue.cs` | SQLite outbox with pending/delivered/dead-letter states, unique fingerprints, capacity limits |
| `Delivery\BackendClient.cs` | One long-lived `HttpClient`, `X-Ids-Api-Key`, TLS validation, outcome classification |
| `Configuration\AgentSecretProvider.cs` | Config -> environment -> DPAPI file resolution |
| `Configuration\PathResolver.cs` | Environment expansion and relative-path resolution |
| `Network\NetworkInterfaceManager.cs` | Npcap detection, interface enumeration, persisted selection, fallback |
| `Health\AgentState.cs` | Evidence-based `Running`/`Degraded` and `Capturing`/`Stale` state |
| `Engine\RulesetVersionProvider.cs` | Deterministic hash of local rules |

Key behavior:

- only EVE `alert` events are queued for the backend;
- pending events are never deleted to make room;
- ingestion pauses at 100,000 pending events or 512 MiB;
- the checkpoint advances only after the outbox transaction succeeds;
- the Agent never disables TLS certificate validation;
- plain HTTP is accepted only for explicit loopback development.

### 2.2 Backend

| Component | Change |
| --- | --- |
| `Controllers\IdsController.cs` | New `/api/ids/*` endpoints |
| `Services\IdsService.cs` | Validation, normalization, fingerprint, persistence, sensor state, interface audit |
| `Services\Interfaces\IIdsService.cs` | Service contract |
| `Models\Entities\Sensor.cs` | New sensor entity |
| `Models\Entities\Alert.cs` | Optional IDS identity fields |
| `Models\Settings\IdsSettings.cs` | New IDS settings |
| `DTOs\Ids\*` | Event, heartbeat, status, sensor, interface contracts |
| `DTOs\Alerts\AlertResponse.cs`, `Services\AlertResponseMapper.cs` | Expose IDS identity fields |
| `Data\NetSentinelDbContext.cs` | `Sensors` mapping, IDS columns, filtered unique index, FK |
| `Program.cs` | IDS service registration and settings binding |
| `Migrations\20261124103840_AddIdsSensorIntegration.*` | Schema migration |
| `NetSentinel.API.Tests\IdsApiTests.cs` | 11 IDS endpoint/service tests |

Endpoints:

```text
POST /api/ids/events                          Agent key
POST /api/ids/heartbeat                       Agent key
GET  /api/ids/status                          JWT
GET  /api/ids/sensors                         JWT
PUT  /api/ids/sensors/{sensorId}/interface    JWT + Admin/SecurityAnalyst
```

Ingestion is idempotent: the backend computes a SHA-256 fingerprint over
sensor, engine, timestamp, event type, flow/community ID, 5-tuple, signature ID,
and revision. A filtered unique index enforces it. Duplicate delivery returns
`duplicates=1` and stores no second row.

### 2.3 Database

Migration `20261124103840_AddIdsSensorIntegration` was applied to the development
LocalDB database `NetSentinelDb`.

It adds:

- `Sensors` with a unique `SensorId` business key;
- `Alerts.SensorId`, `Engine`, `EngineVersion`, `ExternalEventId`,
  `EventFingerprint`, `CommunityId`, `FlowId`, `SignatureId`,
  `SignatureRevision`, `Category`, `ApplicationProtocol`, `IngestedAt`;
- a filtered unique index on `EventFingerprint`;
- an index on `IngestedAt` and `SensorId`;
- an `Alerts.SensorId -> Sensors.Id` foreign key with `SET NULL`.

Historical rows keep `Engine="snort"` and null IDS fields. Existing queries and
clients continue to work.

### 2.4 Flutter

| File | Change |
| --- | --- |
| `lib\features\alerts\models\ids_status.dart` | New typed IDS status/sensor/interface model |
| `lib\core\network\api_client.dart` | Typed `getIdsStatus` and `selectIdsSensorInterface` calls |
| `lib\features\alerts\presentation\snort_alerts_page.dart` | IDS overview, sensor cards, details sheet, interface selection, bounded diagnostics |
| `test\widget_test.dart` | IDS sensor status and interface-selection widget tests |

The existing Snort & Alerts page was extended; no new alerts navigation surface
or duplicate alert list was created. The API client maps `/api/v1/*` to
`/api/*`, so IDS requests hit `/api/ids/status` and
`/api/ids/sensors/{sensorId}/interface`.

### 2.5 Deployment and documentation

| Area | Artifacts |
| --- | --- |
| Installer | `IDS\Scripts\Install-NetSentinel.ps1` |
| Uninstaller | `IDS\Scripts\Uninstall-NetSentinel.ps1` |
| Environment check | `IDS\Scripts\Test-NetSentinelEnvironment.ps1` |
| Capture check | `IDS\Scripts\Test-NetSentinelCapture.ps1` |
| Repair | `IDS\Scripts\Repair-NetSentinelService.ps1` |
| Rules update | `IDS\Scripts\Update-NetSentinelRules.ps1` |
| Shared functions | `IDS\Scripts\NetSentinel.Common.ps1` |
| Suricata template | `IDS\Suricata\Configuration\suricata.template.yaml` |
| Tested dev config | Developer-specific `suricata.dev.yaml` (excluded from the published repository) |
| Starter rules | `IDS\Suricata\Rules\netsentinel.rules` |
| Managed rules | `IDS\Suricata\Rules\netsentinel-managed.rules` |
| Operations docs | `docs/ids/README.md`, `Architecture.md`, `Installation.md`, `Configuration.md`, `API.md`, `Troubleshooting.md`, `Migration.md`, `Testing.md`, `Security.md` |
| Migration record | `docs/ids/Migration/Snort-To-Suricata-Inventory.md`, this report |

The installer:

- validates the backend URL, Sensor ID, Agent source, Npcap, Suricata version,
  configuration sources, and free space;
- optionally installs Npcap (WinPcap API-compatible mode) and Suricata from
  supplied MSI/exe media;
- generates `suricata.yaml` from the template and validates it with
  `suricata -T`;
- protects the Agent key with DPAPI `LocalMachine`;
- applies restricted ACLs;
- registers the automatic `NetSentinelWindowsAgent` service with recovery
  actions;
- starts the service and reports recent event log/Agent log errors on failure.

It does not install firewall rules, enable blocking, or convert rules to
drop/reject.

## 3. Configuration choices

| Decision | Rationale |
| --- | --- |
| Extend `Alert` instead of a second alert table | Preserves queries, incidents, SignalR, FCM, and Flutter behavior |
| SQLite outbox | Survives Agent and host restarts; no external dependency |
| Backend-computed fingerprint | Agent values are not trusted for identity; unique index handles races |
| SHA-256 canonical fingerprint | Deterministic, stable across restarts, scoped to sensor/engine |
| Detection-only | The project requirement is IDS, not inline prevention |
| One interface per Agent | Avoids silently claiming network-wide visibility |
| `HostMonitoring` default | Truthful scope label; broader scope needs a real SPAN/TAP |
| EVE alert events only | Other EVE types add volume and privacy exposure without an alert workflow |
| Payload/packet/body output disabled | Data minimization; alert metadata is sufficient for triage |
| DPAPI `LocalMachine` | Required for the `LocalSystem` service to decrypt after reboot |
| HTTPS required off-loopback | Prevents credential and alert exposure |
| Existing Snort watcher retained | Safe coexistence and rollback until acceptance |

## 4. Verification record

Environment: Windows development environment, 2026-11-25; LocalDB
`NetSentinelDb`; Suricata 8.0.8 Windows x64; Npcap on one selected interface;
development key; loopback HTTP.

| Check | Result |
| --- | --- |
| Backend test project | 76 passed, 0 failed |
| IDS-specific backend tests | 11 passed |
| Agent build | 0 warnings, 0 errors (Release published to `<deploy-root>\Deploy\Agent`) |
| Agent tests | 114 passed |
| Suricata template `-T` | exit 0 (plus managed rules update + invalid-rule rollback verified) |
| Suricata dev config `-T` | exit 0 |
| Live capture | `Test-NetSentinelCapture.ps1` exit 0 on the selected interface (14 EVE events, 5 alerts); live `<deploy-root>\Data` run with `stats` 5,202 packets, 0 drops |
| End-to-end stored alerts & SignalR | Suricata alerts stored with `Engine="suricata"`, `EngineVersion="8.0.8"`; SignalR `NewAlert` delivered live; backend outage buffered 5 rows in `outbox.db` and drained to 0 on recovery |
| Idempotency replay | first `alertsStored=1`, replay `duplicates=1`; one row, alert ID 177 |
| Heartbeat after restart | `EngineVersion=8.0.8`, `OverallStatus=Running`, online, `Capturing`, 1194 packets, 0 drops, 5 alerts, queue 0/100000 |
| `Install-NetSentinel.ps1 -ValidateOnly` | pass with Release source (`<deploy-root>\Deploy\Agent`), portable Suricata, `-DataRoot <deploy-root>\Data` |
| Default system-volume free-space check | fails as designed (below the 1 GB minimum during verification on 2026-11-26) |
| `Test-NetSentinelEnvironment.ps1` | correctly reported missing install/service/secret, default-volume free-space failure, backend 401 reachability, clock skew pass |
| `Test-NetSentinelCapture.ps1` | exit 0 with real EVE evidence |
| PowerShell script parse checks | all 7 scripts parse with 0 errors |
| `flutter analyze` | no issues |
| `flutter test` | 44 passed |
| `flutter build apk --release` | succeeded (`app-release.apk`, 55,175,945 bytes) |
| `flutter build appbundle --release` | Gradle `:app:bundleRelease` produced `app-release.aab` (53,346,322 bytes) with stripped `.so` libs; Flutter 3.47.6 CLI post-check exited 1 under AGP 9.1.0 path |

Evidence details and exact commands: [IDS Testing](../Testing.md).

### Current operational state in the verification environment

- Backend is running from its output directory on `http://127.0.0.1:5216`
  (development only).
- Suricata and the Agent are stopped.
- `NetSentinelWindowsAgent` is **not registered** as a Windows service.
- The IDS migration is applied; development alerts 173-177 are retained.
- The test API key is `test-ids-api-key` and must not be used in production.
- The test account is `operator@example.com` (development seed).
- The Snort watcher remains enabled with `AlertFilePath=alert_json.txt`.

There is no Git repository in either project root, so no commit hashes or diff
statistics are available.

## 5. Defects found and fixed during verification

| Defect | Fix |
| --- | --- |
| EVE rotation was not detected reliably | Reader now compares file identity (volume serial + file index) and creation time, not only length |
| SQLite `SQLITE_LOCKED` under concurrent access | Busy handling/serialized queue operations; single-Agent-per-queue documented |
| Oversized EVE lines could exhaust memory | 1 MiB line cap; oversize lines are skipped and reported |
| Stop could hang waiting for the engine | Bounded stop grace then forced termination |
| Suricata version parsing picked the wrong line on Windows | Parse the version from the informational output rather than assuming the first line |
| Capture test lowercased adapter GUIDs | Preserve original GUID casing for Npcap device names |
| `Start-Process` gave unreliable Suricata validation exit codes | Use .NET `Process` with redirected streams |
| EVE alert lines retained payloads/bodies | Disable payload, packet, HTTP body, and tagged packets in both configs; revalidate with `-T` |

## 6. What remains

### Blocked on elevation

1. Install Npcap (WinPcap API-compatible mode) and Suricata 8.0.8 x64 from
   official media.
2. Publish the Agent and run `Install-NetSentinel.ps1` elevated with an HTTPS
   backend URL, a strong key, and `-DataRoot <deploy-root>\Data`.
3. Start the service and verify authenticated heartbeat, engine version, and
   capture evidence under `LocalSystem`.
4. Run the environment and capture scripts on the installed layout.
5. Verify service recovery and reboot behavior.

### Blocked on environment / hardware

- The default system volume could not hold the data root during verification (below the 1 GB minimum on 2026-11-26). Use `-DataRoot <deploy-root>\Data` and `-InstallRoot <deploy-root>\Program` when the system volume lacks space.
- No physical Android device attached (`adb devices` empty) and no iOS/macOS Xcode build environment was available on the Windows verification machine.
- A trusted CA-signed HTTPS certificate for a non-loopback backend hostname was not provisioned in the verification environment.

### Not yet exercised

- Production HTTPS and certificate-chain validation.
- Network-wide capture or SPAN/TAP visibility.
- Multiple sensors and cross-sensor behavior.
- Sustained load, queue growth under a prolonged outage, and disk growth.
- Dead-letter handling in a real prolonged outage.
- Automatic blocking, firewall changes, or IPS behavior (intentionally out of
  scope).

## 7. Recommendations

1. Treat production installation and HTTPS validation as the next milestone.
   Do not mark the deployment complete from the development evidence alone.
2. Keep the Snort watcher enabled until the acceptance checklist in
   [Migration](../Migration.md) passes.
3. Rotate the development key and remove test rows from any shared database
   before production use.
4. Size the data volume for 512 MiB of queue plus retained EVE/log files; monitor
   free space and queue depth.
5. Keep EVE payload/packet/body output disabled unless a reviewed requirement
   changes the data-handling decision.
6. Add the Agent host to normal patching, endpoint protection, and backup
   coverage. The Agent runs as `LocalSystem`; treat host compromise as
   high-impact.
7. Validate rule sources and run `suricata -T` after every managed rule update.
8. If network-wide visibility is required, design a SPAN/TAP or mirror-port
   deployment explicitly. The current software captures one host interface.

## 8. Limitations

- No production Windows service installation, recovery, or reboot test on this
  host.
- No production TLS test.
- Host-scoped capture only; one interface per Agent.
- No network-wide scope, inline prevention, drop/reject rules, firewall changes,
  or automatic blocking.
- No per-sensor API key or mutual TLS; shared key only.
- SQLite outbox and EVE/log files are protected by ACLs, not application-level
  encryption.
- Raw EVE alert lines are stored (bounded, payload-minimized) and remain
  sensitive operational data.
- No load or capacity guarantee.
- The legacy Snort watcher is less durable than the new path and is still
  enabled during coexistence.
- No legacy Snort rule/config files existed, so no rule translation was
  performed.
- Flutter platform verification is incomplete. The project contains Android,
  iOS, Windows, Linux, macOS, and web platform folders, but this release
  preparation did not build Windows Desktop or Web artifacts. iOS release
  validation requires macOS and Xcode.

