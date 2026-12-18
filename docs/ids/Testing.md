# Testing

## 1. Test environment

| Item | Value |
| --- | --- |
| Date | 2026-12-17 (current offline-analysis verification); 2026-11-26 (historical live IDS/APK/AAB results) |
| Host | Windows development host, 64-bit |
| Backend | ASP.NET Core, `net10.0`, LocalDB `(localdb)\MSSQLLocalDB`, database `NetSentinelDb` |
| Backend address used for end-to-end tests | `http://127.0.0.1:5216` / `http://127.0.0.1:5299` (loopback development only) |
| Agent | `NetSentinel.WindowsAgent`, `net10.0`, version `1.0.0` (historical Release publish to `<deploy-root>\Deploy\Agent`; Dec-17 E2E ran rebuilt Debug binary) |
| Suricata | 8.0.8 Windows x64 (locally extracted portable build; not included in the repository) |
| Capture | Npcap 1.89 on one selected interface, non-elevated console session (historical live capture only; Dec-17 E2E used the live-capture guard) |
| Flutter | Installed SDK 3.47.6; Android APK/AAB builds are historical and were not rerun on 2026-12-17; desktop and web artifacts were not built during release preparation |
| Test key | Development-only test keys and ephemeral E2E keys supplied via environment variables; not recorded here and not production secrets |
| Test user | `operator@example.com` (development seed); Dec-17 E2E also used an isolated temporary database |

The test key and seed account are development artifacts. Do not reuse them in a
deployed environment.

## 2. Automated test results

### 2.1 Current verification (2026-12-17)

| Scope | Result |
| --- | --- |
| Backend test project | **106 passed, 0 failed, 0 skipped** |
| Agent test project | **150 passed, 0 failed, 0 skipped** |
| Flutter `flutter analyze` | **No issues found** |
| Flutter `flutter test` | **96 passed, 1 intentionally skipped** (the live-backend integration test is skipped unless `NETSENTINEL_LIVE_BASE_URL`, `NETSENTINEL_LIVE_EMAIL`, and `NETSENTINEL_LIVE_PASSWORD` are set) |
| Suricata 8.0.8 `-T` | **Exit 0** for a placeholder-substituted configuration generated from the template (a historical local `suricata.dev.yaml`, excluded from this repository, also exited 0) |
| Offline analysis E2E | **121 assertions passed** against rebuilt Backend/Agent and real Suricata 8.0.8 through the temporary live-capture guard (see section 8) |

The Dec-17 Backend and Agent suites include the offline-analysis coverage:
upload validation/quotas/containment, Agent shared-key endpoints, paging and
filtering, cancellation lifecycle/gate/409 behavior, result sanitization and
size caps, stale/queued cleanup, Agent EVE parsing (including Suricata 8
`dns.queries[].rrname`), runner timeout/process-tree behavior, work-directory
cleanup, and original-vs-sanitized filename handling. Flutter added model,
contract, and UI tests for the Analyze workspace including upload cancellation,
paged history, result polling, retry, cancel, and delete flows.

### 2.2 Historical baseline (2026-11-26)

The following results were recorded on 2026-11-26 and are preserved as
historical evidence. The APK/AAB builds, live capture, and SignalR probe were
not rerun on 2026-12-17.

All commands were run from the repository roots shown.

### Backend

```powershell
cd <repo>/Backend
dotnet test .\NetSentinel.API.Tests\NetSentinel.API.Tests.csproj --nologo -v minimal
dotnet test .\NetSentinel.API.Tests\NetSentinel.API.Tests.csproj `
  --nologo -v minimal --filter "FullyQualifiedName~IdsApiTests"
```

| Scope | Result |
| --- | --- |
| Full backend test project | **76 passed, 0 failed, 0 skipped** (11 s) |
| IDS-specific tests (`IdsApiTests`) | **11 passed, 0 failed, 0 skipped** (4 s) |

The IDS tests cover:

- rejection of ingestion without the Agent key;
- idempotent ingestion and population of sensor/alert identity fields;
- rejection of invalid alert identity without storing a row;
- interface selection rejecting unreported IDs and requiring the manage role;
- deterministic fingerprint stability and sensor scoping;
- Suricata severity mapping;
- acceptance of EVE timestamps that use `+0000` rather than `+00:00`.

### Agent

```powershell
cd <repo>
dotnet build .\Agent\NetSentinel.WindowsAgent\NetSentinel.WindowsAgent.csproj --nologo -v minimal
dotnet test .\Agent\NetSentinel.WindowsAgent.Tests\NetSentinel.WindowsAgent.Tests.csproj --nologo -v minimal
```

| Scope | Result |
| --- | --- |
| Agent build | **0 warnings, 0 errors** (Release published to `<deploy-root>\Deploy\Agent`) |
| Agent tests | **114 passed, 0 failed, 0 skipped** |

The Agent tests include EVE parsing, checkpoint/rotation/truncation behavior,
queue durability and deduplication, DataRoot/CWD path isolation, TLS untrusted
certificate rejection and HTTP outcome mapping (`BackendClientTests`), outage
recovery, permanent dead-lettering + reprocessing, and checkpoint backpressure
(`EventDeliveryAndIngestionTests`), secret resolution, configuration validation,
interface selection, and engine version parsing.

### Flutter

The historical verification ran analysis, tests, and Android release builds.
The repository also contains Windows, Linux, macOS, and web platform folders;
desktop and web targets were not built during this historical run or during
release preparation.

```powershell
cd <repo>\Flutter
flutter analyze
flutter test
flutter build apk --release
flutter build appbundle --release
```

| Scope | Result |
| --- | --- |
| `flutter analyze` | **No issues found** |
| `flutter test` | **44 passed** (including IDS sensor status and interface selection tests) |
| `flutter build apk --release` | **Succeeded**, output at `build\app\outputs\flutter-apk\app-release.apk` (55,175,945 bytes) |
| `flutter build appbundle --release` | Gradle `:app:bundleRelease` produced `build\app\outputs\bundle\release\app-release.aab` (53,346,322 bytes) with stripped `.so` libs; Flutter 3.47.6 CLI post-check exited 1 because AGP 9.1.0 outputs stripped libs under `stripReleaseDebugSymbols\out\lib` |

iOS release validation requires macOS and Xcode and was not executed on this Windows host.

## 3. Suricata configuration validation

The committed template contains three install-time placeholders that must be
replaced before validation. A historical local development configuration
(`suricata.dev.yaml`) also validated, but it is machine-specific and excluded
from this repository.

```powershell
$exe = '<suricata-install>\suricata.exe'
$root = '<repo>\IDS'
$temp = Join-Path $env:TEMP ('NetSentinel-template-validation-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null

$yaml = Get-Content -Raw "$root\Suricata\Configuration\suricata.template.yaml"
$yaml = $yaml.Replace('__RULES_DIR__', "$root\Suricata\Rules")
$yaml = $yaml.Replace('__DEFAULT_LOG_DIR__', $temp)
$yaml = $yaml.Replace('__CONFIG_DIR__', "$root\Suricata\Configuration")

$configPath = Join-Path $temp 'suricata.yaml'
[IO.File]::WriteAllText($configPath, $yaml, (New-Object Text.UTF8Encoding($false)))

& $exe -T -c $configPath -l $temp
"TemplateExit=$LASTEXITCODE"
Remove-Item -Recurse -Force $temp
```

The run returned:

```text
i: suricata: Configuration provided was successfully loaded. Exiting.
TemplateExit=0
```

The template test requires both `netsentinel.rules` and
`netsentinel-managed.rules`. The managed file in the repository is a 284-byte
comment-only provenance placeholder (not a zero-byte file); the installer copies
it only when the destination file is absent and preserves existing managed rules
on reinstall. The template was validated on 2026-12-17 and again during release
preparation on 2026-12-18 (exit 0), historically after alert payload, packet dump,
HTTP body, and tagged-packet output were disabled.

Validation only proves that the engine can load its configuration. It does not
prove that the selected interface exists or that traffic is visible.

## 4. Installation and environment checks (historical, 2026-11-26)

### Validation-only installer

The commands below are adapted to the current monorepo layout; the historical
run used a locally extracted Suricata build and a developer-specific
configuration that are excluded from the repository.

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

Result: **pass**, with no changes made. The check covered the Agent source,
Suricata configuration sources, backend URL, Npcap state, and disk space.

The same command without `-DataRoot` failed as designed because the default
system volume had insufficient free space during verification (2026-11-26),
below the 1 GB minimum. This is a deployment-volume constraint, not a test
defect.

### Environment diagnostics

```powershell
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 `
  -BackendBaseUrl 'http://127.0.0.1:5216' `
  -AllowHttpOnLoopback
```

The script reported the real state at the time:

| Check | Result |
| --- | --- |
| Npcap | Installed and detectable |
| Agent installation / production config | Missing (not installed in the verification environment) |
| Windows service | Not registered |
| DPAPI secret file | Missing |
| Free space on the default data root | Fail (system volume below 1 GB minimum) |
| Backend reachability | Pass: `/api/ids/status` returned `401`, proving reachability and JWT enforcement |
| Clock skew | Pass |

This confirms the script distinguishes a missing deployment from a broken one;
it does not claim that an uninstalled sensor is healthy.

### Script syntax

All scripts in `IDS\Scripts` were parsed with the PowerShell parser and reported
no syntax errors:

```text
Install-NetSentinel.ps1
Uninstall-NetSentinel.ps1
Test-NetSentinelEnvironment.ps1
Test-NetSentinelCapture.ps1
Repair-NetSentinelService.ps1
Update-NetSentinelRules.ps1
NetSentinel.Common.ps1
```

## 5. Live capture test (historical, 2026-11-26)

The live capture test was not rerun on 2026-12-17. The non-elevated session used
for the later offline-analysis E2E could not stop/own Npcap, so the live-capture
guard rejected live `-i` starts (see section 8).

Command (bounded, temporary logs, deterministic traffic), adapted to the
monorepo layout and a generated configuration; the historical run used local
Suricata and development-configuration files that are excluded from the
repository:

```powershell
.\IDS\Scripts\Test-NetSentinelCapture.ps1 `
  -InterfaceName '<selected-interface>' `
  -SuricataExePath '<suricata-install>\suricata.exe' `
  -ConfigPath '<deploy-root>\Data\Suricata\suricata.yaml' `
  -DurationSeconds 35 `
  -KeepArtifacts
```

The script resolves the adapter GUID to its Npcap device name, runs Suricata for
a bounded period, issues a DNS query for `netsentinel-test.invalid`, sends ICMP
echo requests to the default gateway, then summarizes EVE output.

Observed result:

| Metric | Value |
| --- | --- |
| Exit code | 0 |
| EVE events | 23 |
| DNS events | 9 |
| Flow events | 7 |
| Alert events | 5 |
| TLS events | 1 |
| Stats events | 1 |
| Kernel packets | 218 |
| Kernel drops | 0 |
| Alerts | 5 |

Artifacts were retained at:

```text
<home>\AppData\Local\Temp\NetSentinelCapture-03cad3cbf1104b51b859aec3a3f5c4fe
```

This was a **host-scoped, non-elevated** capture on one Wi-Fi interface. It proves
that Npcap, Suricata, the dev configuration, the starter rules, and EVE output
work in the verification environment. It does not prove network-wide visibility,
sustained throughput, or zero loss under production traffic.

A defect found during this test: lowercasing the adapter GUID when constructing
`\Device\NPF_{...}` made the interface fail to open. The script now preserves the
original GUID casing.

## 6. End-to-end delivery (historical, 2026-11-26)

The backend was started from its output directory with the development key:

```powershell
cd <repo>\Backend\NetSentinel.API\bin\Debug\net10.0
$env:ASPNETCORE_ENVIRONMENT = 'Development'
$env:JwtSettings__SecretKey = '<development signing key>'
$env:IdsSettings__ApiKey = '<development test key>'
$env:SnortSettings__ApiKey = '<separate development value>'
dotnet .\NetSentinel.API.dll --urls http://127.0.0.1:5216
```

The Agent was started in a separate console with the same key and the local
development Suricata configuration (excluded from this repository). A batch of
captured Suricata alerts was delivered to:

```text
POST /api/ids/events
```

Result:

| Metric | Value |
| --- | --- |
| Alerts stored | 4 |
| Alert IDs | 173-176 |
| Duplicates | 0 |
| Rejected | 0 |
| Sensor fields | `SensorId` and `Engine="suricata"` populated |

The first four rows were stored before the engine-version parsing fix recorded in
the [migration report](Migration/Snort-To-Suricata-Report.md). Their
`EngineVersion` value is the malformed string
`Info: win32-service: Running as service: no`, not `8.0.8`. Alert 177, sent
after the fix and an Agent restart, stores `EngineVersion="8.0.8"`. The earlier
rows were left unchanged so the verification record remains accurate.

The stored rows were queried through the existing alert API. The Flutter IDS UI
was validated with `flutter analyze`, widget tests, and an Android release APK
build; a live signed-in physical Android device session was not recorded due to
the absence of an attached device. The persistence path invokes the existing
`AlertNotificationService`, so the same SignalR `NewAlert` and FCM code used by
Snort is called; live SignalR `NewAlert` delivery was verified on 2026-11-26
against `/hubs/alerts` using an authenticated .NET SignalR probe client. No
second hub or notification system was introduced.

### Idempotency replay

After a backend restart, one stored event was posted twice with the same payload.
The alert row was inserted on the first request.

| Request | `alertsStored` | `duplicates` | Row count for that fingerprint |
| --- | --- | --- | --- |
| First | 1 | 0 | 1 (alert ID 177) |
| Identical replay | 0 | 1 | 1 |

Observed response shape:

```json
{
  "accepted": 1,
  "alertsStored": 1,
  "duplicates": 0,
  "ignored": 0,
  "rejected": [],
  "receivedAtUtc": "..."
}
```

```json
{
  "accepted": 1,
  "alertsStored": 0,
  "duplicates": 1,
  "ignored": 0,
  "rejected": [],
  "receivedAtUtc": "..."
}
```

Exactly one row existed for the replay pair. This verifies both the backend
fingerprint check and the filtered unique index behavior under a restart. It does
not prove behavior under concurrent duplicate requests at high volume; the
unique index and per-row retry path are designed for that case, but a load test
was not performed.

Test rows 173-177 remain in the development database for inspection. They are
not production data.

## 7. Heartbeat and engine identity (historical, 2026-11-26)

After restarting the Agent and allowing it to run, the authenticated status
endpoint reported:

| Field | Value |
| --- | --- |
| `OverallStatus` | `Running` |
| Sensor online | `true` |
| `EngineVersion` | `8.0.8` |
| `CaptureStatus` | `Capturing` |
| `PacketsCaptured` | 1194 |
| `CaptureDrops` | 0 |
| `AlertsReceivedCount` | 5 |
| `PendingQueueCount` / `QueueCapacity` | 0 / 100000 |

This verifies that the Agent reports the actual engine version, that the backend
persists it, that capture evidence updates the health state, and that the queue
was drained at the time of measurement. It does not establish long-term
stability or production capacity.

## 8. Offline analysis end-to-end verification (2026-12-17)

The offline-analysis workflow was verified against rebuilt Backend and Agent
binaries (Debug artifacts) and real Suricata 8.0.8 on an isolated temporary
database and Agent `DataRoot` under `<repo>\.tmp-e2e`. Because
the session was not elevated and could not stop/own Npcap, Suricata was invoked
through a temporary live-capture guard that forwards only read-only/`-T` and
offline `-r` invocations to the real executable and rejects live `-i` starts.
The production Agent still invokes `suricata.exe` directly.

The run passed **121 assertions** covering:

- registration, role elevation, login, refresh-token rotation, and reuse
  rejection;
- capabilities (`maxTransportBytes`, upload/storage/capture/result limits) and
  offline-analysis availability independent of live capture;
- artifact upload, validation, queued-job persistence, and duplicate active-job
  suppression;
- paged artifact and analysis listings with status/kind filters and
  page/pageSize clamping;
- heartbeat, engine, and interface flags;
- two real completed offline Suricata runs producing findings for starter rule
  SID `9000002` and DNS name `netsentinel-test.invalid`, with sanitized stored
  results and the original capture filename preserved as `sourceFile.name`;
- equivalence of the second attempt's result, followed by a third attempt
  cancelled while `Processing`: cancel-requested filtering, terminal `Cancelled`
  with no error and no result, a later cancel returning `409`, and latest-job
  artifact semantics showing the cancelled attempt;
- artifact deletion, `404` after deletion, and stored-file removal; and
- guard rejection of live-capture attempts.

Guard evidence recorded during the session: **3 allowed offline `-r`
invocations**, **4 rejected live `-i` attempts**, and **5 real exit-code-0
Suricata invocations**. Both completed offline runs succeeded; the third run was
stopped after the cancellation acknowledgement.

Cleanup: the exact temporary E2E database rows and files were removed, the
temporary Backend process was stopped, `.tmp-e2e` was removed, port 5216 was
free, and no NetSentinel, guard, Suricata, or Agent processes remained. The
development database baseline was restored: 17 users, 19 user-role mappings, 4
roles, 2 sensors, 197 alerts, 0 artifacts, 0 analysis jobs, 0 analysis results,
0 capture jobs, 83 refresh tokens, 0 FCM tokens, 91 audit logs, 1 device, 1
incident, 0 blocked IPs, and 0 artifact files. The pre-existing empty directory
`<deploy-root>\Data\Artifacts\users\1018` was left in place. Historical alert
rows 173-177 were not modified.

## 9. What was not tested

The following were **not** executed and must not be claimed as verified:

- Production MSI installation, Windows service registration, service recovery,
  and restart under the installed `LocalSystem` account. The session was not
  elevated.
- DPAPI `LocalMachine` secret creation and decryption under the installed
  service account. The code path and installer logic exist, but the installed
  state was not created in the verification environment; the Dec-17 E2E supplied
  the test key through environment/configuration only.
- Production HTTPS and certificate-chain validation against a trusted CA-signed
  non-loopback certificate (untrusted certificate rejection was verified in
  `BackendClientTests`). Dec-17 E2E used loopback HTTP only.
- Physical Android device or emulator runtime testing. No device/emulator was
  available on 2026-12-17; the live-backend Flutter integration test was skipped
  without `NETSENTINEL_LIVE_BASE_URL`, `NETSENTINEL_LIVE_EMAIL`, and
  `NETSENTINEL_LIVE_PASSWORD`.
- New Android APK/AAB builds and FCM push delivery on 2026-12-17. The APK/AAB
  results in section 2.2 are historical (2026-11-26); `firebase_core`/
  `firebase_messaging` and service-account credentials were not configured.
  Live SignalR `NewAlert` delivery was verified on 2026-11-26 with a .NET
  SignalR probe client, not rerun on 2026-12-17.
- iOS release build and device validation (requires macOS and Xcode).
- Live Npcap capture on 2026-12-17. The live capture result in section 5 is
  historical; the Dec-17 E2E guard intentionally rejected live `-i` starts.
- Network-wide capture, SPAN/TAP/mirror-port behavior, or multi-interface
  aggregation.
- Multiple simultaneous sensors, cross-sensor deduplication, concurrent
  high-volume cancellations, or backend horizontal scaling.
- Sustained high-throughput load, maximum alert rate, large-file upload
  throughput, or long-running disk growth. (Initial idle/low-rate CPU/memory
  measurements were recorded historically; the Dec-17 E2E was functional.)
- Automatic blocking, firewall changes, or IPS/drop behavior. These are
  intentionally out of scope.

## 10. Reproduction summary

For a fresh verification on an installed host:

```powershell
# 1. Automated tests
cd <repo>
dotnet test .\Net-Sentinel.slnx

# 2. Suricata config
& 'C:\Program Files\Suricata\suricata.exe' -T `
  -c '<deploy-root>\Data\Suricata\suricata.yaml'

# 3. Environment
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 `
  -BackendBaseUrl 'https://netsentinel.example.local:7264' `
  -DataRoot '<deploy-root>\Data'

# 4. Bounded capture
.\IDS\Scripts\Test-NetSentinelCapture.ps1 `
  -InterfaceName '<reported interface>' `
  -SuricataExePath 'C:\Program Files\Suricata\suricata.exe' `
  -ConfigPath '<deploy-root>\Data\Suricata\suricata.yaml' `
  -DataRoot '<deploy-root>\Data'

# 5. Flutter client (mobile release builds require their toolchains)
cd <repo>\Flutter
flutter analyze
flutter test
flutter build apk --release
```

The 2026-12-18 release-preparation verification reran `dotnet test
.\Net-Sentinel.slnx`, `flutter analyze`, `flutter test`, and Suricata template
validation; see [Testing](../testing.md) for the recorded results. The APK/AAB
build lines and the installed-host and iOS instructions require additional
toolchains/devices and were not rerun during release preparation.

### iOS validation instructions (requires macOS + Xcode)

iOS release artifacts cannot be built on Windows. On a macOS host with Xcode
and CocoaPods installed:

```bash
cd /path/to/netsentinel
flutter pub get
cd ios && pod install && cd ..
flutter analyze
flutter test
flutter build ipa --release --dart-define=API_BASE_URL=https://netsentinel.example.local:7264
```

Verify ATS/HTTPS connectivity against the production CA-signed backend URL,
SignalR `NewAlert` reception on `/hubs/alerts`, and APNs/FCM push permissions
on a provisioned iOS device (distinguishing unsigned compilation from signed
TestFlight/device deployment if signing profiles are not configured).

For the end-to-end replay check, send the same valid alert twice and compare
`alertsStored`, `duplicates`, and the row count. Use a development database and
a development key; never use production credentials for a replay test.

