# Snort to Suricata Migration Inventory

## 1. Purpose

This inventory records what existed before the Windows Suricata path was added,
what was actually found, and how each field and configuration item maps to the
new pipeline. It is a factual artifact, not a plan. The migration decisions and
cutover procedure are in [Migration](../Migration.md); the implementation and
verification record is in
[Snort-To-Suricata-Report.md](Snort-To-Suricata-Report.md).

> **Historical scope note:** This inventory describes the repositories as they
> existed when the Windows IDS work was developed, before the components were
> combined into the `Net-Sentinel` monorepo. Paths such as `<repo>/Backend`
> refer to that pre-monorepo layout; the Agent currently lives at
> `Agent/NetSentinel.WindowsAgent`. Local verification artifacts such as
> `IDS\Suricata\Extracted\` and
> `IDS\Suricata\Configuration\suricata.dev.yaml` are machine-specific and are
> excluded from this repository.

## 2. Scope searched

Repositories:

```text
<repo>/Backend
<repo>
```

The search excluded build output, package caches, Flutter tool state, and the
extracted Suricata distribution:

```text
\bin\, \obj\, \node_modules\, \.dart_tool\, \build\,
IDS\Suricata\Extracted\
```

Search method:

```powershell
$roots = @(
  '<repo>/Backend',
  '<repo>'
)

Get-ChildItem $roots -Recurse -File -Include '*.rules','snort.conf',
  '*snort*.yaml','*snort*.conf' -ErrorAction SilentlyContinue |
  Where-Object {
    $_.FullName -notmatch '\\bin\\|\\obj\\|\\node_modules\\|\\Extracted\\|\\.dart_tool\\'
  } | Select-Object FullName, Length, LastWriteTime
```

The search was also repeated for files named `alert_json*` and for YAML/conf
files containing `snort`.

## 3. What was found

### 3.1 Legacy Snort rule and configuration files

**None.** No `*.rules` files attributable to Snort, no `snort.conf`, and no
Snort-specific YAML/conf file were found in either repository.

The only rule files found are:

| Path | Origin | Purpose |
| --- | --- | --- |
| `IDS\Suricata\Rules\netsentinel.rules` | This implementation | Two Suricata starter validation rules |
| `IDS\Suricata\Rules\netsentinel-managed.rules` | This implementation | Empty managed-import target |
| `IDS\Suricata\Extracted\PFiles\Suricata\rules\*.rules` | Official Suricata distribution | Engine-shipped event rules; not legacy Snort content and not copied into the managed rule set |

There was also no `alert_json.txt` file in either repository or the backend
development output directory. The configured path is a runtime expectation, not
a checked-in artifact.

Consequence: **no Snort-to-Suricata rule translation was possible or performed.**
Any claim of rule migration would be false. The new installation uses the two
starter rules plus an optional managed Emerging Threats import.

### 3.2 Legacy Snort ingestion code

| Artifact | Path | Role |
| --- | --- | --- |
| Controller | `NetSentinel.API\Controllers\SnortController.cs` | `GET /api/snort/health`, `POST /api/snort/alert`; `X-Snort-Api-Key` validation |
| Background watcher | `NetSentinel.API\Services\SnortAlertBackgroundService.cs` | Polls `SnortSettings:AlertFilePath` every 500 ms |
| Normalizer | `NetSentinel.API\Services\SnortService.cs` | Maps Snort JSON to `Alert`, heuristic severity, persists, notifies |
| Ingestion health | `NetSentinel.API\Services\SnortIngestionMonitor.cs` | In-memory watcher state and counters |
| Interfaces | `NetSentinel.API\Services\Interfaces\ISnortService.cs`, `ISnortIngestionMonitor.cs` | Service contracts |
| DTOs | `NetSentinel.API\DTOs\Snort\SnortAlertDto.cs`, `SnortHealthResponse.cs` | Snort JSON and health API contracts |
| Settings | `NetSentinel.API\Models\Settings\SnortSettings.cs` | `Enabled`, `AlertFilePath`, `PollIntervalMilliseconds`, `ApiKey` |
| Backend config | `NetSentinel.API\appsettings.json` | `SnortSettings` section |
| Registration | `NetSentinel.API\Program.cs` | `AddHostedService<SnortAlertBackgroundService>`, service registrations, startup key validation |
| Tests | `NetSentinel.API.Tests\SnortHealthApiTests.cs`, `SnortIngestionMonitorTests.cs` | Existing health/state tests |
| Flutter model | `<repo>\lib\features\alerts\models\snort_health.dart` | Snort health contract |
| Flutter page | `<repo>\lib\features\alerts\presentation\snort_alerts_page.dart` | Alert stream and watcher health, now also IDS sensor UI |

These files remain in place and the watcher remains enabled until cutover.

### 3.3 New Suricata/Agent artifacts

| Artifact | Path | Role |
| --- | --- | --- |
| Agent project | `NetSentinel.WindowsAgent\` | .NET 10 Worker Service |
| Engine supervisor | `Engine\SuricataProcessManager.cs` | Resolve, validate, start, stop, restart |
| EVE reader | `Events\EveJsonReader.cs` | Complete-line tailing, checkpoint, rotation/truncation |
| Ingestion | `Hosting\EveIngestionService.cs` | Parse, evidence, durable enqueue |
| Delivery | `Hosting\EventDeliveryService.cs` | Batch, retry, dead-letter |
| Heartbeat | `Hosting\HeartbeatService.cs` | Authenticated status and interface request |
| Outbox | `Queue\SqliteEventQueue.cs` | SQLite pending/delivered/dead-letter states |
| Backend client | `Delivery\BackendClient.cs` | HTTPS/key header, outcome classification |
| Backend controller | `NetSentinel.API\Controllers\IdsController.cs` | `/api/ids/*` |
| Backend service | `NetSentinel.API\Services\IdsService.cs` | Validation, fingerprint, persistence, sensor state |
| Migration | `NetSentinel.API\Migrations\20261124103840_AddIdsSensorIntegration.cs` | Sensors + IDS alert columns/index |
| Suricata template | `IDS\Suricata\Configuration\suricata.template.yaml` | Production config template |
| Dev config (excluded from repository) | `IDS\Suricata\Configuration\suricata.dev.yaml` | Local development config used during verification |
| Rules | `IDS\Suricata\Rules\netsentinel.rules`, `netsentinel-managed.rules` | Starter and managed rule files |
| Deployment | `IDS\Scripts\*.ps1` | Install, repair, test, update, uninstall |
| Flutter IDS model/UI | `lib\features\alerts\models\ids_status.dart`, `snort_alerts_page.dart` | Sensor status and interface selection |

## 4. Field mapping

### 4.1 Legacy Snort JSON to `Alert`

Source: `SnortAlertDto` and `SnortService.ProcessAlertAsync`.

| Snort field | `Alert` field | Transformation / note |
| --- | --- | --- |
| `timestamp` | `OccurredAt` | Parsed as `MM/dd-HH:mm:ss[.ffffff]`; current year assumed; UTC. Invalid/missing -> `UtcNow` |
| `pkt_num` | `PacketNumber` | Direct |
| `proto` | `Protocol` | Uppercase mapping: TCP/UDP/ICMP/HTTP/HTTPS/DNS/ARP; otherwise `Other` |
| `pkt_gen` | `PacketGenerator` | Direct or empty |
| `pkt_len` | `PacketLength` | Direct |
| `dir` | `Direction` | Direct or empty |
| `src_addr` / `src_ap` | `SourceIp` / `SourcePort` | `ParseAddress` handles `ip:port`, `[ipv6]:port`, and bare IP |
| `dst_addr` / `dst_ap` | `DestinationIp` / `DestinationPort` | Same parser |
| `rule` | `SnortRule` | Direct |
| `action` | `Action` | Direct or empty |
| `msg` | `Message` | Direct |
| extra JSON properties | `RawPayload` | Whole DTO serialized; no size cap in this path |
| (derived) | `Severity` | Keyword heuristic on `rule` + `msg`: exploit/overflow/root/rce/critical -> Critical; dos/denial/attack/trojan/malware/injection/high -> High; scan/sweep/recon/suspicious/medium -> Medium; otherwise Low |
| (constant) | `Engine` | `"snort"` |
| (server time) | `IngestedAt`, `CreatedAt` | `UtcNow` |
| (constant) | `Status` | `New` |
| (lookup) | `DeviceId` | First device whose `IpAddress` equals source or destination |
| (derived) | `SensorId`, `EngineVersion`, `ExternalEventId`, `EventFingerprint`, `CommunityId`, `FlowId`, `SignatureId`, `SignatureRevision`, `Category`, `ApplicationProtocol` | Not set (null) |

### 4.2 Suricata EVE alert to `Alert`

Source: `EveEvent.cs` -> `AgentEvent` -> `IdsEventDto` ->
`IdsService.TryNormalize`.

| EVE / normalized field | `Alert` field | Transformation / note |
| --- | --- | --- |
| `timestamp` | `OccurredAt` | ISO-8601; `+0000` accepted; normalized UTC |
| `event_type` | (not stored) | Must be `alert` for persistence; other types are health-only |
| `flow_id` | `FlowId` | String, max 100 |
| `community_id` | `CommunityId` | String, max 100 |
| `src_ip` / `src_port` | `SourceIp` / `SourcePort` | Parsed/normalized; port 0-65535 |
| `dest_ip` / `dest_port` | `DestinationIp` / `DestinationPort` | Parsed/normalized; port 0-65535 |
| `proto` / `app_proto` | `Protocol` | App protocol takes precedence for HTTP/HTTPS/DNS; otherwise transport mapping |
| `app_proto` | `ApplicationProtocol` | Max 50 |
| `in_iface` / `out_iface` | (not stored on `Alert`) | Present in the event DTO; the canonical alert table has no interface columns |
| `alert.gid` | `SnortRule` prefix | Combined as `gid:sid:rev` |
| `alert.signature_id` | `SnortRule`, `SignatureId` | String form; required positive |
| `alert.rev` | `SnortRule`, `SignatureRevision` | String form; missing -> `0` in `SnortRule`, null in `SignatureRevision` |
| `alert.signature` | `Message` | Required, max 500 |
| `alert.category` | `Category` | Max 200 |
| `alert.severity` | `Severity` | 1 -> High, 2 -> Medium, 3 -> Low, other/null -> Info |
| `alert.action` | `Action` | Max 50 |
| original EVE line | `RawPayload` | Sanitized/bounded by Agent and backend; max 65,536 chars on the backend |
| (batch) | `Engine` | Normalized request engine, `"suricata"` |
| (batch) | `EngineVersion` | Request version, max 50 |
| (batch) | `ExternalEventId` | Optional client event ID, max 100 |
| (computed) | `EventFingerprint` | SHA-256 canonical identity, 64 hex |
| (server time) | `IngestedAt` | Backend time |
| (server time) | `CreatedAt` | Backend time |
| (constant) | `PacketNumber`, `PacketLength` | `0` |
| (constant) | `Direction` | empty |
| (constant) | `Status` | `New` |
| (lookup) | `DeviceId` | Same device matching by source/destination IP |
| (foreign key) | `SensorId` | Set to the originating `Sensors` row |

### 4.3 Configuration mapping

| Legacy setting | New equivalent | Notes |
| --- | --- | --- |
| `SnortSettings:Enabled` | Agent service registration + startup | Agent runs independently; disable the watcher separately at cutover |
| `SnortSettings:AlertFilePath` (`alert_json.txt`) | `Agent:Suricata:EveJsonPath` (`eve.json`) | Different format; not interchangeable |
| `SnortSettings:PollIntervalMilliseconds` (500) | `Agent:EvePollIntervalMilliseconds` (500) | Same default cadence |
| `SnortSettings:ApiKey` | `IdsSettings:ApiKey` + Agent key | Different header (`X-Snort-Api-Key` vs `X-Ids-Api-Key`). The Snort key is a backend startup requirement; the IDS key enables Agent endpoints and returns `503` when empty. Do not reuse one key for the other. |
| Snort engine process (external) | `Suricata:ExecutablePath` and supervisor | Agent owns Suricata lifecycle |
| Snort rule files (none found) | `netsentinel.rules` + `netsentinel-managed.rules` | No translation performed |
| Snort log watcher health | `SensorResponse` / `IdsStatusResponse` | New health includes engine version, capture evidence, queue, interfaces |
| `POST /api/snort/alert` | `POST /api/ids/events` | Single alert vs batch; new endpoint is idempotent |
| `GET /api/snort/health` | `GET /api/ids/status`, `GET /api/ids/sensors` | New endpoints require JWT; Snort health also requires JWT |

### 4.4 Alert response mapping

| `AlertResponse` field | Snort | Suricata |
| --- | --- | --- |
| `Message` | `msg` | `alert.signature` |
| `RuleId` | not set (legacy) | signature ID |
| `SnortRule` | `rule` | `gid:sid:rev` |
| `Engine` | `snort` | `suricata` |
| `EngineVersion` | null | reported version |
| `SensorId`, `SensorName` | null | populated |
| `Category` | null | `alert.category` |
| `CommunityId`, `FlowId` | null | EVE fields |
| `ApplicationProtocol` | null | `app_proto` |
| `IngestedAt` | set | set |
| `Severity` | heuristic | explicit mapping |

## 5. Behavioral gaps that motivated the new path

| Capability | Legacy Snort path | Suricata Agent path |
| --- | --- | --- |
| Durable local queue | No | SQLite outbox |
| Backend outage survival | No (watcher is behind the API) | Yes, bounded queue |
| Read checkpoint | In-memory only | Durable byte checkpoint with file identity |
| Restart replay control | Reprocesses from byte 0 | Checkpoint + backend idempotency |
| File rotation/truncation | Length-only reset | File identity, creation time, and length checks |
| Per-event idempotency | No fingerprint | SHA-256 + unique index |
| Authentication | Optional endpoint key; watcher reads local file | Required Agent key on every request |
| Engine lifecycle | External/unknown | Supervised with backoff and validation |
| Engine version | Not reported | Reported and stored |
| Sensor identity | None | Stable `SensorId` |
| Capture evidence | Log file presence only | EVE evidence and packet counters |
| Interface inventory/selection | None | Reported inventory and validated remote request |
| Multi-event batch | One JSON line/alert | Up to 500 events/request |
| Data minimization | Whole DTO serialized | EVE payload/packet/body output disabled; bounded raw line |

The legacy path remains useful for historical comparison and rollback. It is not
equivalent in durability or observability.

## 6. Inventory conclusions

1. No legacy Snort rule or `snort.conf` files existed in either repository.
   Rule translation was impossible and was not performed.
2. The only legacy Snort artifacts are the backend watcher, controller,
   normalizer, DTOs, settings, tests, and Flutter health model/page.
3. The legacy path and the new path both write to the existing `Alerts` table
   and use the existing notification stack. There is no second alert store.
4. The new path adds durable queueing, authenticated batch ingestion,
   deterministic idempotency, engine/sensor identity, capture health, and
   interface selection.
5. Historical Snort rows remain valid and are distinguishable by
   `Engine="snort"` and null IDS identity fields.

