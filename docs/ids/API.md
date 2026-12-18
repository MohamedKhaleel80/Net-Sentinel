# API

The IDS and offline-analysis API is part of the existing NetSentinel ASP.NET
Core application. It adds `IdsController` (`/api/ids`),
`AgentController` (`/api/agent`), `CaptureController` (`/api/capture`),
`ArtifactsController` (`/api/artifacts`), and `AnalysisController`
(`/api/analysis`), and reuses the existing JWT, audit, alert, SignalR, and FCM
infrastructure.

## 1. Authentication boundaries

| Caller | Endpoints | Authentication |
| --- | --- | --- |
| Windows Agent | `POST /api/ids/events`, `POST /api/ids/heartbeat`, `/api/agent/captures/*`, `/api/agent/analysis/*` | `X-Ids-Api-Key` shared secret |
| Operator/client | `GET /api/ids/status`, `GET /api/ids/sensors`, `GET /api/capture/interfaces`, `GET /api/capture/jobs`, `GET /api/capture/jobs/{id}`, `GET /api/artifacts`, `GET /api/artifacts/paged`, `GET /api/artifacts/{id}`, `GET /api/analysis/capabilities`, `GET /api/analysis/availability`, `GET /api/analysis/jobs`, `GET /api/analysis/jobs/paged`, `GET /api/analysis/jobs/{id}` | JWT bearer, any authenticated user |
| Operator with role | `PUT /api/ids/sensors/{sensorId}/interface`, `POST /api/capture/jobs`, `POST /api/capture/jobs/{id}/stop`, `POST /api/artifacts`, `DELETE /api/artifacts/{id}`, `POST /api/analysis/jobs`, `POST /api/analysis/jobs/{id}/cancel` | JWT bearer with `Admin` or `SecurityAnalyst` role |

The Agent key is compared with `CryptographicOperations.FixedTimeEquals`. A
missing or wrong key returns `401`. If the backend has no configured key, Agent
endpoints return `503` and the message says the endpoint is not configured. The
key is never echoed in a response or log.

Agent requests do not use JWT. Operator requests do not use the Agent key. Do
not send the Agent key from a browser or mobile client. Artifact and analysis
listings are scoped to the authenticated account; another account's resources
are reported as `404`.

## 2. Common behavior

- **Content type:** `application/json` for JSON actions; multipart upload
  actions accept only `multipart/form-data`.
- **Request size limits:** 8 MiB for `POST /api/ids/events`; global Kestrel
  `MaxRequestBodySize` and `FormOptions.MultipartBodyLengthLimit` are 320 MiB
  for artifact uploads and Agent artifact transfers. `GET
  /api/analysis/capabilities` reports this ceiling as `maxTransportBytes`.
  Individual endpoints additionally enforce configured per-file, per-user, and
  capture limits.
- **Validation errors:** `400` with
  `{ "message": "..." }` for a whole-batch validation failure or request
  validation failure. Per-event rejections are returned inside a successful
  `200` response.
- **Unexpected server failure:** `500` with a generic message; details go to the
  backend log.
- **Audit:** interface changes, capture start/stop, artifact upload/delete, and
  analysis start/cancel are written through the existing audit log service with
  the acting user ID and remote IP.
- **Paged envelope:** paged endpoints return
  `{ "items": [], "page": 1, "pageSize": 25, "totalCount": 0, "totalPages": 0, "hasNextPage": false }`.
  `page` is at least 1; `pageSize` is clamped to 1-100. Legacy non-paged list
  endpoints keep returning plain arrays.

### Rate limiting

The global controller policy allows 100 requests per minute per authenticated
user or remote IP. Exceeding it returns `429`. Authentication endpoints use a
stricter 20/minute policy. The Agent retries `429` with backoff.

## 3. Agent endpoints

### 3.1 `POST /api/ids/events`

Accepts a batch of normalized events. The Agent sends only Suricata `alert`
events here. Valid non-alert events are accepted for liveness accounting but are
not stored as alerts.

Header:

```http
X-Ids-Api-Key: <shared secret>
```

Request body:

```json
{
  "sensorId": "win-ids-01",
  "agentVersion": "1.0.0",
  "engine": "suricata",
  "engineVersion": "8.0.8",
  "events": [
    {
      "eventId": "optional-engine-event-id",
      "fingerprint": "optional-client-fingerprint-ignored-for-identity",
      "eventType": "alert",
      "timestamp": "2026-11-24T12:34:56.123456+0000",
      "flowId": 123456789,
      "communityId": "1:abc123",
      "sourceIp": "<host-lan-ip>",
      "sourcePort": 51515,
      "destinationIp": "8.8.8.8",
      "destinationPort": 53,
      "protocol": "UDP",
      "applicationProtocol": "dns",
      "inInterface": "\\Device\\NPF_{...}",
      "outInterface": null,
      "alert": {
        "gid": 1,
        "signatureId": 9000002,
        "rev": 1,
        "signature": "NetSentinel validation DNS query",
        "category": "Potentially Bad Traffic",
        "severity": 2,
        "action": "allowed"
      },
      "rawEvent": "{\"timestamp\":\"...\",\"event_type\":\"alert\",...}"
    }
  ]
}
```

#### Batch validation

| Rule | Failure |
| --- | --- |
| `sensorId` present, 1-100 chars, letters/digits/`.`/`_`/`-` | Whole batch `400` |
| At least one event | Whole batch `400` |
| Event count <= `IdsSettings:MaxBatchSize` (default 500) | Whole batch `400` |

#### Per-event validation

Events that fail are listed in `rejected`; valid events in the same batch are
still processed.

| Field | Rule |
| --- | --- |
| `eventType` | 1-40 chars; letters, digits, `_`, `-` only |
| `timestamp` | ISO-8601. Suricata's `+0000` offset form is accepted. Must be after 2000-01-01 and no more than 10 minutes in the future. |
| `sourceIp`, `destinationIp` | Must parse as IP addresses |
| `sourcePort`, `destinationPort` | 0-65535 |
| `rawEvent` | At most `MaxRawEventLength` characters (default 65,536) |
| `flowId`, `communityId` | At most 100 characters |
| Alert events | Require `alert.signatureId` and `alert.signature`; `signature` <= 500 chars; `signatureId` > 0 |
| Non-alert events | Accepted for accounting and ignored; no alert persistence |

A client-supplied `fingerprint` is ignored for identity. The backend always
recomputes the canonical fingerprint.

#### Response

```json
{
  "accepted": 2,
  "alertsStored": 1,
  "duplicates": 1,
  "ignored": 0,
  "rejected": [
    {
      "index": 1,
      "eventId": "optional-id",
      "fingerprint": "optional-fingerprint",
      "reason": "alert events require alert.signatureId and alert.signature.",
      "permanent": true
    }
  ],
  "receivedAtUtc": "2026-11-24T12:35:01.1234567+00:00"
}
```

| Field | Meaning |
| --- | --- |
| `accepted` | Valid events counted as accepted: newly stored alerts, duplicates, and ignored non-alerts |
| `alertsStored` | New `Alerts` rows inserted by this request |
| `duplicates` | Alerts already present by fingerprint |
| `ignored` | Valid non-alert events not persisted |
| `rejected` | Per-event failures. `permanent=true` means retrying the same payload cannot succeed; the Agent dead-letters it. A database conflict may return `permanent=false`. |

A `200` response does not mean every event was stored. Check `alertsStored` and
`rejected`.

#### Idempotency

The backend computes SHA-256 over this newline-separated canonical string:

```text
sensorId (trimmed, lowercase)
engine (trimmed, lowercase; defaults to suricata)
timestamp (UTC, round-trip "O")
eventType (trimmed, lowercase)
flowId (trimmed, empty when absent)
communityId (trimmed, lowercase, empty when absent)
sourceIp (normalized)
sourcePort (invariant, empty when absent)
destinationIp (normalized)
destinationPort (invariant, empty when absent)
protocol (trimmed, lowercase, empty when absent)
signatureId (invariant)
revision (invariant, empty when absent)
```

The digest is 64 lowercase hex characters and is stored in
`Alerts.EventFingerprint` under a filtered unique index. Replaying the same
alert therefore returns `duplicates=1` and stores no second row. This was
verified after a backend restart; see
[Testing](Testing.md#idempotency-replay).

The backend also pre-checks existing fingerprints and handles a unique-index
race by detaching the failed entity and checking again. A duplicate is never
treated as a server error.

### 3.2 `POST /api/ids/heartbeat`

Reports sensor state and interface inventory, and returns an optional operator
interface request.

Request body (fields may be omitted when unknown):

```json
{
  "sensorId": "win-ids-01",
  "name": "Windows IDS 01",
  "hostName": "WIN-IDS-01",
  "agentVersion": "1.0.0",
  "engine": "suricata",
  "engineVersion": "8.0.8",
  "status": "Running",
  "agentStatus": "Running",
  "captureStatus": "Capturing",
  "monitoringMode": "HostMonitoring",
  "selectedInterfaceId": "\\Device\\NPF_{...}",
  "selectedInterfaceName": "Wi-Fi",
  "selectedInterfaceDescription": "Example Wireless Adapter",
  "captureInterface": "\\Device\\NPF_{...}",
  "pendingQueueCount": 0,
  "queueCapacity": 100000,
  "deliveredEventCount": 42,
  "captureStartedAtUtc": "2026-11-24T12:00:00+00:00",
  "lastEventAtUtc": "2026-11-24T12:34:56+00:00",
  "lastCaptureEvidenceAtUtc": "2026-11-24T12:34:56+00:00",
  "rulesetVersion": "sha256-prefix",
  "lastError": null,
  "lastErrorAtUtc": null,
  "eventsPerMinute": 3,
  "packetsCaptured": 1194,
  "captureDrops": 0,
  "interfaces": [
    {
      "id": "\\Device\\NPF_{...}",
      "name": "Wi-Fi",
      "description": "Example Wireless Adapter",
      "macAddress": "AA-BB-CC-DD-EE-FF",
      "interfaceType": "Wireless80211",
      "status": "Up",
      "speedBitsPerSecond": 866000000,
      "ipv4Addresses": ["<host-lan-ip>"],
      "ipv6Addresses": [],
      "isUp": true,
      "supportsCapture": true
    }
  ]
}
```

Validation:

- `sensorId` is required and follows the same pattern as ingestion.
- `status` is normalized to `Running`, `Stopped`, `Starting`, `Stopping`,
  `Degraded`, `Error`, or `Unknown`. Anything else becomes `Unknown`.
- `monitoringMode` is normalized to `HostMonitoring` or `NetworkWide`. Anything
  else becomes `HostMonitoring`.
- Negative queue/counter values are clamped to zero where applicable.
- Timestamps are normalized to UTC; invalid values become null.
- Interface strings and error text are truncated to their column limits.

Response:

```json
{
  "serverTimeUtc": "2026-11-24T12:35:01.1234567+00:00",
  "remoteControlEnabled": true,
  "desiredInterfaceId": "\\Device\\NPF_{...}",
  "message": "Remote interface selection is enabled. The Agent validates the identifier against its own interface list."
}
```

`desiredInterfaceId` is only returned when
`IdsSettings:AllowRemoteInterfaceSelection` is true. It is a request, not a
command. The Agent re-enumerates its interfaces and ignores the value if it is
missing, down, or not capture-capable.

The Agent sends a heartbeat every 15 seconds by default. A sensor is reported
offline when its last heartbeat is older than
`IdsSettings:HeartbeatTimeoutSeconds` (default 90, minimum 15).

### 3.3 Agent capture endpoints

All routes below require `X-Ids-Api-Key` and never accept a user JWT. They are
implemented by `AgentController` at `/api/agent`.

#### `POST /api/agent/captures/claim`

Request: `{ "sensorId": "win-ids-01" }`. Returns `200` with the oldest
`Pending` capture job for that sensor after marking it `Running` and setting
`StartedAt`/`LastProgressAt`, or `204` when none exists. The response is
`AgentCaptureJobResponse`:

```json
{
  "id": "00000000-0000-0000-0000-000000000000",
  "sensorId": "win-ids-01",
  "interfaceId": "\\Device\\NPF_{...}",
  "interfaceName": "Wi-Fi",
  "filter": null,
  "maxDurationSeconds": 60,
  "maxBytes": 26214400,
  "stopRequested": false
}
```

#### `POST /api/agent/captures/{id}/progress`

Request:

```json
{
  "sensorId": "win-ids-01",
  "status": "Running",
  "bytesWritten": 1048576,
  "error": null
}
```

`status` is `Running` (default) or `Failed`. Returns `200` with
`{ "stopRequested": true|false }`. A terminal job returns
`stopRequested=true`; `Failed` marks the job `Failed` with the error truncated
to 2000 characters; `Running` updates `BytesWritten` (non-negative) and
`LastProgressAt`. A missing or wrong-sensor job returns `409`.

#### `POST /api/agent/captures/{id}/artifact`

Multipart form fields: `sensorId`, optional `sha256`, and `file`. Empty files
return `400`. The backend validates the capture header, streams the file under
the capture job owner, verifies `sha256` when supplied, enforces a storage cap
of `job.MaxBytes + 2 MiB`, and enforces the global 320 MiB transport limit.
On success it stores a `Capture` artifact and returns `200` with
`CaptureJobResponse` (status `Completed`, `artifactId` populated). Missing or
wrong-sensor job, already `Completed`, or `Failed`/`Cancelled` returns `409`;
capture format/size validation returns `400`; an unexpected storage failure
returns `500` with a generic message.

#### `POST /api/agent/captures/{id}/fail`

Request: `{ "sensorId": "win-ids-01", "error": "..." }`. Marks a non-terminal
job `Failed` with the error truncated to 2000 characters and returns `204`.
A missing job, wrong sensor, or already `Completed`/`Cancelled` job is ignored
and also returns `204`.

### 3.4 Agent offline-analysis endpoints

All routes below require `X-Ids-Api-Key` and never accept a user JWT.

#### `POST /api/agent/analysis/claim`

Request: `{ "sensorId": "win-ids-01" }`. Returns `200` with the oldest `Queued`
analysis job after marking it `Processing`, or `204` when none is available.
Up to five queued jobs are examined in one claim; a job whose stored file is
missing is marked `Failed` and skipped. Response:

```json
{
  "id": "00000000-0000-0000-0000-000000000000",
  "artifactId": "00000000-0000-0000-0000-000000000000",
  "fileName": "capture.pcap",
  "sizeBytes": 1048576,
  "sha256": "<64 lowercase hex characters>",
  "sensorId": "win-ids-01"
}
```

#### `POST /api/agent/analysis/{id}/progress`

Request: `{ "sensorId": "win-ids-01", "message": "Running Suricata offline analysis." }`.
Returns `200` `{ "cancelRequested": true|false }`. A non-empty message is
truncated to 500 characters. A job not in `Processing` returns
`cancelRequested=true`; a missing or wrong-sensor job returns `409`.

#### `GET /api/agent/analysis/{id}/source?sensorId=...`

Returns the stored capture file with `Content-Type:
application/vnd.tcpdump.pcap`, `enableRangeProcessing=true`, and the original
`fileName` only while the job is `Processing` for that sensor. Otherwise
returns `404` `{ "message": "The analysis source file is not available for this job." }`.
The backend does not parse or modify the file.

#### `POST /api/agent/analysis/{id}/complete`

Request:

```json
{
  "sensorId": "win-ids-01",
  "engine": "suricata",
  "engineVersion": "8.0.8",
  "result": { "analysisVersion": 1, "engine": "suricata", "findings": [] }
}
```

The backend requires `result` to be a JSON object no larger than
`2 * ArtifactStorage:MaxAnalysisResultBytes` (16 MiB raw default), sanitizes
and re-serializes it (capped at `MaxAnalysisResultBytes`, 8 MiB default), and
enforces the cancellation race under a static lifecycle gate. Returns `200`
`AnalysisJobResponse` with `status="Completed"` and the sanitized `result`;
`400` for invalid/oversized payloads; `409` when the job is already terminal,
belongs to another sensor, or cancellation was accepted before completion. If
cancel was requested first, the job is persisted as `Cancelled` with no stored
result before returning `409`. The backend forces `engine="suricata"` and
stores `engineVersion` truncated to 50 characters.

#### `POST /api/agent/analysis/{id}/fail`

Request: `{ "sensorId": "win-ids-01", "error": "..." }`. Returns `204`.
Already-terminal jobs are ignored (idempotent). If `CancelRequested` is set,
the job is persisted as `Cancelled`, not `Failed`; otherwise it becomes
`Failed` with the error truncated to 2000 characters.

#### `POST /api/agent/analysis/{id}/cancelled`

Request: `{ "sensorId": "win-ids-01", "reason": "..." }`. Sent by the Agent
after it stops Suricata for an accepted cancellation. Returns `204` when the
job is marked or already `Cancelled`. A `Completed` or `Failed` job, a missing
job, or a wrong sensor returns `409`.

## 4. Operator endpoints

All operator endpoints require a JWT bearer token:

```http
Authorization: Bearer <token>
```

### 4.1 `GET /api/ids/status`

Returns aggregate IDS state for the dashboard and the Flutter sensor card.

```json
{
  "ingestionConfigured": true,
  "anySensorOnline": true,
  "overallStatus": "Running",
  "monitoringMode": "HostMonitoring",
  "activeSensorId": "win-ids-01",
  "lastEventAtUtc": "2026-11-24T12:34:56+00:00",
  "alertsLast24Hours": 5,
  "sensorCount": 1,
  "onlineSensorCount": 1,
  "sensors": [
    {
      "sensorId": "win-ids-01",
      "name": "Windows IDS 01",
      "hostName": "WIN-IDS-01",
      "engine": "suricata",
      "engineVersion": "8.0.8",
      "agentVersion": "1.0.0",
      "monitoringMode": "HostMonitoring",
      "status": "Running",
      "agentStatus": "Running",
      "captureStatus": "Capturing",
      "isOnline": true,
      "statusReason": "Heartbeat is current (within 90s). Engine state is Agent-reported.",
      "selectedInterfaceId": "\\Device\\NPF_{...}",
      "selectedInterfaceName": "Wi-Fi",
      "selectedInterfaceDescription": "Example Wireless Adapter",
      "captureInterface": "\\Device\\NPF_{...}",
      "desiredInterfaceId": null,
      "lastError": null,
      "lastErrorAtUtc": null,
      "lastHeartbeatAtUtc": "2026-11-24T12:35:01+00:00",
      "lastEventAtUtc": "2026-11-24T12:34:56+00:00",
      "lastCaptureEvidenceAtUtc": "2026-11-24T12:34:56+00:00",
      "captureStartedAtUtc": "2026-11-24T12:00:00+00:00",
      "pendingQueueCount": 0,
      "queueCapacity": 100000,
      "deliveredEventCount": 42,
      "alertsReceivedCount": 5,
      "eventsReceivedCount": 1194,
      "packetsCaptured": 1194,
      "captureDrops": 0,
      "eventsPerMinute": 3,
      "rulesetVersion": "sha256-prefix",
      "interfaces": []
    }
  ],
  "message": "Sensor status reflects the last Agent-reported engine state and heartbeat freshness.",
  "checkedAtUtc": "2026-11-24T12:35:02+00:00"
}
```

`overallStatus` is derived, not stored:

| Condition | Overall status |
| --- | --- |
| No sensors registered | `Unknown` |
| Sensors exist but none online | `Offline` |
| At least one online sensor reports `Running` | `Running` |
| Online sensors exist but none is `Running`; at least one is `Degraded` or `Error` | `Degraded` |
| Otherwise | `Unknown` |

`alertsLast24Hours` counts all `Alerts` rows in the last 24 hours, including
legacy Snort rows. The Flutter UI labels this as the alert count; it is not
exclusively Suricata.

`statusReason` explains heartbeat freshness. Historical engine state remains
visible when a sensor is offline, but it must not be read as current.

### 4.2 `GET /api/ids/sensors`

Returns the same `SensorResponse` objects as `status.sensors`, ordered by name.

### 4.3 `PUT /api/ids/sensors/{sensorId}/interface`

Records an interface request for the Agent. Requires `Admin` or
`SecurityAnalyst`.

Request:

```json
{
  "interfaceId": "\\Device\\NPF_{...}"
}
```

Behavior:

1. The sensor must exist, otherwise `404`.
2. `interfaceId` must match an interface previously reported by that sensor,
   otherwise `400`.
3. The reported interface must be up, otherwise `400`.
4. The backend stores `DesiredInterfaceId`, the timestamp, and the acting user
   ID, writes an audit entry, and returns the updated `SensorResponse`.
5. On the next heartbeat, the Agent receives the desired ID and validates it
   against its own current enumeration before restarting capture.

The backend cannot execute commands, change a firewall, or choose an arbitrary
device path. `AllowRemoteInterfaceSelection=false` disables the request channel.

### 4.4 Capture endpoints

#### `GET /api/capture/interfaces`

Returns the latest Agent-reported capture readiness and interface inventory.
`agentAvailable` is true only when the latest sensor has a heartbeat within
`max(15, IdsSettings:HeartbeatTimeoutSeconds)`. The response includes
`lastHeartbeatAtUtc`, `heartbeatAgeSeconds`, `heartbeatIsCurrent`, `hostName`,
`agentVersion`, `engine`, `engineVersion`, `captureStatus`, `monitoringMode`,
`lastError`, `lastErrorAtUtc`, `captureCapableInterfaceCount`, and
`interfaces`. The returned interface list includes interfaces reported as up or
capture-capable; clients must still require both up and capture-capable for a
new capture. Nullable metadata stays null when the Agent has not reported it.

#### `POST /api/capture/jobs`

Requires `Admin` or `SecurityAnalyst`. Request:

```json
{
  "interfaceId": "\\Device\\NPF_{...}",
  "durationSeconds": 60,
  "maxBytes": 26214400,
  "filter": "tcp port 443"
}
```

Validation and behavior:

- An online Agent is required; none returns `503`.
- `interfaceId` must be non-empty, at most 300 characters, and match an
  interface in the latest heartbeat inventory (case-insensitive). It must be
  reported up and capture-capable; otherwise `400`.
- `durationSeconds` defaults to 60 and is clamped to 5 through
  `ArtifactStorage:MaxCaptureDurationSeconds` (default 600); a request value
  above the configured maximum returns `400`.
- `maxBytes` defaults to 25 MiB; `0` uses `ArtifactStorage:MaxCaptureBytes`
  (default 100 MiB). Values below 64 KiB or above the configured maximum return
  `400`.
- `filter` is optional, trimmed to null when empty, at most 256 characters, and
  rejects control characters and `"`, `'`, `` ` ``, `;`, `|`, `&`, `<`, `>`,
  `$`.
- At most `ArtifactStorage:MaxConcurrentCapturesPerSensor` (minimum 1, default
  1) `Pending`/`Running` jobs per sensor; another returns `409`.

Returns `200` `CaptureJobResponse` with `id`, `sensorId`, `interfaceId`,
`interfaceName`, `filter`, `maxDurationSeconds`, `maxBytes`, `status`,
`stopRequested`, `createdAt`, `startedAt`, `completedAt`, `lastProgressAt`,
`bytesWritten`, `error`, and `artifactId`. Audited as `StartPacketCapture`.

#### `GET /api/capture/jobs` and `GET /api/capture/jobs/{id}`

`GET /api/capture/jobs` returns the requesting account's latest 50 capture jobs
as a plain array. `GET /api/capture/jobs/{id}` returns one owned job or `404`.

#### `POST /api/capture/jobs/{id}/stop`

Requires `Admin` or `SecurityAnalyst`. For an owned job:

- `Pending` becomes `Cancelled` immediately with `completedAt` set and
  `stopRequested=true`;
- `Running` sets `stopRequested=true` and leaves the job active until the
  Agent reports completion/failure;
- terminal jobs are returned unchanged.

Returns `200` `CaptureJobResponse`, or `404` when missing/not owned. Audited as
`StopPacketCapture`. Stale cleanup marks `Pending` jobs older than 5 minutes
`Failed`, and `Running` jobs with no progress for more than
`max(120, MaxCaptureDurationSeconds + 120)` seconds `Failed`.

### 4.5 Artifact endpoints

`ArtifactResponse` contains `id`, `kind` (`Upload` or `Capture`), `fileName`
(display name), `sizeBytes`, `sha256`, `createdAt`, capture metadata (`sensorId`,
`interfaceName`, `captureFilter`, `captureStartedAtUtc`,
`captureCompletedAtUtc`, `captureJobId`), latest analysis summary
(`latestAnalysisJobId`, `analysisStatus`, `analysisError`, `alertCount`,
`highCount`, `mediumCount`, `lowCount`, `analyzedAtUtc`). All endpoints are
scoped to the requesting account.

#### `GET /api/artifacts`, `GET /api/artifacts/paged`, `GET /api/artifacts/{id}`

- `GET /api/artifacts` returns the account's latest 200 artifacts as a plain
  array.
- `GET /api/artifacts/paged?page=1&pageSize=25&kind=Upload` returns a
  `PagedResponse<ArtifactResponse>`. `page` is at least 1; `pageSize` is clamped
  1-100. `kind`, when present, must be `Capture` or `Upload`
  (case-insensitive); anything else returns `400`.
- `GET /api/artifacts/{id}` returns one owned artifact or `404`.

#### `POST /api/artifacts`

Requires `Admin` or `SecurityAnalyst`. Authenticated multipart upload with the
file in field `file`, under the global 320 MiB request/multipart limit:

- non-empty `.pcap` or `.pcapng` only; missing/empty files or other extensions
  return `400`;
- the first 64 bytes are validated (PCAP magic/version 2/snaplen 1 byte-16 MiB;
  PCAPNG section header block length 28 bytes-64 MiB and a multiple of 4), and
  the extension must match the detected format; invalid files return `400`;
- `ArtifactStorage:MaxUploadBytes` defaults to 256 MiB and
  `MaxUserStorageBytes` defaults to 2 GiB. Exceeding the declared per-file
  limit or the per-user storage limit returns `413` with `{ "message": "..." }`;
  a streamed file that exceeds `MaxUploadBytes` during `SaveAsync` is wrapped
  as a validation error and returns `400`. Exceeding the 320 MiB transport
  ceiling is rejected before the action by the server request limit;
- files are stored with generated names, SHA-256 is computed while streaming,
  and the display filename is sanitized but never used as a path.

Returns `200` `ArtifactResponse`. Audited as `UploadCaptureArtifact`.

#### `DELETE /api/artifacts/{id}`

Requires `Admin` or `SecurityAnalyst`. Returns `204` and deletes the artifact,
its analysis jobs and results, and the stored file; related capture jobs have
`artifactId` cleared. Returns `404` when the artifact is missing/not owned, and
`409` while an analysis job for it is `Queued`, `Pending`, or `Processing`.
Audited as `DeleteCaptureArtifact`.

### 4.6 Offline analysis endpoints

#### `GET /api/analysis/capabilities`

Returns:

```json
{
  "maxUploadBytes": 268435456,
  "maxUserStorageBytes": 2147483648,
  "retentionDays": 30,
  "maxCaptureDurationSeconds": 600,
  "maxCaptureBytes": 104857600,
  "maxConcurrentCapturesPerSensor": 1,
  "maxTransportBytes": 335544320,
  "supportedFormats": ["pcap", "pcapng"]
}
```

`maxTransportBytes` is the 320 MiB multipart transport ceiling; it applies
before the per-file and per-user limits.

#### `GET /api/analysis/availability`

Returns read-only Agent and offline-analysis availability for the Analyze
workspace:

- `agentAvailable`, `sensorId`, `sensorName`, `agentStatus`, `sensorStatus`,
  `hostName`, `agentVersion`, `lastHeartbeatAtUtc`, `heartbeatAgeSeconds`,
  `heartbeatIsCurrent`, `engine`, `engineVersion`;
- `engineReady` — true only when `agentAvailable` is true and the Agent has
  reported a non-empty `engineVersion`;
- `engineMessage`, `message`, `checkedAtUtc`;
- `queuedJobCount`, `pendingJobCount`, `processingJobCount` — active analysis
  jobs for the requesting account by status, independent of Agent liveness.

Queueing a job does not require an online Agent; the job waits in `Queued`.
Live engine/capture health is reported separately and offline analysis does not
require a live capture or an Npcap adapter.

#### `POST /api/analysis/jobs`

Requires `Admin` or `SecurityAnalyst`. Request:
`{ "artifactId": "<guid>" }`. Returns `200` `AnalysisJobResponse` without the
`Result` payload.

- Invalid/missing `artifactId` returns `400`.
- An artifact that does not exist or is not owned returns `404`; a missing
  stored file returns `400`.
- If the account already has a `Queued`, `Pending`, or `Processing` job for
  the artifact, the existing active job is returned without creating a second
  attempt.
- Otherwise a `Queued` job is stored with progress
  `Waiting for a Windows Agent to claim the job.` and audit event
  `StartOfflineAnalysis`.

#### `GET /api/analysis/jobs/paged`

Query parameters: `page` (minimum 1), `pageSize` (clamped 1-100, default 25),
`status` (optional), and `artifactId` (optional GUID filter). Returns
`PagedResponse<AnalysisJobResponse>` without `Result` payloads. `status`
matches, case-insensitively, one of `Queued`, `Pending`, `Processing`,
`Completed`, `Failed`, `Cancelled`, plus `Active` (Queued/Pending/Processing)
and `CancelRequested` (active jobs with `CancelRequested=true`). Invalid values
return `400`.

#### `GET /api/analysis/jobs` and `GET /api/analysis/jobs/{id}`

- `GET /api/analysis/jobs` returns the first 50 matching jobs for the account
  as a plain array (no `Result`).
- `GET /api/analysis/jobs/{id}` returns one owned job with `result` populated
  from the sanitized stored result, or `404`.

`AnalysisJobResponse` fields: `id`, `artifactId`, `fileName`,
`fileSizeBytes`, `sha256`, `status`, `progressMessage`, `error`, `engine`,
`engineVersion`, `cancelRequested`, `isActive` (true for
`Queued`/`Pending`/`Processing`), `canCancel` (active and not already
cancellation-requested), `createdAt`, `startedAt`, `completedAt`, `alertCount`,
`highCount`, `mediumCount`, `lowCount`, and `result` (detail/cancel/complete
only).

#### `POST /api/analysis/jobs/{id}/cancel`

Requires `Admin` or `SecurityAnalyst`. Returns `200` `AnalysisJobResponse`
(detail shape, including `result` when present), `404` when missing/not owned,
and `409` for an already terminal job:

- `Queued` → `Cancelled` immediately with `cancelRequested=true` and progress
  `Cancelled before an Agent claimed the job.`
- `Pending`/`Processing` → first request sets `cancelRequested=true` and
  progress `Cancellation requested. Waiting for the Agent to stop Suricata.`;
  the job stays active until the Agent confirms cancellation or cleanup
  resolves it;
- if cancellation is accepted before an Agent completion commits, cancellation
  wins: the late completion receives `409` and no result is stored.

Audited as `CancelOfflineAnalysis`. Queueing stale jobs are failed after two
days; active `Processing`/`Pending` jobs are failed (or cancelled when
requested) after `max(AnalysisTimeoutSeconds, MaxAgentAnalysisTimeoutSeconds) +
AnalysisStaleGraceSeconds` (3900 seconds by default). See
[OfflineAnalysis](OfflineAnalysis.md) for the full lifecycle and sanitization
contract.

## 5. Alert representation and realtime delivery

A stored IDS alert is a normal `Alert` row. The existing alert APIs and
`AlertResponseMapper` expose it with optional IDS identity fields:

| Field | IDS meaning |
| --- | --- |
| `Message` | Suricata `alert.signature` |
| `RuleId` | Suricata signature ID |
| `SnortRule` | `gid:sid:rev` compatibility string |
| `Engine` | `suricata` |
| `EngineVersion` | Engine version reported by the Agent |
| `SensorId`, `SensorName` | Originating sensor |
| `Category` | Suricata `alert.category` |
| `CommunityId`, `FlowId` | EVE flow identity |
| `ApplicationProtocol` | EVE app protocol |
| `IngestedAt` | Backend ingestion time |
| `Severity` | `1 -> High`, `2 -> Medium`, `3 -> Low`, other/null -> `Info` |

`PacketNumber`, `PacketLength`, and `Direction` are not provided by the
normalized IDS event and default to zero or empty. Do not treat them as
meaningful for Suricata alerts.

After a new alert is persisted, `AlertNotificationService` sends the existing
SignalR event to all authenticated hub clients:

```text
Hub:    /hubs/alerts
Event:  NewAlert
Payload: AlertResponse
```

The same service also invokes the existing FCM notification path. A
notification failure is logged but does not roll back the stored alert.

## 6. Examples

Set variables:

```powershell
$base = 'https://netsentinel.example.local:7264'
$agentKey = '<agent key>'
$jwt = '<operator JWT>'
```

Ingest one alert:

```powershell
$body = @{
  sensorId = 'win-ids-01'
  agentVersion = '1.0.0'
  engine = 'suricata'
  engineVersion = '8.0.8'
  events = @(
    @{
      eventType = 'alert'
      timestamp = '2026-11-24T12:34:56.123456+0000'
      sourceIp = '<host-lan-ip>'
      sourcePort = 51515
      destinationIp = '8.8.8.8'
      destinationPort = 53
      protocol = 'UDP'
      applicationProtocol = 'dns'
      alert = @{
        gid = 1
        signatureId = 9000002
        rev = 1
        signature = 'NetSentinel validation DNS query'
        severity = 2
        action = 'allowed'
      }
    }
  )
} | ConvertTo-Json -Depth 8

Invoke-RestMethod "$base/api/ids/events" `
  -Method Post `
  -Headers @{ 'X-Ids-Api-Key' = $agentKey } `
  -ContentType 'application/json' `
  -Body $body
```

Read status:

```powershell
Invoke-RestMethod "$base/api/ids/status" `
  -Headers @{ Authorization = "Bearer $jwt" }
```

Request an interface:

```powershell
Invoke-RestMethod "$base/api/ids/sensors/win-ids-01/interface" `
  -Method Put `
  -Headers @{ Authorization = "Bearer $jwt" } `
  -ContentType 'application/json' `
  -Body (@{ interfaceId = '\Device\NPF_{...}' } | ConvertTo-Json)
```

Upload a capture and start offline analysis (operator JWT):

```powershell
$artifact = Invoke-RestMethod "$base/api/artifacts" `
  -Method Post `
  -Headers @{ Authorization = "Bearer $jwt" } `
  -Form @{ file = Get-Item '.\capture.pcap' }

$job = Invoke-RestMethod "$base/api/analysis/jobs" `
  -Method Post `
  -Headers @{ Authorization = "Bearer $jwt" } `
  -ContentType 'application/json' `
  -Body (@{ artifactId = $artifact.id } | ConvertTo-Json)

# Poll the detail endpoint for the sanitized result.
Invoke-RestMethod "$base/api/analysis/jobs/$($job.id)" `
  -Headers @{ Authorization = "Bearer $jwt" }

# Optional: cancel an active job.
Invoke-RestMethod "$base/api/analysis/jobs/$($job.id)/cancel" `
  -Method Post `
  -Headers @{ Authorization = "Bearer $jwt" }
```

## 7. Status codes

| Code | Meaning |
| --- | --- |
| `200` | Request processed. Inspect the body for per-event rejections, duplicates, paging fields, or job state. |
| `204` | Success with no content (`204` from Agent claim when nothing is queued; Agent capture/analysis fail or cancellation report; artifact deletion). |
| `400` | Batch or field validation failed; invalid capture file/format, invalid paging filter/status, capture request validation, or invalid/oversized analysis result; see `message` |
| `401` | Missing/invalid Agent key or missing/invalid JWT |
| `403` | Authenticated user lacks `Admin`/`SecurityAnalyst` for a role-gated action |
| `404` | Sensor, capture job, artifact, analysis job, or analysis source not found or not owned by the requesting account |
| `409` | Conflict: concurrent capture limit, deleting an artifact with an active analysis job, cancelling/ completing an already-terminal job, wrong-sensor Agent progress/completion, or cancellation accepted before result completion |
| `413` | Request exceeds transport/request limit (8 MiB events or 320 MiB artifact transport) or upload exceeds the per-file/per-user quota |
| `429` | Rate limit exceeded; retry with backoff |
| `500` | Backend failure; review backend logs |
| `503` | Backend Agent endpoint key is not configured, or no online Agent is available to start a capture |

## 8. Compatibility notes

- The existing Snort ingestion path remains available at `/api/snort/*`. It is
  separate from `/api/ids/*` and is not a second alert store; both paths write to
  `Alerts`.
- The Flutter client translates its `/api/v1/*` prefix to `/api/*`. IDS calls
  therefore reach `/api/ids/status`, `/api/ids/sensors/{sensorId}/interface`,
  and the capture/artifact/analysis routes at `/api/capture/*`,
  `/api/artifacts/*`, and `/api/analysis/*`.
- Historical Snort rows have `Engine="snort"` and null IDS identity fields.
  Clients must tolerate null `SensorId`, `SensorName`, `EngineVersion`,
  `RuleId`, `Category`, `CommunityId`, `FlowId`, `ApplicationProtocol`, and
  `IngestedAt`.
- Offline-analysis results are stored separately and are never inserted into
  `Alerts` or delivered through SignalR/FCM. Only the job detail, cancel, and
  completion responses include `result`.
- Legacy list endpoints (`GET /api/artifacts`, `GET /api/capture/jobs`,
  `GET /api/analysis/jobs`, `GET /api/ids/*` lists) keep their plain-array
  shapes and existing caps (200, 50, and 50 respectively); paged endpoints are
  additive.
- The global 320 MiB Kestrel/multipart limit applies to artifact uploads;
  `POST /api/ids/events` keeps its explicit 8 MiB limit. Per-file and per-user
  quotas are enforced independently and reported through capabilities.
- The Agent API is versionless. Additive fields are safe; removing or renaming a
  field requires a coordinated Agent and backend release.

