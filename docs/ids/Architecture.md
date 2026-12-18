# Architecture

## 1. Purpose

The Windows IDS path adds a supported detection pipeline to NetSentinel without
replacing the existing backend, alert storage, notification system, or Flutter
client. It is deliberately narrow:

- detect on a Windows host or on one explicitly chosen capture interface;
- preserve alerts durably across engine, network, and backend outages;
- authenticate every Agent-to-backend request;
- expose truthful health information instead of inferring success from a
  running process;
- keep detection separate from response; and
- analyze stored PCAP captures offline through an operator-triggered workflow
  without moving packet parsing or engine execution into the backend.

## 2. Runtime topology

```mermaid
flowchart LR
    subgraph Host["Windows IDS host"]
        NIC["Npcap capture<br/>(one interface)"]
        SUR["Suricata 8.x<br/>IDS mode"]
        EVE["eve.json<br/>rotating output"]
        AGENT["NetSentinel.WindowsAgent<br/>Windows Service"]
        OUTBOX[("SQLite outbox<br/>outbox.db")]
        STATE["Agent logs, checkpoint,<br/>interface selection"]

        NIC --> SUR
        SUR --> EVE
        EVE --> AGENT
        AGENT --> OUTBOX
        AGENT --> STATE
    end

    subgraph Backend["Existing NetSentinel backend"]
        API["ASP.NET Core API<br/>/api/ids/*"]
        DBC[("SQL Server<br/>Sensors + Alerts")]
        HUB["SignalR AlertHub<br/>NewAlert"]
        FCM["FCM notification"]
        OLD["Existing Snort watcher<br/>alert_json.txt"]
    end

    FLUTTER["Flutter client<br/>Snort & Alerts page"]

    AGENT -- "HTTPS + X-Ids-Api-Key<br/>events, heartbeat" --> API
    API --> DBC
    API --> HUB
    API --> FCM
    OLD --> API
    HUB --> FLUTTER
    FLUTTER -- "JWT REST + SignalR" --> API
```

The Agent is the only component that talks to Suricata and Npcap. Npcap and
Suricata do not expose network services. The backend is the only component that
writes alerts and sensor state to SQL Server.

### 2.1 Offline analysis topology

Offline analysis reuses the same components and authentication boundary without
touching the live alert pipeline:

```mermaid
flowchart LR
    subgraph App["Flutter Analyze workspace"]
        UI["Capture / Upload / History"]
    end

    subgraph Backend["NetSentinel backend"]
        API["JWT API<br/>/api/capture, /api/artifacts, /api/analysis"]
        AAPI["Agent API<br/>/api/agent/*"]
        DB[("SQL Server<br/>CaptureJobs, CaptureArtifacts,<br/>AnalysisJobs, AnalysisResults")]
        FILES[("ArtifactStorage<br/>generated names")]
        RET["ArtifactRetentionService"]
    end

    subgraph Host["Windows Agent"]
        CW["CaptureWorkerService"]
        AW["OfflineAnalysisWorkerService"]
        RUN["SuricataOfflineRunner<br/>fixed -r -c -l"]
        EVE["EveOfflineAnalyzer<br/>bounded projection"]
        WORK[("AnalysisWork/jobGuid<br/>input + output")]
    end

    SUR["Suricata 8.0.8<br/>offline PCAP mode"]
    ALERTS["Alerts / AlertHub / FCM<br/>not written by offline results"]

    UI -- "JWT REST" --> API
    API --> DB
    API --> FILES
    RET --> DB
    RET --> FILES
    CW -- "X-Ids-Api-Key" --> AAPI
    AW -- "X-Ids-Api-Key" --> AAPI
    AAPI --> DB
    AAPI --> FILES
    CW --> WORK
    AW --> WORK
    AW --> RUN --> SUR --> WORK --> EVE --> AW
    API -. "live alerts only" .-> ALERTS
```

The backend never parses PCAP, executes Suricata, or captures packets. The
Agent downloads a source capture into an isolated per-job directory, runs
Suricata offline with fixed arguments, projects the isolated EVE log onto a
bounded payload-free contract, and uploads only the sanitized result. The
backend re-allowlists, re-serializes, and stores the result in
`AnalysisResults`; results never enter `Alerts`, SignalR, FCM, topology, or
live-monitoring state. Live monitoring and live capture remain separate from
offline analysis, and queueing an offline job does not require an online Agent.

## 3. Components

### 3.1 Suricata

- Windows x64 build, tested with **8.0.8**.
- Live mode runs in IDS mode with one `-i <Npcap device>` interface.
- Offline mode is invoked only by the Agent with fixed arguments
  `-r <pcap> -c <config> -l <isolated output directory>`; no live interface,
  shell, or service control is used.
- Loads the generated `suricata.yaml`, writes `eve.json`, `fast.log`,
  `stats.log`, and `suricata.log` under the configured log directory.
- The Agent validates the configuration with `suricata -T` before start and
  restarts the process with bounded backoff if it exits unexpectedly.
- Rules are detection-only. The starter rules cover ICMP echo and a reserved
  `.invalid` DNS query; imported rules are not converted to drop/reject.

### 3.2 NetSentinel.WindowsAgent

A .NET 10 Worker Service, runnable as a console process in development and as
the Windows service `NetSentinelWindowsAgent` in production.

| Service | Function |
| --- | --- |
| `EngineSupervisorService` | Resolves Suricata, validates config, selects interface, starts/stops the engine, applies config backoff, reports engine state |
| `EveIngestionService` | Reads complete EVE lines, parses them, records capture evidence, queues alert events, commits the checkpoint after durable enqueue |
| `EventDeliveryService` | Sends batches to the backend, retries transient failures, dead-letters permanent ones, cleans retained rows |
| `HeartbeatService` | Sends authenticated status every 15 seconds and applies only Agent-validated interface requests |
| `CaptureWorkerService` | Claims capture jobs, validates the requested adapter against fresh enumeration, captures with Npcap, reports progress/stop, uploads the PCAP artifact |
| `OfflineAnalysisWorkerService` | Claims offline jobs, downloads the source, verifies size/SHA-256, runs Suricata offline in an isolated work directory, reports progress/cancellation, uploads the sanitized result, cleans work directories |

Supporting components:

- `EveJsonReader`: incremental reader with file-identity rotation detection,
  truncation handling, and a durable byte checkpoint.
- `SqliteEventQueue`: unique-fingerprint outbox with pending, delivered, and
  dead-letter states.
- `BackendClient`: one long-lived `HttpClient` for live delivery/heartbeat plus
  authenticated capture/analysis claim, progress, source download, completion,
  failure, cancellation, and artifact upload calls; API key in the
  `X-Ids-Api-Key` header; TLS validation never disabled; maps HTTP outcomes to
  retryable/permanent/authentication failures.
- `SuricataOfflineRunner`: fixed-argument offline Suricata execution
  (`-r`, `-c`, `-l`), no shell or live `-i`, timeout enforcement, and
  process-tree kill on timeout/cancellation.
- `EveOfflineAnalyzer`: streams the isolated EVE log into a bounded,
  payload-free analysis result; raw EVE lines are never retained or uploaded.
- `AgentSecretProvider`: explicit config, then
  `NETSENTINEL_IDS_API_KEY`, then a DPAPI-protected key file.
- `AgentState`: derives `Running`/`Degraded` and
  `Capturing`/`Stale`/`NoCaptureEvidence` from observed evidence rather than
  process existence alone.
- `NetworkInterfaceManager`: enumerates capture-capable interfaces, validates
  remote requests, persists the chosen interface, falls back when an interface
  disappears.
- `RulesetVersionProvider`: deterministic hash of local `.rules` files so the
  backend can display a stable ruleset identifier.

### 3.3 Backend

The existing ASP.NET Core API was extended, not duplicated:

- `IdsController` exposes live Agent ingestion/heartbeat and operator status and
  interface endpoints.
- `IdsService` validates, normalizes, fingerprints, and persists alerts.
- `Alert` gains optional IDS identity fields; historical Snort rows default to
  `Engine="snort"`.
- `Sensor` represents one Agent installation and its heartbeat/health state.
- `AgentController` exposes the Agent-only capture/offline-analysis endpoints
  (`/api/agent/captures/*`, `/api/agent/analysis/*`) using the shared
  `X-Ids-Api-Key`; it never accepts JWT and performs no shell/filesystem
  execution on the backend.
- `CaptureController`/`CaptureService` own authorized live-capture jobs and
  Agent coordination; the backend never captures packets.
- `ArtifactsController`/`ArtifactService`/`ArtifactStorage` own multipart
  uploads, header validation, generated storage names, per-account quotas and
  ownership, and deletion; user filenames are display metadata only.
- `AnalysisController`/`AnalysisService` own offline job creation, paging and
  filters, cancellation, stale cleanup, and result sanitization; results are
  never inserted into `Alerts`.
- `ArtifactRetentionService` cleans stale jobs, expired artifacts/files and
  their job/result history, and temporary files on a 30-minute cadence after a
  1-minute startup delay.
- `AlertNotificationService` is reused for live alerts only, so a newly stored
  IDS alert emits the existing SignalR `NewAlert` event and FCM notification;
  offline analysis results never trigger it.
- The existing `SnortController`, Snort watcher, alert query API, incident
  correlation, and manual response features are untouched.

### 3.4 Database

Migration `20261124103840_AddIdsSensorIntegration`:

- adds `Sensors`;
- adds IDS identity fields to `Alerts` (`SensorId`, `Engine`, `EngineVersion`,
  `ExternalEventId`, `EventFingerprint`, `CommunityId`, `FlowId`,
  `SignatureId`, `SignatureRevision`, `Category`, `ApplicationProtocol`,
  `IngestedAt`);
- adds a filtered unique index on `EventFingerprint`;
- adds a foreign key from `Alerts.SensorId` to `Sensors.Id` with `SET NULL`.

The `Sensors.SensorId` business key is unique. `InterfacesJson` stores the last
reported interface inventory (sanitized and bounded).

Capture/offline-analysis schema (from the existing `AddCaptureAndAnalysis`
schema) stores `CaptureJobs`, `CaptureArtifacts`, `AnalysisJobs`, and
`AnalysisResults`. No new database migration was added for the
offline-analysis remediation; timeout, stale, retention, quota, and transport
limits are configuration-only over that schema.

### 3.5 Flutter client

The existing Snort & Alerts page remains and is extended rather than replaced
for live sensor status. It displays:

- an IDS overview card for overall status and online count;
- per-sensor cards with engine, capture, queue, and heartbeat state;
- a details sheet with diagnostics, ruleset hash, counters, and last error;
- interface selection for users with the appropriate role, limited to the
  interfaces the Agent reported.

The Analyze workspace (`lib/features/analyze/`) provides three views —
Capture, Upload, and History:

- **Capture** shows honest Agent availability and adapters reported up and
  capture-capable, with duration/size options derived from capabilities; it
  starts/stops capture jobs through the backend.
- **Upload** selects `.pcap`/`.pcapng`, validates extension/non-empty/size
  limits (`min(maxUploadBytes, maxTransportBytes)`), streams with real byte
  progress, and supports cancelling only that upload through a dedicated HTTP
  client. When app-constructed it shares `ApiClient`'s backend URI,
  authorization, session generation, and at-most-one refresh-and-retry; the
  legacy `baseUrl`/`tokenProvider` path is retained for tests.
- **History** pages stored artifacts and analysis attempts (page size 20),
  filters kinds and statuses, retries analysis as a new attempt, cancels
  active jobs, deletes artifacts, and opens result details that poll every 3
  seconds while active.

The API client translates the app's `/api/v1/*` route prefix to the backend's
`/api/*`. IDS calls therefore reach `/api/ids/*`, `/api/capture/*`,
`/api/artifacts/*`, and `/api/analysis/*`.

## 4. Event flow

1. **Capture.** Npcap passes frames to Suricata on the selected interface.
2. **Detect.** Suricata evaluates rules and writes an EVE `alert` object.
3. **Tail.** `EveJsonReader` reads only complete newline-terminated lines. It
   keeps a byte checkpoint and detects replacement by file identity (volume
   serial + file index) or creation time.
4. **Normalize.** The Agent extracts the timestamp, 5-tuple, flow/community ID,
   application protocol, and alert metadata. It computes a deterministic
   fingerprint of the alert.
5. **Persist locally.** The normalized alert is inserted into SQLite with
   `INSERT OR IGNORE` on the unique fingerprint. A successful insert is durable
   before the EVE checkpoint advances.
6. **Deliver.** Batches of pending rows are posted to `/api/ids/events` with the
   Agent API key. Delivered rows are marked status 1; transient failures get
   exponential backoff; permanent validation failures become local dead
   letters. Pending events are never discarded to make room.
7. **Validate.** The backend enforces size, timestamp, IP, rule identity, and
   role limits. It recomputes the fingerprint itself; a client-supplied value
   is not trusted.
8. **Persist and notify.** New alerts are inserted into `Alerts`. The unique
   fingerprint index makes races safe. New rows trigger the existing SignalR
   and FCM path.
9. **Report.** The heartbeat reports engine version, capture evidence, packet
   and drop counters, queue depth/capacity, ruleset hash, and interface
   inventory. The backend marks a sensor offline if no heartbeat arrives within
   90 seconds by default.

### 4.1 Offline analysis flow

Offline analysis shares the Agent authentication boundary and SQL Server, but
its flow is isolated from the live alert path:

1. **Store a capture.** An authorized operator uploads `.pcap`/`.pcapng`
   through `POST /api/artifacts` (validated header, generated storage name,
   SHA-256, per-file 256 MiB and per-user 2 GiB quotas, 320 MiB transport
   ceiling), or the Agent completes a live capture job and uploads the PCAP as
   a `Capture` artifact.
2. **Queue analysis.** `POST /api/analysis/jobs` creates a `Queued` job for an
   owned artifact, or returns the existing active job; queueing does not need
   an online Agent or live capture. Audit records the request.
3. **Claim.** The Agent polls `POST /api/agent/analysis/claim`. The backend
   marks the oldest `Queued` job `Processing`, records `SensorId`/`StartedAt`,
   and returns the original filename, size, and SHA-256. A missing stored file
   fails the job and the claim loop skips it.
4. **Download.** The Agent creates isolated
   `<DataRoot>/AnalysisWork/<jobGuidN>/input|output` directories, verifies
   non-empty size and SHA-256, and downloads the source through the
   authenticated range-capable source endpoint. The sanitized local filename
   is used only on disk; the original filename is passed to the result as
   `sourceFile.name`.
5. **Run offline.** `SuricataOfflineRunner` runs Suricata 8.0.8 with fixed
   arguments `-r <pcap> -c <config> -l <outputDir>`, no shell, no live `-i`.
   Timeout (30-3600 s, default 300) and cancellation kill the process tree.
   Progress is reported at key stages and every 5 seconds during the run;
   responses carry `cancelRequested`.
6. **Project EVE.** `EveOfflineAnalyzer` streams only the isolated `eve.json`
   up to `MaxEveBytes` (default 256 MiB), skips malformed/partial lines, and
   produces a bounded payload-free result: max 500 findings by default, top 20
   talkers, up to 50 names per category, 20,000 tracked unique addresses per
   direction, 5,000 tracked talkers, 2,000 tracked names per category, plus
   notes for missing/truncated/timed-out data. Raw EVE, payloads, and file
   samples are never uploaded.
7. **Sanitize and store.** The Agent posts the result to
   `/api/agent/analysis/{id}/complete`. The backend re-allowlists every field,
   normalizes IPs/ports/timestamps/names, enforces a 16 MiB raw payload cap
   (2x limit) and an 8 MiB serialized result cap, and writes
   `AnalysisResults`. No row enters `Alerts` and no SignalR/FCM event is sent.
8. **Cancellation race.** Creation, cancel, claim, complete, fail, and
   cancellation reporting share a static `LifecycleGate`. If cancellation is
   accepted before completion commits, cancellation wins: the job is persisted
   as `Cancelled` with no result and the late completion receives `409`. The
   Agent treats `409` from complete/cancelled as terminal rather than `Failed`.
9. **Cleanup and retention.** Processing/Pending jobs with no progress past
   `max(AnalysisTimeouts)+grace` (3900 s default) fail or become cancelled;
   `Queued` jobs older than two days fail; artifacts older than 30 days are
   deleted with their jobs/results/files unless an active job exists;
   temporary files older than one day and Agent work directories older than
   24 hours are cleaned. Results are read only through owned artifact/job
   endpoints and the result sheet.

## 5. Idempotency and duplicate handling

The backend fingerprint is SHA-256 over this newline-separated canonical form:

```text
sensorId (lowercase)
engine (lowercase)
timestamp (UTC, round-trip "O")
eventType (lowercase)
flowId
communityId (lowercase)
sourceIp
sourcePort
destinationIp
destinationPort
protocol (lowercase)
signatureId
revision
```

The hash is 64 lowercase hex characters. It is stored in `Alerts.EventFingerprint`
under a filtered unique index. Duplicate delivery therefore has three layers of
protection:

1. SQLite unique fingerprint on the local outbox;
2. pre-insert lookup of existing fingerprints on the backend; and
3. database unique constraint if two requests race.

Verified replay behavior (historical 2026-11-26 alert-path verification): the
first request returned `alertsStored=1`, `duplicates=0`; the second returned
`alertsStored=0`, `duplicates=1`; exactly one row existed (development alert ID
177). The 2026-12-17 offline-analysis E2E verification ran against an isolated
temporary database and did not modify this baseline.

## 6. Health model

The Agent does not equate "process exists" with "capturing."

| Agent-derived status | Meaning |
| --- | --- |
| `Starting` | Engine is starting or validating configuration |
| `Running` | Engine is running and capture evidence was seen within 90 seconds |
| `Degraded` | Engine is running but capture evidence is missing or stale |
| `Stopped` | Engine is intentionally stopped or not running |
| `Error` | Engine start/validation failed, or it exited unexpectedly |

| Capture status | Meaning |
| --- | --- |
| `Capturing` | Non-stats EVE event, or increasing kernel packet count, within 90 seconds |
| `NoCaptureEvidence` | Engine running but no capture evidence yet |
| `Stale` | Last evidence is older than 90 seconds |
| `Starting` / `Stopped` | Follows engine state |

The backend reports a sensor offline when the last heartbeat is older than
`IdsSettings:HeartbeatTimeoutSeconds` (minimum 15, default 90). Historical
`Status` remains visible with a `StatusReason` explaining that it is stale.

Offline-analysis availability is reported separately by
`GET /api/analysis/availability`. `engineReady` requires a current Agent
heartbeat and a reported Suricata version; it is advisory and does not require
live capture health or an Npcap adapter. A queued offline job remains queued
without an online Agent until claimed or cleaned up.

## 7. Failure and backpressure behavior

- **Backend unavailable:** delivery retries with exponential backoff (3-second
  base, 5-minute cap, jitter) and the outbox retains pending rows.
- **Authentication rejected:** events are retained and retried once per minute;
  the condition is surfaced in sensor error state. A corrected key is picked up
  on the next call.
- **Permanent validation failure:** the affected events are dead-lettered
  locally (30-day default retention), not deleted silently.
- **Queue full (100,000 pending) or database >= 512 MiB:** ingestion pauses and
  reports the condition. Unread EVE data remains on disk; no pending event is
  deleted to make room.
- **EVE rotation:** the Agent drains complete unread lines from the old file
  when possible, then opens the new file from byte 0.
- **EVE truncation:** if file length falls below the checkpoint, the reader
  restarts at byte 0.
- **Checkpoint write failure:** queued events are safe; a restart may replay,
  and backend fingerprints suppress duplicates.
- **Suricata crash:** restart with 5-second base backoff, 120-second cap, and a
  300-second retry after invalid configuration.
- **Interface removal:** the Agent validates the preferred/persisted interface
  before use and falls back to the best up, capture-capable interface.
- **Offline analysis failures:** missing/corrupt/oversized source files,
  Suricata failures/timeouts, missing EVE output, and result upload failures
  mark the job `Failed` with a bounded error unless cancellation was already
  accepted (which resolves to `Cancelled`). A `409` from result completion or
  cancellation reporting is treated as already-terminal, never `Failed`.
- **Offline analysis backpressure/retention:** the queue is the existing SQL
  Server job table with no new infrastructure. Queueing does not require an
  online Agent; stale jobs are resolved after 3900 seconds (active) or two days
  (`Queued`). Artifacts/files/jobs/results older than 30 days are removed unless
  an active job protects the artifact; temporary files older than one day and
  Agent work directories older than 24 hours are cleaned.

## 8. Trust boundaries

| Boundary | Control |
| --- | --- |
| Agent -> backend | HTTPS (HTTP only for explicit loopback dev), `X-Ids-Api-Key` compared in constant time, no TLS bypass; same key covers `/api/ids/*` and `/api/agent/*` |
| Operator -> interface endpoint | JWT plus `Admin` or `SecurityAnalyst` role |
| Operator -> capture/artifact/analysis endpoints | JWT plus role for mutations; ownership scoping for reads/deletes; uploads validated and stored under generated names |
| Backend -> database | Existing EF Core/SQL Server connection and parameters |
| Backend -> artifact storage | Configured root with environment expansion; generated names; containment re-checked on resolve/delete; quotas before/during streaming |
| Agent -> Suricata | Local process with validated executable/config paths; fixed `-r -c -l` argument list for offline runs; no shell or live interface in offline mode |
| Agent -> Npcap | Local capture; interface IDs must be enumerated by the Agent itself |
| Agent -> offline source/result | Shared Agent key; source only while job is `Processing` for that sensor; result re-allowlisted and size-capped by backend |
| Browser/mobile -> SignalR | Existing JWT authentication on `AlertHub`; offline results are never published there |

Remote interface selection is a request, not remote code execution. The backend
rejects identifiers the Agent has not reported; the Agent re-enumerates and
rejects identifiers that are missing, down, or not capture-capable.

## 9. Deliberate design decisions

- **Extend the alert system.** A second alert store, second SignalR hub, or
  parallel notification path would fragment investigations and was rejected.
- **SQLite outbox, not memory.** It survives process and host restarts.
- **Backend-computed fingerprints.** The Agent also computes one for local
  deduplication, but the backend never trusts the client value for identity.
- **Store only alert EVE events.** Flow/DNS/TLS/stats events prove liveness and
  support diagnostics; persisting all of them would add noise, volume, and
  privacy exposure without an alert workflow.
- **One interface per Agent.** Multi-interface or network-wide capture requires
  explicit topology design; silently claiming it would be misleading.
- **Detection-only.** No inline mode, drop rules, firewall rules, or automatic
  blocks are introduced by this pipeline.
- **Offline analysis stays off the alert path.** Uploaded and captured PCAPs
  are analyzed by the Agent's Suricata offline invocation and only a bounded,
  sanitized projection is stored for review; results are not alerts, SignalR
  events, notifications, or topology input.
- **Backend never executes the engine or parses PCAP.** It validates capture
  headers, stores bytes/quota state, queues jobs, and sanitizes results; the
  Agent remains the only execution boundary. No new queue infrastructure or
  database migration was introduced for the remediation; limits and cleanup
  are configuration-driven over the existing capture/analysis tables.
- **Serialized cancellation lifecycle.** A static lifecycle gate plus explicit
  Agent cancellation reporting gives a single terminal outcome when operator
  cancellation races completion; cancellation accepted before completion wins.
- **Isolated working directories.** Each offline job runs in a per-job
  input/output directory with a sanitized local filename; the original
  filename is kept only as result metadata.

## 10. Deployment boundaries and limits

- Agent and Suricata run on the monitored Windows host. This is not a remote
  sensor management platform.
- The backend can accept multiple sensors; each must have a unique stable
  `SensorId`.
- Agent queue capacity defaults: 100,000 pending events, 512 MiB database.
- Batch size defaults: 100 events, maximum accepted by backend: 500.
- Raw EVE line retention is capped at 64 KiB.
- Backend controller rate limit is 100 requests/minute per user or IP, and
  authentication is 20/minute per IP. A busy Agent batches events; persistent
  429 responses are retried. Size the Agent and backend together for high alert
  rates.
- Offline analysis limits default to a 256 MiB per-file upload, 2 GiB per-user
  storage, 30-day retention, 300-second Agent timeout (clamped 30-3600),
  3600-second maximum Agent timeout for backend staleness, 300-second stale
  grace (3900-second active stale threshold), 8 MiB stored sanitized result
  cap, and a global 320 MiB HTTP/multipart transport ceiling. The Agent runs at
  most one offline Suricata execution at a time; the live alert outbox and
  live engine supervisor are separate.
- Offline analysis verification used an isolated temporary database and a
  live-capture guard; mobile/iOS runtime, elevated production installation,
  production HTTPS, and load/capacity behavior remain unverified. No
  performance or throughput guarantee is made for a production network.

