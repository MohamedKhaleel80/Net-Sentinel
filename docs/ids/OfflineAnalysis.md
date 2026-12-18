# Offline Analysis (Analyze Workspace)

NetSentinel's Analyze workflow extends the existing backend and Flutter client
with stored capture artifacts and queued offline PCAP analysis. The Windows
Agent remains the only component that executes Suricata: it claims a job,
downloads the stored capture through an authenticated endpoint, runs Suricata
8.0.8 in offline PCAP mode with a fixed argument list, projects the isolated
EVE log into a bounded payload-free result, and uploads the result. The backend
validates, sanitizes, persists, and returns the result; it never executes
Suricata, parses PCAP, or starts packet capture.

Offline analysis results are stored in `AnalysisResults` and are **not** written
to `Alerts`, the SignalR `AlertHub`, FCM notifications, incidents, topology, or
any live-monitoring data. Live monitoring, live capture, and offline analysis
remain separate features.

Related documents: [API](API.md), [Architecture](Architecture.md),
[Configuration](Configuration.md), [Security](Security.md),
[Testing](Testing.md), and [Installation](Installation.md#update-rules).

## 1. Scope and non-goals

In scope:

- operator upload of `.pcap` and `.pcapng` files with per-file and per-account
  quotas;
- Agent-coordinated live capture jobs whose PCAP becomes a stored artifact
  (one Agent interface, already bounded);
- offline analysis job creation, paging, cancellation, timeout, and retention;
- isolated Agent execution of Suricata 8.0.8 offline (`-r`, `-c`, `-l`);
- bounded EVE parsing and sanitized result storage;
- detection-only managed-rule updates for Suricata.

Out of scope:

- backend packet parsing, packet capture, or execution of engine processes;
- new queue infrastructure (existing SQL Server job tables are used);
- live interface capture beyond one Agent-selected interface;
- drop/reject/IPS behavior, firewall changes, or automatic blocking;
- mobile/iOS release verification, elevated installation, or production TLS
  testing in the verification environment (see
  [Known limitations](#10-verification-limits)).

## 2. Components and data flow

| Component | Location | Responsibility |
| --- | --- | --- |
| Analyze workspace | `lib/features/analyze/` | Capture, upload, history, attempts, result details, cancel and retry |
| `CaptureController`, `CaptureService` | Backend | Authorized live capture jobs and Agent coordination |
| `ArtifactsController`, `ArtifactService`, `ArtifactStorage` | Backend | Upload validation, generated storage names, quotas, ownership, deletion |
| `AnalysisController`, `AnalysisService` | Backend | Analysis queue, paging/filtering, cancellation, stale cleanup, result sanitization |
| `AgentController` | Backend | Agent-only claim/progress/source/complete/fail/cancelled and capture endpoints |
| `ArtifactRetentionService` | Backend | Stale job cleanup and 30-day artifact/history retention |
| `CaptureWorkerService` | Agent | Claims capture jobs, captures with Npcap, uploads PCAP artifacts |
| `OfflineAnalysisWorkerService` | Agent | Claims analysis jobs, downloads source, runs Suricata, parses EVE, reports result |
| `SuricataOfflineRunner` | Agent | Fixed-argument offline Suricata execution with timeout and process-tree kill |
| `EveOfflineAnalyzer` | Agent | Bounded projection of isolated `eve.json` into the result contract |

```mermaid
flowchart LR
    subgraph Client["Flutter Analyze workspace"]
        UI["Capture / Upload / History"]
    end

    subgraph Backend["NetSentinel backend"]
        API["JWT API<br/>/api/capture, /api/artifacts, /api/analysis"]
        AGENTAPI["Agent API<br/>/api/agent/*"]
        DB[("SQL Server<br/>CaptureJobs, CaptureArtifacts,<br/>AnalysisJobs, AnalysisResults")]
        STORE[("ArtifactStorage<br/>generated filenames")]
        RET["ArtifactRetentionService"]
    end

    subgraph Host["Windows Agent"]
        CW["CaptureWorkerService"]
        AW["OfflineAnalysisWorkerService"]
        SR["SuricataOfflineRunner"]
        EVE["EveOfflineAnalyzer"]
        WORK[("AnalysisWork<br/>jobGuid/input + output")]
    end

    SUR["Suricata 8.0.8<br/>offline -r -c -l"]

    UI -- "JWT REST" --> API
    API --> DB
    API --> STORE
    RET --> DB
    RET --> STORE
    CW -- "X-Ids-Api-Key" --> AGENTAPI
    AW -- "X-Ids-Api-Key" --> AGENTAPI
    AGENTAPI --> DB
    AGENTAPI --> STORE
    CW --> WORK
    AW --> WORK
    AW --> SR
    SR --> SUR
    SUR --> WORK
    WORK --> EVE
    EVE --> AW
```

The backend stores artifact bytes under `ArtifactStorage` and job/result state
in SQL Server. The Agent downloads the source file through
`/api/agent/analysis/{id}/source`, writes it to an isolated per-job directory,
runs Suricata with an isolated output directory, and uploads only the projected
result. No EVE log, packet payload, or raw capture is uploaded as a result.

## 3. Artifact upload, validation, and storage

`POST /api/artifacts` accepts `multipart/form-data` with the file in field
`file`. It requires a user JWT with the `Admin` or `SecurityAnalyst` role.

### 3.1 Validation

- The file must be non-empty and its filename extension must be `.pcap` or
  `.pcapng` (case-insensitive); other extensions return `400`.
- `ArtifactStorage` validates the first 64 bytes using `CaptureFileValidator`:
  - **PCAP:** accepts little- and big-endian microsecond/nanosecond magic
    values, requires version 2, and requires a snapshot length from 1 byte
    through 16 MiB.
  - **PCAPNG:** requires a section header block with a valid byte-order magic,
    a block length from 28 bytes through 64 MiB, and a length that is a multiple
    of 4.
  - The supplied filename extension must match the detected format.
- Invalid or truncated capture headers return `400` with a message.
- Files are streamed to `<ArtifactStorage root>/temp/<guid>.upload` and moved
  to `<root>/users/<ownerUserId>/artifacts/<guid>.<pcap|pcapng>` only after
  validation. User-supplied names are never used as filesystem paths.
- The original filename is sanitized for display only: basename, control and
  illegal filename characters removed, length capped at 200 characters, and a
  generated fallback name when empty.
- SHA-256 is computed while streaming and stored with the artifact.

### 3.2 Quotas and transport limits

| Limit | Default | Source | Behavior |
| --- | --- | --- | --- |
| Per-file upload | 256 MiB | `ArtifactStorage:MaxUploadBytes` | `413` when declared length exceeds; an over-limit streamed body maps to `400` |
| Per-user storage | 2 GiB | `ArtifactStorage:MaxUserStorageBytes` | `413` when existing user bytes plus upload would exceed |
| HTTP/multipart transport | 320 MiB | Global Kestrel and form limits; `maxTransportBytes` capability | `413`/request rejection above the transport ceiling |
| Supported formats | `.pcap`, `.pcapng` | `AnalysisCapabilitiesResponse.SupportedFormats` | Other formats `400` |

`GET /api/analysis/capabilities` reports the configured per-file and per-user
limits, capture duration/byte/count limits, retention days, `maxTransportBytes`
(320 MiB), and `supportedFormats`. The global 320 MiB transport ceiling applies
to artifact uploads and Agent artifact transfers; `/api/ids/events` retains its
explicit 8 MiB request-size limit.

### 3.3 Ownership, history, and deletion

Artifacts are scoped to the owning account. `GET /api/artifacts` returns the
latest 200 (legacy list); `GET /api/artifacts/paged` supports `page` (minimum
1), `pageSize` (clamped 1-100, default 25), and `kind` (`Capture` or `Upload`,
case-insensitive; invalid `400`). Responses include capture metadata and the
latest analysis job status and counts. `GET /api/artifacts/{id}` also includes
`captureJobId` when the artifact came from a capture job.

`DELETE /api/artifacts/{id}` returns `204` and removes the artifact, all of its
analysis jobs/results, and the stored file; related `CaptureJobs.ArtifactId`
values are set to null. It returns `409` while an analysis job for the artifact
is `Queued`, `Pending`, or `Processing`. Upload and deletion are audited
(`UploadCaptureArtifact`, `DeleteCaptureArtifact`).

## 4. Live capture artifacts (summary)

`POST /api/capture/jobs` (JWT, `Admin`/`SecurityAnalyst`) queues a bounded live
capture on one Agent-reported interface:

- Requires a currently online Agent (latest heartbeat within
  `max(15, HeartbeatTimeoutSeconds)`); otherwise `503`.
- `interfaceId` must match the latest reported inventory and be up and
  capture-capable; otherwise `400`.
- `durationSeconds` defaults to 60, is clamped to 5 through the configured
  maximum (default 600), and a request above the configured maximum returns
  `400`.
- `maxBytes` defaults to 25 MiB in the request DTO; `0` means the configured
  `MaxCaptureBytes` (default 100 MiB). Values below 64 KiB or above the
  configured maximum return `400`.
- `filter` is optional, at most 256 characters, and rejects control characters
  and `"`, `'`, `` ` ``, `;`, `|`, `&`, `<`, `>`, `$`.
- At most `MaxConcurrentCapturesPerSensor` (default 1) `Pending`/`Running` job
  per sensor; another request returns `409`.

The Agent claims `Pending` jobs through `POST /api/agent/captures/claim`,
reports progress every three seconds by default (`Running` or `Failed`), honors
stop requests, and uploads the PCAP with `sensorId`, `sha256`, and `file`
(multipart ceiling 320 MiB; storage enforced at `job.MaxBytes + 2 MiB`). The
backend verifies the SHA-256 when supplied and stores the file as a `Capture`
artifact owned by the requesting operator. Operator stop marks a `Pending` job
`Cancelled` immediately and sets `StopRequested` on a `Running` job; stop and
start actions are audited (`StartPacketCapture`, `StopPacketCapture`).

Retention cleanup marks a capture job `Failed` when it stays `Pending` for more
than 5 minutes or `Running` with no reported progress for more than
`max(120, MaxCaptureDurationSeconds + 120)` seconds.

## 5. Analysis job lifecycle

### 5.1 Creation and listing

`POST /api/analysis/jobs` with `{ "artifactId": "<guid>" }` requires a user JWT
with `Admin` or `SecurityAnalyst`:

1. The artifact must exist and be owned by the requesting account (`404`
   otherwise), and its stored file must still exist (`400` otherwise).
2. If that account already has an active analysis job (`Queued`, `Pending`, or
   `Processing`) for the artifact, the existing job is returned without
   creating a second attempt. Creation and this duplicate check are serialized.
3. Otherwise a `Queued` job is inserted with progress message
   `Waiting for a Windows Agent to claim the job.` and audit event
   `StartOfflineAnalysis`. Queueing does **not** require an online Agent; the
   job remains `Queued` until claimed or cleaned up.

`GET /api/analysis/jobs/paged` supports:

- `page` (minimum 1) and `pageSize` (clamped 1-100, default 25);
- `status` — exact, case-insensitive one of `Queued`, `Pending`, `Processing`,
  `Completed`, `Failed`, `Cancelled`, plus `Active` (Queued/Pending/Processing)
  and `CancelRequested` (active with `CancelRequested=true`); invalid values
  return `400`;
- `artifactId` — optional filter to one artifact.

The legacy `GET /api/analysis/jobs` returns the first 50 matching jobs. Results
are scoped to the requesting account. `Result` is included only on
`GET /api/analysis/jobs/{id}`, cancel responses, and completion responses.
`IsActive` is true for `Queued`/`Pending`/`Processing`; `CanCancel` is true for
those statuses when cancellation has not already been requested.

Paged responses use the common envelope:

```json
{
  "items": [],
  "page": 1,
  "pageSize": 25,
  "totalCount": 0,
  "totalPages": 0,
  "hasNextPage": false
}
```

### 5.2 States and transitions

| Status | Meaning |
| --- | --- |
| `Queued` | Created; no Agent has claimed it. Cleanup fails it after two days. |
| `Pending` | Accepted by the schema/filter contract; the current claim path moves a job directly to `Processing` |
| `Processing` | Claimed by an Agent for a `sensorId`; source download, execution, and progress polling are active |
| `Completed` | Sanitized result stored; terminal |
| `Failed` | Timed out, stale, Agent-reported failure, or missing/corrupt source; terminal |
| `Cancelled` | Operator cancellation accepted and persisted; terminal; no stored result |

`CancelRequested` is a flag while the job is still active, not a terminal
status.

### 5.3 Agent claim, source download, and progress

- `POST /api/agent/analysis/claim` with `{ "sensorId": "..." }` returns the
  oldest `Queued` job (or `204` when none) and sets it to `Processing` with
  `SensorId`, `StartedAt`, and progress `Claimed by Agent. Downloading the
  capture file.`. Up to five queued jobs are inspected; a job whose stored
  file is missing is marked `Failed` and skipped.
- `GET /api/agent/analysis/{id}/source?sensorId=...` returns the stored PCAP
  only while the job is `Processing` and owned by that sensor, as
  `application/vnd.tcpdump.pcap` with range processing enabled. Other cases
  return `404`. The backend does not parse or alter the file.
- `POST /api/agent/analysis/{id}/progress` with `sensorId` and optional
  `message` (truncated to 500 characters) returns
  `{ "cancelRequested": true|false }`. A job not in `Processing` returns
  `cancelRequested=true`; an unknown or wrong-sensor job returns `409`.

### 5.4 Completion, failure, and cancellation report

`POST /api/agent/analysis/{id}/complete` accepts `sensorId`, optional
`engineVersion`, and a JSON object `result`. The backend:

1. Requires an object payload no larger than `2 * MaxAnalysisResultBytes`
   (16 MiB raw default) and deserializes it against the result contract.
2. Re-allowlists and re-serializes the sanitized payload and rejects a
   serialized result above `MaxAnalysisResultBytes` (8 MiB default).
3. Serializes lifecycle changes with the static `LifecycleGate`. If the job is
   already terminal it returns `409`. If `CancelRequested` was accepted before
   completion, it persists `Cancelled` (no result) and returns `409`. Otherwise
   it stores `AnalysisResults.ResultJson`, counts, `Engine="suricata"`, and
   `EngineVersion` (truncated to 50 characters), and marks the job `Completed`.

`POST /api/agent/analysis/{id}/fail` is idempotent for terminal jobs. If
`CancelRequested` is set, the outcome is persisted as `Cancelled`, not
`Failed`; otherwise the job becomes `Failed` with the error truncated to 2000
characters.

`POST /api/agent/analysis/{id}/cancelled` is sent by the Agent after it stops
Suricata for an accepted cancellation. A `Completed` or `Failed` job returns
`409`; an already `Cancelled` job returns `204` idempotently;
otherwise the job becomes `Cancelled` with `CancelRequested=true`.

### 5.5 Operator cancellation

`POST /api/analysis/jobs/{id}/cancel` (JWT, `Admin`/`SecurityAnalyst`) is
audited as `CancelOfflineAnalysis`:

- `Queued` → immediately `Cancelled` with `CancelRequested=true` and progress
  `Cancelled before an Agent claimed the job.`;
- `Pending`/`Processing` → sets `CancelRequested=true` once and progress
  `Cancellation requested. Waiting for the Agent to stop Suricata.`; the job
  remains active until the Agent reports cancellation or cleanup resolves it;
- any terminal status → `409`.

Cancellation, creation, claim, completion, failure, and cancellation reporting
share one static `LifecycleGate`. If cancellation is accepted before a
completion commits, cancellation wins and the late result becomes `409`
without being stored. The Agent treats `409` from completion as an
already-terminal outcome (for example operator cancellation) and does not turn
it into `Failed`.

## 6. Timeouts, cleanup, and retention

- **Agent timeout:** `OfflineAnalysis:TimeoutSeconds`, clamped 30-3600 seconds
  (default 300), applied by `SuricataOfflineRunner`. On timeout or cancellation
  the runner kills the Suricata process tree (`Kill(entireProcessTree: true)`).
- **Agent progress polling:** during a Suricata run the Agent reports progress
  every 5 seconds; the response carries `cancelRequested`.
- **Backend stale threshold:** active `Processing`/`Pending` jobs whose
  `StartedAt ?? CreatedAt` is older than
  `max(AnalysisTimeoutSeconds, MaxAgentAnalysisTimeoutSeconds) +
  AnalysisStaleGraceSeconds` are resolved. Defaults yield
  `max(300, 3600) + 300 = 3900` seconds. A job with `CancelRequested` becomes
  `Cancelled`; otherwise `Failed` with a timeout message.
- **Queued cleanup:** a `Queued` job older than two days becomes `Cancelled`
  when `CancelRequested` is set; otherwise `Failed` (`No Windows Agent claimed
  the analysis job within two days.`).
- **Artifact retention:** `ArtifactRetentionService` runs once after a 1-minute
  startup delay and every 30 minutes thereafter. With `RetentionDays > 0`
  (default 30), artifacts older than the cutoff are removed unless they have an
  active analysis job. Removing an artifact also deletes its analysis jobs and
  results, sets `CaptureJobs.ArtifactId` to null, and deletes the stored file.
  Temporary files under `<root>/temp` older than one day are removed.
- **Agent work-directory cleanup:** job directories older than
  `OfflineAnalysis:RetentionHours` (clamped 1-720, default 24) are cleaned at
  worker start and after each job; each job directory is also removed in a
  `finally` block regardless of outcome.

No database migration was added for these settings or behaviors; they are
configuration-only over the existing capture/analysis schema.

## 7. Agent offline execution

`OfflineAnalysisWorkerService` polls `/api/agent/analysis/claim` every
`OfflineAnalysis:PollIntervalSeconds` (clamped 2-60, default 5) and does no
work when `OfflineAnalysis:Enabled` is false.

For each claimed job:

1. Creates isolated directories
   `<DataRoot>/<OfflineAnalysis:WorkDirectory>/<jobGuidN>/input` and `output`
   (default `AnalysisWork` under `DataRoot`).
2. Builds a sanitized local input filename from letters and digits of the
   original stem (up to 80 characters) plus `.pcap`/`.pcapng` (falling back to
   `.pcap`). The original `job.FileName` is passed to `EveOfflineAnalyzer` as
   `sourceFile.name`; the sanitized name is used only for the local disk path.
3. Reports progress and checks cancellation before download, before preparing
   the run, and before starting Suricata. If cancelled, it calls
   `/api/agent/analysis/{id}/cancelled` and returns without storing a result.
4. Downloads the source, verifies it is non-empty, matches `job.SizeBytes` when
   provided, and matches `job.Sha256` when provided; mismatch fails the job.
5. Resolves the Suricata executable and configured `suricata.yaml`, resolves
   the engine version, and runs Suricata offline.
6. Reports progress before parsing, reads `<output>/eve.json` through
   `EveOfflineAnalyzer`, and uploads the result to `/complete`.
7. Treats a `409` from `/complete` or `/cancelled` as an already-terminal
   outcome, not as `Failed`. Other completion failures report `/fail`.
8. Deletes its job directory in `finally`.

In development E2E checks, a temporary guard forwards only read-only/`-T` and
offline `-r` Suricata invocations to the real Suricata executable and rejects
live `-i` starts; this avoids touching a live capture without elevation. The
production runner invokes the real executable directly with fixed arguments:

```text
suricata.exe -r <pcapPath> -c <configPath> -l <outputDirectory>
```

`ProcessStartInfo` uses `UseShellExecute=false`, `CreateNoWindow=true`, and
`ArgumentList`; there is no shell, no live interface argument, and no service
control. Standard output and error are bounded and logged/truncated to 4000
characters.

### 7.1 EVE projection bounds

`EveOfflineAnalyzer` streams the isolated EVE log and never retains or uploads
raw EVE lines, packet payloads, HTTP bodies, or file samples:

| Bound | Value |
| --- | --- |
| EVE bytes read | `max(1 MiB, OfflineAnalysis:MaxEveBytes)` (default 256 MiB) |
| Findings | `MaxFindings`, clamped 1-5000 by the worker (default 500) |
| Top talkers | 20 |
| Names per category (DNS, HTTP hosts, TLS SNI) | 50 exported; tracking capped at 2000 unique names per category |
| Unique source/destination addresses tracked | 20,000 each |
| Tracked talker (IP + direction) entries | 5,000 |

Malformed or partially written JSON lines are skipped without aborting the
analysis. Suricata 8 DNS output (`dns.queries[].rrname`) is supported along
with legacy `dns.rrname` and `dns.query[]` (object or string entries); distinct
names are deduplicated per event. Notes are added for a missing EVE log, read
errors, zero events, truncated findings, the EVE read limit, and address
safety limits. Notes carry no raw packet data and are sanitized again by the
backend (maximum 10 notes, 500 characters each).

### 7.2 Result contract and backend sanitization

The result is an allowlisted object with `analysisVersion` (`1`), `engine`
(forced to `suricata`), `engineVersion`, `sourceFile`, `capture`, `summary`,
`findings`, `topTalkers`, `dnsQueries`, `httpHosts`, `tlsServerNames`, and
`notes`. The backend re-validates every field on completion:

- **Findings:** at most 500; a non-empty signature is required; signature
  truncated to 500 characters, category 200, action 50, protocol 30;
  `signatureId` kept only when positive; severity must be 1-4 or becomes 3;
  IP addresses normalized; ports kept only in 0-65535; timestamps normalized to
  UTC with year 2000-2200 (otherwise null).
- **Top talkers:** at most 20 entries with valid IP addresses; `direction` is
  `source` or `destination` (anything else becomes `source`); bytes/packets
  clamped non-negative.
- **Names:** at most 50 per category; trimmed, at most 253 characters, and
  rejected if containing control or whitespace characters; counts clamped
  non-negative.
- **Capture/summary:** timestamps normalized (year 2000-2200); duration kept
  only when 0-31,536,000 seconds; packet/byte/flow/alert/IP counters clamped
  non-negative.
- **Source file:** name truncated to 255 characters; size kept only when
  non-negative; SHA-256 kept only when exactly 64 hex characters (lowercased).
- **Size caps:** raw result object at most `2 * MaxAnalysisResultBytes`; the
  re-serialized stored result at most `MaxAnalysisResultBytes` (8 MiB
  default); notes at most 10, each truncated to 500 characters.

Stored result counts are derived from the sanitized findings: total findings,
high severity 1, medium 2, low 3. The result is not inserted into `Alerts` or
sent to SignalR/FCM.

## 8. Managed rules and ET Open

Both `IDS/Suricata/Configuration/suricata.template.yaml` and the development
configuration list `netsentinel.rules` and `netsentinel-managed.rules` under
`rule-files`. The starter rules file is never modified by rule updates. The
managed file in the repository is a 284-byte comment-only placeholder; the
installer copies it only when the destination file is absent (it is not a
zero-byte file), and existing managed rules are preserved on reinstall.

`IDS/Scripts/Update-NetSentinelRules.ps1`:

- defaults to
  `https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz`
  and requires an absolute HTTPS `SourceUrl`;
- requires the configured `suricata.yaml` to reference
  `netsentinel-managed.rules`;
- accepts `.tar.gz`/`.tgz`, `.zip`, or `.rules` input;
- extracts to a temporary directory, builds a candidate
  `netsentinel-managed.rules.new`, backs up the existing managed rules under
  `backup/managed-<timestamp>.rules`, installs, and validates with
  `suricata -T`;
- on validation failure restores the previous managed rules (or removes the
  candidate when none existed), restores optionally updated configuration
  files, and reports failure;
- retains managed-rule backups (default 5, minimum 1);
- restarts the Agent service unless skipped, not running, or not installed;
- is detection-only and does not add drop/reject rules or enable IPS mode.

The default ET Open archive provides Emerging Threats Open rules. Rule-set
licensing/attribution notes to verify before redistribution: ET Open signature
IDs 1-3464 and 100000000-100000908 are distributed under GPLv2; Emerging
Threats signatures 2000000-2799999 carry a BSD-3-Clause-style notice; ETPRO
signatures 2800000-2900000 are proprietary and are not part of the ET Open
URL. ET Open updates are normally published on weekdays and no more than once
per hour; do not assume faster update cadence. Review and approve rule sources
and license obligations before use; keep the pipeline detection-only.

## 9. Flutter Analyze workspace

The Analyze tab provides three views: **Capture**, **Upload**, and **History**.

- **Initial load and polling:** six sources load independently (analysis
  availability, capture interfaces, capabilities, capture jobs, artifacts page
  1 size 20, analysis jobs page 1 size 20), keeping per-source errors separate.
  A 4-second timer performs silent refreshes only while mounted, not already
  refreshing, and with `TickerMode` enabled; action errors are not cleared by
  polling.
- **Capture view:** shows the honest Agent/availability status and adapter
  list, offers only Agent-reported interfaces that are up and capture-capable,
  and derives duration and size options from capabilities (capped by the
  configured maxima). Start capture and stop capture use the capture job
  endpoints; active capture state is shown from the backend job.
- **Upload view:** picks `.pcap`/`.pcapng` files, validates extension,
  non-empty size, and `min(maxUploadBytes, maxTransportBytes)`, shows real byte
  progress, and supports cancelling the upload. Upload uses a dedicated HTTP
  client so cancellation aborts only that multipart request; when the app
  constructs the service with the shared `ApiClient`, it reuses the same
  backend URI, authorization header, and session generation, with at most one
  token refresh-and-retry. The legacy `baseUrl`/`tokenProvider` construction is
  retained for tests.
- **Stored captures and analysis actions:** stored artifacts appear with their
  latest analysis state and counts. Authorized users can start analysis,
  cancel an active job (or after cancellation is requested see the pending
  state), delete an artifact, and open results.
- **History:** artifact history filters by kind (`All`, live captures,
  uploads); analysis attempts filter by status (`All`, active, completed,
  failed, cancelled), with paging/load-more support. Retrying creates a new
  attempt while previous attempts remain in history.
- **Result sheet:** polls every 3 seconds while a selected job is non-terminal
  and displays the sanitized summary, findings, talkers, DNS queries, HTTP
  hosts, TLS server names, and notes, with retry and refresh-status actions and
  an attempts sheet (page size 20). A retry shows a new attempt without deleting
  the previous attempt or its result.
- **Error handling:** API failures are mapped to distinct unauthorized,
  forbidden, network, timeout, cancelled, server, and invalid-response
  categories; HTTP status messages from the backend are shown for actionable
  failures (`400`, `401`, `403`, `404`, `409`, `413`, `503`).

## 10. Verification limits

Verified on the development host (2026-12-17, see [Testing](Testing.md)):

- Flutter `flutter analyze` clean; `flutter test` 96 passed, 1 intentionally
  skipped unless live-backend environment variables are provided;
- Backend tests 106/106; Windows Agent tests 150/150;
- real Suricata 8.0.8 offline runs executed through the temporary guard in an
  isolated E2E session with 121 assertions, including both completed and
  cancelled analysis attempts, sanitized results, paging/filtering, and cleanup
  verification;
- Suricata `-T` exits 0 for the development and template-generated configs.

Not verified in the verification environment:

- physical Android/iOS device or emulator UI/runtime, iOS release build, or new
  release APK/AAB builds;
- live Npcap capture in the E2E session (no elevated session can stop/own
  Npcap; the guard intentionally rejected live `-i` invocations);
- production MSI/service installation, DPAPI `LocalMachine` secret creation, or
  elevated service recovery;
- production HTTPS/certificate-chain validation, high-volume load, or
  multi-sensor concurrency.

