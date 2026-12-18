# Security

## 1. Scope and security goals

The Windows IDS path adds a detection sensor that can read packets on a Windows
host and inject alerts into the existing NetSentinel backend. The security goals
are:

- only an authenticated Agent can submit events or heartbeats;
- an on-path attacker cannot read or modify Agent traffic;
- operator actions are authenticated, authorized, and auditable;
- untrusted event content cannot execute code, escape storage bounds, or bypass
  idempotency;
- the API key is not exposed in source control, URLs, logs, or browser clients;
- the sensor remains detection-only and cannot change firewall policy or block
  traffic;
- stored data is limited to what is needed for detection review; and
- uploaded captures and offline analysis stay owner-scoped, bounded, and
  isolated from the live alert/SignalR/FCM path, with results sanitized before
  storage.

This is a host sensor, not a network-wide sensor management platform. Security
properties are stated for what is implemented; see
[Residual risks](#11-residual-risks) for what is not.

## 2. Trust boundaries and data flow

```text
Live path:
Untrusted network traffic
  -> Npcap (local kernel/driver boundary)
  -> Suricata (local process)
  -> eve.json (local file)
  -> NetSentinel.WindowsAgent (local service)
  -> HTTPS + X-Ids-Api-Key (network boundary)
  -> NetSentinel API (authenticated boundary)
  -> SQL Server
  -> SignalR / FCM / Flutter clients

Offline path:
Operator upload or Capture artifact
  -> JWT-authorized backend API
  -> ArtifactStorage (generated filename, quotas, header validation)
  -> analysis job queue in SQL Server
  -> HTTPS + X-Ids-Api-Key -> Agent
  -> isolated per-job work directory -> Suricata offline (-r -c -l)
  -> EveOfflineAnalyzer (bounded projection)
  -> sanitized AnalysisResults row (not Alerts, SignalR, FCM, or topology)
```

| Boundary | Primary controls |
| --- | --- |
| Network -> Npcap | OS/driver boundary; Npcap installed with restricted access where policy requires it |
| Suricata -> Agent | Local file access; Agent reads only complete lines and validates bounds |
| Agent -> backend | TLS certificate validation, shared API key, timeouts, bounded retries; the same key covers `/api/ids/*` and `/api/agent/*` |
| Operator -> backend | JWT, role checks, rate limiting, audit logging; artifact/analysis reads and deletes are owner-scoped |
| Backend -> database | EF Core parameterization, existing SQL Server authentication/authorization |
| Backend -> artifact storage | Configured root with environment expansion; generated storage names; containment checks; per-file/per-user quotas; header validation |
| Backend -> SignalR/FCM | Existing authenticated hub and notification configuration; offline results are never published there |
| Agent -> offline work directory | Per-job isolated input/output directories under `DataRoot`; sanitized local filename; cleanup in `finally` and by retention |

The Agent exposes no inbound network listener. Suricata exposes no network
service. Only the backend listens for Agent traffic.

## 3. Authentication

### 3.1 Agent authentication

- Every request to `/api/ids/*` and `/api/agent/*` must include
  `X-Ids-Api-Key`; the Agent capture and offline-analysis endpoints
  (`/api/agent/captures/*`, `/api/agent/analysis/*`) never accept a user JWT.
- The backend compares the supplied and configured keys with
  `CryptographicOperations.FixedTimeEquals`.
- A missing or wrong key returns `401`. If the backend key is empty, Agent
  endpoints return `503` rather than accepting unauthenticated traffic.
- The key is not accepted in a query string, cookie, or JWT.
- The key is never written to the Agent log or returned in a response.

The key is a shared secret, not a per-sensor credential. Anyone who obtains it
can submit events for any valid `SensorId`, claim queued capture/analysis jobs
for any sensor ID, download an in-progress `Processing` source file for that
sensor, or report completion/failure/cancellation. Protect it accordingly and
rotate it if exposure is suspected. The Agent source endpoint still returns
`404` unless the job is `Processing` and belongs to the supplied sensor ID;
ownership of artifacts/jobs is checked for operator JWT requests, not by the
shared Agent key.

### 3.2 Operator authentication and authorization

- `GET /api/ids/status`, `GET /api/ids/sensors`, `GET /api/capture/*`,
  `GET /api/artifacts*`, `GET /api/analysis/capabilities`,
  `GET /api/analysis/availability`, and `GET /api/analysis/jobs*` require an
  authenticated JWT.
- `PUT /api/ids/sensors/{sensorId}/interface`, `POST /api/capture/jobs`,
  `POST /api/capture/jobs/{id}/stop`, `POST /api/artifacts`,
  `DELETE /api/artifacts/{id}`, `POST /api/analysis/jobs`, and
  `POST /api/analysis/jobs/{id}/cancel` additionally require the `Admin` or
  `SecurityAnalyst` role.
- Artifact and analysis jobs/results are scoped to the authenticated account.
  Another account's artifact, capture job, or analysis job is reported as
  `404` (or excluded from listings) rather than disclosed.
- Capture start/stop, artifact upload/delete, and analysis start/cancel write
  audit records with the acting user ID and remote IP.
- The existing `AlertHub` is annotated `[Authorize]`; unauthenticated clients
  cannot subscribe to `NewAlert`.
- JWT issuance, expiry, refresh rotation/reuse rejection, and password policy
  are handled by the existing authentication system and are not changed by this
  work.

### 3.3 Replay and idempotency

The backend computes a deterministic SHA-256 fingerprint and stores it under a
filtered unique index. Duplicate delivery is harmless and returns
`duplicates=1`. Timestamps older than 2000-01-01 or more than 10 minutes in the
future are rejected.

This prevents accidental duplicate ingestion. It does **not** provide
non-repudiation or prevent an attacker who has the API key from submitting a
genuine new event with a fresh timestamp. There is no per-request nonce or
message signature.

## 4. Transport security

- The Agent requires HTTPS for any non-loopback backend.
- Plain HTTP is accepted only when the URL is loopback and
  `Agent:Backend:AllowHttpOnLoopback=true`. This exists for local development.
- TLS certificate validation is never disabled. The Agent does not install a
  certificate-validation bypass, and there is no setting to ignore certificate
  errors.
- The backend's HTTPS certificate must be trusted by the Windows host. Install
  the issuing CA chain in the machine trust store. Do not use a self-signed
  certificate exception as a production workaround.
- The Agent uses one long-lived `HttpClient` with request and connection
  timeouts.
- The backend allows request bodies/multipart forms up to a global 320 MiB for
  artifact uploads and Agent artifact transfers; `POST /api/ids/events` keeps
  its explicit 8 MiB limit. Per-file (256 MiB default), per-user (2 GiB
  default), capture, and sanitized-result (8 MiB default) limits are enforced
  below that ceiling.

Production HTTPS was not exercised end to end in the verification environment;
only loopback HTTP was used for the verified tests. Treat production TLS
validation as an installation acceptance item, not as already proven.

## 5. Secret storage

### 5.1 Agent API key

Resolution order:

1. `Agent:Backend:ApiKey` configuration;
2. `NETSENTINEL_IDS_API_KEY` environment variable;
3. a DPAPI-protected file (`ids-api-key.bin`).

The installer uses DPAPI `LocalMachine`, writes the file under the Agent data
directory, and restricts it to SYSTEM and Administrators. `LocalMachine` allows
the `LocalSystem` service to decrypt it after a reboot without an interactive
user.

Do not commit the key. Do not pass it on a command line that is retained in shell
history or process listings if it can be avoided; the installer accepts a
`SecureString` and can prompt with hidden input.

### 5.2 Backend key

`IdsSettings:ApiKey` must come from user secrets, an environment variable, or a
protected configuration store. It is empty in the committed `appsettings.json`.
Use a randomly generated value of at least 16 characters, preferably 32 or more.
It authenticates both `/api/ids/*` ingestion and `/api/agent/*` capture and
analysis endpoints; there is no separate key per endpoint family.

### 5.3 Rotation

1. Generate a new key.
2. Update the backend configuration and restart the backend.
3. Run the Agent repair/install secret step with the new key on each sensor.
4. Restart the Agent service.
5. Confirm heartbeat and ingestion succeed; watch for `401` responses.
6. Remove the old key from all configuration sources.

Because the key is shared, rotate all sensors. There is no per-sensor key
revocation in this implementation.

## 6. Local host security

| Asset | Protection |
| --- | --- |
| Agent binaries | Install directory ACLs; Administrators/SYSTEM write access |
| Agent data (`outbox.db`, checkpoint, interface selection) | Data-root ACLs; Agent data restricted to Administrators |
| Agent logs and Suricata logs | Restricted to Administrators |
| Agent offline work directories (`AnalysisWork/<jobGuid>`) | Under `DataRoot` ACLs; sanitized local filename; per-job input/output isolation; removed in `finally` and by 24-hour retention |
| DPAPI key file | Inheritance disabled; no broad read access; SYSTEM/Administrators |
| Suricata config/rules | Installer ACLs; Administrators control changes |
| Backend artifact root (`ArtifactStorage:RootPath`) | Must be restricted with OS ACLs; stores uploaded/captured PCAPs under generated names; `RestrictDirectoryPermissions` is declared but not applied by code |
| Service | Registered as `LocalSystem`, automatic start, recovery actions |

The installer applies ACLs to the install root, data root, Agent data, Agent
logs, Suricata data, rules, and Suricata logs. Verify them with
`Test-NetSentinelEnvironment.ps1`; it reports broad read access to the secret and
missing inheritance protection.

`LocalSystem` is highly privileged. This is a deliberate compatibility choice for
the DPAPI machine key and restricted data access, not least privilege. A
dedicated service account would reduce impact but is not configured by the
installer and would require its own key/ACL design.

### Local data at rest

- `outbox.db` is SQLite and is not encrypted by the application. It contains
  alert metadata and raw EVE alert lines (bounded to 64 KiB).
- EVE and log files are not encrypted by the application.
- Alerts in SQL Server are protected by the existing database controls.
- Uploaded/captured PCAP artifacts and offline analysis results are not
  encrypted by the application. PCAPs are stored under `ArtifactStorage:RootPath`
  with generated names; results are stored in SQL Server. Both can contain
  sensitive network metadata (IPs, ports, DNS/HTTP/TLS names, findings). Use OS
  ACLs and volume encryption, and apply the 30-day default retention.
- Agent offline work directories contain the downloaded capture and isolated
  EVE output during a job. They are deleted in `finally`; leftovers older than
  24 hours are cleaned by retention. They are under `DataRoot` and its ACLs.
- Use BitLocker or another volume-encryption control for the data volume if
  local disk disclosure is in scope.
- Apply retention limits: delivered queue rows are removed after 24 hours and
  dead letters after 30 days by default. Backend alert retention follows the
  existing database policy, not the Agent queue policy. Artifacts older than
  `ArtifactStorage:RetentionDays` (default 30) and temporary upload files older
  than one day are removed unless an active analysis job protects the artifact.

## 7. Input validation and data handling

The backend does not trust Agent-provided identity fields:

- `sensorId` is pattern-checked and bounded.
- IP addresses are parsed and normalized; ports are range-checked.
- Timestamps are parsed, normalized to UTC, and range-checked.
- Alert identity requires a positive signature ID and a non-empty signature.
- Strings are truncated to column limits; raw events are capped at 65,536
  characters by default.
- The backend recomputes the fingerprint; a client-supplied fingerprint is
  ignored.
- Batch size is limited to 500 by default; the request body is limited to 8 MiB.
- EF Core parameterization is used for database writes; event text is stored as
  data, not executed.

The Agent also bounds its work:

- EVE lines longer than 1 MiB are skipped rather than buffered without limit.
- Only complete newline-terminated lines are processed.
- Each ingestion cycle is limited to 250 lines or 1 MiB.
- Pending events and database size have hard caps (100,000 / 512 MiB by
  default).
- Retries use bounded exponential backoff; permanent validation failures are
  dead-lettered, not retried forever.

### Artifact uploads and storage

- Only non-empty `.pcap` and `.pcapng` uploads are accepted, and the extension
  must match the detected format; other formats return `400`.
- `ArtifactStorage` inspects the first 64 bytes with `CaptureFileValidator`:
  PCAP magic/endianness/variant values, version 2, and snapshot length 1 byte
  through 16 MiB; PCAPNG section header byte-order magic, block length 28 bytes
  through 64 MiB and a multiple of 4. Invalid or truncated headers return `400`.
  This is shallow header validation only; deeper capture structure is parsed by
  Suricata during offline analysis, and malformed captures fail the job.
- User-supplied filenames are never used for filesystem paths. The filename is
  sanitized as display metadata (basename, control/illegal characters removed,
  capped at 200 characters, generated fallback) while bytes go to
  `<root>/users/<ownerUserId>/artifacts/<guid>.<pcap|pcapng>` after streaming to
  `<root>/temp/<guid>.upload`. Path containment is re-checked on resolve/delete.
- SHA-256 is computed while streaming and stored with the artifact.
- Per-file upload limit defaults to 256 MiB (`ArtifactStorage:MaxUploadBytes`),
  per-account storage to 2 GiB (`MaxUserStorageBytes`), and global
  Kestrel/multipart transport to 320 MiB. A declared over-limit upload or
  per-user quota overage returns `413`; a body that exceeds the per-file limit
  during streaming maps to a validation failure (`400`).
- Listings, detail, and deletion are scoped to the owning account. Deleting an
  artifact with an active (`Queued`/`Pending`/`Processing`) analysis job returns
  `409`; otherwise deletion removes the artifact, its analysis jobs/results, and
  the stored file. Upload and delete are audited.
- `ArtifactStorage:RestrictDirectoryPermissions` is declared (default `true`)
  but is **not implemented or applied** by `ArtifactStorage`; restrict the
  artifact root with OS ACLs during deployment.

### Offline analysis results and isolation

- The backend never parses PCAP, executes Suricata, or captures packets. The
  Agent runs Suricata 8.0.8 offline with fixed arguments (`-r`, `-c`, `-l`), no
  shell, no live `-i` interface, and no service control. Timeout and
  cancellation kill the process tree; `OfflineAnalysis:TimeoutSeconds` is
  clamped 30-3600.
- Each Agent job uses isolated `<DataRoot>/<WorkDirectory>/<jobGuidN>/input` and
  `output` directories. The local input filename is sanitized (letters/digits of
  the original stem, capped at 80, plus `.pcap`/`.pcapng`); the original
  `job.FileName` is passed to the analyzer as `sourceFile.name` metadata only
  and is truncated to 255 characters by the backend. The job directory is
  deleted in `finally` and leftovers older than 24 hours are cleaned.
- `EveOfflineAnalyzer` streams the isolated EVE log with a byte cap (`MaxEveBytes`
  default 256 MiB, minimum 1 MiB), skips malformed/partial lines, caps findings
  (default 500, clamped 1-5000), top talkers (20), names per category (50),
  tracked unique addresses (20,000 per direction), tracked talkers (5,000), and
  tracked names per category (2,000), deduplicates DNS names, and records
  bounded notes. Raw EVE lines, packet payloads, HTTP bodies, and file samples
  are never retained or uploaded as results.
- The backend treats the Agent JSON as untrusted: it requires a JSON object up to
  `2 * MaxAnalysisResultBytes` (16 MiB raw default), re-allowlists every field,
  re-normalizes IPs/ports/timestamps/names, truncates strings with fixed caps,
  forces `engine="suricata"`, stores at most 500 findings, 20 talkers, 50 names
  per category, and 10 notes of 500 characters, re-serializes, and rejects a
  serialized result above `MaxAnalysisResultBytes` (8 MiB default) with `400`.
- Offline results are stored in `AnalysisResults` only. They are **not** inserted
  into `Alerts`, published on SignalR `AlertHub`, sent through FCM, added to
  topology/incidents, or shown as live monitoring. `Result` is returned only on
  owned job detail, cancel, and completion responses; list/paged responses omit
  it. Malicious or hostile capture content cannot cause the backend to execute
  code or emit live alerts through this path.
- Cancellation, creation, claim, completion, failure, and cancellation reporting
  are serialized by a static lifecycle gate. If operator cancellation is
  accepted before completion commits, cancellation wins: the job is persisted as
  `Cancelled` with no result and the late completion gets `409`. Terminal cancel
  attempts also return `409`; the Agent treats `409` on complete/cancelled as
  already-terminal rather than reporting `Failed`, and reports accepted
  cancellation explicitly through `/api/agent/analysis/{id}/cancelled`.

### Data minimization

The supplied Suricata configuration disables alert payloads, payload-printable
output, packet dumps, HTTP bodies, HTTP-body-printable output, and tagged
packets. Alert metadata, 5-tuples, flow/community IDs, rule identity, and
application protocol remain. The Agent queues only `alert` events; other EVE
events are used for local health accounting and are not sent to the backend.

The raw EVE alert line is still stored as `RawPayload` for investigation context.
It is bounded and payload-minimized, but it can contain host IPs, ports, DNS/TLS
metadata, and rule messages. Treat it as sensitive operational data. If you
customize EVE output, re-review this decision.

## 8. Remote interface selection

Interface selection is deliberately constrained:

1. The caller must be an authenticated `Admin` or `SecurityAnalyst`.
2. The requested ID must have been reported by that sensor in a previous
   heartbeat.
3. The reported interface must be up.
4. The backend stores a desire; it does not execute anything.
5. The Agent re-enumerates its own interfaces and validates the ID again before
   restarting capture.
6. The change is written to the audit log with the user ID and remote IP.

The endpoint cannot accept an arbitrary device path, run a command, change a
firewall rule, or select an interface the Agent has not reported. Disable
`IdsSettings:AllowRemoteInterfaceSelection` if remote changes are not wanted;
the Agent then retains its configured/persisted interface and the heartbeat
response omits the desired ID.

## 9. Availability and abuse resistance

- Rate limiting is 100 requests/minute per authenticated user or remote IP;
  authentication is 20/minute per IP. Excess requests get `429`.
- The Agent retries `429`, `5xx`, timeout, and connection failures with
  exponential backoff and jitter.
- The queue protects against backend outages; it pauses ingestion at its caps
  rather than deleting data.
- An oversized batch or raw event is rejected before database work.
- A duplicate fingerprint is handled without a second row.
- A failed notification does not roll back the stored alert.
- Offline artifact uploads are authenticated, role-gated, quota-limited
  (256 MiB per file, 2 GiB per account), and transport-capped at 320 MiB.
  Analysis job creation returns the existing active job instead of creating a
  duplicate attempt; concurrent capture jobs are limited per sensor (default 1).

An attacker with valid Agent credentials could still flood the queue or backend
within the rate limit. There is no per-sensor quota beyond the batch size and
global rate limit. Size the backend and monitor queue/latency if the Agent key
may be used by a compromised host.

The 320 MiB transport ceiling and 2 GiB per-account storage quota are a
deliberate large-upload surface for capture files. Authenticated users can
consume bandwidth and disk up to those quotas (and multiple accounts can each
consume their quota); rate limiting is the existing 100 requests/minute policy,
not a byte-rate throttle. Reverse-proxy/body limits, disk monitoring, and
account provisioning controls remain deployment responsibilities. No
high-volume upload/concurrency load test was performed.

## 10. Supply chain and deployment

- Install Npcap and Suricata from official vendor media through your normal
  software-distribution process. Verify hashes/signatures where available.
- The installer records the Suricata MSI log under the data root's `logs`
  directory.
- `Update-NetSentinelRules.ps1` requires an absolute HTTPS `SourceUrl` (default
  `https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz`),
  accepts `.tar.gz`/`.tgz`, `.zip`, or `.rules`, extracts to a temporary
  directory, verifies the configured `suricata.yaml` references
  `netsentinel-managed.rules`, builds a candidate `netsentinel-managed.rules.new`,
  backs up the existing managed rules under `backup/managed-<timestamp>.rules`,
  installs, and validates with `suricata -T`. On failure it restores the
  previous managed rules (or removes the candidate when none existed) and any
  optionally updated config files, and reports failure. It retains backups
  (default 5, minimum 1), restarts the Agent service unless skipped/not
  installed, and is detection-only (no drop/reject/IPS conversion).
- The repository `netsentinel-managed.rules` is a 284-byte comment-only
  provenance placeholder, not a zero-byte file. The installer copies it only
  when the destination is absent and preserves existing managed rules on
  reinstall.
- Rule licensing/attribution: ET Open SIDs 1-3464 and 100000000-100000908 are
  GPLv2; Emerging Threats SIDs 2000000-2799999 carry a BSD-3-Clause-style
  notice; ETPRO SIDs 2800000-2900000 are proprietary and are not part of the
  ET Open archive. ET Open updates are normally published weekdays and no more
  than hourly. Review and approve rule sources and license obligations before
  use or redistribution. Rules remain detection-only.
- The Agent is published from the source repository and copied by the installer.
  Protect the build pipeline and the staging directory; the installer copies
  whatever executable it is given.
- Do not edit `netsentinel-managed.rules` by hand; it is replaced on update.
- The starter rules are detection-only. Do not add `drop`/`reject` and call the
  result a detection-only deployment.

## 11. Residual risks

| Risk | Status / mitigation |
| --- | --- |
| Shared Agent key, no per-sensor credentials | Accepted for this implementation; the single key also authorizes `/api/agent/*` capture/analysis claim, source download, completion, failure, and cancellation reporting. Rotate on exposure, isolate the key, restrict backend exposure |
| Agent runs as `LocalSystem` | Accepted for compatibility; a compromised Agent host has high local privilege. Use host hardening and least-privilege deployment where feasible |
| No mutual TLS or request signing | Accepted; TLS protects transit, key authenticates the client. An attacker with the key can inject events or claim/report Agent jobs |
| No encrypted SQLite outbox or EVE files | Use volume encryption and ACLs; queue retention is bounded |
| Unencrypted stored PCAP artifacts and offline results | Use OS ACLs and volume encryption; generated storage names, quotas, 30-day default retention. Original filenames remain sanitized display metadata |
| `RestrictDirectoryPermissions` not applied by `ArtifactStorage` | The option is declared but no ACL changes are performed; restrict the artifact root with OS ACLs during deployment |
| Offline result sensitivity and metadata | Results exclude raw EVE lines, payloads, HTTP bodies, and file samples, but still contain IPs, ports, findings, talkers, DNS/HTTP/TLS names, and notes. Treat results as sensitive operational data and apply retention |
| Shallow capture header validation | Only the first 64 bytes and extension are validated at upload; deeper parsing occurs in Suricata during analysis. Malformed captures fail the job rather than executing on the backend |
| 320 MiB transport ceiling and large-upload abuse surface | Authenticated uploads can consume bandwidth/disk up to per-user quotas; no byte-rate throttle or load test. Monitor disk, rate limits, and proxy limits; restrict authorized accounts |
| ET Open rules and licensing | Rule contents and license obligations must be reviewed before use/redistribution; updates require HTTPS, config-reference check, `suricata -T` validation, backup, and rollback; detection-only |
| Production TLS not tested in the verification environment | Installation acceptance item; do not disable validation |
| No network-wide scope | One interface only; broader visibility requires external SPAN/TAP design |
| No automatic blocking | Intentional; detection-only |
| No high-volume load test | Capacity is not guaranteed; monitor queue, drops, CPU, disk, and upload pressure |
| Historical Snort watcher weaknesses | Still enabled during coexistence; see [Migration](Migration.md) |
| Raw EVE retention | Payloads disabled by default; raw metadata still sensitive, bounded to 64 KiB, retained in the queue for a limited period |
| Offline cancellation concurrency | Serialized by a static lifecycle gate; cancellation accepted before completion wins with no stored result. Verified in single-backend tests, not multi-instance scale |

## 12. Security acceptance checklist

- [ ] Backend `IdsSettings:ApiKey` is strong, randomly generated, and not in
      source control.
- [ ] Agent key is stored in the DPAPI file or a machine-protected secret, not
      in a world-readable config.
- [ ] Agent data/log directories and the secret file are restricted to
      Administrators/SYSTEM.
- [ ] Production backend URL uses HTTPS and the host trusts the certificate
      chain.
- [ ] `AllowHttpOnLoopback` is false in production.
- [ ] JWT signing keys and refresh-token settings are production values.
- [ ] Operator roles are assigned only to authorized users.
- [ ] Remote interface selection is enabled only if the workflow is approved.
- [ ] EVE payload/packet/HTTP-body output remains disabled unless a reviewed
      requirement changes it.
- [ ] Suricata rules remain detection-only; no drop/reject or firewall changes
      were introduced.
- [ ] Queue, EVE, and log retention fit the data-retention policy.
- [ ] The artifact root (`ArtifactStorage:RootPath`) is restricted with OS ACLs
      and backed by sufficient disk; `RestrictDirectoryPermissions` is not
      applied by code.
- [ ] Upload, per-user storage, capture, result, and 320 MiB transport limits
      are reviewed, and monitoring/rate limiting/disk budgets cover large
      uploads and Agent artifact transfers.
- [ ] Artifact and offline-result retention (default 30 days), Agent work-directory
      retention (24 hours), and temporary upload cleanup fit policy.
- [ ] Offline results are treated as sensitive metadata and are not exported or
      exposed beyond authorized owners.
- [ ] Managed rules come from an approved HTTPS source; licensing obligations
      were reviewed; updates are validated with `suricata -T` and retain
      rollback backups; rules remain detection-only.
- [ ] Offline analysis timeout settings align (`OfflineAnalysis:TimeoutSeconds`
      at or below `MaxAgentAnalysisTimeoutSeconds`, with stale grace above that).
- [ ] The host volume is encrypted if local disk disclosure is in scope.
- [ ] Monitoring covers `401`, `429`, queue depth, capture drops, and
      `LastError`.
- [ ] Incident response can stop the Agent, rotate the shared key, and preserve
      the queue for investigation.

## 13. Incident response quick actions

If the Agent key is suspected compromised:

```powershell
# 1. Stop the sensor to limit further ingestion.
Stop-Service NetSentinelWindowsAgent

# 2. Rotate the backend key and restart the backend.
# 3. Re-protect the new key on each sensor.
$key = Read-Host -AsSecureString 'New IDS Agent API key'
.\IDS\Scripts\Repair-NetSentinelService.ps1 -ApiKey $key -DataRoot '<deploy-root>\Data'

# 4. Review audit logs for interface changes and backend ingestion logs.
# 5. Preserve outbox.db and logs before any cleanup.
```

Do not delete the queue or logs during the initial response; they may contain
evidence. Do not disable TLS validation or firewall controls to restore service.

