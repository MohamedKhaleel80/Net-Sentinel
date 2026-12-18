# Analyze Workflow

The Analyze workspace lets an authorized operator submit a PCAP/PCAPNG artifact
or request a bounded live capture, then have the Windows Agent run Suricata
offline and return a sanitized result. Offline analysis is deliberately isolated
from the live alert pipeline.

## 1. Actors

| Actor | Role |
| --- | --- |
| Operator | Selects or uploads a capture, starts analysis, views results, cancels a job |
| Backend API | Validates uploads, stores artifacts, queues jobs, enforces ownership and quotas, sanitizes results |
| Windows Agent | Claims jobs, runs Suricata offline, reports progress and results |
| Suricata | Performs offline detection with the configured rules and configuration |

## 2. End-to-end flow

1. The operator opens **Analyze** in the Flutter client.
2. The operator uploads a `.pcap`/`.pcapng` file or requests a live capture from
   an online sensor.
3. The backend validates the file type, declared size, ownership, and per-account
   quota, then stores the artifact under a generated name and computes its SHA-256.
4. The backend creates an analysis job in SQL Server. A job can be queued while no
   Agent is online.
5. An Agent claims the job through the authenticated Agent API.
6. The Agent runs Suricata offline against the artifact with the configured
   configuration and output directory.
7. The Agent reports a bounded, sanitized result. The backend validates and stores
   it, then marks the job complete.
8. The Flutter client polls the job and displays the sanitized result.

## 3. Limits and lifecycle

| Control | Default |
| --- | --- |
| Per-file upload | 256 MiB |
| Per-account artifact quota | 2 GiB |
| Global transport ceiling | 320 MiB |
| Live capture duration | 5–600 seconds |
| Live capture size | 100 MiB |
| Concurrent captures per sensor | 1 |
| Stored sanitized result | 8 MiB |
| Artifact/result retention | 30 days |
| Stale active job threshold | `max(300, 3600) + 300 = 3900` seconds |
| Queued job without an Agent | Up to two days, then resolved |

Cancellation is cooperative. A cancelled job that is already processing may
finish its current Suricata run; the backend records the terminal state and
applies cleanup rules.

## 4. Isolation and data handling

- Offline results are stored in analysis tables, not in `Alerts`.
- Offline results are never published to SignalR, FCM, or topology.
- Results contain sanitized network metadata, not raw packets or raw EVE lines.
- Artifacts and results are scoped to the owning account and subject to retention.
- The Agent is the only component that executes Suricata offline.
- The backend does not run Suricata and does not inspect packet payloads beyond
  validation and hashing.

## 5. Managed rules

Managed rule updates use ET Open over HTTPS with `suricata -T` validation, a
backup, and rollback. Rules remain detection-only. See
[IDS Offline Analysis](ids/OfflineAnalysis.md) for the exact update procedure.

## 6. Failure behavior

| Failure | Behavior |
| --- | --- |
| No Agent online | Job remains `Queued` until claimed or resolved after the queue window |
| Agent loses the backend | Job progress is retried; the backend applies stale-job cleanup |
| Suricata validation fails | The job fails with a bounded error; the Agent does not run an invalid configuration |
| Result too large | The backend rejects or truncates according to the configured result limit |
| Artifact expired | Retention removes the artifact and associated job/result files |

## 7. Related documents

- [IDS Offline Analysis](ids/OfflineAnalysis.md)
- [IDS API](ids/API.md)
- [Configuration](configuration.md)
- [Security](security.md)
- [Testing](testing.md)
