# Architecture

## 1. Purpose

Net-Sentinel is a modular network security platform. The repository contains the
client, API, Windows Agent, and IDS deployment assets so that changes to the
event contract, configuration, and tests can be reviewed together.

## 2. Runtime components

| Component | Runtime | Responsibility |
| --- | --- | --- |
| Flutter client | Web, Windows, Linux, macOS, Android, iOS | Operator interface, authentication, dashboards, alerts, incidents, devices, response, assistant, Analyze |
| ASP.NET Core API | Windows or a supported ASP.NET Core host | Authentication and authorization, persistence, alert/incident/device APIs, ntopng proxy, IDS ingestion, capture/analysis orchestration, SignalR, optional FCM |
| SQL Server | LocalDB for development, SQL Server for deployment | Users, roles, alerts, incidents, devices, blocked IPs, audit logs, sensors, capture jobs, artifacts, analysis jobs/results |
| Windows Agent | Windows service or console | Suricata lifecycle, EVE tailing, durable SQLite outbox, authenticated delivery, heartbeat, interface reporting, live capture, offline analysis |
| Suricata | Windows x64 | Live IDS detection and offline PCAP analysis; detection-only configuration |
| ntopng | Optional external service | Traffic summary, hosts, flows, protocols, and health |

## 3. Data flows

### 3.1 User/API flow

```text
Flutter
  -> HTTPS JSON
  -> ASP.NET Core controllers
  -> services and EF Core
  -> SQL Server
  -> response
```

Authentication uses JWT access and refresh tokens. Authorization is role-based.
The Flutter client stores tokens with platform secure storage; passwords are sent
only to the login endpoint and are not persisted.

### 3.2 Live IDS flow

```text
Suricata
  -> eve.json
  -> Windows Agent (tail, parse, fingerprint)
  -> SQLite outbox
  -> POST /api/ids/events (X-Ids-Api-Key)
  -> IdsService (validation, idempotency, persistence)
  -> Alerts table
  -> Alert APIs / AlertHub / FCM / Flutter
```

The Agent retries with backoff when the backend is unavailable. The outbox
survives Agent restarts. The backend uses a fingerprint scoped to sensor, engine,
and event identity to make replay idempotent.

### 3.3 Traffic flow

```text
Flutter traffic screens
  -> ASP.NET Core TrafficController
  -> INtopngClient
  -> ntopng HTTP API
  -> normalized summary/hosts/flows/protocols
```

ntopng is optional. Traffic endpoints report unavailable or unhealthy states when
it is not configured or reachable; they do not fabricate data.

### 3.4 Offline analysis flow

```text
Flutter Analyze
  -> artifact upload or live-capture request
  -> API validation and storage
  -> AnalysisJobs queue in SQL Server
  -> Agent claim
  -> Suricata offline (-r <pcap> -c <config> -l <output>)
  -> sanitized result
  -> API persistence
  -> Flutter result view
```

Offline results are isolated from `Alerts`, SignalR, FCM, and topology. See
[Analyze workflow](analyze-workflow.md) and
[IDS Offline Analysis](ids/OfflineAnalysis.md).

## 4. Persistence

| Store | Data | Notes |
| --- | --- | --- |
| SQL Server | Identity, alerts, incidents, devices, blocked IPs, audit logs, sensors, capture jobs, artifacts, analysis jobs/results | Migrations live in `Backend/NetSentinel.API/Migrations` |
| SQLite outbox | Pending and delivered IDS events | `Agent/outbox.db` under the Agent data root; excluded from source control |
| Artifact storage | Uploaded PCAP/PCAPNG files and capture artifacts | Configurable root, quotas, and retention; excluded from source control |
| Agent log files | Rotated operational logs | Under the Agent data root; excluded from source control |

## 5. Trust boundaries

- **Browser/mobile client to API:** untrusted network input; TLS in production,
  JWT authentication, role checks, request validation, rate limiting.
- **Agent to API:** shared `X-Ids-Api-Key`; TLS in production; the Agent accepts
  plain HTTP only for an explicit loopback development backend.
- **API to SQL Server:** trusted network and connection string; use least
  privilege and encrypted transport in production.
- **API to ntopng:** optional service; credentials are configuration, not source.
- **Agent to Suricata/Npcap:** local privileged components; the Agent is the only
  component that starts Suricata or performs offline analysis.
- **Operator to Analyze:** authorization and ownership checks; upload limits and
  sanitized results reduce exposure.

## 6. Deployment boundaries

- The API and SQL Server can run on separate hosts.
- The Agent and Suricata run on the monitored Windows host.
- One Agent captures one explicitly selected interface. Broader visibility
  requires a SPAN, TAP, or mirrored port; the software does not create one.
- No automatic blocking or packet forwarding is performed by the IDS path.
- The repository does not include production certificates, service accounts,
  databases, PCAP files, or runtime logs.

## 7. Related documents

- [Installation](installation.md)
- [Configuration](configuration.md)
- [Security](security.md)
- [IDS Architecture](ids/Architecture.md)
- [IDS API](ids/API.md)
