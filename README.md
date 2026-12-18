# Net-Sentinel

Net-Sentinel is a Windows-first network security monitoring and intrusion
detection platform. It combines a Flutter client, an ASP.NET Core API, a Windows
Agent, and Suricata-based IDS assets in one repository.

This is a sanitized academic/portfolio snapshot. Secrets, private configuration,
databases, packet captures, and build output are excluded; see
[Known limitations](docs/known-limitations.md) for verification scope.

## What it provides

- **Live traffic visibility** through an optional ntopng integration: traffic
  summary, hosts, flows, protocols, and health.
- **Intrusion detection** with Suricata 8.x on Windows. The Agent tails EVE JSON,
  queues events in SQLite, and delivers them to the API with a shared key.
- **Unified alerting** for the legacy Snort ingestion path and the Suricata path,
  including severity, risk scoring, incidents, and SignalR notifications.
- **Operational response** for device inventory, manual IP blocking, audit logs,
  and role-based access.
- **Offline analysis (Analyze)** for operator-authorized PCAP/PCAPNG uploads or
  live capture jobs, executed by the Agent with Suricata offline. Results are
  sanitized and isolated from live alerts.
- **AI assistant** with optional Gemini or local Ollama providers. The feature is
  disabled when no provider is configured.
- **Flutter client** for web, desktop, and mobile targets, with platform secure
  storage for tokens and a configurable API origin.

## Monorepo layout

```text
Net-Sentinel/
├── README.md
├── LICENSE                     MIT project license
├── THIRD-PARTY-NOTICES.md      Third-party licenses and package inventory
├── .gitignore
├── Net-Sentinel.slnx
├── docs/
│   ├── README.md
│   ├── architecture.md
│   ├── installation.md
│   ├── configuration.md
│   ├── security.md
│   ├── analyze-workflow.md
│   ├── testing.md
│   ├── troubleshooting.md
│   ├── known-limitations.md
│   ├── dependency-licenses.md
│   ├── backend/
│   └── ids/
├── Flutter/                    Flutter client and tests
├── Backend/
│   ├── NetSentinel.API/        ASP.NET Core API
│   └── NetSentinel.API.Tests/  API test suite
├── Agent/
│   ├── NetSentinel.WindowsAgent/       Windows service/console Agent
│   └── NetSentinel.WindowsAgent.Tests/ Agent test suite
├── IDS/
│   ├── Scripts/                Install, repair, test, rules, uninstall
│   └── Suricata/               Configuration template and rules
└── Tests/                      Test-suite index
```

Test projects remain next to the projects they test so the original
`ProjectReference` paths stay valid. `Tests/README.md` is the index.

## Architecture

```text
Flutter client (web / desktop / mobile)
        │  HTTPS JSON + SignalR
        ▼
ASP.NET Core API ──────────────► SQL Server
        │                         (alerts, incidents, devices,
        │                          users, capture/analysis jobs)
        ├──────────────► ntopng (optional traffic source)
        ├──────────────► Firebase Cloud Messaging (optional)
        │
        │  X-Ids-Api-Key
        ▼
Windows Agent ──► SQLite outbox ──► Suricata EVE JSON
        │
        └──────────────► Suricata (live IDS and offline PCAP analysis)
```

The API is the trust boundary for users and Agents. The Agent is the only
component that starts Suricata and the only component that performs offline PCAP
analysis. Offline results are stored separately and never enter the live alert
stream.

Detailed design: [Architecture](docs/architecture.md) and
[IDS Architecture](docs/ids/Architecture.md).

## Components

| Component | Technology | Responsibility |
| --- | --- | --- |
| Flutter client | Flutter 3.47 / Dart 3.13 | Dashboards, traffic, alerts, incidents, devices, response, assistant, Analyze |
| Backend API | ASP.NET Core 10, EF Core 10, SQL Server | Authentication, authorization, persistence, ingestion, capture/analysis orchestration, SignalR, optional FCM |
| Windows Agent | .NET 10 Windows service/console | Suricata lifecycle, EVE tailing, durable outbox, delivery, heartbeat, capture and offline analysis |
| IDS assets | PowerShell 5.1/7+, Suricata 8.x | Install/repair/test/uninstall, configuration template, starter rules |

## Prerequisites

| Area | Requirement |
| --- | --- |
| Operating system | Windows 10 or Windows Server 2016+ for the API, Agent, and IDS; Flutter targets also build on macOS/Linux where supported |
| .NET | .NET SDK 10.0 for build and test; .NET 10 runtime for the framework-dependent Agent |
| Database | SQL Server LocalDB for development, or a reachable SQL Server instance |
| Flutter | Flutter 3.47+ with Dart 3.13+ |
| IDS | Npcap with WinPcap API-compatible mode, Suricata 8.0.x x64 |
| PowerShell | 64-bit Windows PowerShell 5.1 or PowerShell 7+ for IDS scripts |
| Optional | ntopng, Firebase service account, Gemini API key, or a local Ollama server |

## Quick start

### 1. Backend API

```powershell
cd .\Backend\NetSentinel.API

# Create a local development configuration from the sanitized template.
Copy-Item .\appsettings.Development.example.json .\appsettings.Development.json

# Required secrets. Use values from your secret store; never commit them.
$env:JwtSettings__SecretKey = "<high-entropy signing key>"
$env:SnortSettings__ApiKey  = "<separate high-entropy value>"
$env:IdsSettings__ApiKey    = "<shared Agent key, at least 16 characters>"

# Optional: exact browser origins for the Flutter web client.
$env:Cors__AllowedOrigins__0 = "http://localhost:8080"

dotnet restore
dotnet tool install --global dotnet-ef   # once, if dotnet-ef is not installed
dotnet ef database update
dotnet run --launch-profile http
```

The HTTP development profile listens on `http://localhost:5216`; the HTTPS
profile listens on `https://localhost:7264` and `http://localhost:5216`.

`SnortSettings__ApiKey` is validated at startup even when the legacy Snort
watcher is disabled. Set a separate value or startup fails. The IDS Agent
endpoints return `503` until `IdsSettings__ApiKey` is set.

### 2. Flutter client

```powershell
cd .\Flutter
flutter pub get
flutter run -d chrome
```

The client defaults to the host that served a web build, `localhost:5216` for
desktop, and `10.0.2.2:5216` for the Android emulator. Override the API origin
without appending `/api`:

```powershell
flutter run -d <device> --dart-define=API_BASE_URL=http://<backend-host>:5216
```

For a physical device, use the backend host's reachable LAN address, not
`localhost`, and add the exact Flutter web origin to `Cors:AllowedOrigins` when
applicable. Production deployments should use HTTPS.

### 3. Windows Agent

```powershell
cd .\Agent\NetSentinel.WindowsAgent
Copy-Item .\appsettings.Development.example.json .\appsettings.Development.json
# Edit Suricata paths, backend URL, and data root for your machine.

$env:DOTNET_ENVIRONMENT = "Development"
$env:NETSENTINEL_IDS_API_KEY = "<same value configured in the backend>"
dotnet run
```

For a development backend on loopback HTTP, set
`Agent:Backend:AllowHttpOnLoopback` to `true` and use
`http://127.0.0.1:5216`. The Agent does not disable TLS certificate validation.
Production installation, service registration, DPAPI secret creation, and ACLs
are handled by the IDS installer.

### 4. IDS assets

The installer and Suricata configuration are under `IDS/`. Start with
[IDS Installation](docs/ids/Installation.md). A non-destructive prerequisite
check is available through `IDS/Scripts/Test-NetSentinelEnvironment.ps1`; the
installer also supports a validation-only path. Review the script parameters
before running anything elevated.

## Security

- Real secrets belong in environment variables, .NET user secrets, DPAPI, or a
  protected secret store. The committed `appsettings.json` files are templates
  with empty or non-sensitive defaults.
- Never commit `appsettings.Development.json`, `appsettings.Production.json`,
  Agent API keys, JWTs, Firebase service accounts, Gemini keys, certificates,
  signing keys, databases, PCAP files, or runtime logs.
- The API validates the JWT signing key and the Snort API key at startup, and the
  Agent authenticates with `X-Ids-Api-Key`.
- Any credential that has ever appeared in a public Git history must be treated
  as compromised and rotated; deleting the current file is not sufficient. See
  [Security](docs/security.md) for rotation guidance and residual risk.
- NuGet audit reports no vulnerable packages after targeted 10.0.16 updates.
  The dependency inventory, advisory review, and reproduced third-party notices
  are in [Dependency licenses and advisories](docs/dependency-licenses.md) and
  [Third-party notices](THIRD-PARTY-NOTICES.md).

## Testing

```powershell
# All .NET projects
dotnet test .\Net-Sentinel.slnx

# Flutter
cd .\Flutter
flutter analyze
flutter test
```

Suricata configuration validation requires a generated configuration with the
install-time placeholders substituted:

```powershell
suricata -T -c <generated-suricata.yaml>
```

The full procedure, expected suites, and the latest recorded results are in
[Testing](docs/testing.md). The Flutter live-backend test is skipped unless
`NETSENTINEL_LIVE_BASE_URL`, `NETSENTINEL_LIVE_EMAIL`, and
`NETSENTINEL_LIVE_PASSWORD` are set.

## Documentation

| Document | Purpose |
| --- | --- |
| [Documentation index](docs/README.md) | Entry point for all project documentation |
| [Architecture](docs/architecture.md) | Monorepo components, data flow, trust boundaries |
| [Installation](docs/installation.md) | End-to-end setup order and prerequisites |
| [Configuration](docs/configuration.md) | Backend, Agent, Flutter, and IDS configuration |
| [Security](docs/security.md) | Authentication, secret handling, rotation, residual risk |
| [Analyze workflow](docs/analyze-workflow.md) | Capture/upload, queue, offline analysis, retention |
| [Testing](docs/testing.md) | Test commands, coverage, and recorded results |
| [Troubleshooting](docs/troubleshooting.md) | Common startup, connectivity, and IDS failures |
| [Known limitations](docs/known-limitations.md) | What is not implemented or not yet verified |
| [Dependency licenses and advisories](docs/dependency-licenses.md) | Third-party license inventory, notices, and advisory status |
| [Backend security configuration](docs/backend/security-configuration.md) | Required backend secrets and CORS setup |
| [IDS documentation](docs/ids/README.md) | Detailed IDS operations, API, security, and migration |

## License

Net-Sentinel is released under the [MIT License](LICENSE). Copyright (c) 2026
Mohamed Khaleel.

Third-party components remain under their respective licenses. Required
notices, including the MPL-2.0 license for `dbus`, Microsoft native package
terms, xUnit notices, Flutter SDK license, and the complete .NET and Flutter
package inventories, are reproduced in
[Third-Party Notices](THIRD-PARTY-NOTICES.md). The review record is in
[Dependency licenses and advisories](docs/dependency-licenses.md).

## Contributing

Contribution guidelines, a code of conduct, and a private security contact have
not been added yet. Until a private disclosure channel exists, do not open public
issues containing exploit details, credentials, packet captures, or personal
data. See [Security](docs/security.md).
