# Installation

This page describes the end-to-end setup order for a development or lab
deployment. Production service installation has additional elevation, TLS, ACL,
and secret-store requirements; follow
[IDS Installation](ids/Installation.md) for the detailed Windows procedure.

## 1. Prerequisites

| Item | Requirement |
| --- | --- |
| Windows | Windows 10 or Windows Server 2016+ for the API, Agent, and IDS |
| .NET | .NET SDK 10.0; .NET 10 runtime for the framework-dependent Agent |
| Database | SQL Server LocalDB for development, or SQL Server for a shared deployment |
| Flutter | Flutter 3.47+ and Dart 3.13+ |
| IDS | Npcap with WinPcap API-compatible mode, Suricata 8.0.x x64 |
| PowerShell | 64-bit Windows PowerShell 5.1 or PowerShell 7+ |
| Optional | ntopng, Firebase service account, Gemini API key, Ollama |

Do not install the Agent or Suricata on a host where you are not authorized to
capture traffic.

## 2. Recommended order

1. Prepare the database and backend API.
2. Configure the required backend secrets and CORS origins.
3. Apply EF Core migrations.
4. Start the backend and verify health/authentication.
5. Start the Flutter client against the backend.
6. Publish and configure the Windows Agent.
7. Validate and install Suricata and the IDS assets.
8. Verify a bounded capture, delivery, and alert display.
9. Configure optional ntopng, Firebase, and AI providers.

## 3. Backend

```powershell
cd .\Backend\NetSentinel.API
Copy-Item .\appsettings.Development.example.json .\appsettings.Development.json

$env:JwtSettings__SecretKey = "<high-entropy signing key>"
$env:SnortSettings__ApiKey  = "<separate high-entropy value>"
$env:IdsSettings__ApiKey    = "<shared Agent key, at least 16 characters>"
$env:Cors__AllowedOrigins__0 = "http://localhost:8080"

dotnet restore
dotnet tool install --global dotnet-ef   # once, if needed
dotnet ef database update
dotnet run --launch-profile http
```

The development HTTP endpoint is `http://localhost:5216`; the HTTPS profile uses
`https://localhost:7264`. The API fails at startup when the JWT signing key or the
Snort API key is empty. The IDS Agent endpoints return `503` until
`IdsSettings__ApiKey` is configured.

For a shared or production database, replace the LocalDB connection string with a
least-privilege SQL Server connection and protect the credential with your secret
store. Do not commit the resulting configuration.

## 4. Flutter client

```powershell
cd .\Flutter
flutter pub get
flutter run -d chrome
```

Override the API origin for a physical device or another host:

```powershell
flutter run -d <device> --dart-define=API_BASE_URL=http://<backend-host>:5216
```

Do not append `/api` to the origin. For web clients, add the exact browser origin
to `Cors:AllowedOrigins`. Use HTTPS for production.

## 5. Windows Agent and IDS

The Agent is published from `Agent/NetSentinel.WindowsAgent` and installed by
`IDS/Scripts/Install-NetSentinel.ps1`. The installer expects a published Agent
directory, a trusted backend URL, and the shared Agent API key. Read
[IDS Installation](ids/Installation.md) before running anything elevated.

At a minimum:

```powershell
cd .\Agent\NetSentinel.WindowsAgent
Copy-Item .\appsettings.Development.example.json .\appsettings.Development.json
# Edit Suricata paths, backend URL, and data root.

$env:DOTNET_ENVIRONMENT = "Development"
$env:NETSENTINEL_IDS_API_KEY = "<same value configured in the backend>"
dotnet run
```

For production, publish the Agent, provide a strong key through the installer or
a protected secret store, and use HTTPS. The Agent accepts plain HTTP only for an
explicit loopback development backend.

## 6. Verification checklist

- [ ] `dotnet test .\Net-Sentinel.slnx` passes.
- [ ] `flutter analyze` and `flutter test` pass in `Flutter/`.
- [ ] The backend starts with all required secrets and the database migration is
      applied.
- [ ] Login and a read-only API request succeed.
- [ ] The Flutter client reaches the API from the intended origin.
- [ ] `suricata -T` accepts the generated configuration.
- [ ] The Agent registers a sensor and reports a heartbeat.
- [ ] A bounded capture produces EVE evidence and at least one alert reaches the
      API and the client.
- [ ] The outbox drains after a backend outage and restart.
- [ ] No secrets, databases, PCAP files, or runtime logs are tracked by Git.

## 7. Related documents

- [Configuration](configuration.md)
- [Security](security.md)
- [Testing](testing.md)
- [IDS Installation](ids/Installation.md)
- [IDS Configuration](ids/Configuration.md)
