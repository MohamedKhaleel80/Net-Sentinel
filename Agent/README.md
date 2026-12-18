# Net-Sentinel Windows Agent

The Windows Agent runs on the monitored host. It manages the Suricata process,
tails EVE JSON, stores events in a durable SQLite outbox, delivers them to the
backend with a shared key, reports heartbeats and interface inventory, performs
authorized live capture, and runs offline PCAP analysis.

## Projects

| Project | Purpose |
| --- | --- |
| `NetSentinel.WindowsAgent` | Windows service/console Agent |
| `NetSentinel.WindowsAgent.Tests` | xUnit tests for configuration, paths, secrets, queue, EVE parsing, delivery, capture, and analysis |

## Prerequisites

- Windows 10 or Windows Server 2016+ (64-bit)
- .NET 10 runtime for a framework-dependent deployment
- Npcap with WinPcap API-compatible mode
- Suricata 8.0.x x64
- Local administrator privileges for service installation and DPAPI
  `LocalMachine` secret creation

## Configuration

The committed `appsettings.json` is a template. For local development:

```powershell
cd .\NetSentinel.WindowsAgent
Copy-Item .\appsettings.Development.example.json .\appsettings.Development.json
```

Edit the Suricata paths, backend URL, data root, and queue/log paths for your
machine. Persistent relative paths are resolved against `Agent:DataRoot`.

Required for a real connection:

- `Agent:Backend:BaseUrl`
- The shared Agent key, configured through the installer's DPAPI-protected file
  or, for development only, `Agent:Backend:ApiKey`
- A valid Suricata executable and configuration

The Agent accepts plain HTTP only when `AllowHttpOnLoopback` is enabled and the
backend URL is loopback. It never disables TLS certificate validation.

See [Configuration](../docs/configuration.md) and
[IDS Configuration](../docs/ids/Configuration.md).

## Build and run

```powershell
dotnet build .\NetSentinel.WindowsAgent.csproj
$env:DOTNET_ENVIRONMENT = "Development"
$env:NETSENTINEL_IDS_API_KEY = "<shared value>"
dotnet run
```

The Agent uses `Host.CreateApplicationBuilder` with the executable directory as
its content root. The development settings file must be copied to the output
directory by the project (the `.example.json` file is not loaded automatically).

## Publish

```powershell
dotnet publish .\NetSentinel.WindowsAgent.csproj `
  -c Release `
  -r win-x64 `
  --self-contained false `
  -o <deploy-root>\Deploy\Agent
```

The IDS installer expects both `NetSentinel.WindowsAgent.exe` and
`NetSentinel.WindowsAgent.dll` in the published directory. Do not copy
`appsettings.Development.json` into production.

## Tests

```powershell
dotnet test .\NetSentinel.WindowsAgent.Tests\NetSentinel.WindowsAgent.Tests.csproj
```

The test project targets `net10.0-windows` and must run on Windows. It uses
temporary directories and does not modify the installed Agent data.

## Service installation

Use the IDS installer and follow
[IDS Installation](../docs/ids/Installation.md). Do not create the service or
DPAPI key manually unless you are following the documented recovery procedure.

## Security

- Protect the Agent API key with DPAPI and restrict the key file with ACLs.
- Use HTTPS for the backend in production.
- Keep the outbox, logs, and artifacts on a restricted data volume.
- Do not commit the Agent key, production configuration, databases, or logs.

See [Security](../docs/security.md) and
[IDS Security](../docs/ids/Security.md).

## Documentation

- [Architecture](../docs/architecture.md)
- [Analyze workflow](../docs/analyze-workflow.md)
- [IDS Architecture](../docs/ids/Architecture.md)
- [IDS Troubleshooting](../docs/ids/Troubleshooting.md)
