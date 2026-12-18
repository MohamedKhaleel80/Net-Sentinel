# Net-Sentinel Backend

The backend is an ASP.NET Core 10 API backed by SQL Server and EF Core 10. It
provides authentication and authorization, dashboard and alert APIs, incident and
device management, manual IP blocking, audit logs, ntopng traffic integration,
IDS ingestion, capture/analysis orchestration, SignalR, and optional Firebase
Cloud Messaging.

## Projects

| Project | Purpose |
| --- | --- |
| `NetSentinel.API` | Web API, EF Core migrations, services, controllers, hubs |
| `NetSentinel.API.Tests` | xUnit integration and unit tests using `WebApplicationFactory` and an isolated in-memory database |

## Prerequisites

- .NET SDK 10.0
- SQL Server LocalDB for development, or a reachable SQL Server instance
- Optional: ntopng, Firebase service account, Gemini key, Ollama

## Configuration

The committed `NetSentinel.API/appsettings.json` is a sanitized template. Create a
local development configuration from the example:

```powershell
cd .\NetSentinel.API
Copy-Item .\appsettings.Development.example.json .\appsettings.Development.json
```

Required secrets must come from environment variables, user secrets, or a
protected secret store:

```powershell
$env:JwtSettings__SecretKey = "<high-entropy signing key>"
$env:SnortSettings__ApiKey  = "<separate high-entropy value>"
$env:IdsSettings__ApiKey    = "<shared Agent key, at least 16 characters>"
```

`JwtSettings:SecretKey` and `SnortSettings:ApiKey` are validated at startup. The
IDS Agent endpoints return `503` until `IdsSettings:ApiKey` is set. In
non-Development environments, `Cors:AllowedOrigins` must contain exact HTTP/HTTPS
origins.

See [Configuration](../docs/configuration.md) and
[Backend security configuration](../docs/backend/security-configuration.md).

## Database

```powershell
dotnet tool install --global dotnet-ef   # once, if needed
dotnet ef database update --project .\NetSentinel.API --startup-project .\NetSentinel.API
```

The migrations are in `NetSentinel.API/Migrations`. The default development
connection uses LocalDB and the `NetSentinelDb` database. Do not run migrations
against a production database without a backup and change approval.

## Run

```powershell
dotnet run --project .\NetSentinel.API --launch-profile http
```

- HTTP: `http://localhost:5216`
- HTTPS: `https://localhost:7264`
- OpenAPI (Development): `/openapi/v1.json`

For local-network access, bind to a reachable interface and add the exact client
origin to CORS. Use HTTPS in production.

## Tests

```powershell
dotnet test .\NetSentinel.API.Tests\NetSentinel.API.Tests.csproj
```

The tests use an isolated in-memory database and test-only configuration. They do
not modify the development database or require external services.

## API surface

Controllers cover authentication, alerts, incidents, devices, blocked IPs, audit
logs, dashboard, traffic, notifications, users, IDS ingestion, capture,
artifacts, analysis, assistant, developer diagnostics, and health. See the
OpenAPI document and [IDS API](../docs/ids/API.md) for details.

## Security

- Never commit real connection strings, JWT keys, API keys, Firebase credentials,
  or production configuration.
- Use least-privilege database credentials and encrypted transport.
- Restrict the artifact storage root with OS ACLs.
- Rotate any credential that has ever appeared in public Git history.

See [Security](../docs/security.md).

## Documentation

- [Installation](../docs/installation.md)
- [Architecture](../docs/architecture.md)
- [Configuration](../docs/configuration.md)
- [Testing](../docs/testing.md)
- [Troubleshooting](../docs/troubleshooting.md)
