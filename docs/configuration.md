# Configuration

Net-Sentinel uses layered configuration. Committed `appsettings.json` files are
templates with non-sensitive defaults. Environment-specific values and secrets
must come from environment variables, .NET user secrets, DPAPI, or a protected
secret store.

## 1. Configuration precedence

### Backend API

ASP.NET Core loads configuration in this order (later sources override earlier
ones):

1. `Backend/NetSentinel.API/appsettings.json`
2. `Backend/NetSentinel.API/appsettings.{ASPNETCORE_ENVIRONMENT}.json`
3. .NET user secrets in the Development environment
4. Environment variables
5. Command-line arguments

Use double underscores for nested keys:

```powershell
$env:JwtSettings__SecretKey = "<value>"
$env:IdsSettings__ApiKey = "<value>"
$env:Cors__AllowedOrigins__0 = "http://localhost:8080"
```

### Windows Agent

The Agent loads `appsettings.json`, then the environment-specific file selected by
`DOTNET_ENVIRONMENT`, then environment variables (including an optional
`NETSENTINEL_` prefix), then command-line arguments. Persistent relative paths are
resolved against `Agent:DataRoot`, not the executable directory or current working
directory.

```powershell
$env:DOTNET_ENVIRONMENT = "Development"
$env:Agent__Backend__BaseUrl = "http://127.0.0.1:5216"
$env:NETSENTINEL_IDS_API_KEY = "<shared value>"
```

### Flutter

The client accepts the API origin at build time:

```powershell
flutter run -d <device> --dart-define=API_BASE_URL=http://<backend-host>:5216
```

Do not append `/api`. The default is the serving host for web, `localhost:5216`
for desktop, and `10.0.2.2:5216` for the Android emulator.

## 2. Backend settings

| Setting | Default / template | Required | Purpose |
| --- | --- | --- | --- |
| `ConnectionStrings:DefaultConnection` | LocalDB `NetSentinelDb` | Yes | SQL Server connection |
| `JwtSettings:Issuer` | `NetSentinel.API` | Yes | JWT issuer |
| `JwtSettings:Audience` | `NetSentinel.Mobile` | Yes | JWT audience |
| `JwtSettings:SecretKey` | empty in template | Yes | JWT signing key; supply outside source control |
| `JwtSettings:AccessTokenExpirationMinutes` | `30` | No | Access-token lifetime |
| `JwtSettings:RefreshTokenExpirationDays` | `7` | No | Refresh-token lifetime |
| `SnortSettings:Enabled` | `true` | No | Legacy Snort watcher |
| `SnortSettings:AlertFilePath` | `alert_json.txt` | No | Legacy Snort JSON alert file |
| `SnortSettings:ApiKey` | empty in template | Yes | Legacy ingestion key; validated at startup |
| `IdsSettings:ApiKey` | empty in template | For IDS | Shared Agent key; empty disables Agent endpoints with `503` |
| `IdsSettings:HeartbeatTimeoutSeconds` | `90` | No | Sensor offline threshold; minimum 15 |
| `IdsSettings:MaxBatchSize` | `500` | No | Maximum events per ingestion request |
| `IdsSettings:MaxRawEventLength` | `65536` | No | Maximum stored raw event length |
| `IdsSettings:AllowRemoteInterfaceSelection` | `true` | No | Allow operators to request an interface |
| `Cors:AllowedOrigins` | `http://localhost:8080` | Yes for non-development | Exact browser origins; no paths, queries, or wildcards |
| `FirebaseSettings:Enabled` | `false` | No | Enable FCM |
| `FirebaseSettings:CredentialsPath` | `firebase-service-account.json` | When Firebase enabled | Service-account file outside source control |
| `Ntopng:BaseUrl` | `http://localhost:3000` | No | ntopng base URL |
| `Ntopng:Username` / `Password` | `admin` / empty | No | ntopng credentials |
| `Ntopng:InterfaceId` | `1` | No | Default ntopng interface |
| `Assistant:Provider` | `Auto` | No | `Auto`, `Gemini`, or `Ollama` |
| `Assistant:Gemini:ApiKey` | empty | No | Gemini key; supply outside source control |
| `Assistant:Ollama:Enabled` | `false` | No | Local Ollama provider |
| `DeveloperAccess:Email` | empty | No | Existing account that receives the Developer role |
| `DeveloperAccess:ProvisionOnStartup` | `false` | No | Grant Developer to the configured existing account |
| `DeviceDiscovery:AllowedSubnet` | empty | For scanning | Authorized private IPv4 CIDR (`/22`–`/30`) |
| `ArtifactStorage:RootPath` | `%ProgramData%\NetSentinel\Data\Artifacts` | No | Capture/upload storage root |

The API fails at startup if `JwtSettings:SecretKey` or `SnortSettings:ApiKey` is
empty. In non-Development environments it also rejects an empty or malformed CORS
origin list.

## 3. Agent settings

| Setting | Default / template | Purpose |
| --- | --- | --- |
| `Agent:SensorId` | empty | Stable sensor identifier; generated or configured during installation |
| `Agent:Name` | machine name | Display name |
| `Agent:MonitoringMode` | `HostMonitoring` | Capture scope |
| `Agent:DataRoot` | `%ProgramData%\NetSentinel` | Authoritative root for persistent data |
| `Agent:StateDirectory` | `Agent` | State directory relative to `DataRoot` |
| `Agent:PreferredInterfaceId` | empty | Optional preferred capture interface |
| `Agent:HeartbeatIntervalSeconds` | `15` | Heartbeat cadence |
| `Agent:InterfaceRefreshSeconds` | `60` | Interface inventory refresh |
| `Agent:EnginePollIntervalSeconds` | `2` | Suricata process supervision |
| `Agent:EvePollIntervalMilliseconds` | `500` | EVE tail interval |
| `Agent:Suricata:ExecutablePath` | `C:\Program Files\Suricata\suricata.exe` | Suricata binary |
| `Agent:Suricata:ConfigPath` | `Suricata\suricata.yaml` | Suricata configuration |
| `Agent:Suricata:RulesDirectory` | `Suricata\rules` | Rules directory |
| `Agent:Suricata:LogDirectory` | `Suricata\logs` | Suricata log directory |
| `Agent:Suricata:EveJsonPath` | `Suricata\logs\eve.json` | EVE JSON path |
| `Agent:Suricata:PidFilePath` | `Suricata\suricata.pid` | PID file |
| `Agent:Backend:BaseUrl` | `https://localhost:7264` | API base URL |
| `Agent:Backend:ApiKey` | empty | Inline shared key for development only |
| `Agent:Backend:ApiKeyProtectedFile` | `Agent\ids-api-key.bin` | DPAPI-protected key file |
| `Agent:Backend:ApiKeyProtectionScope` | `LocalMachine` | DPAPI scope |
| `Agent:Backend:AllowHttpOnLoopback` | `false` | Allow plain HTTP only for loopback development |
| `Agent:Queue:Path` | `Agent\outbox.db` | Durable SQLite outbox |
| `Agent:Logging:FilePath` | `Agent\logs\agent.log` | Rotated Agent log |

The Agent rejects relative `DataRoot` values and persistent paths that escape
`DataRoot`. Use the installer for production so the key is DPAPI-protected and
the service account has the required ACLs.

## 4. IDS/Suricata settings

`IDS/Suricata/Configuration/suricata.template.yaml` contains three install-time
placeholders:

- `__RULES_DIR__`
- `__DEFAULT_LOG_DIR__`
- `__CONFIG_DIR__`

`Install-NetSentinel.ps1` substitutes them with absolute paths. The Agent also
passes `-l <log directory>` at runtime. Both values must be valid for
`suricata -T` to succeed. See
[IDS Configuration](ids/Configuration.md) for the complete settings reference.

## 5. Secrets

| Secret | Where to configure | Rotation impact |
| --- | --- | --- |
| JWT signing key | `JwtSettings__SecretKey` or secret store | Invalidates existing access/refresh tokens |
| Snort ingestion key | `SnortSettings__ApiKey` or secret store | Update the legacy sender and backend together |
| Agent/IDS API key | `IdsSettings__ApiKey` and the Agent DPAPI file | Update backend, then reinstall or repair the Agent |
| SQL connection credential | Connection string or integrated security | Restart the API; verify database access |
| ntopng password | Secret store or environment variable | Restart the API |
| Gemini API key | `Assistant__Gemini__ApiKey` or secret store | Restart the API; no data migration |
| Firebase service account | Protected file outside the repository | Restart the API; verify FCM delivery |

Never commit real values. The committed templates intentionally contain empty
values or non-sensitive defaults.

## 6. Related documents

- [Backend security configuration](backend/security-configuration.md)
- [IDS Configuration](ids/Configuration.md)
- [Security](security.md)
- [Installation](installation.md)
