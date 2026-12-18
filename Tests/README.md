# Tests

Net-Sentinel keeps each test project next to the production project it tests.
This preserves the original `ProjectReference` paths and avoids fragile
solution-wide file moves. This directory is the index for the test suites.

## Test projects

| Suite | Location | Framework | What it covers |
| --- | --- | --- | --- |
| Backend API tests | `Backend/NetSentinel.API.Tests` | xUnit + `WebApplicationFactory` | Authentication, alerts, incidents, devices, IDS ingestion, capture/analysis lifecycle, assistant providers, ntopng parsing, firewall services, SignalR |
| Windows Agent tests | `Agent/NetSentinel.WindowsAgent.Tests` | xUnit | Configuration validation, runtime paths, secret provider, state, queue, EVE parsing, backend delivery, capture and offline analysis |
| Flutter tests | `Flutter/test` | `flutter_test` | Analyze models, widget smoke tests, optional live-backend integration test |

## Run all .NET tests

From the repository root:

```powershell
dotnet test .\Net-Sentinel.slnx
```

Run one suite:

```powershell
dotnet test .\Backend\NetSentinel.API.Tests\NetSentinel.API.Tests.csproj
dotnet test .\Agent\NetSentinel.WindowsAgent.Tests\NetSentinel.WindowsAgent.Tests.csproj
```

The Agent test project targets `net10.0-windows` and must run on Windows.

## Run Flutter tests

```powershell
cd .\Flutter
flutter analyze
flutter test
```

The live-backend integration test is skipped unless the following environment
variables are set:

```text
NETSENTINEL_LIVE_BASE_URL
NETSENTINEL_LIVE_EMAIL
NETSENTINEL_LIVE_PASSWORD
```

Do not put real credentials in source files, scripts, or test fixtures.

## Suricata configuration validation

The Suricata template contains install-time placeholders. Substitute
`__RULES_DIR__`, `__DEFAULT_LOG_DIR__`, and `__CONFIG_DIR__`, then validate the
generated configuration:

```powershell
suricata -T -c <generated-suricata.yaml>
```

See [IDS Installation](../docs/ids/Installation.md) and
[IDS Testing](../docs/ids/Testing.md) for the full validation procedure.

## Test data and safety

- Tests use in-memory databases or temporary directories; they do not modify the
  development database.
- No production PCAP files, signing keys, or runtime databases belong in this
  directory or in any test project.
- The `IDS/AgentData`, `IDS/Logs`, and `IDS/Suricata/Logs` runtime trees are
  intentionally excluded from the repository.
