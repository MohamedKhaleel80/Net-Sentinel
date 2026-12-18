# Troubleshooting

Start with the read-only environment check and the Agent log. Most failures are
visible in one of those two places.

```powershell
cd <repo>
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 `
  -BackendBaseUrl 'https://netsentinel.example.local:7264' `
  -DataRoot '<deploy-root>\Data'

Get-Service NetSentinelWindowsAgent
Get-Content '<deploy-root>\Data\Agent\logs\agent.log' -Tail 200
```

Useful locations:

| Item | Default path |
| --- | --- |
| Agent log | `<DataRoot>\Agent\logs\agent.log` |
| EVE checkpoint | `<DataRoot>\Agent\eve-checkpoint.json` |
| Interface selection | `<DataRoot>\Agent\interface-selection.json` |
| Durable queue | `<DataRoot>\Agent\outbox.db` |
| DPAPI key | `<DataRoot>\Agent\ids-api-key.bin` |
| Suricata configuration | `<DataRoot>\Suricata\suricata.yaml` |
| Suricata logs | `<DataRoot>\Suricata\logs\` |
| EVE output | `<DataRoot>\Suricata\logs\eve.json` |
| Agent production config | `<InstallRoot>\Agent\appsettings.Production.json` |
| Windows event log source | `NetSentinelWindowsAgent` in Application |

Do not paste the API key, a JWT, raw packet data, or `ids-api-key.bin` into a
ticket.

## 1. The service is not installed or will not start

### Service missing

```powershell
Get-Service NetSentinelWindowsAgent
sc.exe qc NetSentinelWindowsAgent
```

If the service does not exist, the installer has not completed successfully.
The current development host is in this state because the session is not
elevated. Run the elevated steps in
[Installation](Installation.md#11-remaining-elevated-installation).

### Service stops immediately after starting

```powershell
Get-EventLog -LogName Application -Source NetSentinelWindowsAgent -Newest 20
Get-Content '<deploy-root>\Data\Agent\logs\agent.log' -Tail 200
```

Common causes:

| Symptom in log | Cause | Fix |
| --- | --- | --- |
| `Agent:SensorId is required` | Empty or invalid `SensorId` | Set a valid stable ID in production config, then restart |
| `Agent:Backend:BaseUrl must use HTTPS` | Plain HTTP to a non-loopback address, or loopback HTTP without the flag | Use HTTPS, or set `AllowHttpOnLoopback=true` only for loopback development |
| `SnortSettings:ApiKey is missing` | Existing backend startup validation runs before the IDS path | Set `SnortSettings__ApiKey` to a separate random value and restart the backend |
| `Suricata executable not found` | Wrong `ExecutablePath` | Correct the path or install Suricata |
| `suricata -T` failed | Invalid YAML, missing rules, or bad paths | Run `suricata -T` manually and fix the reported file/line |
| `DPAPI-protected Agent API key file could not be decrypted` | File was created on another machine/account, or ACLs block the service | Re-run repair with the correct key under the service account context |
| `Access is denied` opening queue/log/EVE | ACLs do not grant the service account access | Re-apply ACLs with repair, or use the installed data root |
| `The process cannot access the file ... outbox.db` | A second Agent instance is using the same queue | Stop the extra process; run one Agent per queue |

The Agent validates configuration at startup and refuses to run with an invalid
`SensorId`, URL, batch size, timeout, or queue path. Read the first validation
message; fixing a later symptom while the configuration is invalid will not help.

To see startup errors interactively, run the installed executable from an
elevated console with the production environment. Stop the service first to
avoid two processes sharing the queue.

```powershell
Stop-Service NetSentinelWindowsAgent -ErrorAction SilentlyContinue
cd 'C:\Program Files\NetSentinel\Agent'
$env:DOTNET_ENVIRONMENT = 'Production'
.\NetSentinel.WindowsAgent.exe
```

The console uses the same `appsettings.Production.json` and DPAPI machine scope.

## 2. Suricata configuration validation fails

Run the exact validation command the Agent uses:

```powershell
& 'C:\Program Files\Suricata\suricata.exe' -T `
  -c '<deploy-root>\Data\Suricata\suricata.yaml'
```

Read the last error, not only the exit code. Frequent causes:

| Error | Cause | Fix |
| --- | --- | --- |
| `unable to open rules file` / missing `netsentinel-managed.rules` | Managed rules file was deleted | Restore the comment-only managed rules placeholder or re-run the installer, or import rules with `Update-NetSentinelRules.ps1` |
| `unknown rule keyword` or parse error | Imported rules are incompatible with the installed Suricata version | Use a rule set built for Suricata 8.0, or remove the offending file |
| `default-log-dir` cannot be created | Missing directory or permissions | Create `<DataRoot>\Suricata\logs` and grant the service account access |
| placeholders such as `__RULES_DIR__` remain | The template was copied instead of generated | Re-run `Install-NetSentinel.ps1 -Force`, or replace placeholders manually |
| path contains `'` and YAML breaks | Unusual install path | Avoid apostrophes in install/data paths |

After fixing the configuration, restart the service. The Agent retries invalid
configuration after 300 seconds, but an explicit restart is faster.

## 3. Engine runs but there is no capture evidence

Check status first:

```powershell
Invoke-RestMethod 'https://netsentinel.example.local:7264/api/ids/status' `
  -Headers @{ Authorization = "Bearer $jwt" } |
  Select-Object OverallStatus, AnySensorOnline,
    @{ n='Capture'; e={ $_.Sensors[0].CaptureStatus } },
    @{ n='Packets'; e={ $_.Sensors[0].PacketsCaptured } },
    @{ n='Drops'; e={ $_.Sensors[0].CaptureDrops } },
    @{ n='Selected'; e={ $_.Sensors[0].SelectedInterfaceName } },
    @{ n='LastEvidence'; e={ $_.Sensors[0].LastCaptureEvidenceAtUtc } }
```

`Running` means the engine process is running **and** recent capture evidence
exists. `Degraded` means the engine is running but evidence is missing or older
than 90 seconds. `NoCaptureEvidence` and `Stale` have the same distinction.

### Npcap is missing or incompatible

```powershell
Get-Service npcap
Get-Item 'C:\Windows\System32\Npcap\wpcap.dll' -ErrorAction SilentlyContinue
```

Npcap must be installed in **WinPcap API-compatible mode**. If the service is
missing, install Npcap from official media and reboot if requested. Do not
replace it with an old WinPcap driver on a current Windows build.

### Wrong interface or stale selection

The Agent reports the interface it actually selected. Use that exact ID; do not
construct a device path from an adapter GUID by lowercasing it.

```powershell
Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, InterfaceGuid
```

Npcap device names are `\Device\NPF_{GUID}` and the GUID casing can be
case-sensitive. In the captured verification, lowercasing the GUID caused the
interface to fail to open.

If an operator requested an interface that has since disappeared, the Agent
falls back to another up, capture-capable interface and reports the change.
Clear or change the desired interface from the Flutter sensor details sheet, or
set `PreferredInterfaceId` to a valid value and restart.

### Traffic is not visible to this capture point

A host sensor sees only traffic that reaches its selected interface. It does not
see switched unicast traffic between other hosts. A SPAN/TAP or mirror port is
required for broader visibility; the Agent cannot create one. If the interface
is up but the packet counter does not increase, generate known traffic and run
the bounded capture test:

```powershell
.\IDS\Scripts\Test-NetSentinelCapture.ps1 -ListInterfaces
.\IDS\Scripts\Test-NetSentinelCapture.ps1 `
  -InterfaceName '<selected-interface>' `
  -SuricataExePath 'C:\Program Files\Suricata\suricata.exe' `
  -ConfigPath '<deploy-root>\Data\Suricata\suricata.yaml' `
  -DurationSeconds 35
```

Exit code 0 means EVE evidence was observed. The test uses a temporary log
directory and does not change the installed service.

### Engine is running but the EVE path is wrong

The Agent reads `Agent:Suricata:EveJsonPath`; Suricata writes to its `-l`
directory and `eve.json`. Confirm they point at the same file:

```powershell
Select-String -Path '<deploy-root>\Data\Agent\appsettings.Production.json' `
  -Pattern 'EveJsonPath|LogDirectory|ConfigPath'
Get-Item '<deploy-root>\Data\Suricata\logs\eve.json' |
  Select-Object FullName, Length, LastWriteTime
Get-Content '<deploy-root>\Data\Suricata\logs\eve.json' -Tail 2
```

The Agent passes `-l <LogDirectory>` to Suricata, which overrides
`default-log-dir` in YAML. Keep both consistent anyway so `suricata -T` passes.

## 4. Sensor is offline or heartbeat is failing

```powershell
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 `
  -BackendBaseUrl 'https://netsentinel.example.local:7264' `
  -DataRoot '<deploy-root>\Data'
```

The script checks Npcap, Suricata version, configuration, rules, Agent
installation, service registration, secret ACLs, disk space, backend
reachability, clock skew, and optionally authenticated status.

### `401 Unauthorized`

The Agent key does not match `IdsSettings:ApiKey`, or no key was supplied.

- Confirm the backend has a non-empty key. If empty, Agent endpoints return
  `503`, not `401`.
- Re-run repair with the correct key, or set the machine environment variable
  and restart the service.
- Remember the resolution order: inline config, then
  `NETSENTINEL_IDS_API_KEY`, then the DPAPI file.
- A service does not inherit your interactive `$env:` values. Use a machine
  variable or the DPAPI file.

### `503 Service Unavailable`

`IdsSettings:ApiKey` is empty on the backend. Set it through user secrets or an
environment variable and restart the backend.

### `429 Too Many Requests`

The backend rate limit was exceeded. The Agent retries with backoff. If it
persists, reduce the alert rate, increase batching (up to the backend maximum),
or investigate a rule that generates excessive alerts. Do not disable rate
limiting to hide a noisy rule.

### Heartbeats arrive but are stale

Compare clocks. The Agent uses the backend's `serverTimeUtc` only for reporting,
but certificate validation and request timeouts still fail on large skew. The
environment script reports clock skew; keep both hosts synchronized.

Check the API URL from the Agent host:

```powershell
Test-NetConnection netsentinel.example.local -Port 7264
Invoke-WebRequest 'https://netsentinel.example.local:7264/api/ids/status' `
  -SkipHttpErrorCheck
```

A certificate error is a trust problem. Install the issuing CA chain in the host
trust store. Never disable certificate validation or use
`AllowHttpOnLoopback` for a remote backend.

### Sensor is offline but events are still being stored

The backend marks a sensor offline after the heartbeat timeout even if a delayed
batch arrives. Check the Agent service and network path. Historical `Status`
values remain visible with a `StatusReason`; they are not current.

## 5. Queue is growing

Query the queue file and status:

```powershell
Get-Item '<deploy-root>\Data\Agent\outbox.db' |
  Select-Object FullName, Length, LastWriteTime
Invoke-RestMethod 'https://netsentinel.example.local:7264/api/ids/status' `
  -Headers @{ Authorization = "Bearer $jwt" } |
  Select-Object -ExpandProperty Sensors |
  Select-Object SensorId, PendingQueueCount, QueueCapacity,
    DeliveredEventCount, LastError, LastErrorAtUtc
```

Expected behavior:

- If the backend is down, pending count grows. Delivery retries with a
  3-second base delay and a 5-minute cap plus jitter.
- If authentication fails, events remain queued and delivery retries about once
  per minute. Fix the key.
- If the queue reaches 100,000 pending events or the database reaches 512 MiB,
  ingestion pauses and the condition is reported. Unread EVE data remains on
  disk. Pending events are not deleted to make room.
- Delivered rows are cleaned after 24 hours; dead letters after 30 days.
- When the backend recovers, pending events drain in batches of 100. Duplicate
  delivery is expected to be harmless because the backend fingerprint is
  unique.

Do not delete `outbox.db` to "reset" a backlog unless you accept losing queued
alerts. If the database is corrupt, stop the Agent, preserve a copy for
diagnosis, and only then replace it. On restart, the EVE checkpoint may cause
replay; the backend deduplicates by fingerprint.

Check disk space on the data volume:

```powershell
Get-PSDrive D | Select-Object Used, Free
```

The 512 MiB queue cap is not the only disk consumer. Rotated EVE and log files
also grow. The installer requires at least 1 GB free and warns below 5 GB.

## 6. Alerts are stored but duplicates appear in the UI

The Agent may replay events after a checkpoint write failure or a crash. The
backend computes a deterministic fingerprint and uses a filtered unique index.
A replay should return `duplicates=1` and store no new row.

Verify the exact behavior with a single alert:

```powershell
# First request: expect alertsStored=1, duplicates=0
# Second identical request: expect alertsStored=0, duplicates=1
```

If duplicates are actually stored:

- Confirm the backend migration `AddIdsSensorIntegration` is applied and the
  filtered unique index exists.
- Confirm the events have identical `sensorId`, `engine`, timestamp, event type,
  flow/community ID, 5-tuple, signature ID, and revision. Any changed field
  legitimately creates a different fingerprint.
- Check whether separate sensors or engines are producing the same event. The
  sensor ID is part of the fingerprint.
- Do not "fix" this by deduplicating in the Flutter client; the store must remain
  canonical.

Verified replay evidence is in [Testing](Testing.md#idempotency-replay).

## 7. Interface selection fails

| API response | Cause | Fix |
| --- | --- | --- |
| `404` | Sensor ID is unknown | Confirm the exact `sensorId` in `GET /api/ids/sensors` |
| `400 The requested interface was not reported` | ID differs from the last heartbeat inventory | Refresh status and choose a reported interface |
| `400 The requested interface is not currently up` | Adapter is down | Bring the adapter up or choose another interface |
| `403` | User lacks `Admin`/`SecurityAnalyst` | Use an authorized account |
| Request accepted but no change | Remote selection disabled, or Agent rejected the ID on re-enumeration | Check backend `AllowRemoteInterfaceSelection`; check Agent log for the validation result |

The Agent applies the change by restarting Suricata on the validated interface.
Allow a few seconds and refresh status. A rejected request is not retried
forever; choose a currently reported interface.

## 8. DPAPI key failures

The installer writes the key with DPAPI `LocalMachine` by default. This is
required for a `LocalSystem` service. If you move the file to another machine or
recreate it under a different scope, decryption fails.

Symptoms include `The DPAPI-protected Agent API key file could not be decrypted`
and repeated `401` responses.

Fix:

```powershell
# Elevated PowerShell
$key = Read-Host -AsSecureString 'IDS Agent API key'
.\IDS\Scripts\Repair-NetSentinelService.ps1 `
  -ApiKey $key `
  -DataRoot '<deploy-root>\Data'
```

If the service runs under a dedicated user account, use a `CurrentUser` file
created under that account or a machine-scope file. The installer currently
registers `LocalSystem`; changing the account is a manual deployment decision.

## 9. Log rotation and disk pressure

The Agent log rotates at 10 MiB and retains 7 files by default. Suricata writes
its own logs and EVE output; Suricata may rotate EVE depending on its
configuration. The Agent detects replacement by file identity and truncation by
length, and replays from byte 0 when necessary.

If disk pressure is a recurring problem:

- Move `DataRoot` to a larger volume.
- Reduce retained log files or EVE verbosity, not the durable queue.
- Keep payloads disabled in EVE unless there is a reviewed requirement.
- Do not truncate `eve.json` while Suricata is writing it unless you accept a
  replay from the new file start; the Agent handles truncation, but the event
  stream may be incomplete.

## 10. Flutter page does not show IDS data

- Confirm the backend is running and the JWT is valid.
- The Flutter client calls `/api/ids/status` and `/api/ids/sensors`; a `404`
  usually means the deployed backend is older than the IDS migration.
- The page translates `/api/v1/*` to `/api/*`. Check the configured API base URL.
- An empty sensor card with `Unknown` means no Agent has registered, not a
  capture failure.
- `401` in the UI means the JWT expired or the user is not signed in.
- The interface selector is hidden or disabled for users without
  `Admin`/`SecurityAnalyst`, and when remote selection is disabled.

## 11. Diagnostic bundle

For an issue report, collect:

```powershell
.\IDS\Scripts\Test-NetSentinelEnvironment.ps1 `
  -BackendBaseUrl '<url>' `
  -DataRoot '<deploy-root>\Data' *>&1 |
  Tee-Object -FilePath "$env:TEMP\netsentinel-env.txt"

Get-Service NetSentinelWindowsAgent |
  Select-Object Name, Status, StartType

Get-Content '<deploy-root>\Data\Agent\logs\agent.log' -Tail 200

Get-ChildItem '<deploy-root>\Data\Suricata\logs' |
  Select-Object Name, Length, LastWriteTime
```

Then include the relevant backend log lines. Redact the API key, JWTs, and any
payload data. State whether the issue is reproducible and which interface and
sensor were selected.

