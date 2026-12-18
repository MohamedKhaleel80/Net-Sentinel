# Troubleshooting

## 1. Backend fails at startup

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `JwtSettings:SecretKey is missing` | No signing key in configuration | Set `JwtSettings__SecretKey` from your secret store |
| `SnortSettings:ApiKey is missing` | No legacy ingestion key | Set `SnortSettings__ApiKey`; it is validated even when the watcher is disabled |
| `Cors:AllowedOrigins must contain...` | Empty or malformed origin list in a non-Development environment | Set exact HTTP/HTTPS origins without paths, queries, or wildcards |
| SQL connection error | LocalDB/SQL Server is not running or the connection string is wrong | Verify the instance, database, and credential; apply migrations |
| Firebase startup error | `FirebaseSettings:Enabled=true` but the service-account file is missing | Provide the file outside source control or disable Firebase |

Use `dotnet run --launch-profile http` for the development HTTP endpoint. Check
the console log for the first exception; configuration validation fails fast.

## 2. Database migration errors

```powershell
cd .\Backend\NetSentinel.API
dotnet ef database update
```

If `dotnet ef` is missing, install it once with
`dotnet tool install --global dotnet-ef`. Confirm the connection string points to
the intended database before applying migrations. Do not run migrations against a
production database without a backup and change approval.

## 3. Flutter cannot reach the API

- Confirm the API is listening on the expected interface and port.
- Use the origin only, without `/api`:
  `--dart-define=API_BASE_URL=http://<backend-host>:5216`.
- For web, add the exact browser origin to `Cors:AllowedOrigins`.
- For a physical device, use the host's LAN address, not `localhost`.
- For the Android emulator, use `10.0.2.2:5216`.
- Production deployments should use HTTPS. Android debug builds may permit local
  HTTP; release builds should not rely on it.
- Check the browser/device network path and any host firewall rules.

## 4. Agent is offline or heartbeats fail

- Confirm `Agent:Backend:BaseUrl` points to the API and uses HTTPS in production.
- Confirm the Agent key matches `IdsSettings:ApiKey`.
- Check the DPAPI key file and the service account's access to it.
- Verify the backend is reachable from the Agent host and the TLS certificate is
  trusted.
- Check the Agent log under `<DataRoot>\Agent\logs\agent.log`.
- Confirm the sensor ID is stable and the heartbeat interval is reasonable.

## 5. Queue is growing

- Check backend availability, authentication, and database health.
- A key mismatch or TLS failure prevents delivery; the Agent retries with
  backoff.
- Inspect `outbox.db` size and pending counts; the Agent bounds both queue count
  and database size.
- Do not delete the outbox while the service is running. Follow the documented
  recovery procedure in [IDS Troubleshooting](ids/Troubleshooting.md).

## 6. Suricata configuration validation fails

- Substitute `__RULES_DIR__`, `__DEFAULT_LOG_DIR__`, and `__CONFIG_DIR__` before
  running `suricata -T`.
- Confirm the rules directory and classification/reference/threshold files exist.
- Confirm the Agent's `Suricata:ConfigPath` points to the generated configuration.
- Confirm the log directory is writable by the service account.
- Check the rule file for syntax errors; the managed update path validates and
  rolls back on failure.

## 7. No capture evidence

- Confirm the selected interface is up and capture-capable.
- Confirm Npcap is installed with WinPcap API-compatible mode.
- Confirm the Agent has permission to capture on the interface.
- A host-scoped sensor sees only its own interface. Broader visibility requires a
  SPAN, TAP, or mirrored port.
- Generate a controlled test event and check `eve.json`, the Agent log, and the
  sensor heartbeat counters.

## 8. Duplicate alerts

- The legacy Snort path and the Suricata path can both report the same traffic.
  There is no cross-engine deduplication.
- Within the Suricata path, fingerprints make replay idempotent. A duplicate can
  still appear if the event identity changes.
- During migration, expect duplicates while both engines are active. Disable the
  legacy path only after acceptance testing.

## 9. Analyze job is stuck

- A job can remain `Queued` when no Agent is online. Start an Agent or wait for
  the queue window to resolve.
- Check the artifact size, type, and quota.
- Check the Agent's offline-analysis capability and Suricata configuration.
- Active jobs with no progress are resolved after the stale-job threshold.
- Cancellation is cooperative; a running Suricata process may finish before the
  terminal state is recorded.

## 10. Suspected secret exposure

1. Do not paste the value into an issue, chat, or log.
2. Rotate the credential at its source.
3. Update the backend, Agent, and any external sender.
4. Remove the value from the working tree and add a `.gitignore` rule if needed.
5. Treat Git history separately: deleting the current file does not remove the
   value from history. A history rewrite requires owner approval.
6. Record the path and category in the incident report, not the value.

See [Security](security.md) for credential-rotation guidance and residual risks.

## 11. Related documents

- [IDS Troubleshooting](ids/Troubleshooting.md)
- [Installation](installation.md)
- [Configuration](configuration.md)
- [Testing](testing.md)
