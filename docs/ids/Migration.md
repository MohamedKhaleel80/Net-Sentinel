# Migration: Snort to Suricata

## 1. Purpose

NetSentinel already had a Snort-oriented ingestion path. This migration adds a
Windows-native Suricata path with a durable Agent, authenticated delivery, and
sensor health, while preserving the existing backend, database, alert stream,
SignalR notifications, and Flutter client.

The migration is intentionally staged. The legacy Snort watcher is **still
enabled** in the current configuration and should remain enabled until the new
path passes acceptance testing. The two paths coexist in the same `Alerts`
table; they are not separate alert stores.

## 2. What existed before this work

The legacy path consists of:

| Component | Location | Behavior |
| --- | --- | --- |
| File watcher | `SnortAlertBackgroundService` | Polls `SnortSettings:AlertFilePath` (default `alert_json.txt`) every 500 ms |
| Parser/normalizer | `SnortService` | Reads Snort JSON fields, heuristically assigns severity, inserts an `Alert` |
| HTTP ingestion | `SnortController` | `POST /api/snort/alert` with `X-Snort-Api-Key` |
| Health | `SnortController` / `SnortIngestionMonitor` | Reports watcher and log-file state; explicitly does not verify a Snort process |
| UI | Flutter `SnortAlertsPage` | Displays the canonical alert stream and Snort watcher health |

No legacy Snort rule files (`*.rules`) or `snort.conf` were found in either
repository. Only the backend ingestion code and configuration existed. The
detailed inventory is in
[Snort-To-Suricata-Inventory.md](Migration/Snort-To-Suricata-Inventory.md).

### Legacy limitations relevant to migration

- The watcher's read position is an in-memory field. A backend restart starts at
  byte 0 of the existing file and reprocesses it. Snort rows have no fingerprint
  or unique event identity, so this can create duplicates.
- The watcher has no durable checkpoint and does not detect file replacement by
  file identity. It only reacts to a file length smaller than the current
  position.
- A malformed line is logged and skipped; there is no retry or dead-letter
  record.
- There is no local durable queue. If the backend is down, the watcher is down
  with it.
- There is no sensor identity, engine version, interface inventory, capture
  evidence, queue depth, or remote interface request.
- The reader is tied to one JSON log format and does not understand EVE flow,
  DNS, TLS, or stats records.

The Suricata path addresses those points. It does not replace the existing
`Alert` API, SignalR hub, FCM path, incident correlation, or manual response
features.

## 3. Coexistence model

```text
Snort engine (legacy, if deployed)
  -> alert_json.txt
  -> SnortAlertBackgroundService
  -> SnortService
  -> Alerts (Engine="snort")

Suricata 8.x
  -> eve.json
  -> NetSentinel.WindowsAgent
  -> SQLite outbox
  -> POST /api/ids/events
  -> IdsService
  -> Alerts (Engine="suricata", SensorId=...)

Both -> existing Alert APIs / AlertHub NewAlert / FCM / Flutter
```

The unified alert stream is deliberate. Both paths produce ordinary `Alert`
rows, so existing queries, incidents, notifications, and UI continue to work.
The `Engine` and optional sensor fields let clients distinguish them.

If Snort and Suricata monitor the same traffic at the same time, expect two
alerts for the same underlying event. There is no cross-engine deduplication;
fingerprints are scoped to sensor, engine, and event identity. This is acceptable
during a short comparison window but is not a steady-state design.

## 4. Schema and compatibility

The migration `20261124103840_AddIdsSensorIntegration` adds:

- the `Sensors` table and its unique `SensorId` business key;
- nullable IDS identity columns on `Alerts`: `SensorId`, `Engine`,
  `EngineVersion`, `ExternalEventId`, `EventFingerprint`, `CommunityId`,
  `FlowId`, `SignatureId`, `SignatureRevision`, `Category`,
  `ApplicationProtocol`, `IngestedAt`;
- a filtered unique index on `Alerts.EventFingerprint`;
- a foreign key from `Alerts.SensorId` to `Sensors.Id` with `SET NULL`.

Compatibility properties:

- Historical rows keep `Engine="snort"` by default and have null IDS fields.
- Existing alert queries and `AlertResponse` clients continue to work; new
  fields are optional.
- Existing Snort rows have no fingerprint, so the filtered unique index does not
  affect them.
- Deleting a sensor sets `Alerts.SensorId` to null rather than deleting alerts.
- The existing `SnortController`, watcher, `SnortService`, and Snort health
  endpoint are unchanged.

The migration was applied to the development LocalDB database and verified with
end-to-end ingestion. See [Testing](Testing.md).

## 5. Cutover plan

### 5.1 Prerequisites

- [ ] Backend built and migration applied.
- [ ] Backend `IdsSettings:ApiKey` configured with a strong value.
- [ ] Agent published and installed with the same key.
- [ ] Suricata configuration validates with `suricata -T`.
- [ ] The selected interface is up and capture-capable.
- [ ] A bounded capture test has produced EVE evidence.
- [ ] The Agent has delivered at least one real alert end to end.
- [ ] The Flutter IDS card shows the sensor online with current heartbeat and
      capture evidence.
- [ ] The queue is draining and no permanent errors are present.
- [ ] A database backup exists.

### 5.2 Comparison window

Keep the legacy watcher enabled and run the new path in parallel long enough to
compare coverage on the same traffic. During this window:

- Expect duplicate alerts across engines for the same event.
- Compare rule coverage, timestamps, 5-tuples, and alert counts.
- Confirm the new path's queue and heartbeat remain healthy.
- Do not tune production rules and change capture scope at the same time.

### 5.3 Disable the legacy watcher

After acceptance, disable only the watcher. Do not delete the Snort code,
settings, or historical rows.

Preferred configuration change:

```json
"SnortSettings": {
  "Enabled": false,
  "AlertFilePath": "alert_json.txt",
  "PollIntervalMilliseconds": 500
}
```

Or use an environment variable for the backend process:

```powershell
$env:SnortSettings__Enabled = 'false'
```

Restart the backend. Confirm:

```powershell
Invoke-RestMethod 'https://netsentinel.example.local:7264/api/snort/health' `
  -Headers @{ Authorization = "Bearer $jwt" }
```

`Enabled` should be `false` and `IngestionState` should be `Disabled`. Existing
Snort alerts remain queryable. The Flutter page should show the watcher as
disabled while the IDS sensor card remains active.

Do not uninstall Npcap merely because the watcher is disabled; Suricata uses it.

### 5.4 Keep the new path supervised

- The `NetSentinelWindowsAgent` service should be automatic and have recovery
  actions configured by the installer.
- Monitor `PendingQueueCount`, `LastError`, `CaptureStatus`, and
  `LastCaptureEvidenceAtUtc`.
- Rotate or archive EVE and logs according to the data-retention policy.
- Update managed rules through `Update-NetSentinelRules.ps1`, not by editing the
  managed file in place.

## 6. Rollback

Rollback is a configuration change, not a database rewrite.

1. Stop and disable the Agent service:

   ```powershell
   Stop-Service NetSentinelWindowsAgent
   Set-Service NetSentinelWindowsAgent -StartupType Disabled
   ```

2. Re-enable the legacy watcher in backend configuration and restart the
   backend:

   ```powershell
   $env:SnortSettings__Enabled = 'true'
   ```

3. Confirm `/api/snort/health` reports the watcher active and the configured log
   file state. Ensure the Snort engine/log source is actually running; the
   watcher cannot create alerts by itself.

4. Leave the `Sensors` table and IDS columns in place. They are additive and do
   not affect the legacy path. Existing IDS alerts remain available for
   investigation.

Do **not** apply the EF `Down` migration on a production database just to roll
back ingestion. It drops IDS data and columns. Prefer restoring a backup only if
the schema itself must be reverted, and accept the loss of IDS records since the
backup.

If the Agent is rolled back because of a bad rule set, restore the previous
`netsentinel-managed.rules` backup and restart. If it is rolled back because of
an Agent defect, keep the queue file for diagnosis; do not delete it.

## 7. Rule migration

No Snort rules existed to translate. The new installation provides:

- `netsentinel.rules`: two narrow validation rules (ICMP echo and a reserved
  `.invalid` DNS query), used to prove the pipeline.
- `netsentinel-managed.rules`: empty at install time, replaced by
  `Update-NetSentinelRules.ps1` from an Emerging Threats Open archive or a local
  archive.

If legacy Snort rules are discovered later:

- Suricata rule syntax is close to Snort's, but not identical. Validate every
  imported rule with `suricata -T`.
- Rewrite or remove Snort-specific keywords, thresholds, and inline/drop
  actions.
- Do not convert detection rules to `drop`/`reject`. This deployment is
  detection-only.
- Keep custom rules in a dedicated file listed under `rule-files`; do not edit
  the managed import file by hand.

See the inventory for the exact field mapping and the files that were searched.

## 8. Acceptance criteria

The migration is complete when all of the following are true:

- [ ] The new Agent is installed as a Windows service and starts automatically.
- [ ] The service survives a controlled restart and recovers the queue/checkpoint.
- [ ] The backend reports the sensor online with a current heartbeat.
- [ ] Capture evidence is current and `CaptureStatus` is `Capturing`.
- [ ] At least one real alert is stored with `Engine="suricata"` and a sensor ID.
- [ ] Replaying the same event stores no second row.
- [ ] The Flutter page shows sensor state, diagnostics, and interface selection.
- [ ] A backend outage causes queue growth, not data loss; recovery drains it.
- [ ] The Snort watcher is disabled only after the above pass.
- [ ] Production HTTPS is validated on the installed host.
- [ ] No firewall, drop, reject, or automatic blocking behavior was introduced.

## 9. Known migration limitations

- Production service installation and recovery were not executed in the
  verification environment because the session was not elevated.
- Production HTTPS certificate validation was not exercised; development used
  loopback HTTP with an explicit flag.
- No legacy Snort rule or configuration files were available, so no translation
  was performed or claimed.
- No cross-engine deduplication exists. Running both engines on identical traffic
  produces separate alerts.
- The legacy watcher remains less durable than the Agent path even while
  enabled. It should not be treated as a queue.
- The backend counts all `Alerts` in `alertsLast24Hours`, not only Suricata
  alerts. The UI label reflects the canonical alert count.

For the exact artifact inventory and field mapping, see
[Snort-To-Suricata-Inventory.md](Migration/Snort-To-Suricata-Inventory.md).
For the implementation report and verification record, see
[Snort-To-Suricata-Report.md](Migration/Snort-To-Suricata-Report.md).

