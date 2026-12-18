# Net-Sentinel IDS Assets

This directory contains the Windows IDS deployment assets: PowerShell install and
operations scripts, a Suricata configuration template, and detection-only starter
rules.

## Contents

```text
IDS/
├── Scripts/
│   ├── Install-NetSentinel.ps1
│   ├── NetSentinel.Common.ps1
│   ├── Repair-NetSentinelService.ps1
│   ├── Test-NetSentinelCapture.ps1
│   ├── Test-NetSentinelEnvironment.ps1
│   ├── Uninstall-NetSentinel.ps1
│   └── Update-NetSentinelRules.ps1
└── Suricata/
    ├── Configuration/
    │   ├── classification.config
    │   ├── reference.config
    │   ├── suricata.template.yaml
    │   └── threshold.config
    └── Rules/
        ├── netsentinel.rules
        └── netsentinel-managed.rules
```

## Scripts

| Script | Purpose |
| --- | --- |
| `Install-NetSentinel.ps1` | Validate prerequisites, publish/install the Agent, write protected configuration, install the service, and prepare Suricata |
| `Repair-NetSentinelService.ps1` | Repair service registration, permissions, or configuration |
| `Test-NetSentinelEnvironment.ps1` | Check prerequisites, paths, service state, and backend reachability |
| `Test-NetSentinelCapture.ps1` | Run a bounded capture test and report EVE evidence |
| `Update-NetSentinelRules.ps1` | Download and validate managed rules with backup/rollback |
| `Uninstall-NetSentinel.ps1` | Remove the service and installed components |
| `NetSentinel.Common.ps1` | Shared helpers used by the other scripts |

Run `Get-Help .\Scripts\<script>.ps1 -Detailed` before using a script. The
installer supports a validation-only path; review parameters and confirm the
target host before running anything elevated.

## Suricata template

`Suricata/Configuration/suricata.template.yaml` contains three install-time
placeholders:

- `__RULES_DIR__`
- `__DEFAULT_LOG_DIR__`
- `__CONFIG_DIR__`

The installer substitutes absolute paths. The Agent also passes
`-l <log directory>` at runtime. Both values must be valid for `suricata -T` to
succeed.

The starter rules are intentionally narrow and detection-only. They do not drop,
reject, or modify traffic. Managed rules are updated by
`Update-NetSentinelRules.ps1` with validation and rollback.

## Quick start

1. Read [IDS Installation](../docs/ids/Installation.md).
2. Check the host without changing it:

   ```powershell
   .\Scripts\Test-NetSentinelEnvironment.ps1 -BackendBaseUrl '<url>'
   ```

3. Validate the installer inputs:

   ```powershell
   Get-Help .\Scripts\Install-NetSentinel.ps1 -Detailed
   .\Scripts\Install-NetSentinel.ps1 -ValidateOnly <required parameters>
   ```

4. Install from an elevated 64-bit PowerShell with a published Agent, a trusted
   HTTPS backend URL, and a strong shared key.

Do not install the Agent or Suricata on a host where you are not authorized to
capture traffic.

## Security

- The Agent API key is stored in a DPAPI-protected file with ACLs during
  installation. Never put the key in a script or source file.
- Use HTTPS for the backend in production.
- Keep Suricata logs, EVE files, captured artifacts, and the Agent outbox on a
  restricted data volume.
- The supplied configuration disables payloads, packet dumps, and HTTP bodies.
  Custom EVE output can increase exposure.
- No automatic blocking, packet forwarding, or firewall changes are performed by
  the IDS path.

See [Security](../docs/security.md) and
[IDS Security](../docs/ids/Security.md).

## Documentation

- [IDS overview](../docs/ids/README.md)
- [IDS Architecture](../docs/ids/Architecture.md)
- [IDS Installation](../docs/ids/Installation.md)
- [IDS Configuration](../docs/ids/Configuration.md)
- [IDS API](../docs/ids/API.md)
- [IDS Testing](../docs/ids/Testing.md)
- [IDS Troubleshooting](../docs/ids/Troubleshooting.md)
- [Migration](../docs/ids/Migration.md)
