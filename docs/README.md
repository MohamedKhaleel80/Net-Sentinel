# Net-Sentinel Documentation

This directory is the entry point for project documentation. The IDS documents
were migrated from the original IDS documentation and migration trees; machine
paths, host IP addresses, and personal email addresses were replaced with
placeholders in this copy.

## Start here

| Document | Use it for |
| --- | --- |
| [Installation](installation.md) | Prerequisites and the end-to-end setup order |
| [Configuration](configuration.md) | Backend, Agent, Flutter, and IDS settings |
| [Architecture](architecture.md) | Components, data flow, persistence, and trust boundaries |
| [Security](security.md) | Authentication, secret handling, rotation, and residual risk |
| [Analyze workflow](analyze-workflow.md) | Capture/upload, job lifecycle, offline Suricata analysis, retention |
| [Testing](testing.md) | Test commands, suite inventory, and recorded results |
| [Dependency licenses and advisories](dependency-licenses.md) | License inventory, reproduced notices, and advisory remediation |
| [Troubleshooting](troubleshooting.md) | Startup, connectivity, queue, and IDS failures |
| [Known limitations](known-limitations.md) | Features and environments that are not implemented or not verified |

## Component documentation

| Document | Component |
| --- | --- |
| [Backend security configuration](backend/security-configuration.md) | Required API secrets, CORS, and environment variables |
| [Flutter README](../Flutter/README.md) | Client setup, API origin, features, and tests |
| [Backend README](../Backend/README.md) | API setup, database migrations, and tests |
| [Agent README](../Agent/README.md) | Windows Agent build, configuration, and tests |
| [IDS README](../IDS/README.md) | Installer scripts, Suricata template, and rules |
| [Tests index](../Tests/README.md) | Test projects and commands |

## IDS documentation

| Document | Use it for |
| --- | --- |
| [IDS overview](ids/README.md) | Scope, components, verified baseline, and limitations |
| [IDS Architecture](ids/Architecture.md) | Runtime topology, event flow, idempotency, health, trust boundaries |
| [IDS Installation](ids/Installation.md) | Service installation, upgrade, repair, uninstall, and elevated steps |
| [IDS Configuration](ids/Configuration.md) | Backend and Agent settings, secret resolution, Suricata template |
| [IDS API](ids/API.md) | Agent and operator endpoints, payloads, errors, and idempotency |
| [IDS Security](ids/Security.md) | Threat model, TLS, DPAPI, ACLs, and data handling |
| [Offline Analysis](ids/OfflineAnalysis.md) | Analyze workspace, quotas, job lifecycle, and result sanitization |
| [IDS Testing](ids/Testing.md) | Reproducible IDS test and validation procedures |
| [IDS Troubleshooting](ids/Troubleshooting.md) | Service, Npcap, Suricata, EVE, queue, and API diagnosis |
| [Migration](ids/Migration.md) | Snort-to-Suricata coexistence, cutover, and rollback |
| [Migration inventory](ids/Migration/Snort-To-Suricata-Inventory.md) | Legacy artifacts and field mapping |
| [Migration report](ids/Migration/Snort-To-Suricata-Report.md) | What was migrated, verified, and remains unverified |

## Documentation conventions

- `<repo>` is the repository root.
- `<deploy-root>` is the deployment volume or directory chosen by the operator.
- `<suricata-install>` is the directory containing the Suricata 8.x installation
  (for example `C:\Program Files\Suricata`).
- `<backend-host>` is the reachable host name or address of the API.
- `<lan-cidr>` is an explicitly authorized private IPv4 subnet.
- Secret values are never written in documentation. Use your secret store.
