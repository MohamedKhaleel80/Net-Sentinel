# Net-Sentinel Flutter Client

The Flutter client is the operator interface for the Net-Sentinel API. It
provides dashboards, live traffic views, alerts, incidents, devices, manual
response actions, the AI assistant, and the Analyze workspace.

## Layout

```text
Flutter/
├── lib/
│   ├── app/            App shell, routing, configuration
│   ├── core/           Auth, API client, theme, motion, shared widgets
│   └── features/       Alerts, analyze, assistant, auth, dashboard,
│                       defense, developer, devices, home, profile,
│                       splash, traffic, workspace
├── test/               Widget, model, and optional live-backend tests
├── android/ ios/        Mobile platform projects
├── windows/ linux/ macos/  Desktop platform projects
├── web/                Web platform project
└── assets/             Logo and background images
```

## Run

```powershell
flutter pub get
flutter run -d chrome
```

The development defaults target the local backend:

- Flutter Web uses the host name that served the page, so `localhost:5216` on the
  same computer.
- Desktop uses `localhost:5216`.
- The Android emulator uses `10.0.2.2:5216`.

Override the origin for a physical device or another backend. Do not append
`/api`:

```powershell
flutter run -d <device> --dart-define=API_BASE_URL=http://<backend-host>:5216
```

For a web client opened from another device, the backend must listen on a
reachable interface and allow the exact browser origin in `Cors:AllowedOrigins`.
Production deployments should use HTTPS.

## Features and API routes

The client calls the routes implemented by the backend (its internal
`/api/v1/*` paths are translated to `/api/*`):

- `POST /api/Auth/register`, `/api/Auth/login`, `/api/Auth/refresh`.
- `GET /api/Dashboard`, `/api/Alerts`, `/api/Alerts/{id}`,
  `/api/Incidents`, `/api/Incidents/{id}`, `/api/Devices`,
  `/api/Devices/{id}`.
- Incident creation, status and assignment updates.
- `POST /api/BlockedIps/incidents/{incidentId}` and
  `/api/BlockedIps/{id}/unblock`.
- Traffic endpoints backed by ntopng.
- IDS status, capture, artifact, and analysis endpoints.
- Assistant and developer diagnostics endpoints.

The alerts endpoint is paginated; incidents, devices, and blocked IPs return
lists. The client supports both raw JSON responses and the optional
`{ "success": true, "data": ... }` envelope.

Tokens and the basic account profile are stored with platform secure storage.
Passwords are sent only to login and are not persisted.

## Analyze workspace

The Analyze tab supports operator-authorized capture jobs, `.pcap`/`.pcapng`
upload, history paging/filtering, cancellation, retries as new attempts, and
sanitized result details. The backend validates and stores artifacts and queues
jobs; the Windows Agent is the only component that runs Suricata offline.

- Uploads are capped at 256 MiB per file, 2 GiB per account, and a 320 MiB
  transport ceiling; sanitized results are capped at 8 MiB.
- Analysis can be queued without an online Agent.
- Managed rule updates use ET Open over HTTPS with `suricata -T` validation,
  backup, and rollback, and remain detection-only.

See [Analyze workflow](../docs/analyze-workflow.md) and
[IDS Offline Analysis](../docs/ids/OfflineAnalysis.md).

## Tests

```powershell
flutter analyze
flutter test
```

The live-backend test is skipped unless these variables are set:

```text
NETSENTINEL_LIVE_BASE_URL
NETSENTINEL_LIVE_EMAIL
NETSENTINEL_LIVE_PASSWORD
```

Do not commit real credentials. The test suite uses local models and widget
tests; it does not require a running backend by default.

## Platform notes

- The project contains Android, iOS, Windows, Linux, macOS, and web platform
  folders. This release preparation did not build Windows Desktop or Web
  artifacts.
- Android debug builds may permit local HTTP for development. Production builds
  should use HTTPS.
- iOS release validation requires macOS and Xcode.
- SignalR subscriptions and Firebase client configuration are not implemented in
  this client.
- Some backend routes are intentionally unsupported; the UI marks unavailable
  actions instead of issuing requests that return `404`.

## Documentation

- [Monorepo README](../README.md)
- [Installation](../docs/installation.md)
- [Configuration](../docs/configuration.md)
- [Security](../docs/security.md)
- [Troubleshooting](../docs/troubleshooting.md)
- [Known limitations](../docs/known-limitations.md)
