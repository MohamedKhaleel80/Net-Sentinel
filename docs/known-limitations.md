# Known Limitations

This page records what is intentionally out of scope, what is implemented but not
verified in this environment, and limitations that remain after release
preparation.

## 1. Release gates and remaining limitations

Resolved during release preparation (2026-12-18):

- **Project license selected and added.** `LICENSE` contains the MIT License
  (`Copyright (c) 2026 Mohamed Khaleel`).
- **Third-party license notices completed.** `THIRD-PARTY-NOTICES.md` reproduces
  the MPL-2.0 license for `dbus`, Microsoft terms for the two proprietary native
  .NET packages, the verified xUnit license, the Flutter SDK license, and notices
  for `sky_engine`, with the full .NET and Flutter package inventories. See
  [Dependency licenses and advisories](dependency-licenses.md).
- **Backend advisories remediated.** Targeted updates within .NET 10.0.x
  (10.0.16) addressed the reported High and Moderate vulnerabilities, and the
  NuGet vulnerability audit reports no vulnerable packages. xUnit 2.9.3 remains
  marked Legacy only (deprecated, not a security advisory).
- **Local exposed credentials rotated.** The JWT signing key, Snort API key, and
  IDS/Agent API key were replaced in local controlled configuration, and the
  previously exposed values were verified absent from candidate files. See
  [Security](security.md).

Remaining limitations and residual risks:

- **Legacy public backend history is unchanged.** By owner decision, the
  separate public backend repository was not rewritten or force-pushed. The old
  exposed JWT and Snort keys remain readable in its public Git history and must
  be treated as permanently compromised. No external production deployment was
  available to revoke them beyond local controlled configuration; any real
  deployment must provision fresh credentials. See [Security](security.md).
- **No private security contact or disclosure policy is configured.** Until one
  is added, do not open public issues containing exploit details, credentials,
  packet captures, or personal data.
- **No CI/release workflow is included.** Build, test, packaging, and release
  automation are not yet configured.
- **xUnit test packages use a deprecated line.** xUnit 2.9.3 is marked Legacy by
  NuGet; migration to xUnit v3 is routine maintenance and is not required for
  this release.
- **Environment verification limits remain.** Checks were performed in a
  non-elevated Windows development environment. Production service
  installation, production HTTPS, physical Android/iOS device testing, and the
  builds listed in sections 2-4 were not verified.

## 2. IDS and Agent

- **Not installed as a Windows service in this environment.** Service
  registration, MSI installation, service recovery, reboot persistence, and DPAPI
  `LocalMachine` secret creation require an elevated session and were not executed.
- **No production TLS test.** HTTPS and certificate validation are implemented and
  enforced by configuration, but end-to-end tests used loopback HTTP.
- **No network-wide visibility.** One explicitly selected interface is captured.
  A SPAN, TAP, or mirrored port is an external deployment requirement.
- **No automatic blocking.** Alerts are detection records. Manual response
  features are separate from the IDS pipeline.
- **Legacy Snort ingestion remains available.** The two paths coexist and do not
  cross-deduplicate. Disable the legacy path only after acceptance testing.
- **No legacy Snort rule/config files were present** in the audited source trees,
  so no rule translation was performed.
- **Live capture was not rerun during release preparation.** Historical results
  remain in [IDS Testing](ids/Testing.md).
- **Offline analysis availability does not require a live interface.** Jobs can
  wait in `Queued` until claimed or resolved.
- **Large-upload and multi-sensor load were not measured.** Limits are functional,
  but sustained throughput and concurrency were not benchmarked.
- **Artifact ACLs are a deployment responsibility.**
  `ArtifactStorage:RestrictDirectoryPermissions` is declared but not applied by
  code; restrict the artifact root with OS ACLs.
- **Raw EVE retention is bounded but sensitive.** The Agent stores a bounded EVE
  alert line. The supplied template disables payloads, packet dumps, and HTTP
  bodies; custom EVE output can increase exposure.
- **Production capacity numbers are not established.** Validate queue growth, CPU,
  and disk on the target network.

## 3. Flutter client

- **Desktop, web, Android, and iOS builds were not produced during release
  preparation.** The project contains platform folders, but this audit did not
  build Windows Desktop or Web versions.
- **No physical Android/iOS runtime verification.** iOS release validation
  requires macOS and Xcode.
- **No live-backend integration test by default.** The test is skipped unless
  `NETSENTINEL_LIVE_BASE_URL`, `NETSENTINEL_LIVE_EMAIL`, and
  `NETSENTINEL_LIVE_PASSWORD` are set.
- **SignalR client subscriptions are not implemented** in the Flutter client even
  though the API exposes `/hubs/alerts`.
- **Firebase client configuration is not included.** FCM registration endpoints
  exist, but `firebase_core`/`firebase_messaging` and platform configuration files
  are not part of this tree.
- **Some backend routes are intentionally unsupported.** The client marks
  unavailable profile, notification, and acknowledgement actions instead of
  issuing requests that return `404`.
- **Profile is stored locally.** Logout clears local tokens; there is no
  server-side revocation endpoint in this tree.

## 4. Backend and integrations

- **ntopng is optional and external.** Traffic features depend on a reachable,
  configured ntopng instance and compatible API behavior.
- **Firebase is optional and disabled by default.** FCM requires a service
  account, project configuration, and client configuration.
- **The AI assistant is optional.** It requires a Gemini key or a local Ollama
  server; otherwise it reports that it is not configured.
- **Device discovery is bounded.** It accepts authorized private IPv4 CIDRs with
  prefixes `/22` through `/30` and uses ICMP/ARP best-effort evidence. A host that
  does not reply to ping is not necessarily offline.
- **Test projects use deprecated xUnit 2.9.3 packages.** NuGet marks them as
  Legacy; `xunit.v3` is the suggested alternative. This is non-blocking but
  should be planned as maintenance.
- **No production database or data is included.** The repository contains
  migrations and templates only.
- **No PCAP samples, runtime databases, logs, or signing material are included.**
  This is deliberate; use synthetic or sanitized fixtures for tests.

## 5. Verification summary

The verification record in [Testing](testing.md) lists the exact checks
performed during preparation. Do not claim a test passed unless it actually ran
in the staged tree.

## 6. Related documents

- [Security](security.md)
- [Testing](testing.md)
- [IDS Testing](ids/Testing.md)
- [IDS Security](ids/Security.md)
- [Troubleshooting](troubleshooting.md)
