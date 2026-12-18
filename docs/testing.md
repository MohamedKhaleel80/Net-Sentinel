# Testing

## 1. Verification environment

The results below were produced on 2026-12-18 against the staged `Net-Sentinel`
monorepo copy, not against the original working copies.

| Item | Value |
| --- | --- |
| Operating system | Windows 10 x64 (10.0.19045) |
| .NET SDK | 10.0.400 |
| Flutter / Dart | Flutter 3.47.6 stable / Dart 3.13.5 |
| Suricata | 8.0.8 RELEASE x64 (locally extracted portable build, excluded from the repository) |
| Repository under test | staged monorepo copy |

The verification commands do not modify the development database. The backend
tests use an isolated in-memory database and test-only configuration; the Agent
tests use temporary directories; the Flutter tests use local models and widget
tests.

## 2. Commands and results

| Check | Command | Result |
| --- | --- | --- |
| .NET restore | `dotnet restore .\Net-Sentinel.slnx` | Exit `0`; all projects up to date |
| Backend and Agent tests | `dotnet test .\Net-Sentinel.slnx --no-build` | Exit `0` |
| Backend test project | included above | **106 passed, 0 failed, 0 skipped** |
| Agent test project | included above | **150 passed, 0 failed, 0 skipped** |
| .NET build | `dotnet build .\Net-Sentinel.slnx --no-restore` | **Build succeeded, 0 errors**; 5 compiler warnings; no NuGet audit warnings |
| NuGet vulnerability audit | `dotnet list .\Net-Sentinel.slnx package --vulnerable --include-transitive --no-restore` | **No vulnerable packages** in all four projects |
| NuGet deprecation audit | `dotnet list .\Net-Sentinel.slnx package --deprecated --include-transitive --no-restore` | xUnit 2.9.3 packages marked Legacy only |
| Flutter dependency resolution | `flutter pub get --offline` | Exit `0`; 9 packages have newer incompatible versions |
| Flutter static analysis | `flutter analyze` | **No issues found** |
| Flutter tests | `flutter test` | **96 passed, 1 intentionally skipped** |
| Suricata configuration | `suricata -T -c <generated-config> -l <temp-log-dir>` | **Exit `0`; configuration loaded successfully** |

## 3. Detailed results

### 3.1 .NET build and tests

`dotnet test .\Net-Sentinel.slnx --no-build` ran both test projects:

```text
Passed!  - Failed: 0, Passed: 150, Skipped: 0, Total: 150 - NetSentinel.WindowsAgent.Tests.dll
Passed!  - Failed: 0, Passed: 106, Skipped: 0, Total: 106 - NetSentinel.API.Tests.dll
```

Warnings observed during the explicit build (none failed the build):

- `CS0618`: obsolete `GoogleCredential.FromFile` in `Program.cs` and obsolete
  `Message.Token` in `FcmNotificationService.cs` (2 warnings).
- `CS8600`: possible null conversion in three `AnalysisService.cs` locations
  (3 warnings).

No NuGet audit warnings were emitted. The vulnerability audit reported no
vulnerable packages; see
[Dependency licenses and advisories](dependency-licenses.md).

The solution build was also run explicitly with `--no-restore`:

```text
Build succeeded.
    5 Warning(s)
    0 Error(s)
```

### 3.2 Flutter analysis and tests

`flutter pub get --offline` completed successfully. Nine packages have newer
versions that are incompatible with the current dependency constraints; no
upgrade was applied.

`flutter analyze` reported:

```text
No issues found!
```

`flutter test` reported:

```text
+96 ~1: All tests passed!
```

The single skipped test is the live-backend integration test in
`test/live_backend_integration_test.dart`. It is skipped unless all three
variables are set:

```text
NETSENTINEL_LIVE_BASE_URL
NETSENTINEL_LIVE_EMAIL
NETSENTINEL_LIVE_PASSWORD
```

Do not put real credentials in source files or scripts.

### 3.3 Suricata configuration validation

The staged template `IDS/Suricata/Configuration/suricata.template.yaml` was
copied to a temporary location and the three install-time placeholders were
substituted with absolute paths. No placeholder remained. Suricata 8.0.8
validated the generated configuration:

```text
i: suricata: This is Suricata version 8.0.8 RELEASE running in SYSTEM mode
i: suricata: Configuration provided was successfully loaded. Exiting.
```

The excluded machine-specific configuration was not used.

### 3.4 Candidate tree and secret checks

- Final candidate files were enumerated from Git
  (`git ls-files --others --exclude-standard`) and reviewed before staging.
  Build output (`bin/`, `obj/`, `.dart_tool/`, `build/`) and local
  environment-specific configuration are excluded by `.gitignore`.
- The exact JWT, Snort, and IDS/Agent values exposed in the old public backend
  history were not found in the candidate files or active local configuration.
  The scan reported only synthetic test fixtures, example private IPs, and
  generic template placeholders.
- Test and documentation fixtures were sanitized during preparation: real
  adapter GUIDs, adapter names, MAC addresses, hostnames, and host-specific
  free-space details were replaced with synthetic or generic values. The full
  .NET and Flutter suites were rerun after those edits.
- No PCAP, database, keystore, certificate, archive, log, or runtime data files
  are present in source-control candidates.
- `LICENSE` (MIT) and `THIRD-PARTY-NOTICES.md` are present at the repository
  root; the latter contains the .NET and Flutter package inventories and
  reproduced special notices.

## 4. Not run in this verification

The following checks were intentionally not run or are outside this environment:

- Flutter Windows Desktop or Web builds.
- Flutter Android APK/AAB or iOS builds and physical-device runtime tests.
- Windows service installation, MSI installation, reboot persistence, and DPAPI
  `LocalMachine` secret creation (requires an elevated session).
- Production HTTPS/TLS certificate-validation testing.
- Live Npcap capture and end-to-end delivery to a running backend.
- `dotnet publish` for the Agent or backend.
- Load, capacity, or multi-sensor performance tests.
- CI workflow validation (no CI workflow is included).

Detailed IDS test history is in [IDS Testing](ids/Testing.md).

## 5. Generated verification artifacts

The verification commands created local `bin/`, `obj/`, `.dart_tool/`, and
`build/` output in the staging tree. These directories are ignored by
`.gitignore` and are not part of the publication content.

## 6. Related documents

- [Installation](installation.md)
- [Configuration](configuration.md)
- [Dependency licenses and advisories](dependency-licenses.md)
- [Known limitations](known-limitations.md)
- [Troubleshooting](troubleshooting.md)
- [Tests index](../Tests/README.md)
