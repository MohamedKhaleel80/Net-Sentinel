# Dependency Licenses and Advisories

This page records the dependency manifest, license review, and advisory
remediation performed during release preparation on 2026-12-18. It is an
engineering summary, not legal advice. Reproduced license texts and the complete
package inventories are in [Third-Party Notices](../THIRD-PARTY-NOTICES.md).

## 1. Method

- **.NET:** Restored packages were enumerated from `project.assets.json` for all
  four projects, then license metadata was read from each package's `.nuspec`
  and bundled license file in the local NuGet cache. Both direct and transitive
  packages were included.
- **Flutter/Dart:** Packages were enumerated from the generated
  `.dart_tool/package_config.json`, and each package root was checked for a
  `LICENSE` or `COPYING` file, with Flutter SDK fallback where a framework
  package has no per-package license file.
- **Advisories/deprecations:** Checked with:
  - `dotnet list .\Net-Sentinel.slnx package --vulnerable --include-transitive --no-restore`
  - `dotnet list .\Net-Sentinel.slnx package --deprecated --include-transitive --no-restore`

## 2. .NET dependency licenses

**161 packages** were identified across the Backend and Agent projects:

| License | Count |
| --- | ---: |
| MIT | 141 |
| Apache-2.0 | 15 |
| BSD-3-Clause | 2 |
| Microsoft proprietary license terms | 2 |
| URL-only metadata (verified xUnit license) | 1 |

Items requiring special notice and manual review before redistribution:

| Package | Version | Finding |
| --- | --- | --- |
| `Microsoft.Data.SqlClient.SNI.runtime` | 6.0.3 | Bundled `LICENSE.txt` contains Microsoft software license terms for the native SNI library; reproduced in [Third-Party Notices](../THIRD-PARTY-NOTICES.md) section 1.2 |
| `Microsoft.Identity.Client.NativeInterop` | 0.20.6 | Bundled `LICENSE` contains Microsoft software license terms for the native interop component; reproduced in section 1.3 |
| `xunit.abstractions` | 2.0.3 | `.nuspec` supplies only a `licenseUrl`; the upstream xUnit license file was retrieved and verified (Apache-2.0 with MIT-licensed portions), reproduced in section 1.4 |

The two Microsoft native components are transitive dependencies of the SQL
Server client and identity stacks. Their license terms and the xUnit license
text are included in [Third-Party Notices](../THIRD-PARTY-NOTICES.md). Retain
the package notices when redistributing compiled binaries.

## 3. Flutter/Dart dependency licenses

**102 third-party packages** were identified from the generated package
configuration (103 entries including the `netsentinel` project package itself):

| License family | Count |
| --- | ---: |
| BSD-3-Clause | 80 |
| MIT | 17 |
| Apache-2.0 | 3 |
| MPL-2.0 | 1 |
| Multiple licenses in bundled `LICENSE` file | 1 |

Items requiring special notice:

| Package | Version | Finding |
| --- | --- | --- |
| `dbus` | 0.8.1 | MPL-2.0; transitive dependency of `file_picker_linux` 2.1.0 for the Linux file-picker path; full license text reproduced in [Third-Party Notices](../THIRD-PARTY-NOTICES.md) section 1.1 |
| `flutter`, `flutter_localizations`, `flutter_test`, `flutter_web_plugins` | 3.47.6 (SDK) | Flutter SDK packages; the framework license is reproduced in section 1.5. `flutter_localizations`, `flutter_test`, and `flutter_web_plugins` have no per-package license file and fall back to the Flutter SDK `LICENSE` |
| `sky_engine` | 3.47.6 (SDK) | External Flutter engine package, not vendored in this repository; its bundled `LICENSE` is an aggregated third-party notice file (MIT, BSD, Apache-2.0, ICU, and other terms). Noted in section 1.6; retain the SDK file when redistributing engine binaries |
| `netsentinel` | project | Project package, released under the root MIT [LICENSE](../LICENSE) |

MPL-2.0 is a file-level copyleft license. `dbus` is used unmodified; its license
text and attribution are preserved in [Third-Party Notices](../THIRD-PARTY-NOTICES.md).
If the package is modified, the MPL-2.0 obligations apply to the modified files.

## 4. Vulnerable .NET packages and remediation

Initial restore reported these advisories before remediation:

| Project | Package | Initial version | Severity | Advisory |
| --- | --- | --- | --- | --- |
| `NetSentinel.API` | `Microsoft.AspNetCore.Identity.EntityFrameworkCore` (top-level) | 10.0.12 | Moderate | [GHSA-47j5-f64q-w7xc](https://github.com/advisories/GHSA-47j5-f64q-w7xc) |
| `NetSentinel.API` | `Microsoft.Bcl.Cryptography` (transitive) | 10.0.2 | High | [GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) |
| `NetSentinel.API.Tests` | `Microsoft.AspNetCore.Identity.EntityFrameworkCore` (transitive) | 10.0.12 | Moderate | [GHSA-47j5-f64q-w7xc](https://github.com/advisories/GHSA-47j5-f64q-w7xc) |
| `NetSentinel.API.Tests` | `Microsoft.Bcl.Cryptography` (transitive) | 10.0.2 | High | [GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) |
| `NetSentinel.API.Tests` | `Microsoft.Extensions.Identity.Core` (transitive) | 10.0.12 | Moderate | [GHSA-47j5-f64q-w7xc](https://github.com/advisories/GHSA-47j5-f64q-w7xc) |
| `NetSentinel.API.Tests` | `Microsoft.Extensions.Identity.Core` (transitive) | 10.0.12 | High | [GHSA-fq9x-gv3c-8fxr](https://github.com/advisories/GHSA-fq9x-gv3c-8fxr) |

Resolution applied within the existing .NET 10.0.x patch line, without broad
dependency upgrades:

- Updated `Microsoft.AspNetCore.Authentication.JwtBearer`,
  `Microsoft.AspNetCore.Identity.EntityFrameworkCore`, `Microsoft.EntityFrameworkCore`,
  `Microsoft.EntityFrameworkCore.Design`, `Microsoft.EntityFrameworkCore.SqlServer`,
  `Microsoft.EntityFrameworkCore.Tools`, and `System.Security.Cryptography.Pkcs`
  to **10.0.16** in `Backend/NetSentinel.API/NetSentinel.API.csproj`.
- Added a direct `Microsoft.Bcl.Cryptography` **10.0.16** reference in the
  backend project to replace the vulnerable transitive 10.0.2 resolution.
- Updated `Microsoft.AspNetCore.Mvc.Testing`, `Microsoft.AspNetCore.SignalR.Client`,
  and `Microsoft.EntityFrameworkCore.InMemory` to **10.0.16** in
  `Backend/NetSentinel.API.Tests/NetSentinel.API.Tests.csproj`.

After the targeted updates, `dotnet restore .\Net-Sentinel.slnx` succeeded and
`dotnet list .\Net-Sentinel.slnx package --vulnerable --include-transitive --no-restore`
reported **no vulnerable packages** for all four projects.

## 5. Deprecated packages

xUnit 2.9.3 and its `xunit.*` 2.9.3 transitive packages are marked **Legacy** by
NuGet in both test projects; `xunit.v3` is listed as the alternative. This is
not a build failure or a security advisory, and it was not changed as part of
the targeted security patch. Migrating the test projects can be planned as
routine maintenance.

## 6. Release status

Completed:

1. Added the approved MIT [LICENSE](../LICENSE).
2. Created [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) with the MPL-2.0
   notice for `dbus`, the Microsoft license terms for the two native .NET
   packages, the verified xUnit license text, the Flutter SDK license, the
   `sky_engine` notice summary, and the .NET and Flutter package inventories.
3. Patched the vulnerable backend packages and re-ran build and tests; the
   vulnerability scan is clean.
4. Recorded xUnit 2.9.3 Legacy status for future maintenance.

Verification results are in [Testing](testing.md). Remaining non-license
limitations are in [Known limitations](known-limitations.md).

## 7. Related documents

- [Security](security.md)
- [Known limitations](known-limitations.md)
- [Testing](testing.md)
- [Third-Party Notices](../THIRD-PARTY-NOTICES.md)
- [Backend README](../Backend/README.md)
- [Flutter README](../Flutter/README.md)
