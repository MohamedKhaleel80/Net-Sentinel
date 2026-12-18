# Security

## 1. Scope

This page summarizes the security model, the sanitization and local credential
rotation performed for the public monorepo, and residual risks. Detailed IDS
controls are in [IDS Security](ids/Security.md).

## 2. Authentication and authorization

| Boundary | Mechanism |
| --- | --- |
| User to API | JWT access and refresh tokens; ASP.NET Core Identity; role-based authorization |
| Agent to API | Shared `X-Ids-Api-Key`; TLS in production |
| Agent local secret | DPAPI-protected key file with `LocalMachine` scope for service installation |
| API to database | SQL Server connection string or integrated security |
| API to ntopng | Configured credentials; optional service |
| API to Firebase | Service-account credentials; optional service |

Public registration assigns the default `Viewer` role. The `Developer` role is
granted only through the trusted backend provisioning path and is never inferred
from a client-supplied email. Administrative and response actions are
authorization-checked server-side.

## 3. Transport

- Production deployments must use HTTPS for the API and the Flutter client.
- The Agent accepts plain HTTP only when `AllowHttpOnLoopback` is explicitly
  enabled and the backend URL is loopback. It never disables TLS certificate
  validation.
- The Android debug manifest may permit local HTTP for development; production
  builds should use HTTPS.
- Restrict API and database ports to trusted networks.

## 4. Secret storage

- Use environment variables, .NET user secrets, DPAPI, or a protected secret
  store. Never put real values in `appsettings.json`, documentation, scripts, test
  fixtures, screenshots, or issue reports.
- The committed backend and Agent `appsettings.json` files are templates. Real
  environment-specific configuration is excluded by `.gitignore`.
- The Agent can store its shared key in a DPAPI-protected file. The installer
  creates the file and applies ACLs during an elevated installation.
- The backend fails at startup when required JWT or Snort keys are missing.

## 5. Historical public credentials and rotation status

A separate historical backend repository was published with an initial commit
that included a JWT signing key and a Snort/IDS shared API key in committed
development configuration and build-output copies. Those values remain in that
repository's public Git history even though its current working copy is
sanitized. This monorepo is a new, independent repository and does not include
that history.

Remediation completed for this tree:

1. **Local JWT signing key rotated.** A new random, high-entropy signing key
   replaced the exposed value in the local .NET user-secrets store.
2. **Local Snort shared API key rotated.** A new separate random value replaced
   the exposed Snort key in local configuration.
3. **Local IDS/Agent shared API key rotated.** A new random key was configured
   in local backend secrets and the matching gitignored Agent development
   configuration.
4. **Candidate tree verified clean.** The previously exposed values were
   confirmed absent from the candidate files and active local configuration
   files. They were not printed during verification.
5. **No history rewrite or force-push was performed.** The original public
   backend repository and original working copies were left unchanged, as
   required by the owner. This new repository has no prior public history.

Residual requirements and risks:

- Treat the historical exposed keys as compromised permanently. Never reuse
  them in any environment.
- No external deployed backend or production server was available during
  preparation, so revocation on an external deployment was not performed.
  Issue fresh credentials for any real deployment and invalidate old values at
  their source.
- The exposed values remain readable in the unchanged public history of the
  separate backend repository. Do not rewrite that repository without separate
  owner approval and coordination with anyone who cloned it.

Secret values must not be printed in reports, tickets, chat, or logs. Report the
path and category only.

## 6. Data handling

- Alerts may contain IP addresses, ports, host names, rule identifiers, and
  bounded raw EVE alert lines. Treat them as sensitive operational data.
- The supplied Suricata template disables payloads, packet dumps, and HTTP bodies.
  Custom EVE settings can increase exposure.
- Offline analysis stores sanitized metadata, not raw packets or raw EVE lines.
  Artifacts and results are scoped to the owning account and subject to retention.
- Uploaded PCAP/PCAPNG files can contain sensitive payloads. Store them on a
  restricted volume, apply OS ACLs, and respect the configured quotas and
  retention.
- Do not commit databases, logs, PCAP files, artifacts, or screenshots that show
  real traffic or credentials.

## 7. Input and availability controls

- JWT authentication, role checks, and rate limiting protect API endpoints.
- The API validates upload sizes, capture durations, CIDRs, and analysis results.
- Kestrel and multipart limits are raised to 320 MiB for artifact transport;
  individual actions enforce tighter limits.
- The Agent bounds queue size and database size, rotates logs, and retries with
  backoff.
- Device discovery requires an explicitly authorized private subnet and is
  restricted to Admin and SecurityAnalyst roles in the client.

## 8. Residual risks

- No production TLS or certificate-validation test has been performed in the
  verification environment.
- Service installation, DPAPI `LocalMachine` creation, ACL application, and
  reboot persistence require elevation and were not executed.
- No network-wide capture or automatic blocking is implemented. A SPAN/TAP or
  mirrored port is an external requirement.
- Large-upload and multi-sensor load were not measured.
- `ArtifactStorage:RestrictDirectoryPermissions` is a declared option but is not
  applied by code; restrict the artifact root with OS ACLs during deployment.
- The Flutter client does not implement SignalR subscriptions or Firebase client
  configuration in this tree.
- The NuGet vulnerability audit reports no vulnerable packages after targeted
  10.0.16 updates. xUnit 2.9.3 packages remain marked Legacy (deprecated, not a
  security advisory). See
  [Dependency licenses and advisories](dependency-licenses.md).
- Historical exposed keys remain readable in the unchanged public Git history
  of the separate backend repository and were rotated only in local controlled
  configuration during preparation. Anyone with access to that history could
  attempt to reuse them against a deployment that still accepts them; operators
  must configure fresh credentials and revoke old ones externally.

## 9. Reporting a vulnerability

No private security contact or formal disclosure policy is configured for this
repository yet. Do not open a public issue containing exploit details,
credentials, packet captures, logs with personal data, or other sensitive
material. Report suspected vulnerabilities privately to the repository owner
through a channel agreed with the owner, and include only the affected
component, impact, and redacted reproduction steps.
