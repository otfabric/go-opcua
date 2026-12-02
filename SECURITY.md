# Security

## Reporting a vulnerability

If you believe you have found a security vulnerability in this project, please report it responsibly.

- **Do not** open a public GitHub issue for security-sensitive bugs.
- Email [security@otfabric.io](mailto:security@otfabric.io) or open a **private** security advisory on GitHub: **Security** → **Advisories** → **Report a vulnerability**.

Include a clear description, steps to reproduce, and the impact. We will acknowledge your report and work with you on a fix and disclosure timeline.

## Supported versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Older releases | No |

## Security-related documentation

For configuration and usage (certificates, encryption policies, authentication), see [docs/security.md](docs/security.md).
What a Global Discovery Server approves, and what `gdsserver.Config.AutoApprove` approves
without an administrator, is in [docs/security.md](docs/security.md#approving-gds-certificate-requests).

## Default Roles of Methods

| Methods | Default | Restore the earlier access | Kind of the Authorizer |
|---|---|---|---|
| UAFX EstablishConnections, CloseConnections (since v1.50.0) | RolePermissions: Call for ConnectionAdmin, Browse for every session, where none are configured | RolePermissions of the Methods or their namespace; `fxserver.ConnectionOptions.LegacyConnectionPermissions` | none: RolePermissions only |
| UAFX control of a ControlGroup | ConnectionAdmin | `ControlAuthorizer` | delegated: replaces the default Role, after the native checks |
| UAFX ConnectionManager | ConfigureAdmin | `CMAuthorizer` | delegated, as above |
| Push certificate management, with GetCertificates, CreateSelfSignedCertificate and DeleteCertificate since v1.50.0 | RolePermissions of SecurityAdmin, encrypted channel | RolePermissions of the Methods; `PushManagement.LegacyMethodPermissions` | `PushManagement.Authorizer`: delegated, as above; the channel check stays |

See [docs/security.md](docs/security.md#rolepermissions-what-to-configure).
