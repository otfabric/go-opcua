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

## Callbacks of the application

The library calls code of the application: decision points (the
`AccessController` and its optional interfaces, Guards, Authorizers, the
validators of certificates and identity tokens, the `RoleMapper`,
`IssuedTokenExpiry`, `ControlAuthorizer`, `CMAuthorizer`, the reverse connect
`Filter`, `OnUntrustedCertificate`), observers and metrics (`SessionObserver`,
`ServerMetrics`, `ResourceMetrics`, `ClientMetrics`, `ConnStateHandler`, fxcm
Observers), stores (`RoleSetStore`, the push `Store`, `fxstore.Store`,
`FileBackend`) and handlers (value functions, `ValueWriter`, Method handlers,
`HistoryProvider`, PubSub handlers, `KeySource`, monitor `MsgHandler`). Such
code may fail by returning an error, by panicking, or by ending its goroutine
with `runtime.Goexit`, which `recover` does not see. Whichever way it fails:

- A failure never grants. A decision point that fails refuses with
  `Bad_InternalError`. A validator of client certificates that fails refuses
  the certificate; the client is told `Bad_SecurityChecksFailed` (Part 4
  §6.1.3 Table 100), the `SessionObserver` and the audit event
  `Bad_InternalError`.
- The operation the code was called for fails with `Bad_InternalError`. The
  operations of the request before it stay done and are answered and audited
  as done: a Write, Call, HistoryUpdate or node management request is no
  transaction. A panic fails that operation only; `runtime.Goexit` fails it and
  the operations after it.
- The request is answered and what it held is released: its in-flight place,
  locks, handles, connections and secure channels.
- A goroutine of the library that the code ended is started again: the server's
  request dispatcher and session reaper, PubSub connections and writer groups
  (after their RetryInterval), the `KeySource` refresh, the `Puller`, the
  `KeyPusher`, and the client's keep-alive, server state reads and issued token
  renewal. Where that is not possible what depends on it ends, and the loss is
  logged: the client's connection monitor (the client closes the session and
  the secure channel, then reports `Closed`), the publishing goroutine of a
  subscription (it is deleted), a server connection (it is closed), a
  MonitoredItem (it reports `Bad_InternalError`).
- An observer or a metric that fails changes no outcome.
- An `EventHistoryProvider` other than the library's `Historian` is called on a
  goroutine of its own, which the server waits for at most 5 s, then abandons
  (`LimitEventHistoryAbandoned`). One that panics or ends its
  goroutine loses that event only, which is logged at Error with the provider
  and not recorded; the goroutine that reported the event goes on. An audit
  event is no exception: the operation it audits is answered as it was carried
  out, and a session whose end it audits is ended with every step (the
  `SessionEndGuard`s, which release the Locks of OPC 10000-100, the
  `SessionObserver`, and the deletion of its subscriptions when CloseSession
  asks for it). The goroutine that ends sessions that timed out or whose user
  identity expired goes on after a panic of one of its steps.

An `EventHistoryProvider`, the `Historian` and the `SessionObserver` are
called off the goroutines that serve clients, through bounded queues: a provider
call that does not return within 5 s is abandoned, at most one at a time, and what
the queues cannot take is counted (`event_not_recorded`, `security_event_lost`,
`event_history_abandoned`, `rejection_not_reported`, `session_event_not_reported`), audit events apart from the
others. Requests made before authentication are audited one by one within
`WithUnauthenticatedAuditRate` and summarized beyond it (`audit_aggregated`). One
source of clients has a share of the sessions and connections
(`session_source_refused`, `connection_source_refused`), and of the subscriptions,
monitored items, continuation points and file handles; see
[docs/security.md](docs/security.md).

`ResourceMetrics.OnLimit` is called after the fact, on a goroutine of its own and
with no lock of the server held: one that blocks, panics or ends its goroutine
holds up no request, subscription or connection
([OBSERVABILITY.md](OBSERVABILITY.md#resource-limits)). An `fxstore.Store` that
`uafx/fxserver` uses must return, except at the commit of EstablishConnections,
which is rolled back.

No lock of the subscriptions, of the sessions or of the accounting of resources is
held while the server calls code of the application. Locks that order the operations
on one object are: the lock of the requests, while application code that
[`WithParallelSessions`](docs/api/server.md#func-withparallelsessions) lists runs; the lock
of a handle of a FileType object or of a FileDirectory, while its `FileBackend` and
the content run; the lock of the RoleSet, while a `RoleSetStore` runs; and that of a
Condition, while its events are delivered (the `AccessController` of the events and an
`EventHistoryProvider`). Code that does not return holds up that object, and under the
lock of the requests the requests of the other sessions too.

## Security observations

The typed security events of the server, the client and the PubSub runtime
(`WithSecurityObserver`, [OBSERVABILITY.md](OBSERVABILITY.md#security-events)) are
told after the fact and cannot change an outcome: the observer runs on a goroutine
of its own behind a bounded queue, a panic of it is recovered and logged, one that
ends its goroutine (`runtime.Goexit`) is logged and another goroutine delivers the
next events, and every event is a copy. The component never waits for it; what does
not fit in the queue is dropped and counted.

The events identify a session by an observation identifier that is not derived from
the SessionId or the AuthenticationToken; they carry no key, password, identity
token or certificate (a certificate by its thumbprint). `RequestHandle` and the
PubSub ids are chosen by the peer: correlate with them, do not trust them.

## Default Roles of Methods

| Methods | Default | Restore the earlier access | Kind of the Authorizer |
|---|---|---|---|
| UAFX EstablishConnections, CloseConnections (since v1.50.0) | RolePermissions: Call for ConnectionAdmin, Browse for every session, where none are configured | RolePermissions of the Methods or their namespace; `fxserver.ConnectionOptions.LegacyConnectionPermissions` | none: RolePermissions only |
| UAFX control of a ControlGroup; InitLock of a Lock of a ControlGroup that is not controlled (since v1.54.0) | ConnectionAdmin | `ControlAuthorizer` (`ControlInitLock` for InitLock) | delegated: replaces the default Role, after the native checks |
| UAFX ConnectionManager | ConfigureAdmin | `CMAuthorizer` | delegated, as above |
| Push certificate management, with GetCertificates, CreateSelfSignedCertificate and DeleteCertificate since v1.50.0 | RolePermissions of SecurityAdmin, encrypted channel | RolePermissions of the Methods; `PushManagement.LegacyMethodPermissions` | `PushManagement.Authorizer`: delegated, as above; the channel check stays |

See [docs/security.md](docs/security.md#rolepermissions-what-to-configure).
