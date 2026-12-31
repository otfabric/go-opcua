# Server Development Guide

> Building OPC-UA servers with the `github.com/otfabric/go-opcua/server` package.

---

## Service Support Matrix

| Service Set | Operations | Status |
|-------------|-----------|--------|
| **Discovery** | FindServers, GetEndpoints | Fully implemented (FindServers with `serverUris`, `localeIds` and `endpointUrl`) |
| | RegisterServer, RegisterServer2 | Local Discovery Server role, opt-in with `WithLocalDiscoveryServer`; `StatusBadServiceUnsupported` otherwise |
| | FindServersOnNetwork | Multicast extension (mDNS), opt-in with `WithMulticastDiscovery`; `StatusBadServiceUnsupported` otherwise |
| **Secure Channel** | OpenSecureChannel, CloseSecureChannel | Implemented (handled in `uasc` layer) |
| **Session** | CreateSession, ActivateSession, CloseSession, Cancel | Fully implemented |
| **Node Management** | AddNodes, DeleteNodes, AddReferences, DeleteReferences | Fully implemented |
| **View** | Browse, BrowseNext, TranslateBrowsePathsToNodeIDs, RegisterNodes, UnregisterNodes | Fully implemented, also in a [View](#views). A browse path has all its targets, at most 1000 |
| **Attribute** | Read, Write | Fully implemented (IndexRange / NumericRange, `TimestampsToReturn`, value-only Write; the server stamps the SourceTimestamp of a written value with the time it received it, Part 4 §7.11.3; Read, sampling and the PubSub publisher stamp the ServerTimestamp, §7.11.4) |
| | HistoryRead | Via pluggable `HistoryProvider` (`SetHistorian`); default `*Historian` supports raw, modified, at-time, processed aggregates and events (`ReadEventDetails`) |
| | HistoryUpdate | Via optional historian interfaces (`HistoryDataUpdater`, `EventHistoryUpdater`, deleters); default `*Historian` supports UpdateData, raw/at-time deletes, UpdateEventDetails and DeleteEventDetails |
| **Method** | Call | Fully implemented |
| **Files** (Part 20) | `AddFile`, `ServeFile`, `NewFile` (FileType), `AddFileDirectory` (FileDirectoryType) | Implemented; see [Files](#files-part-20) |
| **Monitored Items** | CreateMonitoredItems, ModifyMonitoredItems, SetMonitoringMode, SetTriggering, DeleteMonitoredItems | Fully implemented (exact `QueueSize` / `DiscardOldest` / Overflow, `DataChangeFilter`, sampling interval, `IndexRange`) |
| **Subscription** | CreateSubscription, ModifySubscription, SetPublishingMode, Publish, Republish, TransferSubscriptions, DeleteSubscriptions | Fully implemented (revise clamps, `MoreNotifications`, Publish ACK, lifetime expiry) |
| **Server Object Methods** (Part 5 §9) | GetMonitoredItems, ResendData, SetSubscriptionDurable, RequestServerStateChange | Implemented; durable subscriptions in memory only, the state change through `WithServerStateChange`; see [Methods of the Server Object](#methods-of-the-server-object) |
| **Query** | QueryFirst, QueryNext | Opt-in with `WithQuery(true)` (`BadServiceUnsupported` otherwise); results honour the access controller and AccessRestrictions |

A Write of a Value whose type is not the DataType of the Variable or a subtype
is `Bad_TypeMismatch` (Part 4 §5.11.4.2): the built-in type of a simple DataType,
Int32 for an Enumeration, the built-in types below an abstract DataType, and the
structures (by the encodings in the address space) of a structured one, also
those of an array or a matrix; every type for BaseDataType. A ByteString is taken for an array of Byte. The ValueRank
decides whether a value may have another shape than the current one. A value of
the type of the current one is taken for a Variable whose DataType the address
space does not have, or that has none of its own: a `NewVariableNode` with a value
function has the DataType of its value. A key of a `MapNamespace` has the DataType
and the ValueRank of its value, and takes values of those. The check comes before a `ValueWriter`, and applies to
`Server.WriteValue`; `Node.SetAttribute` is the server's own and takes values of
the type of the current one.

A TrimmedString, or a value of one of its subtypes, with leading or trailing
whitespace is `Bad_TypeMismatch`, written to a Variable or as an input argument
of a Method, also as an element of an array (Part 5 §12.43). The clause lets a
server trim it instead; this one refuses it and so never keeps a value the
client did not send. Whitespace is Unicode White_Space.

Every service checks the number of operations of a request against the
OperationLimits of the server (`WithOperationLimits`, default 32 each, a zero
field is no limit) and fails a larger request with `BadTooManyOperations`. A request without operations is `BadNothingToDo`.
The monitored item, continuation point and event queue limits are listed in
[security.md](security.md#per-call-and-per-session-resource-limits).

Every Mandatory Property of the ServerCapabilities (OPC 10000-5 §6.3.2) has a
value. `WithServerProfiles(uris...)` sets the ServerProfileArray, the URIs of
the OPC 10000-7 Profiles the server supports in its configuration. Without the
option the array holds the Profiles whose mandatory ConformanceUnits the
inventory in [profiles.md](profiles.md) evidences and the configuration
provides: Micro Embedded Device 2025 Server, or nothing. What the
configuration decides:

| ConformanceUnit | Provided with |
|---|---|
| Protocol UA TCP | an opc.tcp endpoint |
| UA Secure Conversation | an opc.tcp or opc.wss endpoint |
| Security Default ApplicationInstance Certificate | a certificate and a SecurityPolicy other than None |
| Session Multiple | parallel sessions (`WithParallelSessions`) and at least 2 sessions (`WithMaxSessions`) |
| View Basic 2 | at least 1 continuation point per session (`WithMaxBrowseContinuationPoints`) |
| Attribute Read, Attribute Write Values | MaxNodesPerRead and MaxNodesPerWrite other than 1 (`WithOperationLimits`; 0 is no limit) |
| Subscription Publish Basic | at least 2 queued Publish requests per session (with the default or any `WithMaxSubscriptionsPerSession`) |
| Monitor Items 2 | at least 2 monitored items per subscription, per session and in all (`WithMaxMonitoredItems…`) |
| Base Info SemanticChange Bit | model change events (`WithModelChangeEvents`) |

The minimums are those of the texts of the units, for one session or
subscription alone: a limit over all sessions is not a reservation for each.
ServerCapabilities.ConformanceUnits (Optional) lists the evidenced units,
mandatory or optional, that the configuration provides, as QualifiedNames of
namespace 0. The optional ones that depend on it: Security ECC Policy (an
enabled curve25519 or nistP256 policy with a certificate), Session Change User
(users can log on) and Security – No Application Authentication (message security,
users, no Anonymous and `WithInsecureAcceptUntrustedClientCertificates`, without
which a server validates client certificates against a trust list, empty by default).
`WithConformanceUnits(units...)` replaces the list. The two options are
independent; nothing is certified by the OPC Foundation.
`WithLocaleIDs(locales...)` sets the LocaleIdArray, `["en"]` by default, the
locale of the texts the server writes. MinSupportedSampleRate is 0 (a sampling
interval of 0 is exception-based sampling), MaxHistoryContinuationPoints is
100, what a session may hold, and SoftwareCertificates is empty. The
continuation point limits are UInt16.

Unsupported services return consistent OPC UA status codes. Any request type
not registered with the server returns `StatusBadServiceUnsupported`.

---

## Server diagnostics

The server maintains `Server.ServerDiagnostics` (i=2274, Part 5 §6.3.3) live:

- `ServerDiagnosticsSummary` (i=2275) and its twelve component variables:
  current and cumulated sessions and subscriptions, rejected and
  security-rejected sessions and requests, session timeouts, publishing
  intervals in use. Read it in process with `srv.ServerDiagnosticsSummary()`.
- `SamplingIntervalDiagnosticsArray` (i=2289), one entry per sampling
  interval in use, and `SubscriptionDiagnosticsArray` (i=2290), one entry per
  subscription (publish, notification, republish, transfer, modify and
  enable / disable counts).
- `SessionsDiagnosticsSummary` (i=3706) with `SessionDiagnosticsArray` (i=3707)
  and `SessionSecurityDiagnosticsArray` (i=3708), and one
  `SessionDiagnosticsObject` per session, created with the session and removed
  with it. Its NodeId is the SessionId (a GUID in the namespace
  `urn:otfabric:go-opcua:diagnostics`, which the server adds when the first
  session is created, after the namespaces of the application). It holds
  `SessionDiagnostics` (with per-service request counters),
  `SessionSecurityDiagnostics`, the session's `SubscriptionDiagnosticsArray`
  and `CurrentRoleIds`.
- `EnabledFlag` (i=2294). Diagnostics are on by default;
  `server.WithServerDiagnostics(false)` starts the server with them off and
  `srv.SetServerDiagnosticsEnabled` switches them at run time, as does a
  client that writes `EnabledFlag`. While they are off the counters stand
  still, the summary keeps its last value, the arrays are empty and the
  session objects are gone. Switching them on resets the counters (the
  cumulated counts start at what exists) and recreates the session objects.

The counters are atomics bumped after each request; reading the
diagnostics builds the values on demand, so a server that nobody asks pays a
few atomic adds per request.

Access follows the role permissions of the standard node set and
UA-.NETStandard practice, in addition to the `AccessController`:

| Node | Read / browse | Write |
|---|---|---|
| Summary, its components, the sampling interval and subscription arrays, `SessionDiagnosticsArray`, `EnabledFlag` | everyone | `EnabledFlag`: SecurityAdmin, ConfigureAdmin |
| `SessionSecurityDiagnosticsArray` | SecurityAdmin, over an encrypted channel (its AccessRestrictions) | — |
| A session's object and its variables | the session itself, SecurityAdmin, ConfigureAdmin | — |
| A session's `SessionSecurityDiagnostics` | the session itself, SecurityAdmin | — |

Browsing `SessionsDiagnosticsSummary` shows a client only the objects it may
read. Session security diagnostics hold the user name (or the subject of the
X.509 user certificate), the authentication mechanism, the security policy
and mode and the client certificate; passwords and token data never appear.

### DiagnosticInfo (ReturnDiagnostics)

A request whose `RequestHeader.ReturnDiagnostics` asks for diagnostics gets
them (Part 4 §7.12, §7.32): for a failed service the `ServiceDiagnostics` of
the header, for failed operations one `DiagnosticInfo` per operation in the
`DiagnosticInfos` of the response (an empty array when every operation
succeeded). The strings are in the `StringTable` of the header. A
DiagnosticInfo carries what the mask asks for: the description of the status
(locale `en`; a StatusCode has no SymbolicId, Part 4 §7.12), as
AdditionalInfo the operation in terms of the request (NodeId and attribute,
subscription or monitored item id, method and object), and for a failed
method call the first failed input argument as inner status, with a
DiagnosticInfo per failed argument in `InputArgumentDiagnosticInfos`. Nothing
the client did not send, no internal error text, peer address or secret.

### What is not tracked

`SessionAbortCount` counts the sessions "closed due to errors" (Part 5
§12.9): those the server closes after too many refused user identity tokens
in a row. A session outlives the loss of its secure channel, so that is not
counted; nor are the sessions the server closes for other reasons (a full
server reclaiming one, an expired user identity token, `Server.CloseSession`,
shutdown), which the definition does not name. The arrays have no variable per
element (Part 5 lets a server omit them). Publish responses sent after the request
waited (the usual case) carry no DiagnosticInfos.

### Connection and session events

`server.WithSessionObserver(o)` tells the application about clients after the
events happen, for example to log them: in the order of the events, one call at
a time, on a goroutine of the server, with what was so when the event happened.
A slow method holds up no client; while one does not return, at most 64 calls of
`OnRejected` and 64 of the other methods wait besides it, and those that do not fit are
counted (`LimitRejectionNotReported`, `LimitSessionEventNotReported`). `o` implements `SessionObserver`
(embed `BaseSessionObserver` to implement only some methods):

| Method | Called when |
|--------|-------------|
| `OnConnectionOpened(remote)` | an opc.tcp, reverse or opc.wss connection completed Hello/Acknowledge |
| `OnConnectionClosed(remote, duration)` | that connection ended, by either side |
| `OnSessionActivated(info)` | ActivateSession succeeded; `info.Reactivated` for a session activated before, e.g. moved to a new secure channel after a reconnect |
| `OnSessionClosed(info, reason)` | an activated session ended: `SessionClosedByClient` (CloseSession), `SessionTimedOut` (Part 4 §5.7.2), `SessionClosedByServer` (shutdown) |
| `OnRejected(r)` | the server refused an OpenSecureChannel (e.g. an untrusted application certificate), a CreateSession or an ActivateSession (e.g. a wrong password, a token type no endpoint offers) |

`SessionInfo` has the SessionId and SessionName, the client's
ApplicationDescription, the EndpointUrl, the client's address, the security
policy and mode, and the identity token type and user of the last
activation. It does not depend on the server diagnostics, which may be off.

```go
type logObserver struct{ server.BaseSessionObserver }

func (logObserver) OnSessionActivated(i server.SessionInfo) {
    slog.Info("client session", "name", i.Name, "app", i.Client.ApplicationName.Text, "remote", i.RemoteAddr)
}

s, err := server.New(server.EndPoint("localhost", 4840), server.WithSessionObserver(logObserver{}))
```

A panic in the methods is recovered and logged; so is a method that ends its
goroutine (`runtime.Goexit`), and what the server was doing is completed. A
connection loss does not end a session: the session ends when the client
closes it or its timeout elapses, so a lost client shows
`OnConnectionClosed` first and `OnSessionClosed` with `SessionTimedOut`
later. opc.https has no connections; its sessions are reported without a
remote address.

A `Rejection` has the service, the status, the client's address, the
security, the application certificate the client sent and, for CreateSession
and ActivateSession, a `SessionInfo` with what the request tells: the session
name and client description, and the identity type and user the client
tried. Requests the server cannot decrypt or verify are not reported.

With `server.WithAuditing(true)` the same events are also OPC UA audit
events, for the clients that monitor the Server object ([audit
events](#security-audit-events)).

### Security events

`WithSecurityObserver` reports what the server decides and does that matters for
security as typed `SecurityEvent`s with keys that correlate them: connections,
channels, sessions, identity tokens, the decisions on the operations of a request
with the check that decided, limits, and the responses prepared and sent. They go
through a bounded queue to a goroutine of their own; the server never waits for the
observer, and what does not fit is dropped and counted (`SecurityEventsDropped`).
The audit events are not changed by it. See
[OBSERVABILITY.md](../OBSERVABILITY.md#security-events).

### Security audit events

With `server.WithAuditing(true)` the server reports the audit events of the
SecureChannel and Session service sets (Part 4 §6.5.5, §6.5.6) to its Server
object:

| Event type | SourceName | When |
|------------|------------|------|
| AuditOpenSecureChannelEventType | `SecureChannel/OpenSecureChannel` | a channel opened (Issue), and every OpenSecureChannel that failed, a renewal too |
| AuditChannelEventType | `SecureChannel/CloseSecureChannel` | an opened channel ended |
| AuditCreateSessionEventType | `Session/CreateSession` | every CreateSession |
| AuditActivateSessionEventType | `Session/ActivateSession` | every ActivateSession |
| AuditSessionEventType | `Session/CloseSession`, `Session/Timeout`, `Session/Terminated` | a session ended (CloseSession, its timeout, the server shut down), and a CloseSession that failed |
| AuditCancelEventType | `Session/Cancel` | every Cancel |
| AuditSessionEventType | `Session/TransferSubscriptions` | every TransferSubscriptions (Part 4 §6.5.10): the SourceNode is the SessionDiagnostics Object of the session that calls, the Message says which subscription was not transferred and why |
| AuditCertificate…EventType | `Security/Certificate` | an application or user certificate, or one of UpdateCertificate or ApplyChanges, was refused: Expired, Untrusted, Revoked, Mismatch, DataMismatch or Invalid by its status; with Status true a validation error that was suppressed |

They carry Status and StatusCodeId, ClientUserId (`System/OpenSecureChannel`
and `System/CreateSession` where there is no user yet, null for an anonymous
user), ClientAuditEntryId,
SessionId and SecureChannelId; AuditOpenSecureChannelEventType the client
certificate, its thumbprint, RequestType, SecurityPolicyUri, SecurityMode,
RequestedLifetime and, for a certificate error, the CertificateErrorEventId
of the certificate event; AuditActivateSessionEventType the user identity
token without its password or issued token data (Part 5 §6.4.10) and, once
activated, CurrentRoleIds. Like all audit events they go only to the sessions
that have ReceiveEvents of the event type (SecurityAdmin, by namespace 0) and
an `EventAccessController` allows.
Channels of opc.https and opcua+uajson are not opened or closed and have no
SecureChannelId. OpenSecureChannel requests the server cannot decrypt or
verify are not reported.

RegisterServer and RegisterServer2 of a discovery server have no event type
of their own: their audit entries (Part 4 §6.5.4) are log entries, for a new
registration, for the end of one and for a request that failed, with the
Server URI, the Server names, the Discovery URLs and isOnline.

The server does not know what the methods of an application change (Part 4
§6.5.9): register them with `Server.RegisterAuditedMethod`, which reports an
AuditUpdateMethodEventType event for each call, or report an event of your own
with `Server.ReportAuditEvent` in the handler and with
`Server.AuditRefusedCalls` for the calls that do not reach it.
`Server.ObserveRefusedCalls` tells a log of your own of those calls, also with
auditing off; it gets the calls of Sessions only.

The server reports AuditUpdateMethodEventType itself where no Part has a subtype
for the Method: "These method calls shall generate an audit Event of type
AuditUpdateMethodEventType or subtypes of it" (Part 4 §6.5.9). It is abstract
(Part 5 §6.4.27, Table 51), as the EventTypes of Part 3 are: they are never
instantiated in the AddressSpace, and their "Event occurrences" are "only exposed
via a Subscription" (Part 3 §4.7.2).

### Method audit events

The methods the server implements report a subtype of
AuditUpdateMethodEventType when auditing is on:

| Methods | SourceName | SourceNode |
|---------|------------|------------|
| conditions (AuditCondition…EventType, Part 9 §5.10) | `Method/` and the name of the method (Part 9 §5.10.2) | the ConditionId |
| RoleSet and roles (RoleMappingRuleChangedAuditEventType, AuditUpdateMethodEventType), certificate management and TrustLists (Part 12 §7.8.2.12, §7.10.26), Reset of alarm metrics, the GDS Directory | `Attribute/Call` (Part 5 §6.4.27) | the object of the method |
| RequestServerStateChange, the PubSub configuration Methods with ReserveIds and CloseAndUpdate of its file, the SecurityGroups and push targets of an SKS, SetSecurityKeys, the directories of a FileDirectory (AuditUpdateMethodEventType) | `Attribute/Call` | the object of the method |

A call that the Call service refuses before the method runs (the
`AccessController`, the AccessRestrictions, a `Guard`, the number or type of
the arguments) is reported too: "for both successful and failed service
invocations" (Part 4 §6.5.9). No event has a secret: the PrivateKey of
UpdateCertificate, the password of StartNewKeyPairRequest, the keys of
SetSecurityKeys and a PubSub argument with a property whose name contains
"password" or "secret" are null, and so are all the arguments of a refused
call in which one of the first three may be anywhere. CreateSigningRequest
reports none.

The FileType Methods that write a file (`AddFile`, `ServeFile`, a
FileDirectory, a TrustList, the PubSubConfiguration, the
ConnectionManagerConfiguration of `uafx/fxserver`) report an
AuditUpdateMethodEventType event: Open for writing, Write, and Close of a
handle that is not the caller's for reading. The InputArguments have the Mode
or the FileHandle and null for the others: no event has the content of a file.
A FileObject of `Server.NewFile` reports them for the Methods registered with
`FileObject.RegisterFileMethod`.

A Method whose handler panics or ends its goroutine (`runtime.Goexit`) fails
with `Bad_InternalError` and is reported as a call refused with it; the other
Methods of the request are called, after a panic, or fail with
`Bad_InternalError`, after `runtime.Goexit`. A Call request the server
refuses as a whole (no session, more Methods than MaxNodesPerMethodCall)
reports one
AuditUpdateMethodEventType event with Status false and without arguments. Its
SourceNode and MethodId are the Object and the Method of a request with one
Method; for several they are the Server object and null.

MethodId and the Message name the method. A change the application or the
server makes without a call (`Condition.Enable`, an acknowledgement by
`Condition.Update`, a TimedShelve that ends, a suppression group) reports the
event of the method of the same function with the SourceName `Internal/` and
its name: AuditConditionEventTypes "shall also be notified if the functionality
of such a Method is performed by some other Server-specific means" (Part 9
§5.10.1, §5.10.3). A FinishRequest or RevokeCertificate of the GDS that fails
reports an AuditUpdateMethodEventType: CertificateDeliveredAuditEventType and
CertificateRevokedAuditEventType are for calls that complete (Part 12 §7.9.13,
§7.9.14).

### Change audit events

With auditing on the server also reports the audit events of the services
that change the address space or the history, for successful and failed
calls (Part 4 §6.5.7, §6.5.8; Part 11 §5.8):

| Event type | SourceName | SourceNode | Per |
|------------|------------|------------|-----|
| AuditWriteUpdateEventType | `Attribute/Write` | the node written | WriteValue |
| AuditHistoryValueUpdateEventType | `Attribute/HistoryUpdate` | the node | UpdateDataDetails |
| AuditHistoryAnnotationUpdateEventType | `Attribute/HistoryUpdate` | the node | UpdateStructureDataDetails |
| AuditHistoryEventUpdateEventType | `Attribute/HistoryUpdate` | the notifier | UpdateEventDetails |
| AuditHistoryRawModifyDeleteEventType | `Attribute/HistoryUpdate` | the node | DeleteRawModifiedDetails |
| AuditHistoryAtTimeDeleteEventType | `Attribute/HistoryUpdate` | the node | DeleteAtTimeDetails |
| AuditHistoryEventDeleteEventType | `Attribute/HistoryUpdate` | the notifier | DeleteEventDetails |
| AuditAddNodesEventType, AuditDeleteNodesEventType, AuditAddReferencesEventType, AuditDeleteReferencesEventType | `NodeManagement/AddNodes` … | the Server object | call |

Each carries the fields of AuditEventType (ActionTimeStamp, Status: false when
the operation failed, ServerId, ClientAuditEntryId, ClientUserId) and its own
(Part 5 §6.4.19 to §6.4.26):

- Write: AttributeId, IndexRange, OldValue (the value before the write, limited
  to the IndexRange; null for a node that is not there or not readable) and
  NewValue.
- HistoryUpdate: ParameterDataTypeId (the DataType of the details), UpdatedNode,
  PerformInsertReplace, NewValues and OldValues: the values the provider held
  before a Replace, Update or delete, read with its `ReadRaw`,
  before a modified delete with its `ReadModified` (null without one), before a
  delete at times with both and `ReadAnnotations`, and before an event Replace
  or Update with its `ReadEvents` (the fields of the SelectClauses). An event
  delete has null OldValues: it has no filter. An event insert lists the
  EventIds of the inserted events in its Message (Part 11 §5.8.1).
- NodeManagement: NodesToAdd, NodesToDelete, ReferencesToAdd or
  ReferencesToDelete, the whole parameter of the call; Status is false when
  any item failed and the Message names the first failure.

The old and new values of a Write or HistoryUpdate are `Bad_UserAccessDenied` for
a session whose user may not read them (Part 4 §7.22.3, see
[security.md](security.md)).

A request the service refuses as a whole (a ServiceFault) reports one event of
its type with Status false and the Server object as SourceNode.
`server.WithChangeAuditing(false)` turns these events off while the security
audit events stay on, the behaviour before v1.43.0.

---

## Minimal Server

A working server needs at least an endpoint and a security configuration:

```go
package main

import (
    "context"
    "log"

    "github.com/otfabric/go-opcua/server"
    "github.com/otfabric/go-opcua/ua"
)

func main() {
    s, err := server.New(
        server.EndPoint("localhost", 4840),
        server.InsecureNoSecurity(),
        server.EnableAuthMode(ua.UserTokenTypeAnonymous),
    )
    if err != nil {
        log.Fatal(err)
    }

    if err := s.Start(context.Background()); err != nil {
        log.Fatal(err)
    }
    defer s.Close()

    log.Println("Server running on opc.tcp://localhost:4840")
    select {} // Block forever
}
```

This creates a server with:
- Standard OPC-UA namespace (namespace 0) auto-populated with `Server`, `ServerStatus`, `CurrentTime`, etc.
- No encryption (suitable for development only)
- Anonymous authentication

A Server that was closed can be started again: it listens on the same ports, with the
address space it had and without the Sessions and Subscriptions. A Server with PubSub
cannot (`pubsub.ErrClosed`), and `Start` of one that runs is `Bad_InvalidState`.
`Start` during a `Close` waits until that has ended, or fails when its context ends; a
second `Close` waits for the first and returns its result. `Close` takes as long as the
application's callbacks need to return, each up to a bound its comment lists.

### Server Options

| Option | Purpose |
|--------|---------|
| `EndPoint(host, port)` | Listen address (can be called multiple times); IPv6 literals such as `::1` or `fe80::1%eth0` are bracketed in the URL (`opc.tcp://[::1]:4840`) |
| `EnableSecurity(policy, mode)` | Register a security policy + mode combination |
| `EnableAuthMode(tokenType)` | Enable an authentication mechanism |
| `Certificate(cert)` | DER-encoded X.509 certificate |
| `PrivateKey(key)` | RSA private key |
| `ApplicationIdentity(cert, key)` | An application instance certificate per key type (RSA, ECDSA on NIST or Brainpool curves, Ed25519, Ed448) for the ECC policies |
| `IssuerCertificates(certs...)` | Sends the issuers of the application instance certificates after them ([security.md](security.md#sending-issuer-certificates)) |
| `ServerName(name)` | Human-readable name |
| `ManufacturerName(name)` | Manufacturer metadata |
| `ProductName(name)` | Product metadata |
| `SoftwareVersion(version)` | Version string |
| `SetLogger(l)` | `*slog.Logger`; silent by default (`nil` restores silent) |
| `WithAccessController(ac)` | Custom authorization logic |
| `ApplicationURI(uri)` | ApplicationUri of a server without a certificate (otherwise taken from the certificate) |
| `WithReverseConnect(clientURL, opts...)` | Connect to a listening client ([reverse connect](#reverse-connect)) |
| `WebSocketEndPoint(host, port)`, `ListenWebSocketOn(addr)` | An `opc.wss` endpoint and its bind address ([HTTPS and WebSocket endpoints](#https-and-websocket-endpoints)) |
| `WebSocketOrigins(origins...)` | Web pages of other hosts that may open a WebSocket |
| `HTTPSEndPoint(host, port)`, `ListenHTTPSOn(addr)` | An `opc.https` endpoint and its bind address |
| `TLSConfig(cfg)` | TLS certificate of the `opc.wss` / `opc.https` listeners |
| `EnableUAJSON()` | The UA JSON mappings https-uajson and wss-uajson on those listeners ([UA JSON](#ua-json-https-uajson-wss-uajson)) |
| `WithServerDiagnostics(enabled)` | Start with server diagnostics on (default) or off ([Server diagnostics](#server-diagnostics)) |
| `WithLocalDiscoveryServer`, `WithDiscoveryRegistration`, `WithMulticastDiscovery` | Discovery server role, registration with one, mDNS ([Discovery](#discovery)) |
| `WithAuditing(enabled)`, `WithAlarmClock(clock)` | Audit events of the condition methods and of the GDS; the clock of the alarm timers ([Alarms and Conditions](#alarms-and-conditions)) |
| `WithPushManagement(pm)` | ServerConfiguration push model ([Certificate Management](#certificate-management-push-model)) |
| `WithPubSub(cfg, opts...)` | PubSub runtime with the PublishSubscribe information model ([PubSub](pubsub.md)) |
| `Server.EnableSecurityKeyService(ks, opts...)`, `Server.EnableSecurityKeyPush(rings, opts...)` | Security Key Service of SecurityGroups and their folders, with `SKSKeyPusher(p)` its push targets too; target of the keys an SKS of the SecurityKeyServices pushes, those of the PubSub runtime of the server or of `SKSConfiguration(f)` ([PubSub security](pubsub.md#security)) |
| `WithPubSubDefaultSecurityKeyServices(services...)`, `WithPubSubConfigurationProperties(props...)` | Top-level fields of the PubSub configuration ([PubSub](pubsub.md#the-pubsubconfiguration-file)) |
| `WithKeyCredentials(creds...)`, `WithManagedKeyCredentials(save, creds...)`, `Server.KeyCredentials`, `Server.SetKeyCredential` | Credentials of the brokers of the PubSubConnections and of the SKS, by ResourceUri, with their KeyCredentialConfigurationType Objects; managed: with the Methods of the push model (OPC 10000-12 §8.6) ([Credentials of a broker](pubsub.md#credentials-of-a-broker)) |
| `WithPubSubStore(st)` | Persist the PubSub configuration ([PubSub configuration persistence](#pubsub-configuration-persistence)) |

The full list is in [API.md](../API.md#server-configuration-options).

### Capacities

This is the one list of the limits of the library that a client, a message, a
file or an option can reach: the other documents describe how one of them works
and point here. It is also what the ConformanceUnit Documentation - Core
Capacities of OPC 10000-7 asks an application to document. An application that
changes a default documents its own value.

A *source* is where clients connect from: an IPv4 address, the /64 prefix of an
IPv6 address, or all clients without a usable address together. "Counter" names
the `server.LimitKind` of `Server.ResourceUsage().Rejected` and of
`ResourceMetrics.OnLimit`, and the gauges of `ResourceUsage`
([Observability](../OBSERVABILITY.md#resource-limits)). "Published as" names a
Property of the ServerCapabilities (OPC 10000-5 §6.3.2). A limit without an
option is fixed.

#### Connections and messages

| Limit | Default | Option | What it bounds | Share of a client or source | Beyond it | Counter |
|---|---|---|---|---|---|---|
| Connections | 1000 | `WithMaxConnections` | SecureChannels of `opc.tcp` and `opc.wss`; as many connections of `opc.https`, and of `opcua+uajson` | see the limit of a source | The longest unused connection without a Session makes room, else `Bad_TcpServerTooBusy` or closed | `connection_refused`, `connection_evicted` |
| Connections of a source | 125 | `WithMaxConnectionsPerSource` | Those of one source, of each kind; an eighth of the total | is the share of a source; cannot be lifted | As above, within the source | `connection_source_refused` |
| Connections of a reverse connect target | 8 | `ReverseConnectMaxConnections` | Connections in use to one client the server connects to | per target, configured by the application | No new one is opened | |
| Connections in the handshake | 256 | | TLS, WebSocket and HEL/ACK of a listener | an eighth per source once all are taken | The oldest of the source, or of all, is closed | `connection_evicted` |
| Asymmetric cryptography, rate | 200 | `WithHandshakeRate` | OpenSecureChannel chunks, CreateSession, ActivateSession and TLS handshakes a second | waiting connections take turns by address | Waits up to 10 s, then `Bad_TcpServerTooBusy` or `Bad_ResourceUnavailable` | `handshake_delayed`, `handshake_refused` |
| Audits before authentication | 128 | `WithUnauthenticatedAuditRate` | Requests of clients that are not authenticated, audited one by one a second | an eighth per source | In a summary audit event; a None channel is closed | `audit_aggregated`, `unauthenticated_refused` |
| Response write timeout | 15 s | `WithResponseWriteTimeout` | How long a client may take to read a response | per connection | The connection is closed | |
| Chunks of an OpenSecureChannel message | 16 | | One message | per connection | The connection is closed | |
| Partial messages | 16 | | Messages of one channel whose chunks are still arriving, and twice the largest message in bytes | per connection | `Bad_TcpMessageTooLarge`, the connection is closed | |
| SecurityTokens | 3 | | Newest tokens a server channel keeps | per connection | The oldest is forgotten | |
| Message | 2 MiB | `uacp.DefaultServerACK` | A request; also 512 chunks and a receive buffer of 65535 bytes. Published as MaxStringLength and MaxByteStringLength | per message | `Bad_TcpMessageTooLarge`; HTTP status 413 | `request_refused` (HTTPS) |
| Nesting | 100 | | Levels of Variant, DataValue, DiagnosticInfo and ExtensionObject | per message | `Bad_EncodingLimitsExceeded` | |
| Variant array | 65535 | `ua.MaxVariantArrayLength` | Elements over all dimensions. Published as MaxArrayLength | per message | `Bad_EncodingLimitsExceeded` | |
| Requests read at a time, `opc.https` | 512 | | Requests that are read and decoded | 64 per address | HTTP status 503 | `request_refused` |
| Connections being refused | 64 | | Connections that are told `Bad_TcpServerTooBusy` and read until the client closes them | none: each ends after a few seconds | Closed at once | |
| HTTP headers | 64 KiB | | Headers of a request of `opc.https` and `opc.wss` | per request | HTTP status 431 | |

#### Requests

| Limit | Default | Option | What it bounds | Share of a client or source | Beyond it | Counter |
|---|---|---|---|---|---|---|
| Requests of a channel | 256 | `WithMaxPendingResponses` | Requests in flight of one channel; of one Session or address on `opc.https` and `opcua+uajson`, where as many again wait. A queued Publish does not count | per connection, Session or address | The channel is not read; `Bad_ResourceUnavailable` on `opc.https` and `opcua+uajson` | `request_refused` |
| Requests in flight | 256000 | `WithMaxRequestsInFlight` | All connections and transports | fair share of a connection, Session or address, up to twice the limit; the first request always | Waits, the connection is not read | `request_backpressure`; gauge `RequestsInFlight` |
| Memory of the requests in flight | 1 GiB | `WithMaxRequestBytesInFlight` | Requests, admitted before they are decoded ([below](#requests-in-flight)) | fair share of a connection or address, up to twice the limit; the first request of up to 1 MiB always | Waits, the connection is not read; HTTP status 503 after 10 s on `opc.https` | `request_backpressure`; gauge `RequestBytesInFlight` |
| Audit records of the requests in flight | 65536 | `WithMaxAuditsInFlight` | Records the requests can generate and those not delivered yet, while auditing is on | fair share, as above | Waits, the connection is not read | `request_backpressure`; gauge `AuditsInFlight` |
| Operations of a request | 32 | `WithOperationLimits` | Each service. Published as OperationLimits. SubscriptionIds: as many as Subscriptions, at least 1024 | per request | `Bad_TooManyOperations` | |
| Calls of value functions | 256 | | Value functions of the application that run at a time, late ones included; those of the whole process | none: a call ends after 1 s for its caller, and only the application makes it late | `Bad_Timeout` for the value | |
| Filter elements | 256 | | Elements of a ContentFilter or WhereClause, with 4096 operands in all. Published as MaxWhereClauseParameters | per request | `Bad_EventFilterInvalid`, `Bad_ContentFilterInvalid` | |
| SelectClauses | 1024 | | An EventFilter. Published as MaxSelectClauseParameters | per item | `Bad_EventFilterInvalid` | |
| NodeTypes of a QueryFirst | 100 | | And 1000 DataToReturn in all, 1 MiB of values in a response | per request | `Bad_TooManyOperations`; the rest follows with a continuation point | |
| Comment of a condition Method | 64 KiB | | The LocaleId included | per request | `Bad_InvalidArgument` | |
| Times of a HistoryRead | 10000 | | Times or intervals for each node, 131072 for a request, and about 1 MiB of values a response | per request | The rest follows with a continuation point | |
| Sessions with all their requests in flight | 16 | | On `opc.https`, and on `opcua+uajson`: Sessions that may have as many requests in flight as one channel; 4 for the addresses of requests without a Session. As many again wait | per Session or address | `Bad_ResourceUnavailable` | `request_refused` |
| Targets of a browse path | 1000 | | And 200000 References that are looked at | per path | `Bad_TooManyMatches`, `Bad_QueryTooComplex` | |
| Nodes below a new Node | 1000 | | The Nodes an AddNodes item creates from the InstanceDeclarations of its type | per item; the application decides who may add Nodes | `Bad_ResourceUnavailable` for the item | |
| URIs of the ServerArray | 1000 | | Remote servers that AddReferences adds | none: the table never shrinks while a Session is open (Part 5 §6.3.1), and the application decides who may add References | `Bad_ServerUriInvalid` | |

#### Sessions and Subscriptions

| Limit | Default | Option | What it bounds | Share of a client or source | Beyond it | Counter |
|---|---|---|---|---|---|---|
| Sessions | 100 | `WithMaxSessions` | All Sessions. Published as MaxSessions | see the limit of a source | The oldest Session that is not activated is closed, else `Bad_TooManySessions` | `session_rejected`, `session_reclaimed`, `pending_session_evicted`; gauge `Sessions` |
| Sessions of a source | 12 | `WithMaxSessionsPerSource` | Those of one source; an eighth of the total | is the share of a source; cannot be lifted | As above, within the source | `session_source_refused` |
| Sessions that are not activated | 4 | `WithMaxUnactivatedSessionsPerChannel` | Those of one SecureChannel; not on `opc.https` and `opcua+uajson` | per connection | The oldest of the channel is closed | `pending_session_evicted`; gauge `UnactivatedSessions` |
| Subscriptions | 1024 | `WithMaxSubscriptions` | All Subscriptions, those whose Session ended included. Published as MaxSubscriptions | see the limit of a source | `Bad_TooManySubscriptions` | `subscription_rejected`; gauges `Subscriptions`, `OrphanedSubscriptions` |
| Subscriptions of a source | 256 | `WithMaxSubscriptionsPerSource` | Those of the Sessions of one source, ended ones included | is the share of a source | `Bad_TooManySubscriptions`, also in TransferSubscriptions | `subscription_source_refused` |
| Subscriptions of a Session | 64 | `WithMaxSubscriptionsPerSession` | Published as MaxSubscriptionsPerSession | per Session | `Bad_TooManySubscriptions` | `subscription_rejected` |
| Lifetime of a Subscription | 1 h | `WithMaxSubscriptionLifetime` | PublishingInterval × LifetimeCount; 24 h for a durable one (`WithDurableSubscriptions`) | per Subscription | Revised | |
| Publish requests | 100 | `WithMaxSubscriptionsPerSession` | Queued for one Session; the option's value and 1 more, if that is more | per Session | The oldest is `Bad_TooManyPublishRequests` | `publish_request_evicted`; gauge `QueuedPublishRequests` |
| Messages kept for Republish | 200 | `WithMaxSubscriptionsPerSession` | Sent NotificationMessages of one Session; twice its Publish requests, if that is more | per Session | The oldest sent is dropped | `retransmission_discarded` |
| MonitoredItems | 100000 | `WithMaxMonitoredItems` | All MonitoredItems. Published as MaxMonitoredItems | see the limit of a source | `Bad_TooManyMonitoredItems` | `monitored_item_rejected`; gauge `MonitoredItems` |
| MonitoredItems of a source | 25000 | `WithMaxMonitoredItemsPerSource` | Those of the Subscriptions of one source | is the share of a source | `Bad_TooManyMonitoredItems`; `Bad_TooManySubscriptions` in TransferSubscriptions | `monitored_item_source_refused` |
| MonitoredItems of a Session | 20000 | `WithMaxMonitoredItemsPerSession` | | per Session | `Bad_TooManyMonitoredItems` | `monitored_item_rejected` |
| MonitoredItems of a Subscription | 10000 | `WithMaxMonitoredItemsPerSubscription` | Published as MaxMonitoredItemsPerSubscription | per Subscription | `Bad_TooManyMonitoredItems` | `monitored_item_rejected` |
| Triggering links | 40000 | `WithMaxTriggeringLinksPerSubscription` | Of one Subscription; 4 per MonitoredItem it may have | per Subscription | `Bad_TooManyOperations` for the whole request | `triggering_link_rejected` |
| Queue of a data item | 100 | `WithDurableSubscriptions` | 10000 in a durable Subscription. The larger is published as MaxMonitoredItemsQueueSize | per item | Revised; a full queue overflows | `queue_overflow` |
| Queue of an event item | 10000 | | 1000 for a QueueSize of 0; at most 2^20 fields | per item | Revised; a full queue overflows | `queue_overflow` |
| Queued fields of a Session | 4194304 | `WithMaxQueuedPerSession` | Queues and raw values of its items; half of it for one Subscription | per Session | The queues overflow | `queue_overflow`, `queue_starved` |
| Memory of the Subscriptions | 3 GiB | `WithMaxQueuedBytes` | Queues, raw values, items, links and messages kept, of ended Sessions too | see the limit of a source; each Subscription has its part of a sixteenth | The queues overflow; `Bad_OutOfMemory` for new Subscriptions, items and links | `queue_overflow`, `admission_rejected`; gauges `QueuedBytes`, `QueuedBytesLimit` |
| Memory of the Subscriptions of a source | 768 MiB | `WithMaxQueuedBytesPerSource` | What they hold beyond the part each has | is the share of a source | As above, for the source; TransferSubscriptions to it too | `queue_overflow`, `admission_source_refused` |
| Notifications of a message | 1 MiB | | Less for a client that takes smaller responses | per message | The rest follows (MoreNotifications) | |
| Browse continuation points | 10 | `WithMaxBrowseContinuationPoints` | Published as MaxBrowseContinuationPoints | per Session | The oldest of earlier requests is freed, else `Bad_NoContinuationPoints` | `continuation_point_rejected`, `continuation_point_evicted`; gauge `BrowseContinuationPoints` |
| Query continuation points | 5 | `WithMaxQueryContinuationPoints` | Published as MaxQueryContinuationPoints | per Session | As above | `continuation_point_evicted`; gauge `QueryContinuationPoints` |
| History continuation points | 100 | | Published as MaxHistoryContinuationPoints | per Session; a point holds a position and no values | As above | `continuation_point_rejected`, `continuation_point_evicted`; gauge `HistoryContinuationPoints` |
| Memory of the continuation points of a Session | 16 MiB | `WithMaxContinuationPointBytesPerSession` | Of Browse; as much of Query | per Session | `Bad_NoContinuationPoints` (Browse), `Bad_OutOfMemory` (QueryFirst) | `continuation_point_rejected`, `continuation_point_evicted` |
| Memory of the continuation points | 128 MiB | `WithMaxContinuationPointBytes` | Browse and Query, all Sessions | see the limit of a source | As above | `continuation_point_rejected` |
| Memory of the continuation points of a source | 32 MiB | `WithMaxContinuationPointBytesPerSource` | Browse and Query, the Sessions of one source | is the share of a source | As above | `continuation_point_source_refused` |
| Failed ActivateSessions | 10 | | In a row, of one Session | per Session | The Session is closed | |
| StatusChangeNotifications | 1000 | | Waiting for the Publish requests of one Session | per Session | Not sent | |
| Raw values of an AggregateFilter | 65536 | | Kept by one item between two calculations | per item | The oldest are dropped, the Overflow bit is set | `queue_overflow` |
| Changes of the address space | 1024 | | Model changes that wait for their event items, 65536 events beside them | none: they are merged, and the application decides who may change Nodes | Merged; the event queues overflow | `queue_overflow` |
| SessionObserver calls | 64 | | Waiting, of each kind | none: they wait only while the application does not return | Not reported | `rejection_not_reported`, `session_event_not_reported` |

#### Files, histories, roles and discovery

| Limit | Default | Option | What it bounds | Share of a client or source | Beyond it | Counter |
|---|---|---|---|---|---|---|
| Handles of a file | 32 | `FileConfig.MaxHandles` | Open handles of one FileType Object | see the limit of a source | `Bad_TooManyOperations` | `file_handle_rejected` |
| Handles of a source | 8 | `FileConfig.MaxHandlesPerSource` | Those of the Sessions of one source | is the share of a source | `Bad_TooManyOperations` | `file_handle_source_refused` |
| TrustList | 1 MiB | `PushManagement.MaxTrustListSize` | A TrustList that is read or written | none: only a SecurityAdmin writes one, on 32 handles | `Bad_EncodingLimitsExceeded` | |
| PubSubConfiguration file | 16 MiB | | A file that is written | none: only an administrator writes one | `Bad_ResourceUnavailable` | |
| `MemoryFile` | 16 MiB | `MemoryFile.MaxSize` | One file | none: the application decides who writes | `Bad_ResourceUnavailable` | |
| `MemoryDirectory` | 4096 | `MemoryDirectory.MaxEntries` | Files and directories, with 64 MiB in all (`MaxBytes`) | none: the application decides who writes | `Bad_ResourceUnavailable` | |
| History of a node | 16 MiB | `Historian.SetMaxBytes` | Values of one history of the `Historian`, or 64 bytes for each value asked for | none: it is a ring, the oldest values go | `Bad_OutOfMemory` for a larger value | |
| Events for the event history | 1024 | | Waiting for the `EventHistoryProvider`; as many audit events, and 256 of requests before authentication | none: they wait only while the application does not return, 5 s at most for a call | Not recorded | `event_not_recorded`, `security_event_lost`, `event_history_abandoned` |
| ConditionBranches | 256 | | Branches of one Condition | none: the application makes them | `ErrTooManyBranches` for the application | |
| Registered servers | 1024 | `LDSMaxRegisteredServers` | Registrations of a discovery server, 16 KiB of text each | none: a registration needs a trusted certificate unless the application lifts that | `Bad_ResourceUnavailable` | |
| Servers on the network | 1024 | `MulticastMaxServersOnNetwork` | mDNS announcements that are kept | none: a multicast source is not authenticated, own and registered servers are never displaced | Not kept | |
| Ids reserved in the PubSubConfiguration | 1024 | | ReserveIds of one Session | per Session | `Bad_ResourceUnavailable` | |
| Roles | 64 | `RoleManagement.MaxRoles` | Roles that AddRole adds | none: only a SecurityAdmin adds them | `Bad_NotSupported` | |
| Entries of a Role | 256 | `RoleManagement.MaxEntries` | Identities, Applications and Endpoints, each | none: as above | `Bad_ResourceUnavailable` | |

#### GDS and PubSub

| Limit | Default | Option | What it bounds | Share of a client or source | Beyond it | Counter |
|---|---|---|---|---|---|---|
| Applications of a GDS | 10000 | `gdsserver.Config.MaxApplications` | Registered applications | none: RegisterApplication needs the DiscoveryAdmin role | `Bad_ResourceUnavailable` | |
| Certificate requests of an application | 8 | `gdsserver.Config.MaxRequests` | Open requests | per application | `Bad_TooManyOperations` | |
| Certificates of an application | 64 | `gdsserver.Config.MaxCertificates` | Certificates that have not expired | per application | `Bad_TooManyOperations` | |
| Text of an application record | 4096 | | Each text; 16 names, 32 URLs, 32 capabilities | per record | `Bad_InvalidArgument` | |
| Query of the directory | 64 MiB | | Texts compared by a QueryApplications, 8 MiB in its result | per request | The rest follows; `Bad_QueryTooComplex` without a place to go on | |
| TrustList file | 64 MiB | | A TrustList the GDS client reads | per file | An error | |
| Streams of a DataSetReader | 1024 | | Senders and sequences a reader tracks | per reader; a sender is not authenticated without security | The least recently seen goes | |
| DataSets waiting for a handler | 256 | | Of one reader, 16 MiB in all | per reader | The oldest is dropped, counted in its diagnostics | |
| DataSets waiting for the ProcessingOffset | 1024 | | Of one reader, 2^22 fields in all | per reader | Processed at once | |
| Calls waiting for a TargetWriter | 64 | | Of one reader | per reader | Not written: `pubsub.ErrTargetWritesBehind` in the diagnostics | |
| Fields a DataSetMessage leaves out | 1048576 | | Of one NetworkMessage | per message | The DataSetMessage is not delivered | |
| Nonce records | 4096 | | Messages of a kind of a SecurityGroup on one connection | per connection | A sender without a record is not accepted until one expires | |
| Sequence records | 4096 | | Removed writers and groups that are remembered | none: the configuration makes them | Those removed first go | |
| Discovery announcements | 4096 | | Announcement times a limiter keeps | none: beyond them it only announces more often | The oldest goes | |
| Action responses | 256 | | Waiting to be sent on one connection | per connection | Dropped, the request is answered when it is repeated | |
| Queued events of a DataSetWriter | 1000 | | Until its next publishing interval; three quarters for events that are not audit events | per writer | Dropped and counted | |
| JSON decompression | 16 MiB | `pubsub.WithJSONDecompressionLimit` | A NetworkMessage that was compressed | per message | A decode error | |
| Message of a broker | 1 MiB | `transport.Config.MaxMessageSize` | A NetworkMessage from an MQTT or AMQP broker | per message | Not accepted | |
| Chunked NetworkMessages | 512 | `pubsub.WithChunkReassembly` | Incomplete messages of a connection, 32 MiB in all, 2 MiB and 8192 chunks each | 64 messages and 8 MiB for a PublisherId | The oldest are dropped | |
| Actions at a time | 64 | `pubsub.ActionOptions.MaxConcurrent` | ActionRequests a Responder handles, 50 new ones a second (`Rate`) | none: a requestor is not authenticated without security | `Bad_TooManyOperations`; dropped beyond the rate | |

#### Many clients behind one address

What the clients of one source keep in the server has a limit of its own, so
that the others find room. The default for Subscriptions, MonitoredItems, the
memory of the Subscriptions and of the continuation points, and file handles is
a quarter of the total, or what one Session may have if that is more, up to
half; a total below 8 has none. A Subscription counts for the source of the
Session it is in. It still does when that Session has ended and it waits for its
lifetime or a TransferSubscriptions, which moves it to the source of the new
Session: a source that has no room for it, or for its MonitoredItems, gets
`Bad_TooManySubscriptions`, and `Bad_OutOfMemory` without room for its queues.
What is deleted, expires or moves away makes room at once. The server never
deletes a Subscription before its lifetime ends to make room for another
(OPC 10000-4 §5.14.1.1).

Raise the limits of a source when many clients share one address: a gateway or
address translation in front of them, or tests and local programs on 127.0.0.1.
The total, or more, lifts the limit:

```go
srv, err := server.New(
    server.WithMaxSubscriptionsPerSource(1024),               // WithMaxSubscriptions
    server.WithMaxMonitoredItemsPerSource(100_000),           // WithMaxMonitoredItems
    server.WithMaxQueuedBytesPerSource(3<<30),                // WithMaxQueuedBytes
    server.WithMaxContinuationPointBytesPerSource(128<<20),   // WithMaxContinuationPointBytes
)
```

`FileConfig.MaxHandlesPerSource` does the same for a file of the application; the
files of the server (TrustLists, PubSubConfiguration, the ConnectionManager of
UAFX) keep 8 of their 32 handles for a source.

The limits of Sessions and connections of a source cannot be lifted, only
lowered: raise `WithMaxSessions` and `WithMaxConnections`, of which they are an
eighth. Clients of `opc.https` and `opcua+uajson` behind a proxy are one source
too.

#### Requests in flight

A request is in flight from when the server has read its message until a service
or the application has answered it; a Publish request that waits for a
notification is not. Each takes a goroutine and its decoded request: measured on
darwin/arm64 with go1.27, about 4.5 KiB of heap and 2.2 KiB of stack for a small
request, and for a large one about its length plus what the decoder counts for
its arrays and structured values (1.0 × the length for a Write or Call of a 2 MiB
ByteString; at most 16 bytes per byte and 16 MiB more, see
[encodings](encodings.md#limits-and-hostile-input)).

A request gets its place, and its part of `WithMaxRequestBytesInFlight`, before
it is decoded. What it will take is not known then, so it counts with the most
that a message of its length usually takes: 256 bytes for each of its bytes, up
to 17 for each and 16 MiB. A JSON request counts with its length and 256 bytes
for each value, at most 16 times its length (or 16 MiB if that is more) beside
it. Once it is decoded it counts with what it did take
(`ua.DecodeServiceMemory`). A request of 4 KiB therefore counts with 1 MiB while
it is decoded, and with a few KiB while it is served. A message that takes more
than was counted is not kept: it waits for the larger part and is decoded again.

At the limits a request waits, and its connection is not read; on `opc.tcp`,
`opc.wss` and `opcua+uajson` none is refused for them. On `opc.https` a request
that found no memory within 10 s is answered with the HTTP status 503 and
`Retry-After`. The requests of a connection keep their order. One connection
cannot starve the others: one below its fair share, the limit divided by those
with requests in flight, is admitted up to twice the limit, and the first request
of each always if it counts with 1 MiB or less; one larger first request at a
time is admitted beside those. The memory of requests on `opc.https` and
`opcua+uajson` is shared by network address, on the other transports by
connection.

A sent NotificationMessage stays in the retransmission queue until the
client acknowledges it or the queue overflows (OPC 10000-4 §5.14.1.1). The
10 newest messages of a Session are kept as they were sent. Once 10 newer
ones are queued, a message is encoded once more and kept as its UA Binary
encoding, which takes about a fifth of the memory: with small values (an
Int64 and two timestamps), about 43 bytes for each notification kept,
against about 221 bytes decoded. A full queue of 200 messages of 1 MiB each
takes about 200 MiB instead of about 1 GiB. Republish decodes the message
again, after the access rights are checked again, and the client receives
the same encoding as the first time. A message is kept decoded when the
decoder of the library would not take its encoding back the same way (an
array of more than `ua.MaxVariantArrayLength` elements, a ByteString of
length zero, a structure of a type that is not registered, for instance).

The encoding costs CPU only for clients that leave more than 10 messages of
a Session unacknowledged: each further message is encoded twice, which
about doubles the CPU time of the Publish responses of such a Session. A
client that acknowledges its messages with its next Publish requests costs
nothing more.

A Subscription whose Session is closed without DeleteSubscriptions, or
times out, stays with its queues and unacknowledged NotificationMessages
until its lifetime expires (OPC 10000-4 §5.14.1.1): no memory limit deletes
it earlier. The server bounds that lifetime where it grants it, in
CreateSubscription and ModifySubscription (see
[Subscription Lifecycle](#subscription-lifecycle)): one hour by default, the
default MaxSubscriptionLifetime of UA-.NETStandard. A longer lifetime is a
deliberate choice of the application, `WithMaxSubscriptionLifetime(d)`; the
counts alone would allow 100000 intervals of an hour, more than 11 years.

The ServerCapabilities Properties are those of OPC 10000-5 §6.3.2;
[security.md](security.md#session-and-subscription-limits-server) says how
each limit is applied and answered.

### Time synchronization

The server takes every timestamp it writes (ServerTimestamp,
SourceTimestamp of the values it stores, ServerStatus.CurrentTime, the
ResponseHeader timestamp, the Time of the events) from the clock of the
operating system, through the Go runtime (`time.Now`), and never sets that
clock; only the alarm timers can be given another clock
(`WithAlarmClock`, for tests). Its time synchronization mechanism is the one of the operating
system (the ConformanceUnit Time Sync – OS based support of OPC 10000-7):
synchronize the host with NTP (chrony, systemd-timesyncd, ntpd, the Windows
Time service) or PTP (linuxptp), as the deployment requires. The library
implements no NTP, PTP, IEEE 802.1AS or OPC UA based time synchronization
of its own, and has no setting for an acceptable clock skew (Time Sync -
Configure Clock Skew).

---

## HTTPS and WebSocket endpoints

Next to its `opc.tcp` listener a server can serve `opc.wss` (OPC UA Secure
Conversation over a TLS WebSocket, Part 6 §7.5, transport profile
wss-uasc-uabinary) and `opc.https` (UA Binary over HTTPS POST, Part 6 §7.4,
https-uabinary), each on a listener of its own:

```go
srv, err := server.New(
    server.EndPoint("plc.example.com", 4840),
    server.WebSocketEndPoint("plc.example.com", 4843),
    server.HTTPSEndPoint("plc.example.com", 4443),
    server.TLSConfig(&tls.Config{Certificates: []tls.Certificate{tlsCert}}),
    server.InsecureNoSecurity(),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableAuthMode(ua.UserTokenTypeAnonymous),
)
```

- **TLS.** `TLSConfig` sets the TLS certificate; it may differ from the
  application instance certificate (Part 6 §7.5.3). Without it the RSA
  application certificate serves TLS. TLS 1.2 is the minimum. Set
  `ClientAuth` / `ClientCAs` to require client TLS certificates.
- **Browsers.** A browser sends the origin of the page that opens a WebSocket
  (RFC 6455 §10.2). Pages of the host the connection is made to are accepted, on
  any port; `WebSocketOrigins` lists others. A client that sends no `Origin`,
  which is any other than a browser, is not affected.
- **Endpoints.** Every endpoint description carries its
  `TransportProfileUri`. opc.wss offers all enabled policies and modes, as
  opc.tcp does. opc.https offers each enabled policy that needs no secure
  conversation (`uasc.HTTPSPolicySupported`: not `ECC_nistP256_AesGcm` and
  `ECC_nistP256_ChaChaPoly`, whose SecureChannelEnhancements bind the session
  signatures to a channel thumbprint) once, with the mode Sign if Sign is
  enabled for it, and None with the mode None (Part 6 §7.4.1). A policy with
  SignAndEncrypt alone is left out with a warning, and `Start` fails when no
  policy is left; docs/security.md (opc.https and the security mode) says so and
  lists what works there. A user name is accepted on the None endpoint because TLS
  protects it. The UserName token policies of opc.https, and of the opc.wss
  None endpoint, name an RSA security policy that encrypts the password when
  one is enabled (docs/security.md, Part 6 §7.4.1). Those of opc.tcp and opc.wss
  endpoints with the mode Sign name the policy of the endpoint (Part 4 §7.40.4).
- **HTTPS requests.** All HTTPS requests to the server share one virtual secure
  channel per policy, selected by the `OPCUA-SecurityPolicy` header (None
  without it). The body is limited to the maximum message size (413), POST
  only (405), `application/octet-stream` or `application/opcua+uabinary`
  (415); bodies must arrive within 10 s and headers are limited to 64 KiB.
  A Publish request is answered when a notification is due (long poll); one
  whose HTTP request has ended is dropped and not answered.
- **Endpoint URLs.** `GetEndpoints` and CreateSession answer with the
  endpoints of the URL the client named, or with all endpoints when none has
  that URL (Part 4 §5.5.4, §5.7.2). Both compare the URL in the same way: the
  scheme and the host without regard to letter case, one trailing slash
  ignored, the path as it is. A client gets the same list from both services,
  which it compares (docs/security.md).
- **Ports.** Port 0 picks a free port; `Server.URLs()` lists the bound URLs
  and `Server.WebSocketAddr()` / `Server.HTTPSAddr()` the listener addresses.
  `ListenWebSocketOn` / `ListenHTTPSOn` bind elsewhere than the advertised
  host (for example `0.0.0.0:4843`).

### UA JSON (https-uajson, wss-uajson)

`EnableUAJSON` makes the same listeners serve the UA JSON mappings of their
transports: every service message is a JSON message (Part 6 §5.4.9) and there
is no secure conversation.

```go
srv, err := server.New(
    server.EndPoint("plc.example.com", 4840),
    server.WebSocketEndPoint("plc.example.com", 4843),
    server.HTTPSEndPoint("plc.example.com", 4443),
    server.TLSConfig(&tls.Config{Certificates: []tls.Certificate{tlsCert}}),
    server.InsecureNoSecurity(),
    server.EnableAuthMode(ua.UserTokenTypeAnonymous),
    server.EnableUAJSON(),
)
```

- **Endpoints.** The JSON endpoints are twins of the binary ones at the same
  URLs, with the TransportProfileUri of https-uajson or wss-uajson. https-uajson
  offers the policies of https-uabinary. A WebSocket cannot name a security
  policy, so wss-uajson is offered only with None / None (when it is enabled,
  or no security is configured at all).
- **https-uajson** (Part 6 §7.4.5). A POST with the Content-Type
  `application/json` (Part 6 §7.4.2 Table 80), or `application/opcua+uajson`
  as UA-.NETStandard sends it, carries one request; the response has the
  request's Content-Type. The body may be gzip compressed (`Content-Encoding:
  gzip`); the size limit (413) applies to the decompressed body. A body that is
  no request is answered with a ServiceFault (with the RequestHandle when it
  can be read), a bad gzip stream with 400. The `OPCUA-SecurityPolicy` header
  selects the virtual channel, as for UA Binary.
- **wss-uajson** (Part 6 §7.5.2). A WebSocket whose client offers the
  sub-protocol `opcua+uajson` carries one JSON message per WebSocket message
  (text frames; binary ones are accepted) with no HEL/ACK. Up to 64 requests of
  a connection are served at the same time and answered as they complete; the
  RequestHandle correlates them. A message over the maximum message size ends
  the connection with status 1009, invalid UTF-8 with 1007. A connection
  without a request in flight is closed after 2 minutes.
- **Sessions across WebSockets.** All `opcua+uajson` connections share one
  virtual SecureChannel, as HTTPS does: a session activated over one
  WebSocket may send its requests over another without an ActivateSession.
  This is a library interpretation: Part 4 §5.7.3.1 ties a session to its
  SecureChannel, Part 6 §7.4.1 makes all HTTPS communication via a URL one
  SecureChannel, and Part 6 §7.5 does not say whether an `opcua+uajson`
  WebSocket is one. UA-.NETStandard 2.0.4 gives each WebSocket a channel of
  its own instead ([interop gaps](interop-gaps.md)); a go-opcua client keeps a
  session on one WebSocket and works with both.
- **Encoding.** Responses use the compact form; requests may use the compact
  or the verbose form, and the 1.04 form. NodeIds of namespaces other than 0
  are written with their namespace URI (Part 6 §5.4.2.10).
- **Sessions.** The AuthenticationToken travels in the RequestHeader; the
  HTTP `Authorization: Bearer` header of Part 6 §7.4.5 is not used.

## Reverse Connect

A server behind a firewall or NAT cannot be reached by its clients, but it
can usually reach them. With reverse connect (OPC UA Part 6 §7.1.3) the
server opens the TCP connection to a client that listens for it, announces
itself with a ReverseHello message, and then serves the connection exactly
like one it had accepted: the client sends Hello, opens a secure channel with
any enabled security policy, and creates sessions and subscriptions.

```go
srv, err := server.New(
    server.EndPoint("plc-17", 4840),
    server.Certificate(cert), server.PrivateKey(key),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableAuthMode(ua.UserTokenTypeAnonymous),
    // connect to the client listening at scada.example.com:4841
    server.WithReverseConnect("opc.tcp://scada.example.com:4841"),
)
```

Targets can also be managed while the server runs:

```go
rc, err := srv.AddReverseConnect("opc.tcp://scada.example.com:4841",
    server.ReverseConnectRetryInterval(time.Second, 30*time.Second),
)
fmt.Println(rc.State(), rc.Connections(), rc.Err())
_ = rc.Close() // stop connecting and close the target's connections
```

How it behaves:

- **Announcement.** The ReverseHello carries the server's ApplicationUri as
  ServerUri (from the certificate, or from `server.ApplicationURI` for a
  server without one: with neither the server logs a warning, and a client
  may refuse the connection) and the URL of the endpoint the client is to use. The
  latter defaults to the first `EndPoint`; override it per target with
  `ReverseConnectEndpointURL`. Clients such as open62541 compare it with the
  endpoint URLs returned by GetEndpoints, so announce one of those.
- **One idle connection.** As soon as the client uses a connection the
  server opens the next one, so a client can open a further channel, or
  replace a broken one, without waiting. `ReverseConnectMaxConnections`
  (default 8) limits how many connections of one target may be in use.
- **Retries.** An attempt that fails, because the client is not listening
  or refuses the server, is repeated after 500 ms, then with a doubling
  delay up to 15 s (`ReverseConnectRetryInterval`). A connection that ends is
  replaced at once. `ReverseConnect.Err` reports why the last attempt failed.
- **State.** `ReverseConnect.State` is one of `ReverseConnectConnecting`,
  `ReverseConnectWaiting` (announced, not used by the client yet),
  `ReverseConnectConnected`, `ReverseConnectBackoff` and
  `ReverseConnectClosed`.
- **Shutdown.** `Server.Close` stops all targets and closes their
  connections; `ReverseConnect.Close` does so for one target. Sessions and
  subscriptions of a closed connection time out as after any connection loss.

Everything that applies to accepted connections applies here too: response
write timeouts, back pressure, panic containment and session timeouts. The
server keeps accepting connections on its own endpoint as well.

For the client side see the [client guide](client-guide.md#reverse-connect),
for what reverse connect means for security see
[Security](security.md#reverse-connect).
| `WithLocalDiscoveryServer(opts...)` | Act as a Local Discovery Server: see [Discovery](#discovery) |
| `WithDiscoveryRegistration(url, opts...)` | Register with a discovery server and keep the registration alive |
| `WithMulticastDiscovery(opts...)` | Announce the server with mDNS and answer FindServersOnNetwork |

---

## Namespaces

The server's address space is split into namespaces. Namespace 0 is the standard OPC-UA namespace (auto-populated). Your application data lives in custom namespaces (index 1+).

The UrisVersion of the Server Object is the version of the NamespaceArray and
the ServerArray: "Everytime the ServerArray or the NamespaceArray is changed,
the value of the UrisVersion shall be updated to a value greater than the
previous value" (OPC 10000-5 §6.3.1). It is a VersionTime, the seconds since
the year 2000 (OPC 10000-4 §7.43). It is 0, "no version information", until
the server starts; `Start` sets it to the time of the Start, and each
namespace added and each server added to the server table (AddReferences to a
remote server) after that raises it to the time of the change, or by one when
that is not greater. The MonitoredItems of the array and of the UrisVersion are
told. The server does not persist it: after a restart of the program it starts
from the clock again, which is greater than the last value of the run before
when the clock of the host is synchronized and that run did not change the
arrays more often than once a second until it ended (a library interpretation;
the spec says nothing of restarts).

Two implementations are provided:

### NodeNameSpace — Full OPC-UA Modeling

Use `NodeNameSpace` when you need the full OPC-UA information model: complex type hierarchies, custom references, methods, events.

```go
// Create a node-based namespace
ns := server.NewNodeNameSpace(s, "http://example.com/myapp")

// Create a folder to organize nodes
folder := server.NewFolderNode(
    ua.NewNumericNodeID(ns.ID(), 1001),
    "Devices",
)
ns.AddNode(folder)

// Add a reference from the Objects folder to our new folder
ns.Objects().AddRef(folder, id.HasComponent, true)

// Create a variable with a dynamic value
tempNode := server.NewVariableNode(
    ua.NewNumericNodeID(ns.ID(), 1002),
    "Temperature",
    func() *ua.DataValue {
        return server.DataValueFromValue(readSensor())
    },
)
ns.AddNode(tempNode)
folder.AddRef(tempNode, id.HasComponent, true)
```

`AddRef` records both ends of the reference: browsing `tempNode` with
BrowseDirection Inverse finds `folder`. There is no need to add the inverse
reference by hand (doing so does not duplicate it). `RemoveRef` removes both
ends again, from whichever end it is called. The NodeSet importer and the
AddReferences service record both ends the same way, also for a ReferenceType
of another namespace; AddReferences answers `Bad_DuplicateReferenceNotAllowed`
for a reference that exists (from either end). DeleteReferences removes the
target's end only with `DeleteBidirectional`, and DeleteNodes removes the
references of which the node is the target only with `DeleteTargetReferences`
(Part 4 §5.8): those the node holds the inverse end of, and
`Uncertain_ReferenceNotDeleted` when one is from a node on another server.

**Best for:** Industrial automation, device models, complex type definitions, methods, events.

### MapNamespace — Simple Key-Value Mapping

Use `MapNamespace` for straightforward data mapping without OPC-UA modeling overhead. It automatically maps Go types to OPC-UA types.

```go
// Create a map-based namespace
data := server.NewMapNamespace(s, "http://example.com/sensors")

// Set values directly — types are auto-detected
data.SetValue("temperature", 23.5)      // float64
data.SetValue("pressure", int64(1013))   // int64
data.SetValue("active", true)            // bool
data.SetValue("location", "Lab-2")       // string

// Update a value (triggers change notifications to subscribers)
data.SetValue("temperature", 24.1)

// Listen for writes from OPC-UA clients. The channel is unbuffered and the
// server sends without waiting: a write that arrives while this loop is busy
// is not announced here (the value is still in the map).
go func() {
    for key := range data.ExternalNotification {
        val := data.GetValue(key)
        log.Printf("Client changed %s to %v", key, val)
    }
}()
```

**Supported types:** `string`, `int` (read and written as `int64`), `float64`, `bool`, `time.Time`
and the other types of a `ua.Variant`, with arrays of them

The DataType and ValueRank of a key are those of its value: a client that writes a
value of another type gets `Bad_TypeMismatch`, one that writes to a key the map does
not have `Bad_NodeIdUnknown`. A key keeps its type when a client writes a null value;
`SetValue` gives it another.

**Best for:** IoT, sensor data, edge devices, minimal overhead.

The Objects node of either namespace is of the FolderType and has the NamespaceUri
as its BrowseName, in the namespace itself: `2:http://example.com/sensors` for namespace 2. The keys of
a `MapNamespace` are in its namespace as well (`2:temperature`), and a browse path
leads to them and through them.

### Choosing Between Them

| Feature | NodeNameSpace | MapNamespace |
|---------|--------------|--------------|
| Node modeling | Full (objects, variables, types, references) | Auto-generated from keys |
| Methods | Supported via `RegisterMethod` | Not supported |
| Events | `EmitEvent` + `EmitBaseEvent` (EventFilter) | Basic support |
| Custom references | Yes | `HasComponent` only |
| Type system | Complete OPC-UA types | Auto-detected Go types |
| Memory | Higher (full node graph) | Lower (simple map) |
| Setup complexity | More code | Minimal |

You can mix both in the same server — use `NodeNameSpace` for complex subsystems and `MapNamespace` for simple data feeds.

---

## Adding Custom Nodes

### Variable Nodes

Variable nodes hold data values. Pass the initial value, or a `ValueFunc`
for dynamic data. The node's BrowseName is in its own namespace and its
DataType is the DataType of the value (a `float64` is a Double, an `int` an
Int32, `nil` BaseDataType), with the matching ValueRank (Scalar, or the
number of array dimensions). Set other attributes with `SetAttribute`.
A Variable without a value (`NewNode` without a `ValueFunc`, a NodeSet without
`<Value>`) has the Value status `Bad_NoValue` until one is written (OPC
10000-4 Table 179).

Use a `ValueFunc` for dynamic data:

```go
node := server.NewVariableNode(
    ua.NewNumericNodeID(ns.ID(), 2001),
    "MotorSpeed",
    func() *ua.DataValue {
        return server.DataValueFromValue(motor.RPM())
    },
)
ns.AddNode(node)
```

A Read or Write calls the value function on its own goroutine, without the
lock of the request. When the server's own code calls it (the sampler,
PubSub, UAFX, the alarms), it runs on a goroutine of its own with a limit of
one second, at most 256 at a time in the process: one that does not return in
time is `Bad_Timeout`, one that panics or ends its goroutine
`Bad_InternalError`, and a panic is logged with its stack. Keep value
functions fast; read slow sources in the background and return the latest
value. The methods of a custom `NameSpace` the server calls outside a request
have the same kind of bound: at most 16 calls per NameSpace, each waiting at
most 5 s for its turn and 5 s for its answer.

### Folder Nodes

Folder nodes organize the address space:

```go
folder := server.NewFolderNode(
    ua.NewNumericNodeID(ns.ID(), 3001),
    "BuildingA",
)
ns.AddNode(folder)

// Attach it under the Objects folder
ns.Objects().AddRef(folder, id.HasComponent, true)
```

### Variables Whose Writes the Application Takes

A Variable that stands for something outside the server (a device register,
a value in another system) should not just store what a client writes: the
application writes it on, and the client's Write succeeds or fails with it.
Give such a Variable a `ValueWriter`:

```go
node.SetValueWriter(func(ctx context.Context, w *server.ValueWrite) ua.StatusCode {
    v, err := device.Write(ctx, w.Value.Value.Value()) // may take a while
    if err != nil {
        return ua.StatusBadCommunicationError
    }
    node.SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(v))
    srv.ChangeNotification(node.ID())
    return ua.StatusOK
})
```

The writer gets the session (`w.Session`: its user identity, roles and
certificate), the Variable and the DataValue as the client wrote it; its
status is the result of the operation. The server does not store the value.
A StatusCode or timestamps in the DataValue, which the server refuses for a
value it stores (`Bad_WriteNotSupported`, Part 4 §5.11.4), are the writer's
to take or refuse: some clients (asyncua) send a Good StatusCode with every
write. AccessLevel, UserAccessLevel, AccessRestrictions and the
`AccessController` are applied before the writer is called, and once more when
the Write waited for an earlier one of its session: its user, and the session
(`Bad_SessionClosed`), are those of the time.

Writers run off the goroutine that handles the request, so a
slow writer holds up only the Write request it serves; that request keeps its
in-flight slot until every writer in it returned. The writes of one session
reach the writers in the order the session sent them. `ctx` ends when the
server closes or the request's TimeoutHint elapses; `Close` waits at most
5 s for the writers to return, and logs those that did not.

### Sessions in Parallel

The server serves its sessions in parallel: "a long running operation shall not
block another Session" (ConformanceUnit Session Multiple, OPC 10000-7). Every
request runs on a goroutine of its own. The requests of one session still run
one after the other, in the order they arrived: a Publish request that arrives
during a long Method call of its session waits for it. The server does its own work
(the address space, sessions, subscriptions) one request at a time and lets the
requests of other sessions go on while a request waits for the application:

| Application code | Called for different sessions |
|---|---|
| A Method of `RegisterMethod` | concurrently |
| A `ValueFunc` that is read, written, queried or monitored | concurrently |
| The update of `UpdateValue` | concurrently; a write of the same Variable waits for it, other sessions are served |
| A `HistoryProvider` | concurrently |
| A `NameSpace` of the application, for Read, Write, Browse, BrowseNext, TranslateBrowsePathsToNodeIds, Query, AddNodes, DeleteNodes and Call | concurrently |
| The `AccessController` of Read, Call, HistoryRead, HistoryUpdate, the MonitoredItem services and Publish | concurrently; that of MonitoredItems also without parallel sessions |
| `WithUsernameValidator`, `WithIssuedTokenValidator`, `WithX509UserValidator`, `WithClientCertificateValidator` | concurrently |
| A `ValueWriter` | concurrently; in order within a session |
| A FileType Method of `AddFile`, `ServeFile`, a FileDirectory's files or `RegisterFileMethod` without a handler, with the `FileBackend` and `Authorize` | concurrently; the operations on one handle one at a time |
| A Method of `RegisterSerialMethod`, `RegisterAuditedMethod` or `RegisterFileMethod` with a handler | one call of the Method at a time; another is refused with `Bad_TooManyOperations`; other sessions are served |
| A Method of a FileDirectory (CreateDirectory, CreateFile, Delete, MoveOrCopy), with the `DirectoryBackend` and `Authorize` | one Method of the FileDirectory at a time; another is refused with `Bad_TooManyOperations`; other sessions are served |
| A Method of this module (push management, GDS, PubSub, RoleSet, alarms, UAFX) | one at a time; other sessions wait |
| The rest (see LIMITATIONS.md) | one at a time; other sessions wait |

Guard the state these handlers share. A handler that was written for one call
at a time is registered with `RegisterSerialMethod`; one that also relies on
no other request running meanwhile guards that state itself, or the server is created
with `WithParallelSessions(false)`, which serves all sessions from one
goroutine, as v1.42 did.

### Dynamic Node Management

Add and remove nodes at runtime via OPC-UA service calls:

```go
// Server-side: nodes can also be added/removed programmatically
ns.AddNode(newNode)
ns.DeleteNode(nodeID)

```

The Node Management services (AddNodes, AddReferences, DeleteNodes,
DeleteReferences; Part 4 §5.8) are optional and off by default: the server
answers them with `Bad_ServiceUnsupported`. Turn them on with
`server.EnableNodeManagement()`. Every operation is then authorized:

- the RolePermissions of the nodes, or the DefaultRolePermissions of their
  namespace, decide under every `AccessController` (Part 3 §8.55): AddNodes
  needs AddReference of the parent and AddNode in the DefaultRolePermissions of
  the namespace of the new node, the others DeleteNode, AddReference or
  RemoveReference. A node without either is up to the controller;
- an `AccessController` that implements `NodeManagementAccessController`
  (`CheckAddNodes`, `CheckDeleteNodes`, `CheckAddReferences`,
  `CheckDeleteReferences`) decides each operation; `RBACAccessController`
  does, from the DeleteNode, AddReference and RemoveReference permissions,
  which a node or the DefaultRolePermissions of its namespace must grant
  explicitly (a node without either refuses node management). AddNodes needs
  AddNode in the DefaultRolePermissions of the namespace of the new node
  (`Server.SetNamespaceDefaults`), the only place Part 3 §8.55 has it in, and
  AddReference of the parent;
- any other controller, `DefaultAccessController` included, is asked
  `CheckWrite` for the node the operation changes (the parent of AddNodes,
  the node of DeleteNodes, the source node of the reference services), and
  namespace 0 is protected: its nodes cannot be added or deleted and their
  references cannot be changed (adding a node below the Objects folder is
  allowed).

A Node of any NodeClass is added with the NodeAttributes it specifies (Part 4
§7.24) and the defaults for the others, for a Variable those of its VariableType,
below its parent by a ReferenceType of any namespace and with its TypeDefinition. A
VariableType of a NodeSet has the IsAbstract, DataType, ValueRank, ArrayDimensions and
Value that the NodeSet gives it (Part 3 §5.6.5). A Variable begins with the Value of
its VariableType or InstanceDeclaration only if the user may read it there, with null
otherwise. Attributes that do not belong to the NodeClass are `Bad_NodeAttributesInvalid`, a
ReferenceType that is abstract or not hierarchical `Bad_ReferenceNotAllowed`, no
parent `Bad_ParentNodeIdInvalid`, a BrowseName that the parent has already by this
ReferenceType `Bad_BrowseNameDuplicated`, and a TypeDefinition that is missing for
an Object or a Variable, abstract or of another NodeClass
`Bad_TypeDefinitionInvalid` (§5.8.2.4).

The server assigns the NodeId when the request has a null one: in the namespace of
the parent, or of the BrowseName, or else in the first `NodeNameSpace` after
namespace 0. A NodeId it cannot use is `Bad_NodeIdRejected`: one of an unknown
namespace, or of one that keeps no Nodes (a `MapNamespace`).

Beneath an Object or a Variable the server adds the Nodes with the ModellingRule
Mandatory that the type and its supertypes declare, and those beneath them (§5.8.2.1,
Part 3 §6.4.2): copies of the InstanceDeclarations with their Attributes, Values and
RolePermissions, in the namespace of the Node; a Method is the InstanceDeclaration
itself. A type that needs more than 1000 is `Bad_ResourceUnavailable`. DeleteNodes of
the Node deletes them as well (§5.8.4.1), except those that another Node has or that
the user may not delete.

AddReferences between two Nodes of the server checks the NodeClasses of their
ends against Part 3 §7, for each subtype of the ReferenceType too, and refuses
a Reference that violates them with `Bad_ReferenceNotAllowed` (§5.8.3.4):
no hierarchical Reference from a Property (§7.3); HasComponent to a Variable
from an Object, ObjectType, Variable or VariableType, to an Object or Method
from an Object or ObjectType only (§7.7); HasProperty to a Variable (§7.8);
HasSubtype between two types of the same NodeClass, at most one supertype of a
ReferenceType (§7.10); HasModellingRule from an Object, Variable or Method to
a ModellingRule, at most one (§7.12); HasTypeDefinition from an Object to an
ObjectType and from a Variable to a VariableType, at most one, though it
replaces the default type definition of `NewFolderNode` and `NewVariableNode`
(§7.13). A hierarchical Reference of a Node to itself is
`Bad_InvalidSelfReference`. A Reference to a Node of another server is not
checked: the server does not know its NodeClass.

AddReferences takes a target on another server, by the TargetServerUri or a
ServerIndex (§5.8.3). The server adds the URI to its ServerArray, at most 1000 of
them, and answers Browse with what the request said of the target. Its NodeId has
to have the NamespaceUri. DeleteReferences deletes such a Reference here, not its
other end.

A refused operation answers `Bad_UserAccessDenied`. With the
`DefaultAccessController`, enabling node management lets every session
change the namespaces of the application that have no RolePermissions.

---

### Views

A View (Part 3 §5.4) is a Node of the NodeClass View, below the Views Folder: from a
NodeSet, from AddNodes or of the application. Its Nodes are those that forward
hierarchical References lead to from it, the Server Object excepted. A Browse or
a Query with its NodeId as the view returns only the References between its Nodes
and the Nodes of it (Part 4 §5.9.2.2, B.2.2), and the filter operator InView tests for
them (§7.7.3):

| Request | Result |
|---|---|
| a NodeId that is no View | `Bad_ViewIdUnknown` |
| a Node that is not in the View | `Bad_NodeNotInView` |
| a viewVersion other than the ViewVersion Property of the View | `Bad_ViewVersionInvalid` |
| a timestamp with a View (with a null view it is ignored) | `Bad_ViewTimestampInvalid` |
| both | `Bad_ViewParameterMismatch` |

The View is computed for each request, from its Nodes of that time. A BrowseNext
of a Node that left it is `Bad_NodeNotInView`.

While the server runs, it increments the ViewVersion Property (UInt32) of a View that
has one when Nodes enter or leave the View and when it reports a ModelChangeEvent on it
(Part 3 §5.4, §9.32.3); the application sets the first value, and provides every value
with a value function or with `server.WithModelChangeEvents(false)`. It sees the
changes of `NodeNameSpace` and `Node`, the node management services and a NodeSet
import, not those of a `MapNamespace` or another `NameSpace`, nor the changes since an
earlier run.

A View whose EventNotifier has the SubscribeToEvents bit provides the events
(`ReportEvent`, `EmitBaseEvent`, `EmitEvent`, conditions) that occur in an Object of its content that is an
EventNotifier itself (§5.4), and the
[model change and semantic change events](#model-change-and-semantic-change-events) in
its context.

---

## Methods

Register callable methods on the server. The handler has type [MethodHandler](https://pkg.go.dev/github.com/otfabric/go-opcua/server#MethodHandler): it receives `context.Context`, the object and method NodeIDs, and the input arguments, and returns output arguments and a status code.

```go
// Define the method handler: (ctx, objectID, methodID, args) -> (outputs, status)
handler := func(ctx context.Context, objectID, methodID *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
    if len(args) < 1 {
        return nil, ua.StatusBadArgumentsMissing
    }
    if t := args[0].Type(); t != ua.TypeIDFloat && t != ua.TypeIDDouble {
        return nil, ua.StatusBadInvalidArgument // a wrong data type (Part 4 §5.12.2.2)
    }
    factor := args[0].Float()
    result := factor * 2.0
    return []*ua.Variant{ua.MustVariant(result)}, ua.StatusOK
}

// Register: objectID is the parent object, methodID is the method node
objectID := ua.NewNumericNodeID(ns.ID(), 1001)
methodID := ua.NewNumericNodeID(ns.ID(), 1002)
s.RegisterMethod(objectID, methodID, handler)
```

Clients call the method via the standard `Call` service.

Give the method node its signature with `SetMethodArguments`: it adds the
InputArguments and OutputArguments Properties of Part 3 §5.7 (PropertyType,
DataType Argument, ValueRank 1, referenced with HasProperty) to the node's
namespace, so clients can read them (`Client.MethodArguments`) and the
server checks the input arguments of a call against them before the
handler runs. The result follows OPC 10000-4 §5.12.2.2 and Tables 61 and
62: too few or too many arguments are `Bad_ArgumentsMissing` and
`Bad_TooManyArguments`; an argument of the wrong type makes the result
`Bad_InvalidArgument`, with one inputArgumentResult per input argument,
`Bad_TypeMismatch` for each wrong one. An empty Variant is a null value
(OPC 10000-6 §5.1.9): the handler gets it for an array argument and for
one of a nullable built-in type (String, ByteString, NodeId, an
ExtensionObject and the others of Table 1 of §5.1.2), and the Call service
refuses it as the wrong type for Boolean, the integer and floating-point
types and StatusCode. The DataType of an Argument is a NodeId of
namespace 0 in any of its numeric encodings, or a DataType of another
namespace, which is checked as the built-in type of its supertypes in
namespace 0: a Structure of a companion specification is an
ExtensionObject (OPC 10000-6 §5.1.8). A ByteString is taken for an array
of Byte ("A Server shall accept a ByteString if an array of Byte is
expected", Table 62). A DataType the address space does not know,
BaseDataType and Enumerations are not checked. The output
arguments of a handler are dropped when its status is Bad ("The list
shall be empty if the statusCode Severity is Bad"): a handler that has
outputs to return with an error returns a status of Severity Uncertain. A
nil list leaves that Property out; calling it again replaces the
arguments.

The last input arguments of a Method may be optional, as many as the Method
has HasOptionalInputArgumentDescription References (OPC 10000-3 §5.7.3, for
example in an imported NodeSet). A client may leave them out (OPC 10000-4
§5.12.2.2), so the handler of such a Method checks `len(args)`.

A handler names the arguments it refuses itself (the body of a Structure,
a range) with `server.InvalidArguments(ctx, results)`: it returns
`Bad_InvalidArgument` and makes `results`, one StatusCode per input
argument in their order (Good, or `Bad_TypeMismatch`, `Bad_OutOfRange` or
`Bad_DecodingError` of Table 62), the inputArgumentResults of the call;
Table 61: "The inputArgumentResults contain the specific status code for
each invalid argument". `server.ArgumentStatus(ctx, err)` does that for
an error of the `Unpack` of a generated contract and gives
`Bad_ArgumentsMissing` and `Bad_TooManyArguments` for the number. The
inputArgumentResults are empty in every other result ("This list is empty
unless the operation level result is Bad_InvalidArgument").

```go
method := server.NewFolderNode(methodID, "Double")
method.SetNodeClass(ua.NodeClassMethod)
ns.AddNode(method) // the node must be in a namespace first
objNode.AddRef(method, id.HasComponent, true)

err := method.SetMethodArguments(
    []*ua.Argument{{Name: "factor", DataType: ua.NewNumericNodeID(0, id.Double), ValueRank: -1}},
    []*ua.Argument{{Name: "result", DataType: ua.NewNumericNodeID(0, id.Double), ValueRank: -1}},
)
```

### Typed Method contracts

Package `uamethod` has the contracts of Methods of namespace 0, generated
from the InputArguments and OutputArguments of the NodeSet (`make gen`,
`cmd/methods`): for each Method an Input and an Output struct with `Pack`
and `Unpack`. `Unpack` makes the checks of the Call service (the number
of arguments, their built-in type and ValueRank) and returns an
`*uamethod.ArgumentError`, whose status `uamethod.StatusOf` gives:

```go
func read(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
    var in uamethod.FileTypeReadInput
    if err := in.Unpack(args); err != nil {
        return nil, uamethod.StatusOf(err) // Bad_ArgumentsMissing, Bad_TooManyArguments, Bad_InvalidArgument
    }
    return (&uamethod.FileTypeReadOutput{Data: data(in.FileHandle, in.Length)}).Pack(), ua.StatusOK
}
```

The contracts are those of FileType and FileDirectoryType, of
RoleSetType and RoleType (OPC 10000-18), of ServerType (OPC 10000-5 §9),
of TrustListType and ServerConfigurationType (OPC 10000-12 §7.8.2,
§7.10), and of PubSubConfigurationType, PubSubKeyServiceType,
SecurityGroupType, SecurityGroupFolderType, PubSubKeyPushTargetType,
PubSubKeyPushTargetFolderType, PublishSubscribeType, DataSetFolderType,
PubSubConnectionType, WriterGroupType, ReaderGroupType, PubSubStatusType
and PubSubDiagnosticsType (OPC 10000-14 §9.1.3.7, §8.3 to §8.7,
§9.1.3, §9.1.4.5, §9.1.5, §9.1.6, §9.1.10, §9.1.11), and of ConditionType,
DialogConditionType, AcknowledgeableConditionType, AlarmConditionType,
ShelvedStateMachineType and AlarmMetricsType (OPC 10000-9 §5.5, §5.6, §5.7,
§5.8, §9.4); the families are chosen in `cmd/methods/config.go`. The
TrustList, push certificate management, PubSubConfiguration, PubSub
configuration model, SKS (SetSecurityKeys of `EnableSecurityKeyPush` and the
push targets of `SKSKeyPusher` among them) and alarm Methods of the server
use them.

`Method.Events` has the EventTypes of the AlwaysGeneratesEvent references of
a Method, "the types of Events Methods have to generate on each Method call"
(OPC 10000-3 §7.16); of the Methods above only those of OPC 10000-9 have
such references.

The contracts of Methods of another namespace are in a package of their
own, generated from that namespace's NodeSet read with the one of
namespace 0: `gds/gdsmethod` has those of DirectoryType and
CertificateDirectoryType (OPC 10000-12 §6.5, §7.9), which the Directory of
`gds/gdsserver` serves. An argument of a Structure of that namespace (the
ApplicationRecordDataType of RegisterApplication, UpdateApplication,
FindApplications and GetApplication) is an `*ua.ExtensionObject`: its
encoding NodeId carries the namespace index the server gives the
namespace, so `gds.EncodeApplicationRecord` and
`gds.DecodeApplicationRecord` convert it. `uamethod.NewMethod` builds such
a contract by hand, `PackArguments` and `UnpackArguments` pack and unpack
it, and `ArgumentsIn` gives its Argument structures with the namespace
index of the server. `uafx/fxmethod` has those of the UAFX Methods (OPC
10000-81), whose DataTypes are of a third namespace: `ArgumentsFor` takes
the index of each. `di/dimethod` has those of LockingServicesType, the Lock
of an Object (OPC 10000-100 §7.5 to §7.8). An argument of the wrong type makes the result of
a Directory Method `Bad_InvalidArgument`, with `Bad_TypeMismatch` in its
inputArgumentResult and Good in the others (OPC 10000-4 §5.12.2.4, Tables
61 and 62): the Call service checks the built-in type of every argument,
the record an ExtensionObject, and the Directory the record itself
(`Bad_TypeMismatch` for a null record or a Structure of another DataType,
`Bad_DecodingError` for one that does not decode). A null Variant of a
NodeId, ByteString, String or String array argument is the null value
(OPC 10000-6 §5.1.9). The results of the GDS for valid arguments, such as
`Bad_InvalidArgument` for an empty ApplicationUri, keep empty
inputArgumentResults.

---

## Files (Part 20)

`AddFile` adds a FileType Object (OPC 10000-20 §4.2.1) with its Properties
(Size, Writable, UserWritable, OpenCount, MaxByteStringLength, MimeType when
set, LastModifiedTime when the backend knows it) and its Methods Open,
Close, Read, Write, GetPosition and SetPosition, whose arguments are those
of the declarations:

```go
f, err := s.AddFile(objectsFolder, ua.NewStringNodeID(ns.ID(), "log"),
    &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "Log"},
    server.FileConfig{
        Backend:  server.NewOSFile("/var/log/app.log"), // or server.NewMemoryFile(data)
        Writable: true,
        MimeType: "text/plain",
    })
```

The rules of Open are those of §4.2.2: the mode is a combination of the
bits of Table 4 (Read, Write, EraseExisting only with Write, Append; the
reserved bits zero), else `Bad_InvalidArgument`; a file opens several
times for reading, an Open for writing beside any other handle is
`Bad_NotWritable` and an Open for reading beside a writer
`Bad_NotReadable`; Open with the Write bit of a file that is not
`Writable` is `Bad_NotWritable`. A handle belongs to the session that
opened it (another session's handle is `Bad_InvalidArgument`, as an
unknown one) and is closed when the session ends. Read takes a positive
length (zero or less is `Bad_InvalidArgument`) and returns at most
`MaxByteStringLength` bytes, an empty ByteString at the end of the file;
SetPosition past the end is the end; Read on a handle not opened for
reading, and Write on one not opened for writing, are `Bad_InvalidState`.
`FileConfig.Modes` narrows the modes, `MaxHandles` bounds the handles
and `MaxHandlesPerSource` those of the clients of one address, by default a
quarter of them (`Bad_TooManyOperations`), and `Authorize` decides per caller and mode. It
decides at Open and again at each use of the handle, with the user identity
and the Roles the session has then (Part 4 §5.7.3.1): a handle it refuses
ends, and what was written with it and not kept yet is dropped.

The backends: `MemoryFile` (a writer works on a copy that becomes the
content when its handle closes, by Close or at the end of its session; at
most `MaxSize` bytes, 16 MiB by default),
`OSFile` (an `*os.File` per handle, writes go to the file) and
`SnapshotFile`, whose writes stay with the handle for a CloseAndUpdate
Method of a subtype (`FileObject.CloseAndTake`); a backend of your own
implements `FileBackend`. `ServeFile` serves a FileType Object of an
imported NodeSet, and `NewFile` returns a `FileObject` whose `Method` and
`Property` the application attaches to nodes of its own.

`AddFileDirectory` adds a file system (§4.3): a FileDirectoryType Object
(the root has the BrowseName FileSystem, §4.3.2) that Organizes the
directories and files of a `DirectoryBackend`, with CreateDirectory,
CreateFile, Delete and MoveOrCopy (§4.3.3 to §4.3.6) on each directory:

```go
root, err := server.NewOSDirectory("/srv/files") // os.OpenRoot: no path leaves it
fs, err := s.AddFileDirectory(objectsFolder, ua.NewStringNodeID(ns.ID(), "fs"),
    &ua.QualifiedName{Name: "FileSystem"},
    server.FileDirectoryConfig{Backend: root, File: server.FileConfig{Writable: true}})
```

A name that exists is `Bad_BrowseNameDuplicated`; a file or directory the
directory does not Organize `Bad_NotFound`; a file with an open handle, or
a directory with one below it, cannot be deleted, moved or copied
(`Bad_InvalidState`). A name that is empty, `.`, `..` or has `/`, `\` or
NUL, a target that is not a directory of the file system and a directory
moved into itself are `Bad_InvalidArgument`, as is a name whose nodes would
have the NodeIds of others: `a.Open` next to a file `a`, whose Method Open has
that NodeId (library interpretation: Part 20 names no code for them). Such a
name that the backend has is left out, with a warning. The children have string NodeIds
`<root>/<path>`, so a moved object gets a new NodeId, which MoveOrCopy
returns (§4.3.6 allows it).

`FileDirectoryConfig.Authorize` decides each call with the Method's name and a
path: CreateDirectory and CreateFile the path they create, Delete the path it
removes, and MoveOrCopy both paths, the object it moves or copies (op
`MoveOrCopy`, and for a move also `Delete`, which removes it there) before the
target it creates (op `MoveOrCopy`). Every question has to be allowed; a refused
one is `Bad_UserAccessDenied` and changes nothing. A directory is asked for by
its own path, which stands for what is below it. Names, targets and locks are
checked first.

A `MemoryDirectory` has at most `MaxEntries` files and directories (4096) and
`MaxBytes` bytes of files (64 MiB), each at most `MaxFileSize` (16 MiB); a
CreateDirectory, CreateFile, MoveOrCopy or Write beyond is
`Bad_ResourceUnavailable`. A negative value is no limit. Files that the
application adds with `WriteFile` count and are not limited.

---

## NodeSet2 Import

Import standard OPC-UA companion specifications or custom information models from NodeSet2 XML files:

```go
import "os"

data, _ := os.ReadFile("my-model.xml")
if err := s.ImportNodeSetXML(data); err != nil {
    log.Fatal(err)
}
```

Imports run one after the other, also on a running server. The nodes of a Model
have its default RolePermissions and AccessRestrictions from the moment they are added.

The importer handles:
- Namespace URI registration and mapping: the namespace indexes of a NodeSet
  are indexes into its `NamespaceUris` (Part 6 §F.2). A URI the server
  already has keeps its namespace, the others become new namespaces, and
  the indexes of the document's NodeIds, BrowseNames and QualifiedName
  values are rewritten to those of the server, so a model can be imported
  into a server whose namespace table differs from the document's. A
  document whose indexes already are those of the server, or that has no
  `NamespaceUris`, is imported as it is. A BrowseName without a prefix is a
  name in namespace 0 whatever the namespace of its node ("The form without
  a prefix ... shall only be used for QualifiedNames in the OPC UA
  Namespace", Part 6 §5.1.12): the `InputArguments` of a companion Method
  is `0:InputArguments`. A prefix that names no namespace of the document
  fails the import
- All node types (Objects, Variables, Methods, Views, DataTypes, ObjectTypes, VariableTypes, ReferenceTypes)
- Reference relationships
- Node attributes (BrowseName, DisplayName, Description, etc.)
- For variables: the `<Value>` (decoded with `ua.DecodeXML`, see
  [JSON and XML Data Encodings](encodings.md)), `DataType` (NodeId or alias),
  `ValueRank`, `ArrayDimensions`, `AccessLevel` and `UserAccessLevel`
- Aliases
- For DataTypes: the `DataTypeDefinition` Attribute (see below)

`DataType` and `ValueRank` get the defaults of the NodeSet schema
(`BaseDataType`, scalar) when the attribute is absent, and so does
`AccessLevel`: `CurrentRead` (UANodeSet.xsd default `1`, Part 3 §5.6.2). A
variable is writable by clients only where the NodeSet says so
(`AccessLevel="3"`), as [Access of imported nodes](security.md#access-of-imported-nodes)
has it. Server code still updates the value
of a read-only variable with `Node.SetAttribute`, which does not apply the
AccessLevel (see below). A `<Value>` that cannot be decoded - or
whose structure type is not registered - is logged and skipped; it does not
fail the import.

The standard OPC-UA NodeSet is imported automatically on server startup.

### DataTypeDefinition

Every DataType derived from Structure, Union, Enumeration or OptionSet, and
every subtype of UInteger whose `Definition` is an OptionSet, gets the
`DataTypeDefinition` Attribute (AttributeId 23) from the `Definition` of
its NodeSet, in namespace 0 and in every imported model; the Attribute is
mandatory for these DataTypes (Part 3 §5.8.3, Table 16). A client reads it
to decode structures it has no type for.

- A Structure or Union gets a `StructureDefinition` (Part 3 §8.48): the
  fields of its supertype followed by its own, as the NodeSet lists only
  its own and "Applications ingest a UANodeSet ... follow the HasSubtype
  References between DataType Nodes to collect all of the fields" (Part 6
  §F.12); the supertype as `BaseDataType`; the `Default Binary` encoding as
  `DefaultEncodingId`, null for an abstract DataType; and the
  `StructureType` of Part 6 Table F.13 from `IsUnion`, `IsOptional` and
  `AllowSubTypes`. A subtype of a structure with optional fields has
  optional fields too (Part 6 §5.2.7). A field's `IsOptional` says
  "optional" in a `StructureWithOptionalFields` and "allows subtypes" in a
  `StructureWithSubtypedValues` or `UnionWithSubtypedValues` (Part 3 §8.51).
- An Enumeration or OptionSet gets an `EnumDefinition` (Part 3 §8.50): an
  `EnumField` per field with its name, value (the bit number for an
  OptionSet, §8.52), display name and description. A subtype of an
  Enumeration without fields of its own has the fields of its supertype.

BaseDataType, the built-in and simple DataTypes, and Structure and
Enumeration themselves have no `DataTypeDefinition`: Read returns
`Bad_AttributeIdInvalid`, as for any optional Attribute a node does not
have. A Definition that cannot be mapped (a combination of flags Table F.13
does not list, a field DataType that is neither a NodeId nor an alias, a
ValueRank other than -1 or ≥ 1, ArrayDimensions of another rank, fields on
a DataType that is not a Structure, Enumeration or OptionSet, or a
supertype without a StructureDefinition) is logged and left out; it does
not fail the import. A DataType a program adds itself gets the Attribute
with `Node.SetAttribute(ua.AttributeIDDataTypeDefinition, ...)`; the
importer gives a NodeSet DataType derived from it the fields of that
Attribute.

---

## Subscriptions and Monitored Items

The server handles subscriptions automatically. When a client creates a subscription and adds monitored items, the server tracks changes and sends notifications.

### Triggering Change Notifications

When you change a node value, notify the server so it can push updates to subscribers:

```go
// Using MapNamespace — automatic with SetValue()
data.SetValue("temperature", 25.0)  // Subscribers notified automatically

// or with Mu locked, when several values change at once: the subscribers are
// notified when it is unlocked.
data.Mu.Lock()
data.Data["temperature"] = 25.5
data.ChangeNotification("temperature")
data.Mu.Unlock()

// Using NodeNameSpace — call ChangeNotification after updating.
// NodeNameSpace.SetAttribute applies the AccessLevel of the node, as for a
// client Write; Node.SetAttribute is the server-side update of a read-only
// variable (AccessLevel governs clients only).
ns.SetAttribute(nodeID, ua.AttributeIDValue, newDataValue)
srv.Node(readOnlyID).SetAttribute(ua.AttributeIDValue, newDataValue)
ns.ChangeNotification(nodeID)

// Or notify via the server directly
s.ChangeNotification(nodeID)
```

`ChangeNotification` means "this node may have changed": the server then
samples each monitored item on the node and reports the value only if it
passes the item's filter. By default that is a change of the value or its
status, so calling `ChangeNotification` without changing anything does not
produce a notification. A node backed by a value function is read at that
moment.

### Events

Emit events to subscribers monitoring a node for events:

```go
// Raw field list (caller owns SelectClause ordering)
fields := &ua.EventFieldList{
    EventFields: []*ua.Variant{
        ua.MustVariant("OverTemperature"),
        ua.MustVariant(time.Now()),
        ua.MustVariant("Temperature exceeded 100°C"),
    },
}
s.EmitEvent(nodeID, fields) // to the event items of nodeID and of its Views, with no further check of their rights

// BaseEventType-shaped event — applies each item's EventFilter SelectClauses / OfType
err := s.EmitBaseEvent(nodeID, &server.BaseEvent{
    EventID:    []byte{1, 2, 3},
    EventType:  ua.NewNumericNodeID(0, 2041), // BaseEventType
    SourceNode: nodeID,
    SourceName: "Motor",
    Time:       time.Now().UTC(),
    Message:    &ua.LocalizedText{Text: "Temperature exceeded 100°C"},
    Severity:   500,
})

// The same event at the Server Object, its SourceNode, the notifiers given
// and those above them (HasEventSource, HasNotifier): one event with one
// EventId
s.ReportEvent(&server.BaseEvent{ /* ... */ }, nodeID)
```

The server provides what an event always has and the application leaves unset
(Part 5 §6.4.2): the EventId, the EventType (BaseEventType), the Time and the
ReceiveTime (the time of the report), and the Message (the BrowseName of the
SourceNode, or of the notifier). A Severity that is not set is 1, the lowest, and
one above 1000 is 1000 ("Values will range from 1 to 1 000"). The SourceNode and
SourceName are the application's. A `BaseEvent` without an EventID gets another EventId in every
call of `EmitBaseEvent`: for one event at several nodes use `ReportEvent`, or set
the EventID. "All Events of the Server shall be accessible subscribing to the
Events of the Server Object" (Part 5 §8.3.2), which `EmitBaseEvent` on another
node does not do. Every one of them reports at the [Views](#views) of the node too;
emitted at two nodes of a View, an event is reported there twice.

**Notifiers.** A client subscribes to the events of an Object or View whose
EventNotifier attribute has the SubscribeToEvents bit (Part 3 §5.5.1, §8.59).
An event item on another Node is refused by CreateMonitoredItems:
Bad_AttributeIdInvalid on a Node without the attribute, Bad_NotSupported
without the bit. The Server Object has it; `AddCondition` and
`EnableEventHistory` set it, and other notifiers get it from the NodeSet or
the application:

```go
_ = n.SetAttribute(ua.AttributeIDEventNotifier,
    server.DataValueFromValue(byte(ua.EventNotifierTypeSubscribeToEvents)))
```

The reserved bits of an EventNotifier "Shall always be zero" (Part 3 §8.59): they
read 0 whatever the application or the NodeSet set, and a client that writes
them gets Bad_OutOfRange.

An event of `ReportEvent` or of a condition is "also provided in the SourceNode
of the Reference" (Part 3 §7.17, §7.18) for every HasEventSource and
HasNotifier Reference (and subtypes) that leads to its source, directly or
through other nodes, once at each notifier however many paths there are. A
loop of these References, which the specification does not allow, does no
harm.

### Model change and semantic change events

The server reports changes of the structure of its address space in
GeneralModelChangeEvents (Part 3 §9.32, Part 5 §6.4.32) and changes of
the meaning of a Variable in SemanticChangeEvents (Part 3 §9.33, Part 5
§6.4.33). A client receives them with an event monitored item on the
Server Object (`i=2253`, EventNotifier SubscribeToEvents), the notifier of
the default View (§9.32.3); SourceNode is the Server Object, SourceName
`Server` and Severity 1.

An update of Nodes of a [View](#views) whose EventNotifier has the
SubscribeToEvents bit is reported in the context of the View too: SourceNode is
the View, SourceName the name of its BrowseName, and the Changes are those of its
Nodes, with `NodeAdded` for a Node that entered the View and `NodeDeleted` for one
that left it (Part 5 §12.16). The event is reported at the View and at the Server
Object: a client that wants the changes of the address space only filters for
SourceNode (Part 3 §9.32.3). A Node that enters or leaves a View because of a
Reference of another Node triggers none (§5.4: "Servers may also generate" it).

"Only those Nodes of the AddressSpace having a NodeVersion shall trigger a
ModelChangeEvent", and "every time a ModelChangeEvent is issued for a
Node, its NodeVersion shall be changed" (Part 3 §9.32.2). A node takes
part when it has a NodeVersion Property: from its NodeSet, from
`NodeNameSpace.AddNodeVersion`, or from AddNodes with
`server.WithNodeVersionOnAddNodes(true)` (off by default), which gives one to the
nodes of the request, but to no Property (§5.6.2) and to none of the nodes that
AddNodes adds beneath them: NodeVersion is an optional Property. For such a node
the server reports, and increments the NodeVersion, when

- it is added (`NodeAdded`) or deleted (`NodeDeleted`), by AddNodes,
  DeleteNodes, `NodeNameSpace.AddNode` or `DeleteNode`;
- a Reference from or to it is added (`ReferenceAdded`) or deleted
  (`ReferenceDeleted`), by AddReferences, DeleteReferences, AddNodes,
  DeleteNodes or `Node.AddRef`, `AddReference`, `AddObject`,
  `AddVariable` and `RemoveRef`; a bidirectional Reference reports both
  ends (Part 5 §12.16);
- the DataType of a Variable or VariableType changes (`DataTypeChanged`),
  by Write or `Node.SetAttribute`. A change of the ValueRank or
  ArrayDimensions changes the NodeVersion too (Part 3 §5.6.2); Part 5
  §12.16 has no verb for it, and the server reports it with a
  BaseModelChangeEvent without Changes.

```go
folder := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "Plant"), "Plant")
ns.AddNode(folder)
ns.AddNodeVersion(folder) // NodeVersion "0"
// AddRef reports ReferenceAdded for folder and NodeVersion becomes "1".
folder.AddRef(motor, id.Organizes, true)
```

Our choices, where Part 3 §9.32.4 and §9.32.7 leave one: a service request
is one event with each node once and its verbs ORed, and so is a call of
the Go API; an added or deleted node keeps its NodeVersion; a NodeVersion
is a decimal counter (a value that is not a number becomes `1`); the
AffectedType is the TypeDefinition of an Object or Variable, otherwise
null (Part 5 §12.16); `ImportNodeSetXML` reports nothing.

A session gets the Changes of the nodes that it may browse, and no event that has no
others ([security](security.md)).

When the Value of a Property with the SemanticChange bit (`0x10`) of its
AccessLevel changes, by Write or `Node.SetAttribute`, the server emits a
SemanticChangeEvent whose Affected is the node owning the Property (the
source of its HasProperty Reference) and sets the SemanticsChanged bit
(`1<<14` of the StatusCode, Part 4 §7.38.1) on the next data change
Notification of each monitored item of that node; a Notification dropped
from a full queue passes the bit to the one that takes its place. The
NodeVersion does not change (Part 3 §9.33.2). The program or the NodeSet
sets the bit; the server sets it on no Property itself.

`server.WithModelChangeEvents(false)` turns all of it off: no NodeVersion
changes, no model or semantic change events and no SemanticsChanged bit,
as in v1.42 and earlier.

### Alarms and Conditions

`Server.AddCondition` creates a condition instance (Part 9 §5.5) with the
standard components of its type: ConditionType, AcknowledgeableConditionType,
AlarmConditionType (the default) and its subtypes, including the exclusive and
non-exclusive limit alarms (level, deviation, rate of change) and the
off-normal alarms. The condition gets a HasCondition reference from its
source. A source Object becomes an event notifier; the Server object refers to
it with HasNotifier, and to a source that is a Variable or Method with
HasEventSource, unless another notifier does already. The notifiers above the
source report the events of the condition too. A Severity outside 1 to 1000 is
refused (`ErrConditionSeverity`, Part 5 §6.4.2). ConditionClassName is the
DisplayName of the ConditionClassType unless it is configured, and LastSeverity
is 0 until the Severity changes first (Part 9 §5.5.2).

```go
src := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "Tank"), "Tank")
ns.AddNode(src)
ns.Objects().AddRef(src, server.RefTypeIDOrganizes, true)

hi, hihi := 80.0, 95.0
level, err := s.AddCondition(server.ConditionConfig{
    Type:        ua.NewNumericNodeID(0, id.ExclusiveLevelAlarmType),
    NodeID:      ua.NewStringNodeID(ns.ID(), "Tank.LevelAlarm"),
    Name:        "LevelAlarm",
    Source:      src.ID(),
    Severity:    700,
    Message:     "Tank level high",
    Confirmable: true, // ConfirmedState and Confirm
    Shelving:    true, // ShelvingState with TimedShelve / OneShotShelve / Unshelve
    Limits:      server.AlarmLimits{High: &hi, HighHigh: &hihi},
    OnAcknowledge: func(ctx context.Context, c *server.Condition, comment *ua.LocalizedText) ua.StatusCode {
        log.Printf("%s acknowledged: %v", c.Name(), comment)
        return ua.StatusOK // any other status refuses the call
    },
})

// The application drives the state; every change reports a condition event
// with a new EventId.
_ = level.EvaluateLimits(87.5)  // HighState, ActiveState true
_ = level.SetSeverity(800)      // LastSeverity takes the old value
_ = level.SetActive(false)      // alarms only
st := level.State()             // snapshot: Acked, Confirmed, Retain, Shelving, ...
```

Clients call the standard methods through the Call service, so the
`AccessController` decides who may call them like any other method:

| Method | Part 9 | Refusals |
|---|---|---|
| Enable / Disable | §5.5.4, §5.5.5 | Bad_ConditionAlreadyEnabled / Bad_ConditionAlreadyDisabled |
| AddComment | §5.5.6 | Bad_EventIdUnknown, Bad_ConditionDisabled, Bad_InvalidArgument (a NULL Comment, with Bad_OutOfRange in its inputArgumentResult; an empty text with a locale resets the Comment) |
| Acknowledge / Confirm | §5.7.3, §5.7.4 | Bad_EventIdUnknown (EventId not one of the condition's recent events), Bad_ConditionBranchAlreadyAcked / Bad_ConditionBranchAlreadyConfirmed, Bad_ConditionDisabled |
| TimedShelve / OneShotShelve / Unshelve (and `*2`) | §5.8.17.2 to §5.8.17.7 | Bad_ConditionAlreadyShelved, Bad_ConditionNotShelved, Bad_ShelvingTimeOutOfRange; the ObjectId is the ShelvingState or the ConditionId; the rights of the ShelvingState and of its Method decide in either case, with those of the nodes that the call names |
| Suppress / Unsuppress (and `*2`) | §5.8.8 to §5.8.11 | Bad_ConditionDisabled; only with `Suppressible` |
| RemoveFromService / PlaceInService (and `*2`) | §5.8.12 to §5.8.15 | Bad_ConditionDisabled; only with `Serviceable` |
| Silence | §5.8.7 | Bad_ConditionDisabled; only with `Silenceable` |
| Reset / Reset2 | §5.8.5, §5.8.6 | Bad_InvalidState (the alarm is not latched, is active, or is to be acknowledged or confirmed), Bad_ConditionDisabled; only with `Latching` |
| Respond / Respond2 | §5.6.3, §5.6.4 | Bad_DialogNotActive, Bad_DialogResponseInvalid, Bad_ConditionDisabled |
| GetGroupMemberships | §5.8.16 | every alarm; returns the alarm groups that list it |
| ConditionRefresh / ConditionRefresh2 | §5.5.7, §5.5.8 | Bad_SubscriptionIdInvalid (no such subscription), Bad_UserAccessDenied (a subscription of another session), Bad_NothingToDo (ConditionRefresh of a subscription without event items), Bad_MonitoredItemIdInvalid, Bad_RefreshInProgress |

A method that is not configured for the condition answers Bad_MethodInvalid.
A call for the state the alarm is already in (Suppress of a suppressed alarm)
is Good and reports no event. The `*2` variants take a trailing Comment that
sets the Comment of the condition.

An argument of the wrong type is Bad_InvalidArgument with
inputArgumentResults. The method sets Comment (a null comment keeps it; for
AddComment it is an error) and, with a comment, ClientUserId ("the identity of the user who
inserted the most recent Comment": the user name, the certificate subject, the owner of an issued
token or `IssuedToken` when the server does not know it, or `Anonymous`). Retain follows the state: an acknowledgeable condition is
retained while it is unacknowledged or (if confirmable) unconfirmed, an
alarm also while it is active, a condition with branches while one of them is
retained; a disabled condition is not retained, reports
no events and reads `Bad_ConditionDisabled` for its non-identifying
variables (§5.5.2).

ConditionRefresh sends a RefreshStartEvent, the latest event of every
retained condition the item can see (with its original EventId, so clients
can still acknowledge it) and a RefreshEndEvent. RefreshStart / RefreshEnd
bypass the item's WhereClause (§5.11.2). Event fields resolve by the full
BrowsePath (`AckedState/Id`, `ShelvingState/CurrentState/Id`), and a select
clause with an empty BrowsePath and AttributeId NodeId returns the
ConditionId.

`RemoveCondition` deletes the instance and its references;
`Server.Conditions` and `Server.Condition` list and look them up.

**Part 9 v1.05 states.** `Serviceable`, `Silenceable` and `Latching` add
OutOfServiceState, SilenceState and LatchedState to an alarm, with their
methods; `Condition.Update` sets them from the application as well. A latching
alarm latches when it becomes active and stays latched after it returns to
inactive until a client calls Reset. SuppressedOrShelved is true while the
alarm is suppressed, shelved or out of service. An acknowledgement silences the
alarm (§5.8.2); silence ends when the alarm becomes active again.

**Dialogs.** A condition of `DialogConditionType` with a `Dialog` config has
DialogState, Prompt, ResponseOptionSet, DefaultResponse, OkResponse,
CancelResponse and LastResponse. `ShowDialog` activates it with a prompt;
Respond sets LastResponse and deactivates it. A dialog is retained while it is
active.

```go
ok, cancel := int32(0), int32(1)
dlg, _ := s.AddCondition(server.ConditionConfig{
    Type:   ua.NewNumericNodeID(0, id.DialogConditionType),
    Name:   "StartPump",
    Source: src.ID(),
    Dialog: &server.DialogConfig{ResponseOptions: []string{"Ok", "Cancel"},
        OkResponse: &ok, CancelResponse: &cancel, DefaultResponse: &cancel},
    OnRespond: func(ctx context.Context, c *server.Condition, sel int32, _ *ua.LocalizedText) ua.StatusCode {
        return ua.StatusOK
    },
})
_ = dlg.ShowDialog("Start the pump?")
```

**Branches.** With `Branching`, an alarm that becomes active again while its
previous occurrence is unacknowledged (or unconfirmed) keeps that occurrence
as a branch: a copy of the state with its own BranchId and EventIds.
`CreateBranch` makes one explicitly. ConditionRefresh reports the condition
and then every retained branch; Acknowledge and Confirm find the branch by
the EventId, and a branch that needs no more action reports a last event with
Retain false and is deleted; a condition that was retained for it only reports
its own event with Retain false. The `On*` hooks read the branch with
`BranchIDFromContext`. A condition keeps at most 256 branches
(`ErrTooManyBranches`); disabling it ends all of them.

**Alarm groups.** `Server.AddAlarmGroup` adds an AlarmGroupType object
(AlarmGroupMember references to its alarms); `Suppression: true` makes it an
AlarmSuppressionGroupType whose `SetSuppressing` or `Evaluate` (any of the
Boolean `DigitalVariables` true) sets SuppressedState of every alarm that
lists it in `ConditionConfig.SuppressionGroups` (HasAlarmSuppressionGroup).
GetGroupMemberships returns the groups of an alarm.

**Audit events.** With `server.WithAuditing(true)` (or `SetAuditing`, which
also sets Server/Auditing) every call of a condition method reports an
AuditConditionEventType subtype (Enable, Comment, Acknowledge, Confirm,
Respond, Shelving, Suppression, OutOfService, Silence, Reset; the target of
the AlwaysGeneratesEvent reference of the Method), also for a call the Method
or the Call service refuses, with ActionTimeStamp, Status, ServerId, ClientAuditEntryId (the
request header's AuditEntryId), ClientUserId, MethodId, StatusCodeId,
InputArguments and OutputArguments. The sessions with the ReceiveEvents permission of the event
type receive them (namespace 0 grants it to SecurityAdmin, not to Anonymous);
an `EventAccessController` may withhold more. Who receives
the other events: [security.md](security.md#access-control-server).

**Delays and re-alarming.** `OnDelay` holds an activation (ActiveState, a
limit state or the non-exclusive limits) until it has lasted that long; an
excursion shorter than OnDelay is never reported. `OffDelay` holds the return
to normal in the same way, and an activation during OffDelay cancels it.
`State().PendingActive` / `PendingInactive` tell that a delay runs; the
other fields of an update apply at once. `ReAlarmTime` re-annunciates an
alarm that stays active: each time it ends, ReAlarmRepeatCount counts up and
the alarm needs a new acknowledgement (and confirmation), its silence ends,
its active time is that of the re-alarm and a latching alarm latches; the
count is 0 again when the alarm returns to normal (§5.8.2). With `Branching` the previous occurrence moves
to a branch. The properties are Durations in milliseconds.

**AudibleSound.** `ConditionConfig.AudibleSound` adds AudibleEnabled (true
at the start; `ConditionUpdate.AudibleEnabled` changes it) and AudibleSound,
an AudioVariableType with the sound and its optional ListId / AgencyId /
VersionId.

**FirstInGroup.** `ConditionConfig.FirstInGroup` names an alarm group (the
alarm becomes a member). The alarm gets FirstInGroupFlag and a FirstInGroup
object (AlarmGroupType, listing the alarms that share the group). The first
alarm of the group to become active while none was active has the flag
until all of them are inactive again; a branch keeps the flag of its
occurrence.

**AlarmMetrics.** `Server.AddAlarmMetrics` adds an AlarmMetricsType object
(a component of the Server object, or of `Parent`) that counts the
activations of every alarm or of the members of `Group`: AlarmCount,
StartTime, MaximumActiveState, MaximumUnAck, MaximumReAlarmCount and the
Current / Maximum / Average alarm rates per `RateMinutes`. Its Reset method
(audited with an AuditUpdateMethodEventType) and `AlarmMetrics.Reset` start
anew.

**The alarm clock.** The shelving, delay and re-alarm timers run on the
clock of `server.WithAlarmClock` (the system clock by default). A test can
pass a manual clock and advance it, so that no test waits for a timer.

```go
g, _ := s.AddAlarmGroup(server.AlarmGroupConfig{Name: "BoilerTrip", Namespace: ns})
_, _ = s.AddCondition(server.ConditionConfig{
    Name: "FlameOut", Source: src.ID(),
    OnDelay: 2 * time.Second, OffDelay: 5 * time.Second, ReAlarmTime: 10 * time.Minute,
    FirstInGroup: g.NodeID(),
    AudibleSound: &server.AudibleSound{Sound: horn, ListID: "plant-horns"},
})
m, _ := s.AddAlarmMetrics(server.AlarmMetricsConfig{Namespace: ns, Group: g.NodeID()})
log.Printf("%+v", m.Values())
```

### Historical Access (raw)

Attach an in-memory historian (or your own `HistoryProvider`) and record samples:

```go
h := server.NewHistorian()
h.EnableNode(nodeID, 1000) // ring buffer capacity; <=0 → default 1000
h.SetMaxBytes(32 << 20)    // bytes of one history; <=0 → default 16 MiB
s.SetHistorian(h)

// After writing a value (or from your own sampler):
h.RecordValue(nodeID, dv)
```

Clients then call HistoryRead / HistoryUpdate against the provider. Default `*Historian`
supports raw, modified, at-time, and processed reads with the Part 13 Aggregates (see
below), plus UpdateData and raw/at-time deletes. Continuation points belong to a session
(at most 100). Without `SetHistorian`, HistoryRead reports unsupported / non-historized.
The history of a Variable whose Node was deleted is `Bad_NodeIdUnknown` with the
`Historian`, until the application adds a Node with its NodeId again (`AddNode`) or calls
`EnableNode` (`EnableEvents` for the event history); one that a client adds with AddNodes
has no history (`Bad_HistoryOperationUnsupported`). A `Historian` that is set after a Node
was deleted (`SetHistorian`) does not know that it was: do not give it stores of such
nodes. A provider of your own decides about nodes that the address space does not hold, within the DefaultRolePermissions and
DefaultAccessRestrictions of their namespace.

| Read | `*Historian` (Part 11) |
|---|---|
| Raw (§6.5.3.2) | The time domain needs two of startTime, endTime and numValuesPerNode (`Bad_HistoryOperationInvalid` otherwise). endTime before startTime, or endTime and a count alone, read backwards; equal times read the value of that time. At most numValuesPerNode values, with a continuation point when there are more; `returnBounds` returns the Bounding Values of §4.6 (Table 1), `Bad_BoundNotFound` for one that is not found. The most recent value of a timestamp, with the ExtraData bit when it hides others, has modifications (§3.1.7) or an Annotation. `Good_NoData` without values |
| Modified (§6.5.3.3) | The same time domain and continuation points, ordered by SourceTimestamp; the value of an INSERT is the new one, of the others the one that was changed. What UpdateData inserted and replaced and DeleteRaw deleted, the most recent ones, as many as the samples of the node. `returnBounds` is `Bad_InvalidArgument` |
| At time (§6.5.5) | The raw value at the time, or the value Interpolated with the AggregateConfiguration of the node (Simple Bounding Values with useSimpleBounds), see `aggregate.ValuesAt` |
| Processed (§6.5.4) | See below |

TimestampsToReturn Neither is `Bad_TimestampsToReturnInvalid` (§4.5), and an indexRange
`Bad_NotSupported` (§6.4), for every `HistoryProvider`. The values of a raw, modified,
at-time or annotation read have the timestamps that TimestampsToReturn names; a stored
value without the ServerTimestamp asked for makes the operation
`Bad_TimestampNotSupported` (§4.5), so a `HistoryProvider` should keep both. The
`Historian` does.

The ModificationInfo of a value that HistoryUpdate inserted, replaced or deleted has the
name of the user of its session (§6.6.3); the `Historian` keeps it. A `HistoryProvider` of
your own that is a `UserHistoryProvider` is asked for the `HistoryProvider` of that user
for each update. `Historian.ForUser` does the same for changes your application makes on
behalf of a user.

| Update | `*Historian` (Part 11) |
|---|---|
| UpdateData (§6.9.2) | Insert `Good` or `Bad_EntryExists`, Replace `Good` or `Bad_NoEntryExists`, Update `Good_EntryInserted` or `Good_EntryReplaced`; `Bad_OutOfRange` for a time older than all of a full history, `Bad_OutOfMemory` for a value larger than the history. A missing ServerTimestamp is the time of receipt |
| Delete raw (§6.9.5.2) | The deleted values are modifications with the update type Delete; `Bad_NoData` when there is none. |
| Delete modified (§6.9.5.3) | Deletes the modifications of the values in the range and no raw value; `Bad_NoData` when there is none |
| Delete at time (§6.9.6.2) | Deletes the raw values, the modifications and the Annotations of each time, `Bad_NoEntryExists` when there is none |

### Processed reads (Part 13 Aggregates)

HistoryRead `ReadProcessedDetails` (Part 11 §6.5.4) returns one value per interval
of every standard Aggregate of Part 13 §5.4.3, calculated by
the `server/aggregate` package: the intervals of Table 49 (reverse reads, a
ProcessingInterval of 0 for one interval), Interpolated and Simple Bounding
Values, the PercentValues and PercentTime StatusCode calculation and the
Aggregate bits Calculated, Interpolated, Partial and MultipleValues (Part 4
§7.38.1) with the InfoType DataValue.

```go
h := server.NewHistorian()
h.EnableNode(nodeID, 0)
// The AggregateConfiguration (Part 13 §4.2.1.2) and the Stepped Property
// (Part 11 §5.2.2) of the Variable; without it aggregate.DefaultConfig().
h.SetAggregateConfig(nodeID, aggregate.Config{
    TreatUncertainAsBad: true, PercentDataBad: 100, PercentDataGood: 100, Stepped: true,
})
s.SetHistorian(h)
```

The aggregateConfiguration of a request overrides the configuration unless its
useServerCapabilitiesDefaults is set or it is all zero (what a client that leaves
it unset sends). The request needs one aggregateType per node to read (the service
result is `Bad_AggregateListMismatch` otherwise) and source timestamps:
TimestampsToReturn Server or Neither is `Bad_TimestampsToReturnInvalid`
(Part 13 §5.4.3.1); Both is accepted.

A response has at most 10000 intervals of a node; a longer read (up to
`aggregate.MaxIntervals`) goes on with a continuation point (Part 11 §6.5.4.2, §6.3).

A custom `HistoryProvider` gets the Aggregates for free: when it does not implement
`ProcessedHistoryReader`, the server reads its raw values with `ReadRaw` from one
ProcessingInterval before the first interval to one after the last (Part 13 §3.1.8:
the search for bounding values covers at least a ProcessingInterval), follows its
continuation points, and calculates. Implement `AggregateConfigProvider` to give the
configuration of each Variable. A provider that implements `ProcessedHistoryReader`
calculates the Aggregates itself, and what it returns goes into one response unless it
is a `ProcessedIntervalReader`; with `AggregateFunctionLister` it lists them in
the AggregateFunctions folder of the HistoryServerCapabilities, which otherwise
lists `aggregate.Functions()` for a provider without `ProcessedHistoryReader` and
nothing for one with it. The package can also be used directly:

```go
r := aggregate.Request{Aggregate: ua.NewNumericNodeID(0, id.AggregateFunctionTimeAverage),
    Start: start, End: end, ProcessingInterval: time.Minute, Config: aggregate.DefaultConfig()}
from, to := r.Window(0, r.Intervals()) // the raw values the intervals need
values, status := r.Calculate(raw)
```

The last raw value read is taken as the end of the history: an interval after it is
"After End of Data". Where the examples of Annex A conflict with a clause the
package follows the clause; LIMITATIONS.md lists those cases.

AnnotationCount (Part 13 §5.4.3.20) counts the Annotations of each interval: an
Int32 with the Calculated bit and the interval's StartTime, Partial for an
incomplete interval (Part 13 §5.3.3.2), `Bad_NoData` before and after the data,
which the raw values give. The server reads the Annotations from an
`AnnotationHistoryProvider`; `aggregate.Request.CalculateWithAnnotations` takes
their times. Part 13 Table 5 says it "applies to Historical Aggregates only": the
AggregateFilter of a monitored item refuses it (`aggregate.HistoricalOnly`).

### Annotations

An Annotation (Part 11 §6.6.6: message, userName, annotationTime) is a note on
the history of a Variable or Object at a time. `EnableAnnotations` adds the
Annotations Property (Part 11 §5.1.2: DataType Annotation, ValueRank -2,
AccessLevel CurrentRead, HistoryRead and HistoryWrite, a null value) to the node:

```go
h := server.NewHistorian()
h.EnableNode(nodeID, 0) // the Annotations live with the history of the node
s.SetHistorian(h)
if err := s.EnableAnnotations(nodeID); err != nil { // Bad_NodeClassInvalid for a Property
    log.Fatal(err)
}
```

- HistoryUpdate `UpdateStructureDataDetails` (Part 11 §6.9.3) on the node or on its
  Property inserts (`Good_EntryInserted`, `Bad_EntryExists`), replaces
  (`Good_EntryReplaced`, `Bad_NoEntryExists`), updates (either Good) or removes
  (`Good`, `Bad_NoEntryExists`) Annotations. The SourceTimestamp of each DataValue
  identifies the Annotation; a value that is no Annotation is
  `Bad_TypeMismatch`, one without a SourceTimestamp `Bad_InvalidArgument`. An
  empty annotationTime is set to the time of the update, an empty userName to the
  user of the session (empty for an anonymous session).
- HistoryRead `ReadAnnotationDataDetails` (Part 11 §6.5.6) returns one DataValue
  per reqTime in the order of the request, `Bad_NoData` for a time without one.
  `ReadRawModifiedDetails` on the Property returns the Annotations of the range in
  time order, with continuation points; IsReadModified is
  `Bad_HistoryOperationUnsupported`.
- The raw values at a time with an Annotation carry the ExtraData bit (Part 4
  §7.38.1).
- A node without the Property is `Bad_HistoryOperationUnsupported`; the HistoryWrite
  and HistoryRead bits and the RolePermissions of the node apply to the Property
  too. The Historian keeps the Annotations of a node until `EnableNode` starts a
  new history; when its history is full an Annotation older than its oldest value
  is `Bad_OutOfRange`.
- Your own store implements `AnnotationHistoryProvider`, which also gives the
  InsertAnnotationCapability of the HistoryServerCapabilities.

### Historical events

A notifier (an Object or View whose EventNotifier has the HistoryRead bit) is a
HistoricalEventNode (Part 11 §5.4): the events reported on it go to the event
history of the provider, which serves HistoryRead `ReadEventDetails` and, with the
HistoryWrite bit, HistoryUpdate `UpdateEventDetails` / `DeleteEventDetails`:

```go
h := server.NewHistorian()
h.EnableEvents(pumpID, 5000) // per-notifier capacity; <=0 → default 1000
s.SetHistorian(h)
if err := s.EnableEventHistory(pumpID, server.EventHistoryOptions{Writable: true}); err != nil {
    log.Fatal(err)
}

// Every event reported on the notifier from now on is historized, including
// condition events and audit events.
_ = s.EmitBaseEvent(pumpID, &server.BaseEvent{ /* ... */ })
```

- The events reported on several notifiers (a condition's source, the Server
  object, `ConditionConfig.Notifiers`, the notifiers of `ReportAuditEvent`) reach the
  history of each one that is a HistoricalEventNode, as they reach its event items.
  `EnableEventHistory(ua.NewNumericNodeID(0, id.Server), ...)` historizes everything
  reported on the Server object.
- `EventHistoryOptions.Filter` is the HistoricalEventFilter Property (Part 11
  §5.4.2): its WhereClause selects the events stored, its SelectClauses the fields
  (EventId, EventType, SourceNode, Time and ReceiveTime always). Clients reading a field that is
  not stored get `Bad_NoData` for it. Without a filter whole events are stored.
- A field of an `UpdateEventDetails` that the filter does not store or the EventType
  does not declare is ignored: `Good_DataIgnored`, with the index and the name of the
  field in the DiagnosticInfo of the event (Part 11 §6.9.4.2), as is a field of the
  wrong type (`Bad_InvalidArgument`).
- An Insert or Update needs the SelectClauses EventType, Time and every Mandatory
  field of the EventTypes of its events and their supertypes, nested ones too, that is
  configured to be stored (Part 11 §6.9.4.2, §6.9.4.4): those of the SelectClauses of
  `EventHistoryOptions.Filter`, every field without a filter, and only those the
  provider names where it implements `EventHistoryFields`. Else the result is
  `Bad_ArgumentsMissing`, and nothing is written. EventId (generated) may be left out, as
  may SourceNode and SourceName, which §6.9.4.2 recommends: a filter that selects them
  tells that they are stored, "a guideline" (§5.4.2), and only a provider that names them
  with `EventHistoryFields` makes them mandatory for storage. A Replace needs the EventId
  and replaces the fields it gives (§6.9.4.3).
- A null value of an Insert or Update is the suitable default of the field, of an optional
  one too, where a clause gives one: the EventId is generated (Part 11 §6.9.4.2),
  SourceNode is null ("not specific to a Node", Part 5 §6.4.2), SourceName the DisplayName
  of the SourceNode, Message the BrowseName of the SourceNode or of the notifier (also
  §6.4.2), ConditionName, BranchId and InputNode as Part 9 tells (§5.5.2, §5.8.2). Every
  other field, also EventType, Time, ReceiveTime and Severity, has none, as one of the
  server's own would mislead about an archived event: `Bad_InvalidArgument` with the field in the DiagnosticInfo (§6.9.4.2). A ReceiveTime
  that is left out, where the filter does not select it, reads null.
- A SourceNode that is not in the AddressSpace is `Bad_SourceNodeIdInvalid`, as is a type
  (ObjectType, VariableType, ReferenceType, DataType) that is not the target of a
  HasEventSource Reference, but for the events of an AuditEventType, whose SourceNode is
  the Node that was changed. The References to event sources "are not required to be
  present" (Part 3 §7.17), so every Object, View, Variable and Method is accepted. A null
  NodeId is a null value.
- Reads follow Part 11 §6.5.2: the time range and its direction, `NumValuesPerNode`
  counting the events the WhereClause passes, session-bound continuation points that
  resume after the last event returned (events added meanwhile appear in later pages,
  none repeats), `Good_NoData`, and service results `Bad_HistoryOperationInvalid`
  (fewer than two of NumValuesPerNode / StartTime / EndTime) and
  `Bad_EventFilterInvalid`. A session reads the events it may receive live: those
  with the ReceiveEvents permission of their EventType and SourceNode, which an
  `EventSourceAccessController` or `EventAccessController` may narrow.
- Updates match events by EventId (Part 11 §6.9.4, §6.9.7). Insert and Update need
  EventType and Time selected, Replace EventId; the WhereClause must be empty. An audit
  event keeps its EventType, SourceNode and AttributeId.
- `RecordEvent(notifier, server.NewHistoricalEvent(ev))` seeds a history directly.
- Your own store implements `EventHistoryProvider` (and optionally
  `EventHistoryUpdater` / `EventHistoryDeleter`) on the value given to `SetHistorian`.
  It stores the `Audit` mark of a `HistoricalEvent` with its Fields: an event reported
  with `ReportAuditEvent` is read by the sessions that receive audit events, and an
  update changes neither its EventType nor its SourceNode.
- The HistoryServerCapabilities report what the provider implements.
- ReadEventDetails2 with ReadModified and ReadEventDetailsSorted answer
  `Bad_HistoryOperationUnsupported`; history updates are audited ([change audit
  events](#change-audit-events)).

### Monitored-item queues and modes

- `QueueSize` is revised to `max(1, requested)` (cap 100, or `DurableSubscriptions.MaxQueueSize` in a durable subscription); Overflow InfoBit `0x480` when `QueueSize > 1` and the queue overflows. The queues of a session and a subscription have a limit together ([security.md](security.md#per-call-and-per-session-resource-limits)).
- `DiscardOldest=true` keeps the newest `QueueSize` samples; `false` keeps the oldest `QueueSize-1` plus the newest (e.g. writes `1..5` / QS=3 → `[1,2,5]`).
- `SetMonitoringMode`: Disabled = no enqueue; Sampling = enqueue only; Reporting = enqueue + Publish. This holds for data items and event items; Disabled deletes what is queued (Part 4 §5.13.4.1).
- A data item enabled again, from Disabled to Sampling or Reporting, takes its first sample at once, whatever its filter, and that sample starts its next sampling interval: "When a MonitoredItem is enabled (i.e. when the MonitoringMode is changed from DISABLED to SAMPLING or REPORTING) or it is created in the enabled state, the Server shall report the first sample as soon as possible and the time of this sample becomes the starting point for the next sampling interval" (Part 4 §5.13.1.3). A triggering item created Disabled, linked with `SetTriggering` and then enabled thus brings the first samples of the items it triggers with its own. Event items have no sample.
- `SetTriggering` (Part 4 §5.13.1.6): an item in Sampling mode, data or event, reports what it queued when an item it is linked to triggers, with the next Publish response. An item triggers when a notification is queued for it, in Sampling mode without being reported itself; a Disabled item does not trigger. "The first trigger shall occur when the first notification is queued for the triggering item after the creation of the link". A link is to an item of the same subscription and goes when either item is deleted.
- Subscription `TimestampsToReturn` filters DataChange timestamps the same way as Read.
- A new monitored item reports its current value once; items that already exist on the same node are not notified again.

### Data-change filters, sampling and IndexRange

The server applies the `DataChangeFilter` of a monitored item on the Value
attribute (Part 4 §7.22.2). Every sample is compared with the last value that
was queued for that item.

| Filter | Behaviour |
|--------|-----------|
| No filter | Same as `StatusValue` without deadband |
| Trigger `Status` | Reported when the StatusCode changes |
| Trigger `StatusValue` | Reported when the StatusCode or the value changes |
| Trigger `StatusValueTimestamp` | As `StatusValue`, plus a change of the SourceTimestamp. With a deadband it behaves as `StatusValue` |
| Deadband `Absolute` | A value change counts when it is larger than the deadband. Arrays: any element exceeding it, or a change of size, reports the whole array. A status change is always reported |
| Deadband `Percent` | The deadband is that percentage (0–100) of the node's `EURange` property (Part 8 §7.2) |

Requests the server cannot honour are rejected per item:

| Request | StatusCode |
|---------|------------|
| Deadband on a variable that is not a Number | `BadFilterNotAllowed` |
| Any filter on an attribute other than Value, or an `EventFilter` on Value | `BadFilterNotAllowed` |
| Percent deadband on a node without an `EURange` property | `BadMonitoredItemFilterUnsupported` |
| Negative deadband, percent above 100 | `BadDeadbandFilterInvalid` |
| Unknown trigger or deadband type, or something that is not a monitoring filter | `BadMonitoredItemFilterInvalid` |
| Malformed `IndexRange` | `BadIndexRangeInvalid` |

`ModifyMonitoredItems` validates a new filter the same way; an item whose new
filter is rejected keeps its current parameters. A modify without a filter
restores the default. An event item keeps its parameters as well when its new
filter is not valid: `BadEventFilterInvalid` for none or one without a valid select
clause, `BadFilterNotAllowed` for a `DataChangeFilter` or an `AggregateFilter`.

**Event filters** (Part 4 §7.22.3). The `EventFilterResult` has the StatusCode of
each select clause and WhereClause element:

| Select clause | StatusCode |
|---------------|------------|
| Without a typeDefinitionId, or with one that is no EventType | `BadTypeDefinitionInvalid` |
| A path with a null name | `BadBrowseNameInvalid` |
| Another Attribute than Value of a Variable or NodeId of an Object | `BadAttributeIdInvalid` |
| Malformed `IndexRange` | `BadIndexRangeInvalid` |
| `IndexRange` of a scalar that is no String or ByteString | `BadTypeMismatch` |

The field of a clause with an error is null. A field that no EventType declares is
accepted, as applications report events with fields of their own
(`BaseEvent.Fields`). The typeDefinitionId restricts a clause to events of that type
and its subtypes; with BaseEventType it selects the field of any event.

The WhereClause has every operator but InView and RelatedTo, and no
AttributeOperand. An element with an error is NULL, and a filter whose first element
is NULL passes no event.

To make a variable usable with a percent deadband, give it an `EURange`
property holding a `ua.Range`:

```go
temp := ns.AddNewVariableStringNode("Temperature", float64(20))
rng := &ua.DataValue{
    EncodingMask: ua.DataValueValue,
    Value:        ua.MustVariant(ua.NewExtensionObject(&ua.Range{Low: -40, High: 120})),
}
prop := server.NewNode(
    ua.NewStringNodeID(ns.ID(), "Temperature.EURange"),
    map[ua.AttributeID]*ua.DataValue{
        ua.AttributeIDNodeClass:   server.DataValueFromValue(uint32(ua.NodeClassVariable)),
        ua.AttributeIDBrowseName:  server.DataValueFromValue(attrs.BrowseName("EURange")),
        ua.AttributeIDDisplayName: server.DataValueFromValue(attrs.DisplayName("EURange", "EURange")),
        ua.AttributeIDDataType:    server.DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.Range)),
    },
    nil,
    func() *ua.DataValue { return rng },
)
ns.AddNode(prop)
temp.AddRef(prop, id.HasProperty, true)
```

**Sampling interval.** The server is exception based: it samples when the
application reports a change, it does not poll.

- Requested `0` is revised to `0`: every change is sampled as it happens.
- A negative request selects the publishing interval of the subscription.
- Other values are clamped to 1 ms – 1 h and returned as `RevisedSamplingInterval`.
- With an interval above 0 an item is sampled at most once per interval. A
  value that changes faster is sampled at the end of the interval, so the queue
  holds the latest value of each interval. One timer serves all items; there is
  no goroutine per monitored item. The interval is a "best effort" rate (Part 4
  §5.13.1.2): while no item with an interval below 100 ms waits for its sample,
  the timer fires up to 1 ms after the end of an interval, and samples the items
  whose intervals end until then together.
- Event items are not sampled; their revised interval is `0`.

**AggregateFilter.** A monitored item on the Value of a Variable with an
`AggregateFilter` (Part 4 §7.22.4) reports one processed value per interval of
any Aggregate of `aggregate.Functions()`, all listed in the AggregateFunctions
folder of the ServerCapabilities (Part 5 §6.3.2). The item keeps its samples, the
values a plain item would report under the same sampling interval, as raw values.
It calculates the intervals that have completed each time the publishing timer of
the subscription expires: "The MonitoredItem only reports values for intervals
that have completed when the publish timer expires". The calculation is that of a
HistoryRead over the same raw values (Part 13 §4.3.2). An interval that holds the
latest value is Partial. An interval after it is "After End of Data": Bad_NoData
for the Aggregates over raw values, extrapolated and Uncertain for Interpolative,
TimeAverage and Total. The SourceTimestamp is that of the Aggregate, and the
ServerTimestamp is the end of the interval.

| Parameter | Revision |
|-----------|----------|
| processingInterval | `0`, negative or not a number: the publishing interval of the subscription (Part 13 §5.4.3.1: "revised to a suitable non-zero value"). Then at least 100 ms and twice the revised sampling interval (Part 4 Table 147), at most one day |
| startTime | The first boundary startTime + n × processingInterval at or after the creation of the item; the server reads no history for a monitored item. A future startTime is kept; without one the intervals start at the creation |
| aggregateConfiguration | Overrides the configuration of the Variable, which is that of the history provider (`AggregateConfigProvider`, Part 13 §4.3.1) or `aggregate.DefaultConfig()` |

The `AggregateFilterResult` returns the three revised values. The initial value
of the item is its first raw value, not a notification. In Disabled mode the
item keeps no raw values; when it is enabled again, the intervals restart at the
next boundary. An item keeps at most 65536 raw values between two calculations, within
the limit on the queues of its subscription and session
([security.md](security.md#per-call-and-per-session-resource-limits)); beyond that the oldest are dropped, and
the next value has the Overflow bit if its QueueSize is greater than 1.

| Request | StatusCode |
|---------|------------|
| An attribute other than Value | `BadFilterNotAllowed` |
| An Aggregate of no `aggregate.Functions()`, or AnnotationCount (historical only, Part 13 Table 5) | `BadAggregateNotSupported` |
| An aggregateConfiguration that is not valid (Part 13 §4.2.1.2) | `BadMonitoredItemFilterInvalid` |
| TimestampsToReturn Server or Neither (Part 13 §5.4.3.1; Both is accepted) | `BadTimestampsToReturnInvalid` |

`ModifyMonitoredItems` validates a new AggregateFilter the same way. The raw values
carry over to the intervals of the new filter. An item that changes to or from a
DataChangeFilter starts from its current value.

**IndexRange.** A monitored item with an `IndexRange` (for example `"2:4"` or
`"1,0:1"` for a matrix) reports only that part of the array, and a change
outside the range does not trigger a notification. If the array has no data in
the range the item reports `BadIndexRangeNoData` until it does.

### Large address spaces

A server whose clients monitor many Variables reaches the default limits first:

| Default | Of | Change it with |
|---|---|---|
| 10,000 monitored items per subscription | server | `server.WithMaxMonitoredItemsPerSubscription` |
| 20,000 monitored items in the subscriptions of a session | server | `server.WithMaxMonitoredItemsPerSession` |
| 100,000 monitored items of the server | server | `server.WithMaxMonitoredItems` |
| 10,000 notifications per Publish response (`MaxNotificationsPerPublish`) | go-opcua client | `SubscriptionParameters.MaxNotificationsPerPublish` |

CreateMonitoredItems answers `Bad_TooManyMonitoredItems` for the items beyond a
limit and creates the others: check the result of every item. More changes than
one Publish response takes follow in the next ones (`MoreNotifications`), each of
which answers a Publish request of its own. A response is limited to about 1 MiB
of notifications as well
([security.md](security.md#per-call-and-per-session-resource-limits)).

What a change costs:

- `Node.SetAttribute` and `Server.ChangeNotification` cost little for a Variable
  that nobody monitors, and once per monitored item for the others.
- The library checks the access of the session for every sample and every
  notification. Without an `AccessController` or `Guard` of the application it
  keeps the decision for a Node outside namespace 0 until something it depends on changes: the session, its user,
  Roles or SecureChannel, the permissions of the namespaces and Roles, the Node or
  its access attributes. With one, the application is asked every time.
- A value function of the application (`SetValueFunc`, `NewNode`) is called for
  each sample of each item, outside the timer that samples the others. A value
  that is stored with `SetAttribute` is read at once.

The garbage collector takes a part of the CPU time that depends on how much
memory it may use. `GOGC` (default 100) sets how far the heap grows before the next
collection: a larger value collects less often and holds more memory.
`GOMEMLIMIT` is a soft limit that makes it collect more often near the limit; with
`GOGC=off` it is the only trigger, and a live heap close to it costs much CPU
time. Leave them as they are unless measurements of the application itself say
otherwise. One server with 15,120 Variables that all change every second and 3
clients that monitor all of them (`benchmarks/`; 100 % is one core, two runs each,
Apple silicon, Go 1.27.5):

| Environment | CPU | Resident memory |
|---|---|---|
| `GOGC=100` (default) | 9.7 %, 9.9 % | 284 MB, 279 MB |
| `GOGC=200` | 5.2 %, 8.5 % | 361 MB, 358 MB |
| `GOGC=400` | 9.0 %, 10.4 % | 319 MB, 328 MB |
| `GOGC=off GOMEMLIMIT=400MiB` | 7.4 %, 11.3 % | 392 MB, 394 MB |
| `GOGC=off GOMEMLIMIT=200MiB` | 19.3 %, 23.2 % | 214 MB, 214 MB |

More memory gained little here, within what the runs differ by; a limit below
what the default needs doubled the CPU time. Other machines and other loads give
other numbers.

### Subscription Lifecycle

The server manages subscriptions with these services:
- **CreateSubscription** / **ModifySubscription** — revise publishing interval; enforce `LifetimeCount >= 3 × MaxKeepAliveCount`; keep the lifetime, PublishingInterval × LifetimeCount, within the maximum (below)
- **CreateMonitoredItems** — client adds nodes (or event notifiers) to watch
- **Publish** — notifications, keepalives, `MoreNotifications` (the rest goes out at once with the next Publish request, Part 4 §5.14.1.2), ACK / AvailableSequenceNumbers; the first message, a keep-alive if there is nothing to report, at the end of the first publishing interval; a keep-alive that is due without a Publish request answers the next one at once
- **SetPublishingMode** — pause holds queues; resume delivers queued windows
- **SetMonitoringMode** — Disabled / Sampling / Reporting per item
- **Republish** / **TransferSubscriptions** — retransmission and ownership transfer, to a session of the same user ([Sessions and SecureChannels](security.md#sessions-and-securechannels-server)); `sendInitialValues` repeats the last value of every reporting data item without a queued one
- **DeleteSubscriptions** — remove subscriptions; lifetime expiry also removes idle subs: after LifetimeCount publishing intervals without a Publish request and without a Service call of the session that names the subscription (Part 4 §5.14.1.1)

**Revision of the parameters.** "The Server should attempt to honour the
Client request for this parameter, but may negotiate this value up or down
to meet its own constraints" (OPC 10000-4 §5.14.2.2 and §5.14.3.2, for the
publishing interval and the keep-alive count), and "The lifetime of the
Subscription shall be a minimum of three times the keep-alive interval
negotiated by the Server". The server revises in this order:

1. The PublishingInterval to 10 ms … 1 hour (0, negative or NaN: 10 ms), the
   MaxKeepAliveCount to 1 … 10000, the LifetimeCount to 3 … 100000.
2. The lifetime to the maximum of `WithMaxSubscriptionLifetime`, one hour by
   default. A PublishingInterval above a third of the maximum is lowered to
   that third, in whole milliseconds, as even the smallest counts take three
   intervals; then the LifetimeCount to the intervals that fit, and the
   MaxKeepAliveCount to a third of them.
3. The LifetimeCount up to three MaxKeepAliveCounts.

| Requested (interval, LifetimeCount, MaxKeepAliveCount) | Revised, with the default of one hour |
|---|---|
| 1 s, 600, 10 | 1 s, 600, 10 |
| 1 s, 10000, 10 | 1 s, 3600, 10 |
| 1 s, 10000, 3000 | 1 s, 3600, 1200 |
| 1 min, 3000, 1000 | 1 min, 60, 20 |
| 1 hour, 100, 10 | 20 min, 3, 1 |
| 100 ms, 10000, 3000 (the client defaults of this library) | 100 ms, 10000, 3000 |

`WithMaxSubscriptionLifetime(0)` or a negative value is the default; values
below 30 ms, three of the fastest intervals, are 30 ms. The option is read
when the server is made: it changes no Subscription that exists. A durable
Subscription is not bounded by it (below).

### Methods of the Server Object

The Server Object (`i=2253`) has the four Methods of ServerType (OPC 10000-5
§9), built on the contracts of `uamethod` (`ServerTypeGetMonitoredItems` and
the others). A call of the declaration of ServerType on the Server Object is
the same call.

| Method | What the server does |
|--------|----------------------|
| GetMonitoredItems (§9.1) | The serverHandles (MonitoredItemIds) and clientHandles of every MonitoredItem of the subscription, data and event items, in the order they were created |
| ResendData (§9.2, Part 4 §6.7) | Every data item in Reporting mode reports in the next Publish response: its queued value, or else the last value it sent. Event items, items in Sampling or Disabled mode and items that sent nothing yet are left alone |
| SetSubscriptionDurable (§9.3, Part 4 §6.8) | Makes the subscription durable: its LifetimeCount becomes the publishing intervals of revisedLifetimeInHours, its items take queues up to `DurableSubscriptions.MaxQueueSize`, and ModifySubscription allows a LifetimeCount up to that many hours |
| RequestServerStateChange (§9.4) | Calls the `WithServerStateChange` function; when it returns `StatusOK` the change is published with `SetServerState` |

The subscription Methods are refused with `Bad_SubscriptionIdInvalid` for an
unknown subscription and with `Bad_UserAccessDenied` when the call is not
made in the session that owns the subscription (Part 5 §9.1 to §9.3, Part 4
§6.7 and §6.8). SetSubscriptionDurable on a subscription that has
MonitoredItems is `Bad_InvalidState`: "The Method shall be called before the
MonitoredItems are created in the durable Subscription".

**Durable subscriptions.** `lifetimeInHours` 0, or more than
`MaxLifetimeInHours` (24 by default), is revised to `MaxLifetimeInHours`. The
LifetimeCount is the hours over the publishing interval, rounded up, at least
three keep-alive counts and at most 2³¹−1, and revisedLifetimeInHours is the
whole hours of that count. `MaxQueueSize` (10000 by default) is the largest
QueueSize of a data or event item of a durable subscription; other
subscriptions have 100 and 10000. A durable subscription lives in memory: it
outlives a closed (without DeleteSubscriptions) or timed out session and a lost
connection for its lifetime, keeps its queues meanwhile, and another session of
the same user takes it over with TransferSubscriptions. It does not survive a
restart of the server, which Part 4 §6.8 asks for ("Store MonitoredItem settings
and queues"); see [LIMITATIONS.md](../LIMITATIONS.md). A library choice, as
Part 4 leaves the numbers to the profiles of OPC 10000-7.

The maximum of `WithMaxSubscriptionLifetime` applies to the Subscription
until it becomes durable: CreateSubscription and ModifySubscription before
SetSubscriptionDurable revise to it. SetSubscriptionDurable then sets the
LifetimeCount from the hours, up to `MaxLifetimeInHours`, with the
PublishingInterval and MaxKeepAliveCount the Subscription has. A later
ModifySubscription of the durable Subscription revises the PublishingInterval
and MaxKeepAliveCount as in step 1 only, and the LifetimeCount up to the
count of `MaxLifetimeInHours`, not to `WithMaxSubscriptionLifetime`: durable mode is there "to allow much longer
lifetimes and queue sizes than for normal Subscriptions" (Part 4 §6.8). A
`WithMaxSubscriptionLifetime` above `MaxLifetimeInHours` gives normal
Subscriptions the longer lifetime.

```go
srv, _ := server.New(
    server.WithDurableSubscriptions(server.DurableSubscriptions{
        MaxLifetimeInHours: 72,
        MaxQueueSize:       50_000,
    }),
)
// Disabled: true leaves SetSubscriptionDurable unimplemented (Bad_MethodInvalid).
```

**Server state.** "The Client shall provide credentials with administrative
rights when invoking this Method on the Server" (§9.4): the session needs the
role ConfigureAdmin or SecurityAdmin, the roles the RolePermissions of the
Method in the NodeSet grant Call to; any other session is
`Bad_UserAccessDenied`. The AccessRestrictions of the Method in the NodeSet
(SigningRequired) refuse a channel without security
(`Bad_SecurityModeInsufficient`). The library does not stop, suspend or
restart a server itself: the application's function does, and decides which
states it accepts. Without one, and for a State that is no ServerState
(Part 5 §12.6), the call is `Bad_InvalidState` ("The requested state was not
accepted by the server").

```go
srv, _ := server.New(
    server.WithRoleMapper(roles), // ConfigureAdmin for the administrators
    server.WithServerStateChange(func(ctx context.Context, c server.ServerStateChange) ua.StatusCode {
        if c.State != ua.ServerStateShutdown {
            return ua.StatusBadInvalidState
        }
        go func() {
            time.Sleep(time.Duration(c.SecondsTillShutdown) * time.Second)
            _ = srv.Close()
        }()
        return ua.StatusOK
    }),
)
```

`Server.SetServerState` publishes a change (the program can call it too, for
example to announce a shutdown): the State, with Restart SHUTDOWN_4 when
SecondsTillShutdown is not 0 ("If the restart is True the server changes it
state to SHUTDOWN_4 before the restart if secondsTillShutdown is not 0") and
unchanged otherwise; the EstimatedReturnTime Property, null when the requested
state is RUNNING_0; in SHUTDOWN_4 the SecondsTillShutdown of the ServerStatus,
which counts down, and its ShutdownReason. `Start` sets RUNNING_0 and `Close`
SHUTDOWN_4 as before.

---

## PubSub configuration persistence

"The latest configuration shall be persisted by the OPC UA Server and shall
be available after a restart of the OPC UA Server" (OPC 10000-14 §9.1.2).
`server.WithPubSubStore` does that for the PubSub runtime of `WithPubSub`;
`server/pubsubstore` is the store, on `uafx/fxstore`:

```go
st, err := pubsubstore.OpenDir(ctx, "/var/lib/myserver/pubsub", pubsubstore.Options{Owner: appURI})
if err != nil { /* the directory, its lock, or records that do not decode */ }
defer st.Close() // after srv.Close
srv, err := server.New(
    server.WithPubSub(initial), // the configuration of a store that never held one
    server.WithPubSubStore(st),
    // ...
)
```

| | Behaviour |
|---|---|
| Restore | Once, in the PubSub transaction, before the first change, `BuildPubSubModel` or `Start`: the stored configuration replaces that of `WithPubSub`, which only a store that never held one keeps (`LoadPubSubConfiguration` returns nil). A configuration that was stored with nothing in it is a configuration: what was removed does not come back. A store that does not load, a configuration that is not valid, or a NodeId or QualifiedName in a namespace the server does not have (`pubsubstore.ErrNamespace`; the namespace indexes are mapped by URI, but those of a DataSetMetaData with namespaces of its own) fail them all until the restore succeeds; nothing runs on a partial configuration. The error names every PublishedDataSet and PubSubConnection with a namespace that is missing (`Bad_ConfigurationError`), and `LoadPubSubConfiguration` returns the others beside it. A configuration that is not valid is not corrupt: see [Before an upgrade](pubsub.md#before-an-upgrade) for how to correct it |
| First start | `Start` stores the initial configuration, with its ConfigurationVersion and GroupVersions, before it activates the runtime. If that fails, `Start` returns the error and the server does not start (§9.1.2: what communicates is what a restart has); nothing was published, and the next `Start` tries it again. So does a configuration that is not the stored one when the server starts, as with components a `PubSubComponentOwner` restored; an unchanged one is not written. A store that does not load, or holds records that do not decode, is never written over: the error is that of the restore, until an operator repairs the store |
| Busy | A change holds the PubSub transaction across the store, which is called with no lock. Another waits for it at most `WithStoreWait` (default 10 s) and then fails with `server.ErrStoreBusy` (`ChangePubSubConfiguration`, `UpdatePubSubConfiguration`, `PersistPubSubConfiguration`, `HoldPubSubConfiguration`, `CheckPubSubConfigurationChange`, `Revert`) or Bad_ServerTooBusy (the configuration Methods, ReserveIds and CloseAndUpdate of the file, a change of the SecurityGroups or push targets), and changes nothing; its context still ends the wait earlier (Bad_Timeout). The note of a change made by the Methods of the Security Key Service and the release of `HoldPubSubConfiguration` are then made in the background; `Close` waits for a write in the background at most `WithStoreWait` |
| What is written | Each change, in the transaction, after the `PubSubConfigurationHook` accepted it: the configuration Methods (§9.1.3, Enable and Disable of PublishSubscribe and of each component included), CloseAndUpdate of the PubSubConfiguration file (§9.1.3.7.6), `UpdatePubSubConfiguration` and `Revert`, `ChangePubSubConfiguration` and `ChangePubSubConfigurationThen`. One `fxstore.Domain.Apply` of the records that change, the PublishSubscribe Enabled and one record per PublishedDataSet and PubSubConnection with its groups, writers and readers, and one of the DefaultSecurityKeyServices, ConfigurationProperties and ConfigurationVersion |
| A write that fails | The runtime goes back to the configuration before the change and the change fails with `Bad_InternalError` (none of the result codes of §9.1.3 is for a store failure), or with `Bad_ConfigurationError` if the configuration has a NodeId with a namespace index the server does not have, which no restart could map; a hook sees the undo as a Revert. A write with an unknown outcome (an error that wraps `ErrPubSubOutcomeUnknown`) fences the store: `Store.Settle`, or the next change, finds what landed and writes the configuration the server has back, so a restart never brings a change the server did not apply. The server does that at once and, while it fails, in the background (after a second, then up to every 30 s), and the WriterGroups of the change do not publish before it did |
| GroupVersion | The GroupVersion of each WriterGroup, in the same write as the layout it is of (§6.3.1.1.2): a restart has the stored layout with the stored GroupVersion, and publishes nothing with a version the store does not have. A WriterGroup with a DataSetWriter that is not written is stored with its GroupVersion and the layout it is of (`Bad_ConfigurationError` at `pubsub.LastGroupVersion`, as the restart could need a greater one). Restored WriterGroups publish when the server starts: an application or a `PubSubComponentOwner` that has brought the rest of their DataSetWriters back before gets that GroupVersion; another layout gets a greater one, which is stored first, or `Start` fails. The store also has the greatest GroupVersion ever given out, which those of WriterGroups it does not have exceed: one that was removed and is added again after a restart has a greater one. Until the start the store keeps the GroupVersion that was published last ([pubsub.md](pubsub.md#distribution-and-fixed-layout)) |
| ConfigurationVersion | In the same write as the configuration it is of, with the digest of the whole one, in a ConfigurationProperty of the store that the server does not show (`go-opcua.PubSubState` in namespace 0). An ordinary restart has the exact version; a start with another configuration, without the components that have NotPersisted TRUE for example, a greater one, stored first. Versions are not given out twice: a change that has none, or none for its undo, is refused before it is made ([pubsub.md](pubsub.md#the-pubsubconfiguration-file)) |
| SecurityGroups and push targets | The SKS keeps them in its own stores (`pubsub/sksstore`), after this one is written. If that fails the runtime and this store have the original configuration and version again, see "One operation" of [pubsub.md](pubsub.md#securitygroups-and-push-targets). A crash between the two leaves the new PubSub configuration with the SecurityGroups as they were |
| Not written | A component with 0:NotPersisted TRUE (§6.2.2 Table 4: the Boolean in namespace 0 in its ConnectionProperties, GroupProperties, DataSetWriterProperties or DataSetReaderProperties), with what is below it, and a DataSetWriter of a PublishedDataSet that is not written. A configuration that is not valid without them (an Action WriterGroup with a PublishingInterval of 0 whose writers are all NotPersisted) is refused with `Bad_ConfigurationError` |
| Owned elsewhere | The components a `server.PubSubComponentOwner` keeps (`Server.SetPubSubComponentOwner`). `uafx/fxserver.EnableConnections` registers the `Connections`: the components EstablishConnections creates are theirs (restored from `ConnectionOptions.Store` with a persistent ConnectionEndpoint, gone with a non-persistent one) ([uafx.md](uafx.md#persistence)) |
| Changes on the runtime | `Server.PubSub()` changes outside the transaction: the server notices them soon after and writes them with a new ConfigurationVersion, in the background until that succeeds, and with the next change or `Server.PersistPubSubConfiguration` at once. The same is true of the SecurityGroups and push targets of the Security Key Service, of which this store has the version only ([pubsub.md](pubsub.md#the-pubsubconfiguration-file)). A server that is closed writes nothing any more |
| Security | Secured WriterGroups, ReaderGroups and DataSetReaders of a restored configuration gate their SecurityGroup until a key newer than the restart is current ([security.md](security.md#pubsub-configuration-store)) |

`pubsubstore.Open` takes any `fxstore.Store` (a database, an encrypting
wrapper); its namespace `pubsub` must be the only one in it. `Store.Status`
reports the revision and whether the store is fenced.

---

## Discovery

Clients find servers in three steps of growing reach: `GetEndpoints` on a
server they already know, `FindServers` on the **Local Discovery Server**
(LDS) of a machine, which lists the servers registered with it, and
`FindServersOnNetwork` on a discovery server with the **multicast extension**
(LDS-ME), which lists what was announced with mDNS on the network segment
(OPC UA Part 4 §5.5 and Part 12). A go-opcua server can take each of these
roles. All of them are opt-in.

### Local Discovery Server

```go
lds, _ := server.New(
    server.EndPoint("plant-gateway", 4840), // the well-known discovery port
    server.Certificate(cert), server.PrivateKey(key),
    server.InsecureNoSecurity(), // for FindServers / GetEndpoints
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.WithLocalDiscoveryServer(
        server.LDSApplicationType(ua.ApplicationTypeDiscoveryServer),
    ),
)
```

The server now accepts `RegisterServer` and `RegisterServer2` and returns the
registered servers from `FindServers`, after itself.

| Behaviour | Detail |
|-----------|--------|
| Registration | `ServerUri`, at least one server name and one to 16 discovery URLs are required: `BadServerUriInvalid`, `BadServerNameMissing`, `BadDiscoveryUrlMissing`, `BadTooManyOperations`. A client application cannot register (`BadInvalidArgument`). A second registration of the same `ServerUri` replaces the first. |
| Unregistration | `IsOnline = false` removes the registration; `BadNothingToDo` if there is none. |
| Expiry | A registration that is not renewed is removed after `LDSRegistrationTimeout` (default one hour, as in open62541; `0` disables the expiry). |
| Semaphore file | A registration with a `SemaphoreFilePath` needs the file to exist (`BadSemaphoreFileMissing`), does not time out, and ends when the file is deleted. A UNC path counts as missing. |
| Who may register | Only a SecureChannel with Sign or SignAndEncrypt opened with a client certificate (`BadSecurityModeInsufficient` otherwise; opc.https and opcua+uajson channels have none), and only for the `ServerUri` of the certificate the channel was opened with (`BadServerUriInvalid`). `LDSAllowInsecureRegistration()` and `LDSSkipServerURICheck()` lift the two rules for labs and gateways. See [security.md](security.md#discovery). |
| Discovery configurations | Of the `DiscoveryConfiguration` list of RegisterServer2 the first `MdnsDiscoveryConfiguration` is used, if the server has the multicast extension. Every other entry gets `BadNotSupported` in `ConfigurationResults`; the server is registered regardless. |
| FindServers | `serverUris` restricts the result, `localeIds` selects the server name, and `endpointUrl` selects which of the discovery server's own URLs are returned (those on the host the client used; all of them if the host is not recognised). The URLs of registered servers are returned as registered. |
| Limits | `LDSMaxRegisteredServers` (1024): `BadResourceUnavailable` beyond it. |

`Server.RegisteredServers()` returns the current table and
`LDSRegistrationCallback` reports every accepted request.

### Registering with a discovery server

```go
srv, _ := server.New(
    server.EndPoint("press7", 4841),
    server.Certificate(cert), server.PrivateKey(key),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.WithDiscoveryRegistration("opc.tcp://localhost:4840",
        server.RegisterServerCapabilities("DA", "HD"),
    ),
)
```

From `Start` on the server registers in the background: `RegisterServer2`
with its mDNS server name and capabilities, `RegisterServer` if the discovery
server answers `BadServiceUnsupported`, `BadNotSupported` or
`BadNotImplemented`. It renews the registration every `RegisterInterval`
(10 minutes), retries with an exponential back-off (`RegisterBackoff`, one
second to one minute) while the discovery server cannot be reached, and
unregisters in `Close`. A discovery server that is down delays neither `Start`
nor, beyond `RegisterRequestTimeout` (10 seconds), `Close`.

The channel to the discovery server is secured with the server's own
certificate, using the endpoint with the highest security level the discovery
server offers. An obsolete policy (Basic128Rsa15, Basic256) needs
`RegisterObsoleteSecurityPolicies`. `RegisterSecurity` pins policy and mode, `RegisterInsecure`
allows a channel without security (needed for a server without a
certificate), and `RegisterCertificateValidator` decides whether the discovery
server's certificate is trusted. `RegisterEventHandler` reports every attempt.
Other options: `RegisterDiscoveryURLs` (the URLs to register, e.g. the address
outside a container), `RegisterMdnsServerName`, `RegisterSemaphoreFile`.

An application that wants to do this by hand can use `Client.RegisterServer`
and `Client.RegisterServer2` ([client guide](client-guide.md#discovery-servers)).

### Multicast discovery (mDNS)

```go
srv, _ := server.New(
    // ...
    server.WithMulticastDiscovery(
        server.MulticastCapabilities("DA", "HD"),
        server.MulticastInterfaces("eth0"),
    ),
)
```

The server announces itself as a DNS-SD service of type `_opcua-tcp._tcp`
(instance `<server name>-<host name>`, SRV target `<host name>.local`, TXT
keys `path` and `caps`), browses for the announcements of others and answers
`FindServersOnNetwork` from the resulting table: record ids that count up
from 1 and are never reused, `startingRecordId` (the records with a greater
id, Part 4 §5.5.3.2; 0 for the first) / `maxRecordsToReturn` for paging, a case-insensitive capability filter, and `lastCounterResetTime`.
`Server.ServersOnNetwork()` returns the table.

Combined with `WithLocalDiscoveryServer` this is an LDS-ME: every registered
server is announced as well, one instance per discovery URL with a host name,
under its `MdnsServerName` and capabilities (or its first server name and
`NA` when it registered without an mDNS configuration). A registered server
that already announces itself under the same name, with the host and the port
of its discovery URL, is not announced a second time, so a server should either
register with an LDS-ME or run its own multicast discovery, not both under
different names. FindServersOnNetwork returns the URL such a server registered,
for as long as the registration lasts.

The mDNS implementation is part of the library (`internal/mdns`): no Avahi,
Bonjour or other dependency is needed, and it shares UDP port 5353 with a
system responder. By default it uses every interface that is up and
multicast capable, except loopback and point-to-point interfaces, with IPv4
(224.0.0.251) and IPv6 (ff02::fb); `MulticastInterfaces` and
`MulticastIPv4Only` restrict it. `Start` fails if no interface can be used.

| RFC 6762 / 6763 | |
|---|---|
| Implemented | Announcements on start (two, one second apart); answers to PTR, SRV, TXT, A, AAAA and ANY questions and to the service type enumeration; additional records; known-answer suppression; legacy unicast responses; cache-flush bit; one-second rate limit per record and interface; goodbye packets on unregistration and `Close`; continuous queries with exponential back-off; TTL expiry with refresh at 80 % and 90 % (no queries for an instance with a TTL below 10 s); goodbye grace period of one second; source-address check (on-link only); name compression. |
| Not implemented | Probing and conflict resolution (a conflict is logged); the random response delay; truncated (TC) queries; the unicast-response (QU) bit; NSEC; address records of other hosts (a discovered server is reported with the host name of its SRV record, e.g. `opc.tcp://press7.local:4841`, which the client must be able to resolve). |
| Deviation | Responses and queries from a UDP source port other than 5353 are accepted as multicast traffic: open62541 sends from an ephemeral port. |

Things to know:

- Multicast does not cross routers, and Docker Desktop does not forward it
  between the host and containers. Use a discovery server per segment and
  `WithDiscoveryRegistration` across segments.
- A discovery URL with an IP address cannot be expressed in DNS-SD; such a
  registered server is listed by `FindServers` but not announced.

---

## Certificate Management (Push Model)

`WithPushManagement` lets a certificate manager — package [`gds`](client-guide.md#certificate-management-gds-push),
or the push client of another stack — manage the server's trust list and
application instance certificate at run time, by the push model of Part 12 §7.
The server then exposes the ServerConfiguration object (Part 12 §7.10.3) as a
component of the Server object:

| Node | Content |
|------|---------|
| ServerConfiguration properties | ServerCapabilities, SupportedPrivateKeyFormats (`PEM`, `PFX`), MaxTrustListSize, MulticastDnsEnabled |
| CertificateGroups / DefaultApplicationGroup | CertificateTypes (the types of the application identities), the TrustList, the CertificateExpired and TrustListOutOfDate alarms (with `Alarms`) |
| CertificateGroups / DefaultHttpsGroup | CertificateTypes (HttpsCertificateType: the TLS certificate of the opc.https / opc.wss endpoints), its own TrustList, CertificateExpired and TrustListOutOfDate |
| CertificateGroups / DefaultUserTokenGroup | its own TrustList for X.509 user identity tokens, TrustListOutOfDate |
| CertificateGroups / <name> | a certificate group of the application (`PushManagement.CertificateGroups`): its CertificateTypes, TrustList, CertificateExpired and TrustListOutOfDate, in the namespace `server.CertificateAlarmsNamespaceURI` |
| <group> / TrustList | TrustListType file (Part 12 §7.8.2): Open, OpenWithMasks, Read, Write, GetPosition, SetPosition, Close, CloseAndUpdate, AddCertificate, RemoveCertificate; Size, LastUpdateTime, UpdateFrequency (with `TrustListUpdateFrequency`) |
| Methods | UpdateCertificate, CreateSigningRequest, GetRejectedList, ApplyChanges, CancelChanges, GetCertificates, CreateSelfSignedCertificate, DeleteCertificate, ResetToServerDefaults (the nodeset of the library lacks a DeleteCertificate instance; the server adds it) |
| TransactionDiagnostics | StartTime, EndTime, Result, AffectedTrustLists, AffectedCertificateGroups, Errors of the last or current transaction (SecurityAdmin only). The status of all is `Bad_OutOfService` before the first transaction, that of Result `Bad_InvalidState` while one is in progress (Part 12 §7.10.17) |

```go
srv, _ := server.New(
    server.Certificate(cert), server.PrivateKey(key),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableAuthMode(ua.UserTokenTypeUserName),
    server.WithUsernameValidator(checkPassword),
    server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
        if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "secadmin" {
            return []*ua.NodeID{ua.RoleSecurityAdmin.NodeID()}
        }
        return server.DefaultRoleMapper(tok)
    }),
    server.WithPushManagement(server.PushManagement{
        // the CA (or the certificate) of the clients, the manager's among
        // them, and the current revocation list of the CA
        TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{caDER}, TrustedCrls: [][]byte{crlDER}},
    }),
)
```

| Behaviour | Detail |
|-----------|--------|
| Validation | New channels and sessions, and every renewal of a SecurityToken (Part 4 §6.1.7), validate the client application certificate against the trust list (Part 4 §6.1.3): a complete chain with a trusted certificate, issuer certificates as intermediates, and the current CRL of every CA of the chain unless `WithTrustListValidation` suppresses an unknown status; a revoked certificate is never accepted. The client is told `Bad_SecurityChecksFailed`, the audit events have the detail ([security guide](security.md#validating-client-certificates-server)). The other groups validate the same way, with `HTTPSTrustListValidation`, `UserTokenTrustListValidation` and `CertificateGroup.TrustListValidation`. It replaces `WithClientTrustList` and `WithClientCertificateTrustList` (`New` refuses both) |
| Trust list input | CloseAndUpdate decodes the TrustListDataType exactly; every certificate and CRL must parse, a CRL must be signed by a CA of the lists; at most 1024 entries and `MaxTrustListSize` bytes (default 1 MiB; `Bad_RequestTooLarge` beyond, a Write beyond it is `Bad_EncodingLimitsExceeded`). In a group of application instance certificates every certificate has to pass the validation of Part 4 §6.1.3 with the new list, ignoring the errors that may be suppressed; the issuer certificates need not be trusted. The step Certificate Usage checks a CA certificate for keyCertSign and cRLSign and another for the keyUsage and, RSA, extendedKeyUsage of Part 6 §6.2.2 Table 50; a critical extension that lacks a use is `Bad_CertificateUseNotAllowed` (`Bad_CertificateIssuerUseNotAllowed` for an issuer), as is a CA keyUsage without keyCertSign, and a non-critical or missing one is ignored, logged at Warn and audited ([security guide](security.md#push-certificate-management)). A list without the CRLs of its CAs is accepted ("All suppressible errors shall be ignored", Part 12 §7.8.2.5) and refuses their clients once applied, the manager too. `Server.SetGroupTrustList` replaces a list from the application, for one pulled from a GDS |
| AddCertificate, RemoveCertificate | AddCertificate adds one trusted certificate, validated as CloseAndUpdate does, its uses included; `Bad_CertificateInvalid` with IsTrustedCertificate FALSE ("issuer Certificates cannot be added with this Method", Part 12 §7.8.2.6) and for a CA certificate, which is written with its CRLs; a self-signed certificate with the cA flag and an ApplicationUri is an application instance certificate (Part 6 §6.2.2). RemoveCertificate is `Bad_CertificateChainIncomplete` for a CA certificate that another certificate of the list needs, and removes the CRLs of the CA with it, those that its key signed and that no other certificate of the list verifies (§7.8.2.7). Both are `Bad_TransactionPending` while a transaction is in progress, also one of the session itself, and `Bad_InvalidState` while the TrustList is open |
| Transactions | Open of a TrustList for writing starts the transaction of the session, also without a CloseAndUpdate, and is `Bad_TransactionPending` during that of another session (Part 12 §7.8.2.2). AddCertificate, RemoveCertificate, CloseAndUpdate and UpdateCertificate collect their changes in a transaction of the calling session (Part 12 §7.10.2); they take effect at ApplyChanges, CancelChanges drops them, another session gets `Bad_TransactionPending` for a change and `Bad_SessionIdInvalid` for ApplyChanges and CancelChanges (§7.10.9, §7.10.11). Without an active transaction ApplyChanges and CancelChanges are `Bad_NothingToDo`, and ApplyChanges is `Bad_InvalidState` while a TrustList is open for writing: nothing is applied, and it can be called again once the TrustList is closed (§7.10.9). The end of the session cancels its transaction at once and discards the pending changes (§7.10.2, §7.10.9), with the handles of its TrustList files and what they hold without CloseAndUpdate. ApplyChanges validates an application instance certificate again when the trust list of its group changed after UpdateCertificate (the status is that of UpdateCertificate, with the certificate in the TransactionDiagnostics). An ApplyChanges that fails (such a certificate, one to delete that is in use, a `Store` that cannot write) applies nothing and discards the transaction: "If any errors are found then all changes are discarded" (§7.10.2). `ApplyImmediately` applies every change when its method returns |
| UpdateCertificate | Replaces the certificate of its group and type: an application instance certificate (RSA, ECDSA on NIST and Brainpool curves, Ed25519, Ed448) or the HTTPS certificate of the DefaultHttpsGroup. The key is the one of the last CreateSigningRequest or CreateSelfSignedCertificate, the current key, or a `PEM` or `PFX` (PKCS #12, password from `PFXPassword`; a wrong one is `Bad_NotSupported`) private key. An application instance certificate, of a group of the application too, must carry the server's ApplicationUri and is validated with the trust list of its group, that of the transaction if it has one (Part 12 §7.10.5, Part 4 §6.1.3): its issuers must be in the list (`Bad_CertificateChainIncomplete`), the certificate or one of them, a self-signed certificate itself, must be trusted (`Bad_CertificateUntrusted`) and none revoked (`Bad_CertificateRevoked`, `Bad_CertificateIssuerRevoked`); the errors that may be suppressed, the validity period among them, are ignored and the IssuerCertificates argument is not looked at. Add the CA to the trust list first. A certificate of another type must be valid now and issued by one of the issuer certificates when they are given |
| After ApplyChanges | New channels, the sessions that opc.https and opcua+uajson create and the endpoints use the new certificate, new TLS handshakes the new HTTPS certificate; channels, connections and such sessions already open keep theirs and keep working. A channel whose client certificate the new application trust list does not accept is closed once its requests, ApplyChanges among them, are answered (Part 12 §7.10.9; ResetToServerDefaults does the same); its session can be activated again on a channel that is accepted. A session whose X.509 user certificate a changed user trust list does not accept is closed with its subscriptions, and so is one of opc.https or opcua+uajson whose application certificate is not accepted |
| CreateSigningRequest | PKCS #10 for the current key or, with `regeneratePrivateKey`, a new key of the certificate type: RSA (2048, 3072 or 4096 bits), ECDSA P-256 / P-384, brainpoolP256r1 / brainpoolP384r1, Ed25519 or Ed448 (nonce of at least 32 bytes) |
| CreateSelfSignedCertificate | A new key and a self-signed certificate for a group and type that has none (Part 12 §7.10.6); it takes effect at ApplyChanges. `Bad_InvalidState` for one that has a certificate, counting the transaction: DeleteCertificate in the same transaction empties it, and the two replace the certificate. At least one DNS name or IP address; the subject defaults to the name and manufacturer of the server for an application instance certificate and is required for the others, for an HttpsCertificateType with one of the names as its common name (`Bad_InvalidArgument`). The validity period begins one day ago and is LifetimeInDays long, so a certificate of 365 days ends in 364; at least 2 days, less (0 among them, which is no default) is `Bad_NotSupported` (library interpretation, LIMITATIONS.md). The ApplicationUri is a SAN. `Bad_OutOfRange` for a key size, `Bad_NotSupported` for another parameter the server cannot make a certificate for |
| DeleteCertificate | Removes the certificate of a group and type at ApplyChanges (Part 12 1.05 §7.10); `Bad_InvalidState` if there is none, counting the transaction. ApplyChanges refuses (`Bad_InvalidState`, in the TransactionDiagnostics, and discards the transaction) to delete the certificate the endpoints advertise, or the HTTPS certificate while there are opc.https / opc.wss endpoints. A deleted type stays in CertificateTypes: CreateSigningRequest with a new key, UpdateCertificate or CreateSelfSignedCertificate fill it again, also in the same transaction. A `CertificateDeleteStore` persists deletions |
| GetCertificates | The certificate types and certificates of a group (Part 12 §7.10.8) |
| Audit events | With `server.WithAuditing(true)`: CertificateUpdateRequestedAuditEventType for every UpdateCertificate, with a null PrivateKey (Part 12 §7.10.26); TrustListUpdateRequestedAuditEventType for every CloseAndUpdate, AddCertificate and RemoveCertificate (§7.8.2.12), also refused ones; CertificateUpdatedAuditEventType for each certificate (§7.10.27) and TrustListUpdatedAuditEventType for each trust list (§7.8.2.13) that ApplyChanges, ResetToServerDefaults or, with `ApplyImmediately`, another Method changed. The TrustList objects of `ServeTrustList`, those of a GDS among them, report the events of a TrustList. AuditUpdateMethodEventType for CreateSelfSignedCertificate, DeleteCertificate, ApplyChanges, CancelChanges and ResetToServerDefaults (Part 4 §6.5.9), also refused ones, when the call has none of these events. A change by `SetGroupTrustList` is no Method call and has none |
| ResetToServerDefaults | Back to the trust lists, certificates and keys the server was configured with (stored through `Store`; `pushstore` empties itself), the groups of the application included; certificates the configuration does not have are deleted. `Bad_TransactionPending` while another session has a transaction; `Bad_InternalError`, with nothing changed, when the `Store` cannot write. The ServerStatus then announces SHUTDOWN_4 with a shutdownReason and ten SecondsTillShutdown (§7.10.13); the server does not stop by itself: `PushManagement.OnReset` tells the application to restart it, or to call `SetServerState` with RUNNING_0 |
| Group trust lists | The DefaultUserTokenGroup trust list validates X.509 user tokens before a `WithX509UserValidator` is asked; the DefaultHttpsGroup trust list validates TLS client certificates when `HTTPSClientCertificates` is `HTTPSClientCertificatesVerifyIfGiven` or `HTTPSClientCertificatesRequire`, those of the open connections too when it changes |
| Alarms | `Alarms: &server.CertificateAlarms{ExpirationLimit, CheckInterval}` adds CertificateExpired (active from `ExpirationLimit`, default 14 days, before the group certificate expires; severity 900 once expired) and TrustListOutOfDate (active when a trust list was not updated for `TrustListUpdateFrequency`) conditions in the namespace `server.CertificateAlarmsNamespaceURI`, evaluated every `CheckInterval` (default 1 minute) and on every change |
| GetRejectedList | The most recent `MaxRejectedCertificates` (default 64) client certificates validation rejected |
| Access | An encrypted channel: SignAndEncrypt, or opc.https as docs/security.md says (`Bad_SecurityModeInsufficient`), and the SecurityAdmin role (`Bad_UserAccessDenied`), unless `Authorizer` decides otherwise |
| Persistence | None by default: the server writes no files. `pushstore.OpenDir` keeps every group in a directory, one atomic write per ApplyChanges, restored by `New` (see below). A `CertificateStore` gets the changes at ApplyChanges, before they take effect; an error fails ApplyChanges with `Bad_InternalError`, applies nothing and discards the transaction |

`Server.TrustList()`, `Server.GroupTrustList(group)`,
`Server.HTTPSCertificate()` and `Server.RejectedCertificates()` return the
trust lists in effect, the HTTPS certificate and the rejected certificates.

### Persisting push certificate management

Package `server/pushstore` is a `PushManagement.Store` on a directory: the
trust lists of every group (with their LastUpdateTime), the certificates with
their issuers and private keys, and the deleted certificates. Open it before
`New`, which restores what it holds on top of the configuration, and close it
after the server:

```go
st, err := pushstore.OpenDir(ctx, "/var/lib/myserver/push", pushstore.Options{
    Owner: "urn:example:myserver", // the ApplicationUri: another owner's store is refused
})
if err != nil {
    return err
}
defer st.Close()

srv, err := server.New(
    server.Certificate(certDER), server.PrivateKey(key), // the defaults
    server.WithPushManagement(server.PushManagement{
        TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{caDER}},
        Store:     st,
    }),
)
```

| Behaviour | Detail |
|-----------|--------|
| Busy | The Store is called without the lock of the push state: the trust lists and certificates are read as they were meanwhile. Every other change (the Methods of Part 12 §7.10, the trust list Methods, `SetGroupTrustList`, the end of the session of the transaction) is refused with Bad_ServerTooBusy and changes nothing until the write returns |
| One write per ApplyChanges | `StoreChanges` (`server.CertificateBatchStore`) gets every trust list and certificate of the transaction and writes them in one `fxstore.Domain.Apply`; ResetToServerDefaults is one write that deletes every record, so the next start has the configuration |
| Restore | `New` calls `LoadCertificates` (`server.CertificateLoadStore`): a stored trust list replaces that of `PushManagement`, a stored certificate the configured one of its type (or is added), a deleted one is removed. The configuration stays what ResetToServerDefaults returns to. A record of a group or type the server no longer has is ignored with a warning; one that is not valid fails `New` |
| Failed write | ApplyChanges is `Bad_InternalError`, nothing is applied, the transaction is discarded (Part 12 §7.10.2) and every trust list and group of it has an error in the TransactionDiagnostics |
| Unknown outcome | A failed rename or directory fsync leaves the write's outcome unknown: the store is fenced (`Status().Fenced`) and refuses writes until `Settle`, which the next write runs first. If the write landed, `Settle` writes the state before it back. An application may also call `Settle` with a backoff |
| Directory | Created 0700, the lock file and the data file 0600; group- or world-writable directories are refused; one process at a time (`fxstore.ErrLocked`). Local file systems only (`fxstore.FileStore`) |
| Keys | Unencrypted PKCS #8 DER; see [security.md](security.md#push-certificate-management). `pushstore.Open` takes any `fxstore.Store`, for a backend of the application (an encrypting wrapper, a database) |
| Limits | `Options.Limits` (`fxstore.Limits`): a record (a trust list) of at most 4 MiB by default |

### Certificate groups of the application

`PushManagement.CertificateGroups` adds certificate groups next to the three
default ones (Part 12 §7.5), for certificates and trust lists the
application uses itself: the client certificate and CA list of an MQTT or
HTTPS connection to a broker, say. Each has a name (its BrowseName), the
certificate types it holds (application certificate types, HttpsCertificateType,
UserCertificateType, TlsServerCertificateType, TlsClientCertificateType), a
trust list and optionally its first certificates with their keys. A
certificate manager handles them like the default groups: the TrustList,
UpdateCertificate, CreateSigningRequest, CreateSelfSignedCertificate,
DeleteCertificate, GetCertificates, ResetToServerDefaults, the transactions
and the alarms.

```go
server.WithPushManagement(server.PushManagement{
    TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{caDER}},
    CertificateGroups: []server.CertificateGroup{{
        Name:             "Broker",
        CertificateTypes: []*ua.NodeID{ua.NewNumericNodeID(0, id.TLSClientCertificateType)},
        TrustList:        &ua.TrustListDataType{TrustedCertificates: [][]byte{brokerCA}},
        Certificates: []server.GroupCertificate{{
            CertificateType: ua.NewNumericNodeID(0, id.TLSClientCertificateType),
            Certificate:     clientDER,
            PrivateKey:      clientKey,
        }},
    }},
})

group := srv.CertificateGroupID("Broker")
cert, issuers, key := srv.GroupCertificate(group, nil) // what ApplyChanges installed last
err := srv.VerifyGroupCertificate(group, brokerChain)  // against the group's trust list
```

The groups are String NodeIds (`CertificateGroups.<Name>` and
`CertificateGroups.<Name>.TrustList`) in the namespace
`server.CertificateAlarmsNamespaceURI`; `gds.Client.CertificateGroups` finds
them. The server itself does not use them. A `CertificateStore` gets their
changes through `StoreGroupTrustList` and `StoreGroupCertificate` (a
`CertificateGroupStore`), or by their name in `StoreChanges` (a
`CertificateBatchStore`, such as `pushstore`).

A Global Discovery Server (the pull model) is the subject of the next section.

## Global Discovery Server (Pull Model)

Package `gds/gdsserver` adds a Global Discovery Server (Part 12 §6 and §7.9)
to a server: the `Directory` object (CertificateDirectoryType) in the GDS
namespace `http://opcfoundation.org/UA/GDS/` with its DefaultApplicationGroup,
DefaultHttpsGroup and DefaultUserTokenGroup and their TrustLists, an
application directory, and a CA per key type that issues certificates and
CRLs. Call `Attach` before `Start`:

```go
var g atomic.Pointer[gdsserver.GDS]
srv, _ := server.New(
    server.ApplicationIdentity(cert, key),
    server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
    server.EnableAuthMode(ua.UserTokenTypeUserName),
    server.WithUsernameValidator(checkUser),
    server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
        if isAdmin(tok) {
            return []*ua.NodeID{g.Load().DiscoveryAdminRole(), g.Load().CertificateAuthorityAdminRole()}
        }
        return server.DefaultRoleMapper(tok)
    }),
)
gd, err := gdsserver.Attach(srv, gdsserver.Config{
    Store:            store,    // nil: a MemoryStore; gdsserver.NewFileStore(dir) for a directory
    CertificateTypes: []*ua.NodeID{gds.RsaSha256ApplicationCertificateType, gds.EccNistP256ApplicationCertificateType},
})
g.Store(gd)
// The client applications the server trusts: the CAs of the GDS with their
// CRLs, and the certificates of applications an administrator approved.
tl := gd.TrustList()
tl.TrustedCertificates = append(tl.TrustedCertificates, approvedDER...)
srv.SetClientTrustList(tl)
srv.Start(ctx)
defer gd.Close() // before srv.Close; makes later calls fail with Bad_Shutdown
```

| Topic | Behaviour |
|-------|-----------|
| Directory | FindApplications, RegisterApplication, UpdateApplication, UnregisterApplication (revokes the application's certificates), GetApplication, QueryApplications, QueryServers; records are validated (URIs, names, at most 32 discovery URLs and capabilities); an ApplicationUri has the form that a certificate of it has (`urn:a`, not `URN:a`) and is registered once, however it is written; a query pattern of more than 4096 bytes or not UTF-8 is `Bad_InvalidArgument` before it is compiled. The queries do not hold up other calls and have a bound of work (64 MiB, the length of a pattern times that of the texts) and of the texts of a result (8 MiB): QueryApplications with a MaxRecordsToReturn then returns the records so far and the NextRecordId to go on with, any other query `Bad_QueryTooComplex` |
| Certificate requests | StartSigningRequest (a CSR of any key type — RSA, NIST and Brainpool ECDSA, Ed25519, Ed448 — whose URI must be the application's), StartNewKeyPairRequest (the GDS generates the key; PEM, encrypted with a password, or PFX with the certificate and its issuer), FinishRequest; the host names of the certificate are fixed when the request is made (those StartNewKeyPairRequest names, or the hosts of the application's discovery URLs at that time; no wildcards) and shown in `GDS.Requests`, with the subject and the PKCS #10 request: the certificate gets this subject, which the GDS does not compare with the record of the application; the ApplicationUri and the application name of the certificate are fixed then too, and FinishRequest issues what was approved whatever UpdateApplication changes meanwhile; a request waits for `GDS.ApproveRequest` (`GDS.Requests` lists them). `Config.AutoApprove` approves renewals at once, nothing else: see [Approving certificate requests](security.md#approving-gds-certificate-requests); at most `MaxRequests` open requests per application, and with the certificates that have not expired at most `MaxCertificates` (64); a change of the ApplicationUri, and the revocation of a certificate of the application, drop the requests; FinishRequest checks the rights of the caller again when the certificate is issued |
| CA | One issuer per key type (RSA, NistP256, NistP384, BrainpoolP256r1, BrainpoolP384r1, Curve25519, Curve448), generated or given in `Config.Issuers` (one with the key of the stored CA keeps its revocations and CRL number, those of a CA with another key are kept apart in the Store; a trust list with one that another CA issued needs that CA and its CRL, which a CertificateAuthorityAdmin adds); DNS names and IP addresses from the discovery URLs or DomainNames; the CRL is re-signed on every revocation and, when a trust list is read and half of `CRLLifetime` has passed, regularly. A revoked certificate that has expired stays on the CRL until it was on a regular one that was signed after its expiry (RFC 5280 §3.3), one whose expiry is not known always. What leaves the CRL stays revoked for the GDS (CheckRevocationStatus) for `Config.RevocationRetention` after its expiry, of each CA the last 100000. Applications have to read it again before its NextUpdate |
| Certificate groups | DefaultApplicationGroup (`Config.CertificateTypes`; trust list: every CA), DefaultHttpsGroup (HttpsCertificateType, RSA or ECDSA P-256 / P-384 TLS certificates, when the GDS has such a CA; a request may leave out the ApplicationUri; trust list: those CAs), DefaultUserTokenGroup (issues nothing; trust list: what a CertificateAuthorityAdmin adds). A client gets the application group, a server all three |
| Trust list | GetCertificateGroups, GetCertificates (the valid certificates of a group, of all groups of the application for a null CertificateGroupId, OPC 10000-12 §7.9.8), GetTrustList and the TrustList object of each group (the CA certificates and their CRLs, plus the certificates a CertificateAuthorityAdmin adds), GetCertificateStatus, RevokeCertificate, CheckRevocationStatus; `GDS.TrustList`, `GDS.GroupTrustList` |
| Client applications | The server that hosts the GDS validates the application certificates of its clients like any server: without a trust list it trusts none (OPC 10000-4 §6.1.3). Give it the CAs of the GDS with their CRLs (`GDS.TrustList`), so that the applications it issued certificates to are trusted, and the certificates of the applications an administrator approved, such as the self-signed certificate of an application that asks for its first one; or let such an application enroll through an administrator (`gds.PullClient.Enroll` of a CertificateAuthorityAdmin) on an application the server trusts. Read the list again after a revocation and before the CRLs reach their NextUpdate, and give it with `Server.SetClientTrustList` |
| Authorization | Directory queries are open; register / update / unregister need DiscoveryAdmin; certificate requests, revocation and the trust list need CertificateAuthorityAdmin over an encrypted channel, or the application itself (a certificate the GDS issued to it, or one `Config.SelfAdmin` accepts); the TrustList object needs SecurityAdmin to write |
| RolePermissions | The methods carry the RolePermissions of the GDS NodeSet (Call for DiscoveryAdmin, CertificateAuthorityAdmin, ...); the GDS refuses a session none of whose roles may call a method, except an application calling the self-administration methods for itself (`Server.SetCallPrivilege`). The server checks them before the GDS, under every `AccessController`; with the `RBACAccessController` it refuses self-administration by an application without a role |
| Audit events | With `server.WithAuditing(true)`: ApplicationRegistrationChangedAuditEventType, CertificateRequestedAuditEventType, CertificateDeliveredAuditEventType and CertificateRevokedAuditEventType of the GDS NodeSet, on the Server object and the Directory, without passwords and private keys, and the TrustListUpdateRequestedAuditEventType and TrustListUpdatedAuditEventType of the TrustList objects; they go to the sessions with ReceiveEvents (SecurityAdmin) |
| Persistence | `Config.Store` (`gdsserver.Store`): applications, requests, issuers with their keys and CRLs, the trust list additions; `NewMemoryStore` keeps them in memory, `NewFileStore(dir)` in a directory (one JSON file per record, written to a temporary file, synced and renamed; files 0600, directories 0700). A GDS attached again to the same Store continues with its state |

The pull model is verified against the Global Discovery Server and the GDS
client of UA-.NETStandard 2.0.4 (INTEROP.md).
[examples/gds-pull](../examples/gds-pull/main.go) runs a GDS and enrolls a
server and a client.

---

## Access Control

### Ending a session from the application

When the user a session was activated for is disabled or loses a role,
`Server.CloseSession(sessionID)` ends that session as a CloseSession with
DeleteSubscriptions would (Part 4 §5.7.4): its subscriptions go, its queued
Publish requests are answered with `Bad_SessionClosed`, and the client's next
request fails with `Bad_SessionIdInvalid`, so it signs in again with
credentials the server checks again. A `SessionObserver` learns the SessionId
and user of each session (`OnSessionActivated`) and is told
`SessionClosedByServer`.

### Client application certificates

`WithClientTrustList` trusts the certificates and CAs of a whole trust list,
with its revocation lists; `Server.SetClientTrustList` replaces it while the
server runs. Every CA needs a current revocation list: without one, and once
its nextUpdate has passed, the clients of the CA are refused. Give the server
the next lists before that
([security guide](security.md#validating-client-certificates-server)):

```go
// With a GDS: read the trust list at least every UpdateFrequency.
tl, err := pc.ReadTrustList(ctx, applicationID, nil)
err = srv.SetClientTrustList(tl)
```

`WithClientCertificateTrustList` trusts a fixed set of certificates without
revocation lists, which is enough for self-signed ones.
`WithTrustListValidation` accepts certificates whose revocation status is
unknown. The uses of the certificate are checked too: a usage error that may
be suppressed is logged and audited, `WithStrictClientCertificateUsage` refuses
it, and `WithClientCertificateCAFlag` decides about a certificate with the cA
flag TRUE ([security guide](security.md#certificate-usage)).

An application that keeps its own trust list, changes it while the server
runs or records refused certificates for an administrator sets its own
validator with `WithClientCertificateValidator(func(certDER []byte) error)`;
return `ua.StatusBadCertificateUntrusted` to refuse a client. The server calls
it at OpenSecureChannel and again at CreateSession. `WithPushManagement`
validates against its own trust lists and cannot be combined with any of them.

### Authorization

Implement fine-grained authorization by providing a custom `AccessController`:

```go
type MyAccessController struct {
    readOnlyNodes map[string]bool
}

func (ac *MyAccessController) CheckRead(ctx context.Context, sess *server.Session, nodeID *ua.NodeID) ua.StatusCode {
    return ua.StatusOK // Allow all reads
}

func (ac *MyAccessController) CheckWrite(ctx context.Context, sess *server.Session, nodeID *ua.NodeID) ua.StatusCode {
    if ac.readOnlyNodes[nodeID.String()] {
        return ua.StatusBadUserAccessDenied
    }
    return ua.StatusOK
}

func (ac *MyAccessController) CheckBrowse(ctx context.Context, sess *server.Session, nodeID *ua.NodeID) ua.StatusCode {
    return ua.StatusOK
}

func (ac *MyAccessController) CheckCall(ctx context.Context, sess *server.Session, methodID *ua.NodeID) ua.StatusCode {
    return ua.StatusOK
}

// Apply to server
s, err := server.New(
    server.WithAccessController(&MyAccessController{
        readOnlyNodes: map[string]bool{"ns=1;i=1001": true},
    }),
    // ... other options
)
```

The `DefaultAccessController` adds no checks to those of the AccessRestrictions, the RolePermissions and the AccessLevel, WriteMask and Executable of the nodes, which the server makes under every controller ([security.md](security.md#rolepermissions-what-to-configure)).

### Namespace metadata and default permissions

The Namespaces Object of the Server Object (`i=11715`) holds a
NamespaceMetadata Object (Part 5 §6.3.13) for each namespace: the one an
imported NodeSet brings, or one the server creates for a `NodeNameSpace`
at `Start` (and at once for one added after `Start`), with the NodeId
`s=NamespaceMetadata` in that namespace (a numeric NodeId in the namespace
of the session diagnostics, whose string NodeIds name sessions). It has the mandatory Properties
NamespaceUri, NamespaceVersion and NamespacePublicationDate (from the
`Model` of the NodeSet, null otherwise), IsNamespaceSubset (FALSE for a
namespace of the program, TRUE for one an import added without its own
Object), StaticNodeIdTypes, StaticNumericNodeIdRange and
StaticStringNodeIdPattern (empty: the server promises no static node),
and ModelVersion, DefaultRolePermissions, DefaultUserRolePermissions and
DefaultAccessRestrictions where they have a value. A `MapNamespace` has no
NamespaceMetadata Object ("Clients should not assume that all namespaces
provided by a Server are present in this list", Part 5 §6.3.14), and
`SetNamespaceDefaults` refuses defaults for it.

A namespace with a Variable whose AccessLevelEx has the Constant bit (Part 3
§8.58, set by the application with `SetAttribute` of AccessLevelEx or by the
AccessLevel of a NodeSet, Part 6 §F.8) has a ConfigurationVersion: the
VersionTime of `Start`, changed by each change of the Value of such a
Variable (a Write, `Node.SetAttribute`, or a data source that announces it
with `Server.ChangeNotification`). The server also serves the NonVolatile bit
as the application or the NodeSet states it, without persisting the Value
itself, and refuses a Write of a subtype of the DataType of a Variable with
the NoSubDataTypes bit (`Bad_TypeMismatch`).

The defaults apply to the nodes of the namespace that have no
RolePermissions or AccessRestrictions of their own (Part 3 §4.9.3,
§5.2.9, §5.2.11): every service checks such a node against
the DefaultRolePermissions and the DefaultAccessRestrictions, under every
`AccessController`. They come from

- the `RolePermissions` and `AccessRestrictions` of the `Model` of an
  imported NodeSet, "the default RolePermissions for all Nodes in the
  model" (Part 6 §F.2); a node with `HasNoPermissions="true"` is exempt
  (§F.3). RolePermissions that such a node has in its NodeSet are enforced all
  the same: §F.3 ignores them, and go-opcua deviates from it in the restrictive
  direction. A copy of the node that `Node.AddObject` or `Node.AddVariable` adds
  is not exempt;
- `Server.SetNamespaceDefaults`, which replaces those of a Model; a zero
  `NamespaceDefaults` removes them.

```go
err := srv.SetNamespaceDefaults("urn:example:plant", server.NamespaceDefaults{
    RolePermissions: []*ua.RolePermissionType{
        {RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeRead},
    },
    AccessRestrictions:    ua.AccessRestrictionTypeSigningRequired,
    HasAccessRestrictions: true,
})
```

A namespace without defaults behaves as before: a node without
RolePermissions is up to the `AccessController`. "The DefaultRolePermissions Property ...
shall only be readable by administrators" (Part 3 §5.2.9): only
ConfigureAdmin and SecurityAdmin read it;
DefaultUserRolePermissions is reduced to the roles of the session. The
NamespaceMetadata Objects the server creates are not subject to the
defaults of their namespace. A node without its own RolePermissions or
AccessRestrictions does not have these optional Attributes, nor
UserRolePermissions (`Bad_AttributeIdInvalid`); the defaults are read from
the NamespaceMetadata Object. A node whose WriteMask has the RolePermissions
bit has them all the same: RolePermissions is an empty array then, and
UserRolePermissions the DefaultUserRolePermissions of the namespace (Part 3
§5.2.9), less the Permissions that the NodeSet of the node does not grant the
session, which apply as well (Part 6 §F.3): the Attribute "specifies the
Permissions that apply to a Node" (Part 3 §5.2.10). `Node.SetAttribute` of RolePermissions, and a client's Write of it,
set the RolePermissions of the node that the server applies;
an empty array removes them.

### Role management (RoleSet, OPC 10000-18)

By default a session has the roles of the `RoleMapper`
(`WithRoleMapper`, `DefaultRoleMapper` without one) and those that follow from
its authentication, Anonymous, AuthenticatedUser and TrustedApplication (see
[the roles of a session](security.md#the-roles-of-a-session)).
`WithRoleManagement`
adds the managed RoleSet of OPC 10000-18: the server keeps the
configuration of its roles in memory (and, with `WithRoleSetStore`, in a
store: see below) and serves it through the RoleSet
Object (`Server.ServerCapabilities.RoleSet`, §4.3), whose roles a
certificate or user manager changes over the wire with the RoleSet and
Role Methods, and the application with `Server.RoleSet()`:

```go
srv, _ := server.New(
    server.ApplicationIdentity(cert, key),
    server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
    server.EnableAuthMode(ua.UserTokenTypeUserName),
    server.WithUsernameValidator(checkPassword),
    server.WithClientTrustList(trustList), // Applications need trusted certificates
    server.WithRoleManagement(server.RoleManagement{}),
)
// The first administrator: the RoleSet Methods need SecurityAdmin.
err := srv.RoleSet().AddIdentity(ua.RoleSecurityAdmin.NodeID(),
    &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "secadmin"})
maintainer, err := srv.RoleSet().AddRole("Maintainer", "") // in server.RolesNamespaceURI
```

| Topic | Behaviour |
|-------|-----------|
| Roles | The 12 well-known roles of the NodeSet (Anonymous, AuthenticatedUser, Observer, Operator, Engineer, Supervisor, ConfigureAdmin, SecurityAdmin, SecurityKeyServerAdmin, TrustedApplication and the SKS roles), and up to `MaxRoles` (default 64) added by AddRole (§4.2.2) as Objects of RoleType below the RoleSet, with the String NodeId `<namespace index of the BrowseName>:<RoleName>` in the namespace `server.RolesNamespaceURI` (added at the first AddRole); once a role was removed, or roles were restored from the store, with `#` and a UUID after it, so that no role gets the NodeId of an earlier one. Use the NodeId that AddRole returns or the RoleSet shows. An empty NamespaceUri qualifies the BrowseName with that namespace, any other must be in the NamespaceArray (`Bad_InvalidArgument`); a well-known name with the OPC UA namespace URI is `Bad_AlreadyExists` |
| Defaults | §4.3: Anonymous has the rules Anonymous and AuthenticatedUser, AuthenticatedUser the rule AuthenticatedUser, TrustedApplication the rule TrustedApplication; these three cannot be changed (`Bad_RequestNotAllowed`; their NodeSet Objects have no Methods). The other roles start without Identities, and with ApplicationsExclude and EndpointsExclude TRUE |
| Methods | AddRole, RemoveRole (§4.2.3); AddIdentity, RemoveIdentity, AddApplication, RemoveApplication, AddEndpoint, RemoveEndpoint (§4.4.5 to §4.4.10), with their results: `Bad_InvalidArgument`, `Bad_AlreadyExists`, `Bad_NotFound`, `Bad_NodeIdUnknown`, `Bad_RequestNotAllowed`, `Bad_NotSupported` (no more roles), `Bad_ResourceUnavailable` (more than `MaxEntries`, default 256, Identities, Applications or Endpoints of a role) |
| Properties | Identities, Applications, ApplicationsExclude, Endpoints and EndpointsExclude show the configuration (§4.4.1) and report a data change when it changes; CustomConfiguration is TRUE with a `RoleMapper` ("the assignment of the Role to Sessions is vendor specific") and FALSE for the three roles of §4.3 the server assigns itself and without a `RoleMapper`; ApplicationsExclude and EndpointsExclude are written with the Write service |
| Access | An encrypted channel: SignAndEncrypt, or opc.https as docs/security.md says (`Bad_SecurityModeInsufficient`) and the SecurityAdmin role (`Bad_UserAccessDenied`), or what `RoleManagement.Authorizer` allows, for the Methods and the Writes. The RolePermissions of the NodeSet limit the Objects of the Roles, their Properties and Methods to SecurityAdmin, also where an Authorizer allows more; an added role takes those of Observer |
| Granting | At ActivateSession a session gets the roles of the `RoleMapper`, then every role whose Identities match its identity token and whose Applications and Endpoints allow its Client Certificate and Endpoint (§4.4.1), each role once, and Anonymous, AuthenticatedUser and TrustedApplication by its authentication. A change of a role is applied at once to the active sessions (§4.4.1); the `RoleMapper` is not called again for them |
| Identity rules | UserName (the user name), Thumbprint (SHA-1 of the user certificate, upper-case hex), X509Subject (the subject or the issuer name of the user certificate, `CN="..."/O="..."` in the order of §4.4.3 Table 10), Application (the ApplicationUri of a trusted Client Certificate), Anonymous, AuthenticatedUser, TrustedApplication, Role and GroupId (the `roles` and `groups` claims of a JWT, prefixed with `iss/`, with `WithIssuedTokenPolicy(server.IssuedTokenTypeJWT, …)` only, `Bad_NotSupported` without). A rule of another form is `Bad_InvalidArgument`; an Anonymous rule for SecurityAdmin, ConfigureAdmin or SecurityKeyServerAdmin is `Bad_RequestNotAllowed` |
| Applications and Endpoints | An include list grants the role only to those, an exclude list to all others; a role with Applications needs a signed channel and a Client Certificate the server validated (a trust list, a validator or push management). An Endpoint matches the endpointUrl of CreateSession and the SecurityPolicy, the SecurityMode and the transport (with or without a secure conversation) of the channel; fields left at their default are ignored (§4.4.2) |
| RemoveRole | Removes the role's nodes, its RolePermissions on every node and in the DefaultRolePermissions of every namespace (§4.2.3), and the role from the sessions. Permissions that a `NameSpace` or an `AccessController` of the application keeps itself stay; no later role has the NodeId they are for. Roles of namespace 0 are not removable (`Bad_RequestNotAllowed`) |
| Administrators | The last rule of SecurityAdmin can be removed too: the role may also come from the `RoleMapper`. Without another one the RoleSet Methods have no caller left, and the application gives the role again with `Server.RoleSet().AddIdentity`, as above |
| Audit | With auditing on, a change by a Role Method reports a RoleMappingRuleChangedAuditEventType event (§4.5); AddRole, RemoveRole and refused calls an AuditUpdateMethodEventType event |
| Persistence | None by default: the configuration starts from the defaults with each `New` and is lost when the process ends. `WithRoleSetStore` with `rolestore.OpenDir` keeps it in a directory, one atomic write per change, restored at `Start` (see below) |

Without `WithRoleManagement` the RoleSet grants no roles, its Methods are not
served (`Bad_MethodInvalid`) and the Properties have the values of the
NodeSet, as in v1.42 and earlier.

#### Persisting the RoleSet

Package `server/rolestore` is a `server.RoleSetStore` on a directory: the
roles AddRole added and the Identities, Applications, ApplicationsExclude,
Endpoints and EndpointsExclude of every role that can change, the
well-known roles included. Open it before `New` and close it after the
server:

```go
st, err := rolestore.OpenDir(ctx, "/var/lib/myserver/roles", rolestore.Options{
    Owner: "urn:example:myserver", // the ApplicationUri: another owner's store is refused
})
if err != nil {
    return err
}
defer st.Close()

srv, err := server.New(
    // ... as above
    server.WithRoleManagement(server.RoleManagement{}),
    server.WithRoleSetStore(st),
)
// Register the namespaces the BrowseNames of added roles use before Start.
// The first administrator: Bad_AlreadyExists once the store has it.
err = srv.RoleSet().AddIdentity(ua.RoleSecurityAdmin.NodeID(),
    &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "secadmin"})
if err != nil && !errors.Is(err, ua.StatusBadAlreadyExists) {
    return err
}
```

| Behaviour | Detail |
|-----------|--------|
| One write per change | Every AddRole, RemoveRole, Role Method, Write of ApplicationsExclude or EndpointsExclude and `RoleSet` method that succeeds writes the roles that are not Fixed in one `StoreRoleSet`, one `fxstore.Domain.Apply` of the records that change, before it returns; the active sessions get their roles again after it |
| Busy | The store is called without a lock: the roles are read meanwhile. Changes are made one at a time; one that waits longer than `WithStoreWait` (default 10 s) for the change whose write runs fails with `server.ErrStoreBusy` (Bad_ServerTooBusy) and changes nothing, a change the store makes itself too. A store that does not return keeps the changes fenced: no timeout releases them |
| Restore | Once, at `Start` before the server listens, or at the first change through `Server.RoleSet()` before it: the stored configuration replaces that of the roles it names, and the added roles come back with their nodes, Methods and NodeIds ("A Server shall persist the identifierType and identifier NodeId elements of a Node as well as the Namespace Uri", OPC 10000-3 §5.2.2), their namespaces mapped by URI. Changes an application makes at each start are made on the restored roles (an AddRole or AddIdentity of something restored is `Bad_AlreadyExists`) |
| Fail closed | A store that cannot be loaded, a namespace the server does not have (`rolestore.ErrNamespace`), a role that is not one of the RoleSet or is Fixed, or a rule the Methods would refuse fails `Start` and every change until the restore succeeds |
| Failed write | The change is not made (the RoleSet stays as it was) and fails with `Bad_InternalError`, the error of the store in the chain; OPC 10000-18 lists no result code for it |
| Unknown outcome | The store is fenced (`Status().Fenced`) and refuses writes until `Settle`, which the next write runs first; if the write landed, `Settle` writes the roles before it back |
| Not stored | The RolePermissions of the nodes and the DefaultRolePermissions of the namespaces: they are the application's, set at each start with the NodeIds of the restored roles |
| Directory | Created 0700, the lock file and the data file 0600; group- or world-writable directories are refused; one process at a time (`fxstore.ErrLocked`). `rolestore.Open` takes any `fxstore.Store` |

---

## Complete Example

A production-ready server with security, custom namespace, and methods:

```go
package main

import (
    "context"
    "crypto/rsa"
    "crypto/tls"
    "log"
    "log/slog"
    "os"
    "time"

    "github.com/otfabric/go-opcua/server"
    "github.com/otfabric/go-opcua/ua"
)

func main() {
    // Load certificates
    tlsCert, _ := tls.LoadX509KeyPair("cert.pem", "key.pem")
    pk := tlsCert.PrivateKey.(*rsa.PrivateKey)
    cert := tlsCert.Certificate[0]

    // Configure server
    s, err := server.New(
        server.EndPoint("0.0.0.0", 4840),
        server.Certificate(cert),
        server.PrivateKey(pk),
        server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
        server.InsecureNoSecurity(),
        server.EnableAuthMode(ua.UserTokenTypeAnonymous),
        server.EnableAuthMode(ua.UserTokenTypeUserName),
        server.ServerName("My OPC-UA Server"),
        server.SetLogger(slog.New(slog.NewTextHandler(os.Stderr, nil))),
    )
    if err != nil {
        log.Fatal(err)
    }

    // Create application namespace
    ns := server.NewNodeNameSpace(s, "http://example.com/myapp")

    // Add a folder
    folder := server.NewFolderNode(
        ua.NewNumericNodeID(ns.ID(), 1000),
        "Process",
    )
    ns.AddNode(folder)

    // Add a variable
    var temperature float64 = 22.0
    tempNode := server.NewVariableNode(
        ua.NewNumericNodeID(ns.ID(), 1001),
        "Temperature",
        func() *ua.DataValue {
            return server.DataValueFromValue(temperature)
        },
    )
    ns.AddNode(tempNode)

    // Register a method (handler: ctx, objectID, methodID, args -> outputs, status)
    s.RegisterMethod(
        ua.NewNumericNodeID(ns.ID(), 1000),  // object
        ua.NewNumericNodeID(ns.ID(), 2001),  // method
        func(ctx context.Context, objectID, methodID *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
            return nil, ua.StatusOK
        },
    )

    // Start
    if err := s.Start(context.Background()); err != nil {
        log.Fatal(err)
    }
    defer s.Close()

    // Simulate data changes
    go func() {
        for {
            time.Sleep(time.Second)
            temperature += 0.1
            s.ChangeNotification(ua.NewNumericNodeID(ns.ID(), 1001))
        }
    }()

    select {}
}
```
