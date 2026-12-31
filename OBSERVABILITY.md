# Observability: otfabric/go-opcua

Logging, metrics, server diagnostics and audit events for the OPC-UA client and server.

## Logging (silent by default)

Logging uses `*slog.Logger`. **By default the library is silent**: client and
server configs use an internal discard handler whose `Enabled` method always
returns `false` (same pattern as go-mms). Nothing is written to
`slog.Default()` unless you opt in.

### Client

```go
logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
    Level: slog.LevelDebug,
}))

c, err := opcua.NewClient(endpoint, opcua.WithLogger(logger))
```

`WithLogger(nil)` restores the silent default.

### Server

```go
s, err := server.New(
    server.EndPoint("localhost", 4840),
    server.SetLogger(logger),
)
```

`SetLogger(nil)` / `WithSlogLogger(nil)` restore the silent default.

### The handler runs on a goroutine of its own

The library never calls the handler of your logger on its own goroutines or while it
holds a lock (callback isolation, [design](docs/design/callback-isolation.md) §4.3). A
log call decides from a snapshot of the handler's levels, copies the record (strings,
byte slices and other byte types such as `net.IP`, the attributes; other values are
kept as they are and are immutable once logged) and queues it for one goroutine per
logger, which calls `Enabled`, `WithAttrs`, `WithGroup` and `Handle` and formats the
attribute values. The loggers the library derives with `With` share it, and so do a
client, its secure channel and its connection: the records of one logger arrive in
order, shortly after the call. Records still queued when the process ends without
`Close` (a crash, `os.Exit`) are lost.

- The queue holds 1024 records and 1 MiB; a record that does not fit is dropped and
  counted. A handler that blocks therefore stalls only its own log output, and once the
  queue is full a log call drops its record before it builds it.
- A panic or a `runtime.Goexit` of the handler, or an error it returns, is counted,
  never logged.
- The first snapshot of levels is taken when the logger first logs; until then Info and
  above go to the queue (the handler's `Enabled` decides there) and Debug does not. The
  snapshot is refreshed when it is a second old and a record of an enabled level is
  logged: a `slog.LevelVar` you change takes effect within about a second of the next
  such record. A disabled level costs a check of the snapshot, no clock and no
  allocation.
- `Close` of the client, the server and the PubSub runtime waits at most a second for
  the queued records.
- Counters: `ResourceUsage().LogRecordsDropped` and `LogHandlerFailures` (server),
  `Client.LogRecordsDropped` and `Client.LogHandlerFailures`, and the root `Counters`
  of PubSub (`LogRecordsDropped`, `LogHandlerFailures`).

The per-message records of the hot paths (the secure-channel dispatcher, the codec)
are at Debug level; with Debug off they cost a level check. Their volume is counted by
the counters of each component ([Metrics](#metrics), [Resource limits](#resource-limits)).

### What is never logged

The AuthenticationToken of a session is a secret (Part 4 §7.35): neither client nor
server logs it, at any level, also not when it names no session. A server warning
about a request whose token names no session carries the `secure_channel_id` and
`request_id` of the request instead; a known session is named by its `session_id` or
its observation identifier ([Security events](#security-events)). Keys, passwords
and identity tokens are not logged either: the queue never retains a context, a
certificate, a TLS certificate or configuration, a private key or signer, or an identity
token (their attributes read `[redacted]`), nor more than 64 KiB of a message or string
(a stack trace or hex dump fits) or 256 bytes of a byte slice (of a longer one only its
length). Redaction looks at the value logged, not at what it holds: the library does
not log structures that hold secrets.

## Metrics

Pluggable callbacks for service-level timing:

- Client: [`ClientMetrics`](metrics.go) via `opcua.WithMetrics`, called
  synchronously on the goroutine that sends the request: it must not block.
- Server: [`ServerMetrics`](server/metrics.go) via `server.WithMetrics`,
  called after the fact, in order, on a goroutine of the server. A method
  that blocks holds up only the calls after it; beyond 4096 waiting calls
  they are dropped and counted (`Server.MetricsDropped`).

See [`examples/metrics`](examples/metrics) for a sample adapter.

| Hook | Client | Server |
|------|--------|--------|
| `OnRequest` | Before the request is sent | Before the handler runs |
| `OnResponse` | Successful round-trip | Handler returned without error and the request was audited; the response is prepared, not yet sent |
| `OnError` | Non-timeout failure | Handler returned an error (same stage as `OnResponse`) |
| `OnTimeout` | Client timeout | — |

On the server the calls change no outcome: a method that panics is recovered
and logged, and one that ends the goroutine (`runtime.Goexit`) after the
handler returned leaves the request answered and audited as handled. A
response answered later (Publish, a Write a `ValueWriter` takes) is sent after
`OnResponse`.

Absence of a metrics implementation is intentional for simple apps; attach one
only when you have a concrete consumer (Prometheus, statsd, …).

Client: `ClientMetrics` runs on the goroutine that sends the request. The
`ConnStateHandler`, the `ConnStateChan`, the `SubscriptionRecoveryHandler` and
the handler of `MonitorServerState` run in order on one goroutine of the
client that the client never waits for: it holds 64 events, a state change
replaces the one queued last (the latest state wins) and other events beyond
that are dropped, counted in the expvars `StateChangesCoalesced` and
`ObserverEventsDropped`. `Connect` and `Close` wait until the handler saw the
state they leave the client in, at most 10 s. A panic is recovered and logged
at Error with the callback name and changes nothing; a handler that ends its
goroutine (`runtime.Goexit`) is logged and the next event runs on a new one.

PubSub: `Counters.Panics` counts the application callbacks the runtime
recovered from, `Counters.CallbackExits` those that ended a goroutine of the
runtime (`runtime.Goexit`); the connection or writer group concerned shows Error
with `pubsub.ErrCallbackExited` for its RetryInterval.

## Subscription delivery (client)

`Client.Subscribe` hands notifications to the application's channel. By
default (`DeliveryBlock`) each subscription has a queue of NotificationMessages
of its own: a consumer that does not keep up holds up only its subscription,
whose publishing the client suspends on the server (SetPublishingMode) while
the queue is nearly full, and no notification is dropped in the client. If
the queue fills nevertheless, the delivery fails and the subscription is
deleted (`Subscription.DeliveryState`, `WithDeliveryHandler`). The errors that Publish responses report for a
subscription are handed to its channel one at a time, without holding up the
client: an error that arrives while one waits replaces the one waiting after
it, and `DeliveryStats().Dropped` counts those replaced. A subscription created with
`SubscriptionParameters.Delivery` `DeliveryDropNewest` or `DeliveryDropOldest`
and a positive `DeliveryQueueSize` has a bounded queue of its own, delivered by
one goroutine, which the client never waits for. `Subscription.DeliveryStats`
reports its counters: `Dropped` (the overflow policy dropped them), `Discarded`
(the subscription was cancelled, the client closed or the channel closed before
they were taken), `Delivered` and `Queued`. The first drop of a subscription is
logged at Warn, once. A notification dropped there is lost in the application
only: the client acknowledges it, does not republish it, and does not report it
as a lost NotificationMessage. An application that closes the channel of a
subscription in use (it must not) stops that subscription, with any delivery:
the client logs it at Error, once (`sub_id`, `policy`), counts the
notifications it could not deliver in `Discarded`, with `DeliveryBlock` too,
and cancels the subscription; the other subscriptions are not affected. See the
[client guide](docs/client-guide.md#delivery-to-the-channel).

## Connection and session events

`server.WithSessionObserver` reports client connections (opened, closed with
their duration), sessions (activated, closed by the client, timed out,
closed by the server) and refused requests (an untrusted certificate at
OpenSecureChannel, a refused CreateSession, a wrong password) as they happen, with the client's address and
application description: what a server logs or audits about its clients. The
callbacks are made after the event, in order, on a goroutine of the server; a
slow one holds up no client, and the calls that do not fit its bounded queue are
counted (`rejection_not_reported`, `session_event_not_reported`). See the
[server guide](docs/server-guide.md#connection-and-session-events).

## Security events

The server, the client and the PubSub runtime report typed security events to an
observer that is set with an explicit option. Nothing is reported, built or
allocated without one; the native audit events of the server
([Audit events](#audit-events)) are unchanged by it.

| Component | Option | Events |
|---|---|---|
| Server | `server.WithSecurityObserver(o, server.SecurityObserverOptions{...})` | connection accepted, closed; channel opened, renewed, refused, closed; client certificate accepted with a warning (a suppressed validation error, the cA flag TRUE); session created, activated, refused, closed; identity token rejected; each authorization decision of a request with the check that decided it; limits reached; response prepared, response sent; GetSecurityKeys of the SKS of the server; push management calls; the audit events of gdsserver and fxserver (`ReportAuditEvent`) and what the application reports with `Server.ReportSecurityEvent` |
| Client | `opcua.WithSecurityObserver(o, queueSize)` | server certificate accepted, accepted with a warning (a suppressed validation error, the cA flag TRUE), refused; OpenSecureChannel, CreateSession, ActivateSession refused; other requests refused for security reasons; notification messages lost (`Bad_MessageNotAvailable`, reconnect gaps); reverse connections refused |
| PubSub | `pubsub.WithSecurityObserver(o, pubsub.SecurityObserverOptions{...})` | received messages dropped by reason (security, unknown key, security mode, replay, sequence, version, decode, chunk), keyed by the claimed PublisherId, WriterGroupId and DataSetWriterId and the SecurityGroup; ActionRequests refused and admitted; GetSecurityKeys calls of pubsub/sks (`sks.Config.ReportTo`) |

**Delivery.** Each component delivers its events through a bounded queue
(1024 events unless set) to one goroutine of its own, in the order they happened.
The component never waits for the observer: an event that finds the queue full is
dropped and counted (`Server.SecurityEventsDropped`,
`Client.SecurityEventsDropped`, `PubSub.SecurityEventsDropped`). Close delivers what
is queued. The cost on the path that reports is building one event and a
non-blocking channel send.

**Security facts have room of their own.** The ordinary observations that a queue
carries besides the security facts (on the server the allowed decisions and the
responses that `SecurityObserverOptions` asks for, in PubSub the admitted actions)
are queued only while a quarter of the queue is free. A flood of them, or an
observer that blocks on one, never takes the room of a refusal, a limit, a session
or channel event or a change of the auditing state. Their losses are counted apart:
`Server.SecurityFactsDropped` and `PubSub.SecurityFactsDropped` count only the facts;
every event of the client is a fact (OBS-R03, `internal/secobs/queue.go`).

### Security-event capacity

OBS-R03 of otfabric/engineering policy 1.11: where a queue of the library carries
security facts or audit events together with ordinary observations, ordinary
traffic cannot take their room, and their losses are counted apart.

| Mechanism | Facts | Ordinary traffic | Admission | Losses | Tests |
|---|---|---|---|---|---|
| SecurityObserver queue (server, PubSub) | refusals, limits, session and channel events, auditing state | allowed decisions, responses, admitted actions | ordinary only while a quarter is free | `SecurityFactsDropped`, apart from `SecurityEventsDropped` | `TestReservedAdmission`, `TestReservedFlood`, `TestSecurityFactsReserved` |
| Client SecurityObserver queue | every event | none | - | `Client.SecurityEventsDropped` | `internal/secobs` |
| Event history (event recorder) | audit events | other events | a queue per class, audits first | `security_event_lost`, apart from `event_not_recorded` | `TestEventRecorder_ClassesAndCapacity` |
| Event queue of a MonitoredItem | audit events | other events | audits push out the others (Part 4 §5.13.1.5 overflow kept) | `security_event_lost`, apart from `queue_overflow` | `TestEventQueue_UnauthClass` |
| Authorization stage of a subscription (an AccessController or Guards decide) | audit events | other events | ordinary only while a quarter of the 1024 places is free | `security_event_lost`, apart from `queue_overflow`; nothing when the subscription is deleted | `TestModelJournalStageAuditReserve`, `TestReservedStage` |
| KeyPusher observers | `OnError` (failed pushes, a Store that refused) | `OnChange` | a lane of its own each: a blocked `OnChange` never holds back `OnError` | `KeyPusher.DroppedErrors`, apart from `Dropped` | `TestKeyPusherErrorLane` |
| Event queue of a PubSub DataSetWriter (PublishedEvents) | audit events, marked by an `AuditEventSource` | other events | ordinary at most three quarters of the 1000 places; a full queue loses its oldest ordinary event | `PublishedAuditEventsDropped`, apart from `PublishedEventsDropped` | `TestWriterEventQueueReserve`, `TestPubSubEventSourceMarksAudits` |

Every count is read without a callback of the application. Every queue is bounded
and adds no goroutine per event, so a flood of security facts is bounded in memory
and never makes the protocol path wait. The native audits of the server have
capacity of their own (`WithMaxAuditsInFlight`) and are never dropped for the bound
of the events.

**Auditing state.** `Server.AuditingStatus` says whether every audit OPC 10000-4 §6.5
requires was generated: `complete`, `degraded` while requests that fail before they
are admitted exceed `WithUnauthenticatedAuditRate` and are counted instead, `lost`
once some were not generated, with the count per class. Each change is an Error log
line and a `SecurityAuditing` event; `ResourceUsage.Auditing` has the state.

**Cyclic paths.** The PubSub receive path only counts: a drop or a refused Action
adds one to a counter of its (kind, reason, keys) and one event per key, with
`Count` and `Since`, is reported every `FlushInterval` (10 s) and at Close; keys
beyond `MaxKeys` in an interval are counted under `DropUnkeyed`. The sampling and
the event delivery of the server report no decisions: they are not requests of a
client.

**Decisions.** The server reports each refusal of an operation of a request with
the check that decided it (`DecisionDiagnostics`, `DecisionRolePermissions`,
`DecisionMandated`, `DecisionAccessController`, `DecisionGuard`) and, with
`SecurityObserverOptions.Decisions`, each operation of Read, Write,
HistoryRead, HistoryUpdate, Browse and Call that every check allowed
(`DecisionAllowed`). What the address space refuses after the decision points
(`UserAccessLevel`, `UserWriteMask`, a node that does not exist) is
`DecisionMandated` too, and never `DecisionAllowed`. `SecurityObserverOptions.Responses` adds
`SecurityResponsePrepared` (the stage of `ServerMetrics.OnResponse`) and
`SecurityResponseSent` (the response was written to the connection, or handed to
the HTTP request of opc.https) for every request.

**Correlation keys** (`server.SecurityKeys`, `opcua.ClientSecurityKeys`,
`pubsub.SecurityKeys`):

| Key | Scope and uniqueness |
|---|---|
| `Connection` | the transport connection of opc.tcp and opc.wss: unique among the connections of the process while it runs; set on connection and channel events; 0 for opcua+uajson and opc.https |
| `SecureChannelID` | the SecureChannelId: unique among the open channels of the server; may be used again after the channel ended |
| `TokenID` | the SecurityToken of the channel; a renewal gives a new one, so with `SecureChannelID` it names a generation of the keys |
| `Session` | an observation identifier: unique among the sessions of the process, never reused, unrelated to the SessionId and the AuthenticationToken, and no credential. Server and client number their sessions apart |
| `RequestID` | the RequestId of the request on its channel: unique among the requests in flight on the channel |
| `RequestHandle` | chosen by the client: unique only as far as the client makes it so, at best among the requests of its session |
| `SubscriptionID` | the subscription, unique in its server while it exists |
| PubSub `PublisherID`, `WriterGroupID`, `DataSetWriterID` | what the message claims, verified only as far as its security was; the two ids are unique per PublisherId. `SecurityGroupID` is the group whose keys verified the message, or the one the reader requires |

No event carries a key, a password, an identity token, the AuthenticationToken or a
certificate; a certificate is named by its thumbprint. The observer cannot change an
outcome ([SECURITY.md](SECURITY.md#security-observations)).

## Server diagnostics

The server keeps the OPC UA diagnostics of Part 5 §6.3.3 live under
`Server.ServerDiagnostics`: ServerDiagnosticsSummary (sessions,
subscriptions, rejected requests, timeouts), the sampling interval,
subscription, session and session security diagnostics arrays, and a
SessionDiagnosticsObject per session. Any OPC UA client can read them; in
process use `Server.ServerDiagnosticsSummary()`. `server.WithServerDiagnostics(false)`
starts with them off, and EnabledFlag (writable by SecurityAdmin and
ConfigureAdmin) switches them at run time. SessionAbortCount counts the
sessions "closed due to errors" (Part 5 §12.9): those the server closes after
too many refused user identity tokens in a row.

The client reads them with typed helpers (`Client.ServerDiagnosticsSummary`,
`SessionDiagnostics`, `SubscriptionDiagnostics`, ...). `opcua.ReturnDiagnostics(mask)`
asks the server for DiagnosticInfos on every request; a request the server
rejects then fails with an `*opcua.ServiceError` that carries the resolved
diagnostic. See the [server guide](docs/server-guide.md#server-diagnostics)
and the [client guide](docs/client-guide.md#server-diagnostics).

PubSub has its own diagnostics objects (Part 14 §9.1.11): `PubSub.Diagnostics`
and, in a server, the PublishSubscribe information model. See
[PubSub](docs/pubsub.md).

## Resource limits

`Server.ResourceUsage()` returns what the server holds of the resources its
limits bound, and how often each limit was reached since the server was
created. It is cheap and safe to call at any time, also from the callback
below.

| Gauge | What it counts |
|---|---|
| `SecureChannels` | SecureChannels of `opc.tcp`, `opc.wss` and reverse connections (`WithMaxConnections`) |
| `HTTPSConnections`, `UAJSONConnections` | Connections of `opc.https` and of `opcua+uajson` (`WithMaxConnections` each) |
| `Sessions`, `UnactivatedSessions` | Sessions (`WithMaxSessions`), and those not activated yet |
| `QueuedPublishRequests` | Publish requests waiting in the queues of the sessions |
| `RequestsInFlight`, `RequestBytesInFlight` | Requests of all transports received and not answered yet (`WithMaxRequestsInFlight`), and about the memory they take, decoded or being decoded (`WithMaxRequestBytesInFlight`) |
| `Subscriptions`, `OrphanedSubscriptions` | Subscriptions (`WithMaxSubscriptions`), and those whose session has ended |
| `MonitoredItems` | Monitored items of all subscriptions (`WithMaxMonitoredItems`) |
| `QueuedBytes`, `QueuedBytesLimit` | About how many bytes the subscriptions hold together (queues, items, messages kept for Republish, also of subscriptions whose session ended), and `WithMaxQueuedBytes` |
| `BrowseContinuationPoints`, `QueryContinuationPoints`, `HistoryContinuationPoints` | Continuation points of all sessions |
| `ContinuationPointBytes` | About how many bytes the Browse and Query continuation points hold together |

`ResourceUsage.Rejected` counts, by `server.LimitKind`, every refused or
dropped thing (a CreateMonitoredItems request with 10 refused items counts
10). It has every kind and is a copy.

| `LimitKind` | Counted when |
|---|---|
| `connection_refused` | A new connection is refused at `WithMaxConnections` (`opc.tcp`, `opc.wss`: Bad_TcpServerTooBusy) |
| `connection_evicted` | A connection without a session, or without a request, is closed to make room |
| `session_rejected` | CreateSession fails with Bad_TooManySessions |
| `session_reclaimed` | An activated session whose SecureChannel is gone is closed to make room for a new one |
| `pending_session_evicted` | A session that was not activated is closed to make room for a new one |
| `subscription_rejected` | CreateSubscription, or a TransferSubscriptions result, is Bad_TooManySubscriptions |
| `monitored_item_rejected` | A CreateMonitoredItems item is Bad_TooManyMonitoredItems |
| `triggering_link_rejected` | A SetTriggering request is Bad_TooManyOperations: its subscription would have more links than `WithMaxTriggeringLinksPerSubscription`; once per link it would have added |
| `continuation_point_rejected` | A Browse or HistoryRead operation is Bad_NoContinuationPoints, or a QueryFirst is Bad_OutOfMemory because its continuation point does not fit the memory limits |
| `continuation_point_evicted` | A continuation point of an earlier request of the session is freed for a new one |
| `publish_request_evicted` | A queued Publish request is answered Bad_TooManyPublishRequests to make room |
| `queue_overflow` | A monitored item queue drops a notification (as MonitoringQueueOverflowCount and EventQueueOverflowCount count it), or the events sent on `EventNotifyChannel` drop their oldest |
| `queue_starved` | A data item reports Bad_OutOfMemory: the queue budget (`WithMaxQueuedPerSession`) has no room for the value |
| `retransmission_discarded` | The retransmission queue of a session drops an unacknowledged NotificationMessage |
| `request_refused` | A request on `opc.https` or `opcua+uajson` is refused before it is served: HTTP 503 (too many being read), HTTP 413 (body above 2 MiB), Bad_ResourceUnavailable (too many of its client wait) |
| `file_handle_rejected` | Open of a FileType object fails with Bad_TooManyOperations (`FileConfig.MaxHandles`) |
| `admission_rejected` | CreateSubscription, an item of CreateMonitoredItems, or a SetTriggering request that adds links (once per link), is Bad_OutOfMemory: the memory of the subscriptions (`WithMaxQueuedBytes`) is used up |
| `request_backpressure` | A request waits before it is served because the requests in flight of the server reached `WithMaxRequestsInFlight` or `WithMaxRequestBytesInFlight`; its connection is not read meanwhile. Nothing is refused, but on `opc.https` after 10 s (HTTP 503) |
| `handshake_delayed` | An OpenSecureChannel, TLS handshake, CreateSession or ActivateSession waited for a token of `WithHandshakeRate` and then went ahead (a renewal that waited 10 s in vain too) |
| `handshake_refused` | One of them found no token in time: OpenSecureChannel `Bad_TcpServerTooBusy`, the TLS handshake failed, CreateSession or ActivateSession `Bad_ResourceUnavailable` |
| `audit_aggregated` | A request made before authentication (a refused OpenSecureChannel, a None OpenSecureChannel and its end, a CreateSession or refused ActivateSession on a None channel) was beyond `WithUnauthenticatedAuditRate`: it is in a summary audit event, not audited one by one |
| `unauthenticated_refused` | Such a request was refused for it: a None channel closed after its OpenSecureChannel response, or after 4 refused CreateSession or ActivateSession requests |
| `event_not_recorded` | An event that is not an audit event did not reach the event history: its queue was full, or the provider failed |
| `security_event_lost` | An audit event did not reach the event history, or a monitored item's full event queue discarded it; counted apart from the other events |
| `event_history_abandoned` | A call of the `EventHistoryProvider` did not return within 5 s; the server stopped waiting for it |
| `rejection_not_reported` | An `OnRejected` report was not made: its lane was full |
| `session_event_not_reported` | A call of the `SessionObserver` was not made: 64 of them already waited for one that did not return |
| `session_source_refused` | CreateSession failed with Bad_TooManySessions: its source had `WithMaxSessionsPerSource` sessions and none could make room |
| `subscription_source_refused` | CreateSubscription, or a TransferSubscriptions result, is Bad_TooManySubscriptions: the source has `WithMaxSubscriptionsPerSource` subscriptions |
| `monitored_item_source_refused` | A CreateMonitoredItems item is Bad_TooManyMonitoredItems, or a TransferSubscriptions result Bad_TooManySubscriptions: the source has `WithMaxMonitoredItemsPerSource` monitored items |
| `continuation_point_source_refused` | A Browse operation is Bad_NoContinuationPoints, or a QueryFirst Bad_OutOfMemory: the source holds `WithMaxContinuationPointBytesPerSource` |
| `file_handle_source_refused` | Open of a FileType object fails with Bad_TooManyOperations: the source has `FileConfig.MaxHandlesPerSource` handles of it |
| `admission_source_refused` | As `admission_rejected`, or a TransferSubscriptions result is Bad_OutOfMemory: the source has used up `WithMaxQueuedBytesPerSource` |
| `connection_source_refused` | A connection was refused: its source had `WithMaxConnectionsPerSource` connections and none could make room (`Bad_TcpServerTooBusy` on opc.tcp and opc.wss) |

To be told as it happens, give `server.WithMetrics` a value that also
implements `server.ResourceMetrics`:

```go
type metrics struct{ /* ServerMetrics methods */ }

func (m *metrics) OnLimit(kind server.LimitKind, transport string) {
    limitsHit.WithLabelValues(string(kind), transport).Inc()
}
```

`OnLimit` is called once per refused or dropped thing, after the fact: the
server decides and counts under its locks, then tells `OnLimit` on a goroutine
of its own, never on the goroutine that reached the limit (a connection, a
request, the publishing of a subscription, the sampler) and never with a lock
of the server held. When `OnLimit` runs, the refusal is made,
`ResourceUsage().Rejected` already counts it, and the response with the
refused status may have been sent; what it reads of the server is the state
at that later moment. The calls come one at a time, in the order the limits
were reached, and may come after `Server.Close` returned for limits reached
before it. `OnLimit` may call any method of the server.

`transport` is `opc.tcp`, `opc.wss`, `opc.https` or `opcua+uajson` for
`connection_refused`, `connection_evicted`, `request_refused` and
`request_backpressure`, and for `handshake_delayed` and `handshake_refused` of
OpenSecureChannel and TLS handshakes; empty otherwise, also for those of
CreateSession and ActivateSession. A `ServerMetrics` without `OnLimit` works
as before.

`OnLimit` should return promptly. While it does not, the server goes on and
up to 1024 reports wait for it (a report is the calls of one kind reached one
after the other); the calls beyond them are not made and are counted by
`Server.LimitReportsDropped`, while `Rejected` counts every limit. A panicking
`OnLimit` is recovered and logged; one that ends its goroutine
(`runtime.Goexit`) is logged, and another goroutine makes the next calls. A
server that reaches no limit has no goroutine for `OnLimit`.

Not counted: the handshakes of a listener that `uacp` closes at its own
limit, and the chunks and partial messages `uasc` refuses; both close the
connection.

## Audit events

`server.WithAuditing(true)` (or `Server.SetAuditing` at run time) makes the
server report audit events (Part 5 §6.4.3): an AuditConditionEventType subtype
for every call of a condition method (Part 9 §5.10), the audit events of the
SecureChannel and Session service sets and of refused certificates (Part 4
§6.5.5, §6.5.6; see the
[server guide](docs/server-guide.md#security-audit-events)), the audit events of the
GDS NodeSet when a `gds/gdsserver` Global Discovery Server is attached, and
the events the application reports with `Server.ReportAuditEvent`. They carry
the user and the arguments of the call, so only sessions with the
ReceiveEvents permission of the event type receive them, which namespace 0
grants to SecurityAdmin, and that an `EventAccessController` allows. A
client reads them with an event subscription (`opcua.NewAuditConditionEventFilter`,
`ParseAuditConditionEvent`) and tags its own calls with `opcua.WithAuditEntryID`.
