# go-opcua Releases

## v1.60.0

**Date:** 2026-12-11
**Previous release:** v1.59.2

The audits of the server (OPC 10000-4 §6.5) have capacity of their own, reserved before a
request is admitted, and the server says when it could not generate all of them
([design](docs/design/callback-isolation.md) §7.3, WS2b-2). The security facts of the
SecurityObserver queues have room that ordinary observations cannot take (OBS-R03). See
[upgrading](docs/upgrading.md#to-v1600).

### Added

- server: `WithMaxAuditsInFlight` (default 65536). While auditing is on, a request of an
  audited service (Write, Call, HistoryUpdate, the NodeManagement services,
  TransferSubscriptions and the session services) reserves, before its handler starts, the
  audit records it can generate: one for each operation (two for each method of a Call), one
  for the request, and the certificate audits of the session services. Past the limit it
  waits, with the fair share of `WithMaxRequestsInFlight`, and is not refused. The audits no
  request makes (the end of a channel or a session, actions of the server on a Condition, the
  requests that fail before admission) never wait; they count against the limit.
  `ResourceUsage.AuditsInFlight` counts the reserved records and those that wait for the event
  queues; while a request runs, its reservation and the records it generated both count, so
  the count is an upper bound.
- server: `Server.AuditingStatus`, `AuditingState` (`complete`, `degraded`, `lost`) and
  `ResourceUsage.Auditing`. A request that fails before it is admitted and exceeds
  `WithUnauthenticatedAuditRate` is counted as lost when it comes: a summary is not its audit
  (OPC 10000-4 §6.5). The state is `degraded` while such requests are counted and `lost`
  after the window of their summary; audits that `Close` could not deliver count as
  `shutdown`. The counts never reset and the state never returns to `complete`. Each change is
  an Error log line and a `SecurityAuditing` event, in the order of the changes.
- server: `Server.SecurityFactsDropped`; pubsub: `PubSub.SecurityFactsDropped`. The security
  facts lost by the observer queue, apart from the ordinary observations.

### Changed

- server: an audit the server generates itself is not dropped for the bound of the
  undelivered events (v1.59.0); the audits of `ReportAuditEvent` are events of the application
  and stay within it. An event queue of a MonitoredItem still overflows as Part 4 §5.13.1.5
  says.
- server, pubsub: the ordinary observations of a SecurityObserver queue (on the server an
  allowed `SecurityDecision`, `SecurityResponsePrepared` and `SecurityResponseSent`, in PubSub
  `SecurityActionAdmitted`) are queued only while a quarter of the queue is free; the rest is
  kept for the security facts. `SecurityEventsDropped` still counts every loss.
- server: `Close` reports the summaries of the audits not generated one by one before the
  event journal closes, so they are delivered.

### Tests

- `TestAuditReservation`, `TestInflightAuditBackpressure`, `TestInflightRequestsAudits`,
  `TestAuditingState`, `TestAuditingStateNoAuditing`, `TestJournalNativeAudits`,
  `TestApplicationAuditBound`, `TestOrdinarySecurityEvent`, `TestAuditReservationAuditing` and
  `TestAuditingShutdownKeepsDegraded`, `TestJournalNativeAuditPanics` and
  `TestJournalExpiredWithoutAudits` (`server`): the reservation of each service and none
  without auditing, back pressure on the audit records, the states and their events, no loss of
  a native audit for the bound of the events, losses at Close counted without ending the
  degraded state, capacity released when a delivery panics, and a fact admitted and delivered
  through a flood with the observer blocked.
- `TestReservedAdmission`, `TestReservedFlood` and `TestReservedDeliveryAndClose`
  (`internal/secobs`): ordinary observations stop at the reserve, also from concurrent pushers
  with the observer blocked; a fact takes it; the facts are delivered in order after a flood;
  Close delivers what is queued and counts later pushes in their class.
  `TestOrdinarySecurityEvent` and `TestSecurityFactsReserved` (`pubsub`).

---

## v1.59.2

**Date:** 2026-12-11
**Previous release:** v1.59.1

### Fixed

- server: an event delivered while `EnableEventHistory` ran could still be recorded in the
  history although it was committed before: the position from which the history keeps events is
  now set before the notifier is marked historizing. Enabling the history of a notifier again
  (for example to make it writable) keeps the events committed since it was first enabled.

### Tests

- `TestEventJournalHistoryEnabledAgain` (`server`): enabling the history again keeps its events.

---

## v1.59.1

**Date:** 2026-12-11
**Previous release:** v1.59.0

### Fixed

- server: the event history of a notifier (`EnableEventHistory`) and a PubSub subscription to the
  events of a notifier keep the events committed after they were enabled, and no longer an event
  committed before and delivered later. In v1.59.0 an event of a Condition reported while the
  application set up its address space could be recorded in a history enabled after it.

### Tests

- `TestEventJournalHistoryEnabledLater` (`server`): no event of before its enabling in the
  event history or a PubSub subscription.

---

## v1.59.0

**Date:** 2026-12-11
**Previous release:** v1.58.0

Every event of the server is delivered after its commit, in commit order, with no library lock
held: the events of Conditions, audits, the events of the application and ConditionRefresh join
the model change events of v1.58.0 ([design](docs/design/callback-isolation.md) §6.6, WS2b). See
[upgrading](docs/upgrading.md#to-v1590).

### Breaking

- server: `Server.ReportEvent`, `Server.EmitBaseEvent`, `Server.ReportAuditEvent`, the events of
  Conditions and alarms (Part 9), the audit events of the server (Part 4 §6.5) and the events of
  a ConditionRefresh (Part 9 §5.5.7) are delivered by the dispatcher of the server after the call
  that made them returned, no longer on the goroutine of the caller while it held the locks of the
  Condition. They are delivered in the order they were committed, with the model change events;
  a ConditionRefresh never overtakes an event of a Condition committed before it. `ReportEvent`
  and `EmitBaseEvent` deliver a copy of the event (its Fields, EventID and Message), so the
  application may reuse the event right after the call.
- server: `Bad_RefreshInProgress` refuses a ConditionRefresh while the server commits the events
  of the one before, not until they are delivered: a client that calls ConditionRefresh again
  right after the call returned gets a second sequence, RefreshStart to RefreshEnd, after the
  first.

### Changed

- server: undelivered events are bounded (65536 events, 64 MiB, those being delivered
  included). An event past the bound is not kept: each MonitoredItem that would receive it gets
  an overflow of its event queue (`EventQueueOverflowEventType`, Part 4 §5.13.1.5) once, after
  the events committed before it, and the loss is counted. Model changes keep
  their own bounds and merge as in v1.58.0; their merged update takes the place of the last one it
  merges, so no event is delivered before its commit.
- server: with an `AccessController` or guards configured, every event, a ConditionRefresh
  included, is decided on the authorization stage of the subscription, as model change events are
  since v1.58.0.
- server: an executor worker of the server that waited 2 seconds without work ends; a server
  without application decisions to make holds no such goroutine.

### Fixed

- server: a MonitoredItem of events gets the events committed after it was created, or after it
  was enabled again (Part 4 §7.23), and no longer an event committed before and delivered later.
  In v1.58.0 a model change made just before CreateMonitoredItems could reach the new item.

### Tests

- `TestEventJournalOrder`, `TestEventJournalCompressionKeepsEvents`, `TestEventJournalOverflow`,
  `TestEventJournalClosed`, `TestEventJournalRefreshOrder`, `TestEventJournalStaged`,
  `TestEventJournalReentrant`, `TestEventJournalItemCreatedLater`,
  `TestEventJournalItemEnabledLater`, `TestEventJournalOwnsEvents`,
  `TestEventJournalClosedStage` and `TestEventJournalCommitWaitBounded` (`server`): commit order
  with model changes, events kept in place when model changes merge, overflow past the bound in
  order and once, no delivery after Close, refresh ordered after the events before it, decisions
  on the stages, no wait of the dispatcher for itself, no event of before its creation or its
  enabling for an item, a copy of the application's event, no overflow for a deleted
  subscription, and a bounded wait of the tests.
- `TestWorkerIdleEnds` and `TestWorkerIdleWhileAssigned` (`internal/callback`): an idle worker
  ends, one that is assigned an execution does not.
- The tests of the `server` package read the events of a change right after it: a commit waits
  for its delivery there (`waitForCommits`, set by their `TestMain` only).

---

## v1.58.0

**Date:** 2026-12-11
**Previous release:** v1.57.3

Model change events are committed in order and delivered after the change, with no library lock
held: the first step of moving application code out of the server's locks
([design](docs/design/callback-isolation.md) §6, WS2a). See [upgrading](docs/upgrading.md#to-v1580).

### Breaking

- server: GeneralModelChangeEvents (Part 3 §9.32.4), SemanticChangeEvents (§9.33) and the
  ModelChangeEvents of Views (§9.32.3) are delivered after the change by a dispatcher of the
  server, in the order the changes were committed, and no longer on the goroutine that changed
  the address space while it held the lock of the change. An event can reach a MonitoredItem
  after the call that made the change returned.
- server: the value function of a NodeVersion or ConfigurationVersion Property that the
  application set with `SetValueFunc` is the application's: the server no longer calls it to
  compute the next version, nor replaces it. The versions the server set itself advance as before.

### Changed

- server: the changes waiting for the dispatcher are kept within bounds (1024 updates, 65536
  changes, 16 MiB), besides the batch it is delivering. At a bound the server merges them into one update per source, the verbs of a Node
  ORed; past the bounds each source gets a BaseModelChangeEvent without Changes (Part 3 §9.32.5),
  which tells a client to read the address space again. No change is lost: an update that fails
  after its commit is still delivered, and so is every later one.
- server: with an `AccessController` or guards configured, the decision on which sessions
  receive a model change event runs on a stage of the subscription (`internal/callback`), with
  an execution limit of 5 seconds. A decision that waits delays that subscription only, while
  fewer than 16 decisions wait at once: the dispatcher, the other subscriptions and the changes
  go on. A decision that does not return within the limit, or returns after the subscription was
  deleted, denies the event. An event the stage cannot take because its queue is full counts as
  lost for the MonitoredItem, as an overflow of its queue; the events still queued when the
  subscription is deleted or the server closes are dropped.
- server: `Server.Close` hands the changes committed before it to the event history and PubSub
  within 5 seconds, after the subscriptions are closed; later changes are dropped.

### Tests

- `TestModelJournalOrder`, `TestModelJournalNoLostSequence`, `TestModelJournalCompression`,
  `TestModelJournalDegrade`, `TestModelJournalControllerBlocks`,
  `TestModelJournalDecisionTimesOut`, `TestModelJournalHistoryFails`,
  `TestModelJournalDispatcherExits`, `TestModelJournalMerge`, `TestModelJournalCloseBound`,
  `TestModelJournalStageFull`, `TestModelJournalClose` and `TestModelJournalNoGoroutine`
  (`server`): commit order, no lost update after a failure of an update, of the history or of
  the dispatcher, merging and degrading at the bounds per source, a decision that waits holds up
  only its subscription and denies at its limit, delivery at Close, and no dispatcher without
  changes.
- `TestNodeVersionValueFails` and `TestConfigurationVersionValueFails` (`server`): an
  application's value function of a version Property is neither called nor replaced.

---

## v1.57.3

**Date:** 2026-12-10
**Previous release:** v1.57.2

An operation on a node that is deleted while the operation is decided or carried out has the
status the service has for a node that does not exist, not `Bad_UserAccessDenied`, as a Read has
since v1.57.2. No API changes.

### Fixed

- server: a node deleted after the access decision of an operation, with no other node in its
  place, refused the operation with `Bad_UserAccessDenied`, as if the session had been denied it.
  The operation now has the status of the service for a node that does not exist, for every user:
  - `Bad_NodeIdUnknown` for Write (Part 4 §5.11.4.4), HistoryRead (§5.11.3.4) and HistoryUpdate
    (§5.11.5.4) of values and events, the samples of data MonitoredItems, the values of a Query,
    BrowseNext and DeleteNodes (§5.8.4.4), and for `Server.WriteValue`, `UpdateValue` and
    `ReadValue`; this covers the Write of an index range, whose current value is read first, the
    deferred write of a `ValueWriter`, and the values an update replaces or deletes, which are read
    for the audit first;
  - `Bad_ParentNodeIdInvalid` for the parent of AddNodes (§5.8.2.4);
  - `Bad_SourceNodeIdInvalid` and `Bad_TargetNodeIdInvalid` for AddReferences and
    DeleteReferences (§5.8.3.4, §5.8.5.4).
  DeleteNodes with `deleteTargetReferences` is Good, not `Uncertain_ReferenceNotDeleted`, when the
  node at the other end of a Reference is deleted meanwhile: no end of the Reference is left.
  Nothing is written, changed or returned of the node, as before; a node that another node
  replaced meanwhile is still `Bad_UserAccessDenied`. Browse, TranslateBrowsePathsToNodeIds, Call
  and event delivery already decided again, and see the node gone.

### Tests

- `TestWriteOfNodeDeletedWhileDecided`, `TestMayStillWriteDeleted`,
  `TestHistoryReadOfNodeDeletedWhileRead`, `TestHistoryUpdateOfNodeDeletedWhileRead`,
  `TestMonitoredItemOfNodeDeletedWhileDecided`, `TestNodeManagementOfNodeDeletedWhileDecided`,
  `TestQueryOfNodeDeleted`, `TestBrowseNextOfNodeDeleted` and `TestValueOfNodeDeletedWhileDecided`
  (`server`): a node deleted while the operation is decided or carried out gives the status for a
  node that does not exist, a replaced one `Bad_UserAccessDenied`, and nothing is written, changed
  or read.
- `TestBrowseAndCallOfAddedNodes` (`server`): Browse, TranslateBrowsePathsToNodeIds and Call of a
  node that does not exist are refused before the AccessController is asked, so no decision about
  no node lets one added later through; a Browse target added while it is decided about is decided
  about again and returned.

---

## v1.57.2

**Date:** 2026-12-10
**Previous release:** v1.57.1

A Read of a node that is deleted while the Read is decided is `Bad_NodeIdUnknown`, not
`Bad_UserAccessDenied`. No API changes.

### Fixed

- server, Read (Part 4 §5.11.2.4, Table 179): a node deleted between the access decision of a
  Read and the Read itself, with no other node in its place, was refused with
  `Bad_UserAccessDenied`, as if the session had been denied it; it is now `Bad_NodeIdUnknown`,
  the result of a Read of the node once it is deleted, for every user. The window exists also
  with the `DefaultAccessController`: an application that removes nodes while clients read them,
  such as the objects of a removed PubSub component and their Diagnostics, hit it
  (`TestChaosDiagnostics` in `chaos/pubsub`). Nothing of the node is returned, as before; a node
  that another node replaced meanwhile, and every other change that overtakes a decision, is
  still `Bad_UserAccessDenied` (v1.54.2). docs/security.md describes the binding of decisions.

### Tests

- `TestPubSubDiagnosticsReadWhileRemoved` (`server`): the Read of the StateError, DiagnosticsLevel
  and TotalError Variables of the Diagnostics of a PubSub connection that is removed while the Read
  is decided is `Bad_NodeIdUnknown` for each. `TestReadOfNodeDeletedWhileDecided` and
  `TestHoldsForRead`: a node deleted, replaced, deleted and added again, or added where there was
  none while a Read is decided, and a closed session.

---

## v1.57.1

**Date:** 2026-12-10
**Previous release:** v1.57.0

The interop suite runs against opcua-interop v0.26.0, with new evidence against UA-.NETStandard
2.0.3. No library changes.

### Tests

- Interop: the adapter images are those of opcua-interop v0.26.0, each pinned by the digest of
  its manifest (UA-.NETStandard 2.0.3, node-opcua 2.192.0 and opcua-asyncio 2.2.0 unchanged);
  INTEROP.md names the current peer versions.
- UA-.NETStandard 2.0.3 compares the serverEndpoints of CreateSession with GetEndpoints (Part 4
  §5.7.2.2): the .NET client accepts the go-opcua server over opc.tcp None and Basic256Sha256
  SignAndEncrypt, opc.https and opc.wss (`TestGoServer_DotnetClient_VerifyServerEndpoints`),
  and the go-opcua client accepts the .NET server (`TestDotnetServer_VerifyServerEndpoints`).
- X.509 user identity tokens both ways, over Basic256Sha256 and Aes256_Sha256_RsaPss
  SignAndEncrypt: the go-opcua client with the .NET server and the .NET client with the go-opcua
  server; an untrusted user certificate is `Bad_IdentityTokenRejected` at both servers (Part 4
  §5.7.3.3).
- Ledger: capabilities `session.verify-server-endpoints`, `security.x509-user-token.valid` and
  `security.x509-user-token.untrusted` in every ledger.

---

## v1.57.0

**Date:** 2026-12-10
**Previous release:** v1.56.0

Specification corrections found by comparing with UA-.NETStandard 2.0.3: the endpoint check of
the client, the client nonce, FindServersOnNetwork paging, GDS certificate requests, the
AddReferences data model and TrimmedString; a bound on triggering links; UrisVersion and the
EventFilter capabilities. Several services now refuse requests they accepted before; each refusal
is one the cited clause requires, and there is no option to restore the old behaviour.

### Changed

- Client, CreateSession (Part 4 §5.7.2.2): the client compares only the endpoints of its
  channel's transport profile in the GetEndpoints and CreateSession lists, so a server that lists
  opc.https or opc.wss endpoints only in one of them is accepted. It no longer compares the
  server certificates of the endpoints: "Only the recommended parameters shall be verified by the
  Client", and the certificate is not one of them. The certificate of the chosen endpoint is still
  checked against the channel (docs/security.md).
- Server, CreateSession: a clientNonce shorter than 32 or longer than 128 bytes is
  `Bad_NonceInvalid` (Part 4 §5.7.2.2, §5.7.2.3). Over a channel with SecurityMode None a null
  nonce is accepted, a library interpretation that matches the client's handling of a null
  ServerNonce there.
- Server, FindServersOnNetwork: the records after `startingRecordId` are returned, not that one
  as well (Part 4 §5.5.3.2), and record ids count from 1. A client pages with the id of the last
  record it has; `FindServersOnNetworkWithFilter` documents this. open62541 1.5.10 still returns
  the start record (docs/interop-gaps.md); the paging loop of the client guide skips it.
- GDS, FinishRequest: "the Client Certificate shall be the same as the one used to call
  StartSigningRequest or StartNewKeyPairRequest" (Part 12 §7.9.5). A request records the SHA-256
  digest of the application certificate of its SecureChannel in the new field
  `gdsserver.Request.ClientCertificateHash`; FinishRequest with another certificate, or none, is
  `Bad_UserAccessDenied` and changes nothing.
  - Requests stored by an earlier version have no digest and can no longer be finished; `Attach`
    logs them. Make them again.
  - A session over opc.https, whose channel has no certificate, can no longer start a
    certificate request (`Bad_UserAccessDenied`): §7.2 identifies the application by the
    certificate of its SecureChannel.
  - A custom `Store` must keep the new field.
- GDS, `Config.SelfAdmin` is asked only about certificates the GDS did not issue: a certificate
  the GDS issued to the application and revoked, or one a CA of the GDS revoked, never manages the
  application (Part 12 §7.2).
- Server, AddReferences between two Nodes of the server checks the NodeClasses of the ends
  against Part 3 §7 (§7.3, §7.7, §7.8, §7.10, §7.12, §7.13), for each subtype of the
  ReferenceType too: `Bad_ReferenceNotAllowed` (Part 4 §5.8.3.4), and a hierarchical Reference of
  a Node to itself `Bad_InvalidSelfReference`. An added HasTypeDefinition still replaces the
  default type definition of `NewFolderNode` and `NewVariableNode`.
- Server, Write and Call: a TrimmedString (or a subtype) with leading or trailing whitespace is
  `Bad_TypeMismatch`, also as an element of an array (Part 5 §12.43). The clause allows trimming
  instead; the server refuses, so it never keeps a value the client did not send.
- Server, SetTriggering: the triggering links of a subscription are bounded by the new
  `WithMaxTriggeringLinksPerSubscription`; the default is four per monitored item that
  `WithMaxMonitoredItemsPerSubscription` allows (40000). A request beyond the bound is refused as
  a whole with `Bad_TooManyOperations` (Part 4 §5.13.5.3), and one that adds links while the
  memory of the subscriptions is used up with `Bad_OutOfMemory`; neither changes a link. Links
  count towards `WithMaxQueuedBytes`, and deleting a monitored item now also frees the links to
  it. The counter `LimitTriggeringLinkRejected` (`triggering_link_rejected`) counts refused links.

### Added

- Server Object `UrisVersion` (Part 5 §6.3.1, a VersionTime of Part 4 §7.43): the time of the
  first Start, raised when a namespace or a server is added to NamespaceArray or ServerArray,
  with a notification of their MonitoredItems. It is not persisted (LIMITATIONS.md).
- ServerCapabilities `MaxSelectClauseParameters` (1024) and `MaxWhereClauseParameters` (256, the
  elements of a WhereClause) carry the limits the server applies to an EventFilter (Part 5
  §6.3.2).

### Documentation

- docs/security.md: the endpoint check per transport and without certificates; the GDS request
  binding; the status of an EventFilter WhereClause beyond its limits is `Bad_EventFilterInvalid`.
- Server guide: AddReferences data model, TrimmedString, UrisVersion, the new capacities,
  FindServersOnNetwork record ids. Client guide: paging FindServersOnNetwork.

### Tests

- `TestTransports` writes and reads 200 KiB over opc.tcp, opc.wss and opc.https, several chunks
  each way.
- Unit tests for the endpoint check per transport, the nonce lengths, the record ids, the
  FinishRequest binding (both request methods, approved and waiting, earlier requests, opc.https),
  SelfAdmin with revoked issued certificates, the AddReferences data model, TrimmedString in
  Write and Call, the triggering link bound (refusal changes nothing, removal and deletion free
  links, memory accounting, out of memory), UrisVersion and the EventFilter capabilities.
- Interop against UA-.NETStandard 2.0.3: `TestDotnetServer_Transport_WSS` writes and reads 200
  KiB over opc.wss (2.0.3 sends each chunk as a WebSocket message of its own);
  `TestDotnetGDSPull_GoClient_DotnetServerRequests` checks that its GDS refuses FinishRequest
  with another client certificate and that revoking a replaced certificate is Good and listed in
  the CRL. Ledger rows for both capabilities.

---

## v1.56.0

**Date:** 2026-12-10
**Previous release:** v1.55.2

A wss-uajson client channel keeps its session on one WebSocket, with the requests multiplexed
on it (go-opcua#189). Sessions and subscriptions work with UA-.NETStandard 2.0.3 over wss-uajson.

### Changed

- Client, wss-uajson (Part 6 §7.5.2): a channel has one `opcua+uajson` WebSocket, opened by the
  first request, and the session stays on it as on the TCP connection of a secure conversation
  (Part 4 §5.7.3.1). Before, the channel pooled WebSockets with one request each and opened
  another while a Publish waited, which a server that binds a session to its WebSocket refuses
  (UA-.NETStandard 2.0.3: `Bad_SecureChannelIdInvalid`).
  - Up to 64 requests wait for their responses on the WebSocket at the same time, matched by the
    RequestHandle of the response (Part 4 §7.33); only the writes are serialised, so a waiting
    Publish holds up no Read, Write or subscription management at a server that serves the
    requests of a WebSocket concurrently. A request beyond 64 waits for a free slot, within its
    context and timeout.
  - A request given up by its context or timeout keeps its RequestHandle until its late response
    comes and is dropped, so that the response cannot answer another request. Requests that
    share a handle of `opcua.WithRequestHandle` are sent one after the other; `Client.Cancel`
    reaches the one the server has. When every slot waits for a response to a request given up,
    the WebSocket ends.
  - The end of the WebSocket (closed, a failed or late write, a response over
    `uasc.MaxWebSocketJSONMessageSize`, a response without a RequestHandle while several requests
    wait) fails the requests waiting on it, which are not sent again, and the channel: the client
    recovers with a new channel and activates the session on it. A response over the size limit
    is therefore a lost connection now (it still wraps `errors.ErrMessageTooLarge`). A response
    naming no waiting request is dropped and logged.
  - A server that serves the requests of a WebSocket one after the other, as UA-.NETStandard
    2.0.3 does, answers a request sent while Publish requests wait only after them. The
    multiplexing cannot remove that wait; the interop test logs it. With one subscription
    (publishing interval 200 ms, keep-alive count 5) ten Reads took 1.5 ms to 2.0 s, 1.6 s on
    average, in the interop run of go-opcua#191 (docs/interop-gaps.md).

### Documentation

- Server guide: all `opcua+uajson` WebSockets share one virtual SecureChannel, so a session may
  use several of them without an ActivateSession; recorded as a library interpretation with Part
  4 §5.7.3.1, Part 6 §7.4.1 and §7.5. Client guide, architecture and interop gaps describe the
  one WebSocket of a channel and the 2.0.3 server's serial handling.

### Tests

- `uasc`: a waiting Publish does not hold up Read, Write, CreateMonitoredItems,
  ModifySubscription or DeleteMonitoredItems; responses out of order; a request given up keeps
  its handle (with a shared application handle) while others go on; the timeout; the loss of
  the WebSocket with requests waiting, not resent, and no new WebSocket; the 64 request slots and
  the end when all are given up; responses with an unknown handle, without a waiting request,
  with the handle 0 to the only request and while two wait; close; one opening shared, an opening
  given up and a failed one; a failed write. Fuzz target `FuzzResponseHandle`: the RequestHandle
  the multiplexer reads is the one the decoder reads.
- `TestTransportWSSJSONOneWebSocket`: through a proxy, a session with a subscription uses one
  WebSocket; after the proxy drops it the client opens one new WebSocket, activates the same
  session on it, and the subscription goes on.
- Interop: `TestDotnetServer_Transport_WSSJSON` runs Read, Write, Browse and the subscription
  against UA-.NETStandard 2.0.3, asserts the server's binding of a session to its WebSocket, and
  logs the delay of a Read behind a waiting Publish; the go-client-to-dotnet-server row of
  `transport.wss-uajson` is verified (go-opcua#190).
- `pubsub`: `TestWriterGroupTopic` waits for the subscription of the connection before it sends
  its probes; a connection is Operational before it subscribes, and the probes could be lost.

---

## v1.55.2

**Date:** 2026-12-09
**Previous release:** v1.55.1

The interop suite runs against opcua-interop v0.25.0: UA-.NETStandard 2.0.3, node-opcua
2.192.0 and opcua-asyncio 2.2.0. No library changes.

### Tests

- Interop: the adapter images are those of opcua-interop v0.25.0, each pinned by the digest of
  its manifest; the ledgers name the release and the new peer versions.
- opcua-asyncio 2.2.0 dials for reverse connect (Part 6 §7.1.3): the Go client reads,
  subscribes and opens a Basic256Sha256/SignAndEncrypt channel over the connections the
  asyncua server opens (`TestAsyncuaServer_ReverseConnect`, `TestAsyncuaServer_ReverseConnect_Secure`).
  The secure reverse-server helper is shared with o6-python.
- opcua-asyncio 2.2.0 compares an absolute deadband with the last reported value (Part 4
  §7.22.2): the go-client-to-asyncua-server deadband case is asserted, no longer skipped.
- UA-.NETStandard 2.0.3 keeps the https-uajson mapping for the whole session
  (OPCFoundation/UA-.NETStandard#5220): `TestGoServer_DotnetClient_Transport_HTTPSJSON` asserts
  every request in JSON, and the row is verified (go-opcua#131).
- opcua-asyncio 2.2.0 fixed eight deviations of 2.1.0, and their rows are verified: IndexRange on
  Read, the status for an unknown node in Write and Browse, Browse paging with BrowseNext and its
  release, ModifySubscription, MonitoringMode Sampling and Republish of an unknown sequence
  number. SetTriggering, now reached, is served only to the asyncua Admin role
  (`Bad_UserAccessDenied`); the case skips on that status only and fails when it is served.
- Known incompatibility, go-opcua client with a UA-.NETStandard 2.0.3 server over wss-uajson,
  subscriptions only: the server binds a session to the opcua+uajson WebSocket it was activated
  on, and the client sends a request on a second WebSocket while a Publish waits.
  `TestDotnetServer_Transport_WSSJSON` asserts Read, Write and Browse, asserts the binding with a
  probe and then skips the subscription; it fails once a pinned release no longer binds. The row
  is unsupported. Part 4 §5.7.3.1 and Part 6 §7.5 leave open whether a session may use several
  such WebSockets: the client design is under review in go-opcua#189, reported upstream as
  OPCFoundation/UA-.NETStandard#5293 and tracked in go-opcua#190.

- Chaos: `TestInspectUnderFaults` counts `Bad_ResponseTooLarge` as a fault outcome. A damaged
  Hello shrinks the MaxMessageSize or MaxChunkCount the server sizes its responses by, and the
  server then aborts a large Browse response with that status (Part 6 §7.1.2.3).

### Documentation

- INTEROP.md and docs/interop-gaps.md describe the new peer versions; the UA-.NETStandard 2.0.3
  client and server cannot open a wss-uajson session with each other (opcua-interop known
  deviation `dotnet-wss-json-socket-per-request`), which go-opcua does not take part in.

---

## v1.55.1

**Date:** 2026-12-09
**Previous release:** v1.55.0

A monitored item that is enabled again reports its first sample at once (Part 4
§5.13.1.3). No API changes.

### Fixed

- server: a monitored item whose MonitoringMode SetMonitoringMode changes from
  Disabled to Sampling or Reporting takes a sample of its value at once and reports
  it as its first sample, whatever its filter: "When a MonitoredItem is enabled (i.e.
  when the MonitoringMode is changed from DISABLED to SAMPLING or REPORTING) or it is
  created in the enabled state, the Server shall report the first sample as soon as
  possible and the time of this sample becomes the starting point for the next
  sampling interval" (Part 4 §5.13.1.3). Only an aggregate item did; any other waited
  for the next change of its value, so a client that creates a triggering item
  Disabled, makes its links (SetTriggering) and then enables it, so that no first
  sample is published before the links exist, got neither the triggering item's first
  sample nor those of the items it triggers (§5.13.1.6). In Sampling mode the first
  sample is queued and, of a triggering item, triggers the items it links to. Event
  items are not sampled and are unchanged.

### Tests

- `TestSetMonitoringMode_EnabledItemReportsFirstSample`,
  `_EnabledSamplingTriggerReportsLinked` and `_EnabledSampleStartsInterval` (`server`)
  and `TestMonitoredItem_TriggeringEnabledAfterLinks` (`conformance/subscription`, also
  evidence of the server's Monitor Basic unit) fail without the fix.
  `TestMonitoredItem_MonitoringModes` expects the first sample of an item that is
  enabled again, and the data-change chaos checker lets that sample start a new
  sampling interval.

---

## v1.55.0

**Date:** 2026-12-07
**Previous release:** v1.54.2

Bounds on what clients may cause before they authenticate, and on what one source
of clients may hold.

- The audit events and `OnRejected` reports of requests a client makes before it
  authenticates are paced per source, and those beyond the rate are counted and
  summarized in an audit event, never dropped without a trace.
- The event history and the `OnRejected` reports are written off the goroutines
  that serve clients, through bounded queues, and the library's `Historian` keeps
  the audit events of authenticated clients apart from the others.
- One source of clients (an IPv4 address, an IPv6 /64) has a share of the sessions
  and of the connections of the server, and every connection detects a peer that is
  gone within about 30 s.

It also carries the first step of callback isolation (engineering policy 1.8, rules CONC-R01 and
CONC-R02; [design](docs/design/callback-isolation.md), workstream 3a): an internal
execution foundation for application code that the library calls. Nothing calls it
yet, so no behaviour of the client, the server or PubSub changes in this step; the
components move onto it in the workstreams that follow, each with its own notes.

### Breaking

ADR-0021: behaviour changes of a minor, each with what it was, what it is and who
notices. No option restores the earlier behaviour; the new options only lower the
bounds.

- **Requests before authentication, with `WithAuditing(true)`.** Before: every
  refused OpenSecureChannel, every OpenSecureChannel with the security policy None
  and its end, and every CreateSession and refused ActivateSession on a None channel
  was audited one by one, and reported to `OnRejected`, at any rate. Now: they take a
  place of `WithUnauthenticatedAuditRate` (128 a second, a source max(1, rate/8));
  beyond it they are counted (`LimitAuditAggregated`) and a summary audit event
  (`AuditSecurityEventType` with `AggregatedKind`, `AggregatedSource`,
  `AggregatedCount`, `AggregatedSources`, `WindowStart`, `WindowEnd`) reports them
  within 10 s. A channel with None beyond it is closed after its OpenSecureChannel
  response, and one with 4 refused CreateSession or ActivateSession requests is
  closed (`LimitUnauthenticatedRefused`). A refused OpenSecureChannel of any policy,
  also one that claims RequestType Renew, is paced by `WithHandshakeRate`. Who
  notices: a server with auditing on and more than 16 clients a second without
  security from one address; tools that count audit events one by one.
- **Event history.** Before: an `EventHistoryProvider` and the `Historian` were
  called on the goroutine that reported the event, which waited for them. Now: on a
  goroutine of the server, through a queue per class (1024 events, 1024 audit
  events, 256 audit events of clients before authentication, 64 summaries); a full
  queue counts `LimitEventNotRecorded` or `LimitSecurityEventLost`, and a provider
  call that does not return within 5 s is abandoned (`LimitEventHistoryAbandoned`),
  with at most one outstanding. The `Historian` keeps the audit events of clients
  before authentication in a part of its own, so they cannot displace the others,
  and the event queue of a monitored item counts lost audit events apart. Who
  notices: an application that reads the history right after the event: the
  write is no longer done when the event is reported.
- **`OnRejected`.** Before: called on the goroutine that served the request,
  before the response. Now: after it, on a bounded lane of the server; reports
  beyond it are counted (`LimitRejectionNotReported`). Who notices: a test or
  application that reads its own record of rejections right after the request.
- **Sessions per source.** Before: one client could create sessions up to
  `WithMaxSessions`, and at the limit a CreateSession closed the oldest session
  that was not activated, of any client. Now: the clients of one source (an IPv4
  address, an IPv6 /64, all clients without a usable address together) have
  `WithMaxSessionsPerSource`, by default max(1, `WithMaxSessions`/8), 12 of 100. At
  it a CreateSession closes a session of its own source or fails with
  `Bad_TooManySessions` (`LimitSessionSourceRefused`); at the limit of the server a
  session of another source that is not activated is closed only after 10 s. The
  sessions of opc.https and UA JSON over opc.wss count by the address of the
  request. Who notices: several clients behind one address (a gateway, NAT, a test
  bench on 127.0.0.1) with more sessions than the share; raise `WithMaxSessions`
  or set `WithMaxSessionsPerSource` up to one below it.
- **Connections per source.** Before: at `WithMaxConnections` a new connection
  closed the least used connection without a session, of any client. Now: one
  source has `WithMaxConnectionsPerSource`, by default max(1,
  `WithMaxConnections`/8), 125 of 1000, checked before the OpenSecureChannel; at it
  a connection of its own source without a session goes or the new one is refused
  with `Bad_TcpServerTooBusy` (`LimitConnectionSourceRefused`). At the limit of the
  server a connection of another source goes only after 10 s. The same holds for
  opc.https connections, and one source has an eighth of the 256 TCP connections in
  the HEL/ACK handshake: when all are taken, a source at its share makes room from
  its own, another one from the source with the most. Who notices: many clients
  behind one address.
- **Dead peers.** Every accepted connection, and every reverse connection, has TCP
  keep-alive (15 s idle, 5 s interval, 3 probes) and, on Linux,
  `TCP_USER_TIMEOUT` of 30 s: a client that reconnects from the same address is
  admitted once its previous connection is detected closed, within about 30 s.
  `WithResponseWriteTimeout` above 60 s is an error. Who notices: a configuration
  with a larger write timeout.

### Added

- `server.WithUnauthenticatedAuditRate`, `server.WithMaxSessionsPerSource`,
  `server.WithMaxConnectionsPerSource`.
- Limit kinds `LimitAuditAggregated`, `LimitUnauthenticatedRefused`,
  `LimitEventNotRecorded`, `LimitSecurityEventLost`, `LimitEventHistoryAbandoned`,
  `LimitRejectionNotReported`, `LimitSessionSourceRefused`,
  `LimitConnectionSourceRefused`.
- `uacp.DetectDeadPeer`, `uacp.SourceOf`, `uacp.SourceUnknown` and the constants
  `uacp.KeepAliveIdle`, `KeepAliveInterval`, `KeepAliveCount`, `UserTimeout`.

### Internal

- `internal/callback` (new): bounded execution of application code per long-lived
  owner. Admission takes a reservation of a category (authorization, data,
  persistence, transport), of a resource within it and of a session, and never waits:
  without a free one it refuses at once. A reservation lasts until the application
  code terminates, not until its caller stops waiting, so a callback that ignores
  cancellation keeps it and no replacement goroutine is started: the goroutines that
  run application code never exceed the budget. Workers start lazily; an owner that
  configures no application code starts no goroutine. A panic is recovered and a
  `runtime.Goexit` detected, the worker replaced once, and the report (the type of the
  panic value, a stack of at most 4 KiB) goes to an observational lane, never to
  application code on the failed worker. `Close` is a bounded state transition: it
  stops admission and cancels running calls at once, then waits at most the earlier
  of its context and a library-owned bound (10 s by default, monotonic), also with
  `context.Background()` and when a callback calls it directly or through other
  calls; no goroutine identity is used. Budgets and reservations belong to an account
  that outlives each executor, so a recreated executor starts with the reservations
  of the callbacks still running. A stage per consumer lets a shared loop hand work
  on and continue: a blocked callback stalls only its own consumer's stage
  (design §5.2 rule 13).

### Tests

- Fail on v1.54.2 and pass now, under `-race`: many refused
  OpenSecureChannel requests with None and with Basic256Sha256, also claiming
  Renew; None channels opened and closed on a server without a None endpoint;
  refused CreateSession and ActivateSession requests on one None channel; with an
  event history that takes 200 ms an event, another client's Read and a new
  session are not delayed; goroutines stay bounded with a blocked history; the
  audit events of an authenticated client are kept and delivered; `OnRejected` off
  the request path; one source cannot hold all sessions or all connections, nor
  close the session of another source before it could be activated.
- Unit tests: shares and summaries of the audit rate, the event recorder (classes,
  capacity, abandoned and failing calls), the class quota of the `Historian`, the
  event queue, the shares and age gates of sessions, channels and opc.https
  connections at totals 1, 2, 3, 8, 9, 16 and the defaults, option validation,
  the source of an address, the handshake share, and the keep-alive and
  `TCP_USER_TIMEOUT` read back from the socket.
- `internal/callback`, deterministic under `testing/synctest` (virtual time, no
  sleeps), 100% of statements: saturation refuses at once while other resources and
  categories continue (C4); repeated timeouts keep goroutines at the budget (C5);
  `Close` from a callback, directly and from a goroutine it waits for, returns at
  the bound with `context.Background()` (C8); recursion within and across categories
  ends in a refusal, never a wait, and a context captured from a callback grants no
  capacity (C2, C3); ten executor generations on one account keep the reservations
  of abandoned callbacks; nothing starts until used (C11); panics, Goexit and a
  blocking report handler; lanes bounded in items and bytes; stages that progress
  independently of a blocked consumer, park without a goroutine, and keep order.

---

## v1.54.2

**Date:** 2026-12-04
**Previous release:** v1.54.1

Access decisions are bound to what they were made for. A decision of the server or of
the application holds for the session, its effective Roles, the permissions and the
incarnation of each Node as they are when it is made, and the operation is carried out
only while they still hold and only on that Node. Closes GHSA-m348-v53m-4679. No API
changes.

### Fixed

- server: an operation whose decision no longer holds when it is carried out is refused
  with `Bad_UserAccessDenied` (`Bad_SessionClosed` for a closed session), or, for Browse,
  TranslateBrowsePathsToNodeIds and Call before the Method is called, decided again for
  what holds then; a change of another Node does not count. This applies with and
  without an AccessController of the application: Read, Write (also of an index range),
  Server.ReadValue, Server.WriteValue and Server.UpdateValue, deferred ValueWriter calls,
  Call, HistoryRead and HistoryUpdate of values and events, the data and event
  notifications of a Publish response and of Republish, Browse, BrowseNext,
  TranslateBrowsePathsToNodeIds, QueryFirst, AddNodes, DeleteNodes, AddReferences and
  DeleteReferences. What was carried out before stays done; no application code runs
  under a lock of the server, and requests are not serialized.
- server: a Reference returned by Browse and BrowseNext describes its target as the Node
  that has the target NodeId now (BrowseName, DisplayName, NodeClass, TypeDefinition), and
  TranslateBrowsePathsToNodeIds matches the BrowseName of that Node.
- server: AddNodes, DeleteNodes, AddReferences and DeleteReferences change the Nodes they
  were authorized for.
- server: the Variables ServerStatus, NamespaceArray and ServerStatus/BuildInfo/ProductUri
  of the Server Object have the BrowseNames of OPC 10000-5; they had Status, Namespaces and
  ProductURI, while the References to them had the right ones.

### Changed

- server: a Node is looked up by a numeric NodeId without an allocation. Read, Write and
  Call allocate less than before.

### Tests

- Deterministic tests for each of these operations, with and without an AccessController
  of the application; each fails before this release. The allocations of Read, Write and
  Call stay pinned.

---

## v1.54.1

**Date:** 2026-12-04
**Previous release:** v1.54.0

An `EventHistoryProvider` of the application that fails while it records an event, an
audit event among them, loses that event only: the goroutines of the server go on, a
session is ended with every step, and what a request carried out is reported as carried
out. Closes GHSA-2c8f-v83g-2vh3. No API changes.

### Fixed

- server: an `EventHistoryProvider` other than the library's `Historian` is called on a
  goroutine of its own, which the server waits for. One that panics or ends its goroutine
  (`runtime.Goexit`) loses that event, which is logged at Error with the provider and the
  notifier and is not recorded. Before, the failure went up the goroutine that reported
  the event: the goroutine that ends sessions that timed out or whose user identity
  expired ended the program, and a request answered `Bad_InternalError` for a Write,
  AddNodes or CreateSession it had carried out, which a retry then found done
  (`Bad_BrowseNameDuplicated` for AddNodes). The library's `Historian` is called as
  before.
- server: the end of a session takes every step, also when one before it panics or ends
  its goroutine: the continuation points, the diagnostics, the push transaction, the
  audit event, the security event, the files, the `SessionEndGuard`s (which release the
  Locks of OPC 10000-100 and OPC 10000-81 that the session held) and the
  `SessionObserver`. A panic of a step is logged and ends that step only. A CloseSession
  whose audit event failed left the Locks of the session held and its subscriptions in
  place.
- server: the goroutine that ends sessions that timed out, the sessions whose user
  identity expired and the application certificates that are checked again survives a
  panic of a step: it is logged, and what the step did not get to is taken up at the next
  tick.
- pubsub/sks: a `Puller` closes a `KeySource` it started and does not hold also when
  application code ends the goroutine (`runtime.Goexit`): a `DefaultSecurityKeyServices`
  called while the first fetch sets the `KeySource`, and an `OnError` called by the `Sync`
  that drops one. Before, that `KeySource` went on fetching keys from the SKS in a
  goroutine that nothing closed.

### Tests

- An `EventHistoryProvider` that panics once, or ends its goroutine once, on the audit
  event of: a session that timed out without being activated; an activated session with a
  subscription and a lock of a `SessionEndGuard` that timed out; a session closed because
  its user identity expired; a CloseSession with DeleteSubscriptions of a session that
  holds a lock of a `SessionEndGuard`, and one that holds a UAFX Lock, which another
  client then gets; a Write, an AddNodes and a CreateSession, which are answered Good
  and applied once. Each with a control that the next event is recorded.
- pubsub/sks: a `DefaultSecurityKeyServices` and an `OnError` of a `Puller` that end
  their goroutine leave no `KeySource` running.

---

## v1.54.0

**Date:** 2026-12-04
**Previous release:** v1.53.1

UAFX ControlGroups: InitLock of a Lock of a ControlGroup that is not controlled asks for
the same Role as EstablishControl, which takes the same Locks: ConnectionAdmin, or what
the `ControlAuthorizer` decides. The owner of a client's Locks and control is its
application only where the server validated the client certificate for its
ApplicationUri, else its session. Clients without ConnectionAdmin that took these Locks
with InitLock, and clients on SecurityPolicy None that used their Locks from more than one
session, are refused: check [docs/upgrading.md](docs/upgrading.md#to-v1540) before the
upgrade.

### Breaking

- uafx/fxserver: InitLock of the Lock of a ListToBlock or ListToRestrict of a
  ControlGroup that is not controlled (OPC 10000-100 §7.5, Part 81 §6.5.2) needs the
  well-known Role ConnectionAdmin, the Role EstablishControl and EstablishControlCmd
  already need (Part 81 §6.5.3 recommends it), or the allowance of the
  `ConnectionOptions.ControlAuthorizer`. A session without it gets
  `Bad_UserAccessDenied` (OPC 10000-100 §7.2) and the Lock stays free. Before, InitLock
  of such a Lock was open to every session the `AccessController` admitted, so a session
  without ConnectionAdmin could hold the Locks of a free ControlGroup and keep the
  ConnectionManager from taking control of it. That was the documented access
  (docs/uafx.md of v1.53.1): clients that hold these Locks themselves without
  ConnectionAdmin notice. RenewLock and ExitLock of a free Lock take nothing, as before.
  The Locks of a controlled ControlGroup stay its controller's, RenewLock and ExitLock
  the owner's, and BreakLock a ConnectionAdmin's.
  A `ControlAuthorizer` is now asked for InitLock too (`ControlInitLock`); one that
  allows it to every caller restores the earlier access. Closes GHSA-3f84-xfv2-9qv9.
- uafx/fxserver: the owner of a Lock of a ControlGroup, and the controller of one, that is
  a client is its application, known by its ApplicationUri, only on a session whose client
  certificate the trust list or the `ClientCertificateValidator` accepted on a
  SecurityPolicy other than None: every such session of that application acts as the
  owner (OPC 10000-100 §7.6, §7.7: "the same Application which initiated the lock"). On
  SecurityPolicy None, and with `WithInsecureAcceptUntrustedClientCertificates`, where the
  server validated no certificate for the ApplicationUri, the owner is the session, and
  another session with the same ApplicationUri gets `Bad_Locked` for the items of the
  ListToRestrict and `Bad_UserAccessDenied` for RenewLock, ExitLock, InitLock of the
  controlled group and ReleaseControl. Before, the ApplicationUri identified the owner on
  every channel. A LockContext of EstablishControl or ReassignControl that names another
  ApplicationUri gives the Locks to the sessions with a validated certificate for it.
  When the session of a controller that is a session ends, its Locks go as before and
  the group stays controlled, by no session (orphaned control): a ConnectionAdmin's
  ReleaseControl, or one the `ControlAuthorizer` allows, ends that control, and the
  MaxInactiveLockTime still ends the Locks of an owner that is gone. A
  `ControlAuthorizer` that grants by `Caller.ClientApplicationURI` checks
  `Caller.ClientTrusted` as well: the ApplicationUri is otherwise what the client
  sent. There is no option for the earlier matching
  ([docs/uafx.md](docs/uafx.md#controlgroups)). Closes GHSA-qf38-4g88-374c.
- server: `Server.RegisterHandler` does what its documentation says. Before Start it sets
  the handler of the service in place of the server's own one and of one registered
  before it: of two handlers registered for the same service, the last one answers.
  Before, the first one did, and a later one was dropped without a message. After Start
  it changes nothing and logs a warning; before, it added a handler for a service that
  had none while requests were being served, and ignored one for a service that had a
  handler, without a message. Applications notice that registered more than one handler
  for a service before Start, or registered one after Start. A handler registered once
  before Start replaces the server's own one, as before. No option restores the earlier
  behaviour: register handlers once, before Start.
- pubsub/security, server: the Security Key Service has limits. A `KeyService` keeps at
  most 256 SecurityGroups with at most 64 MiB of key material and configuration
  together: a SecurityGroup counts for `MaxPastKeyCount` + 1 + `MaxFutureKeyCount` keys
  of the key length of its SecurityPolicy, and for its SecurityGroupId, folder names,
  RolePermissions and GroupProperties. Its server keeps at most 256
  SecurityGroupFolders, and each `KeyPusher` at most 256 push targets and 256 push
  target folders; the PushTargetProperties of a push target take at most 64 KiB
  (`Bad_InvalidArgument`). `KeyService.AddSecurityGroup`, `KeyPusher.AddPushTarget` and
  `AddFolder`, the Methods AddSecurityGroup, AddSecurityGroupFolder, AddPushTarget and
  AddPushTargetFolder of `EnableSecurityKeyService`, and `UpdateConfiguration` and
  CloseAndUpdate of the PubSub configuration refuse more with `Bad_ResourceUnavailable`
  (`security.ErrSecurityGroupLimit`, `security.ErrPushTargetLimit`) before they
  generate keys or make a node, and change nothing. Before, they took SecurityGroups,
  folders and push targets until the memory of the process ran out. What is there
  keeps working, what `OpenKeyService` and `NewKeyPusher` load is not refused, and a
  removal frees a place. Applications notice that keep more than 256 of one of them, or
  SecurityGroups with more key material (more than fifteen SecurityGroups of
  PubSub-Aes256-CTR with the 65535 keys a SecurityGroup keeps at most).
  `security.WithMaxSecurityGroups`, `WithMaxKeyBytes`, `WithMaxSecurityGroupFolders`,
  `WithMaxPushTargets` and `WithMaxPushTargetFolders` raise the limits; `math.MaxInt` and
  `math.MaxInt64` restore the earlier behaviour
  ([docs/pubsub.md](docs/pubsub.md#security)). Closes GHSA-6qqq-3r9f-9m68.

### Added

- uafx/fxserver: `ControlInitLock`, the `ControlOperation` of InitLock of a Lock of a
  ControlGroup that is not controlled, with the ControlGroup, the Lock and the caller in
  the `ControlRequest`.
- server: `Session.ClientTrusted` and `MethodCaller.ClientTrusted` report a session whose
  client certificate, which carries its ApplicationUri, the trust list or the
  `ClientCertificateValidator` accepted in CreateSession on a SecurityPolicy other than
  None. On SecurityPolicy None, and with `WithInsecureAcceptUntrustedClientCertificates`,
  they are false, and `ClientApplicationURI` is only what the client sent.
- pubsub/security: `WithMaxSecurityGroups`, `WithMaxKeyBytes`,
  `WithMaxSecurityGroupFolders`, `WithMaxPushTargets` and `WithMaxPushTargetFolders`,
  the limits of a `KeyService` and its `KeyPusher`s, with `DefaultMaxSecurityGroups`,
  `DefaultMaxSecurityGroupFolders`, `DefaultMaxPushTargets`,
  `DefaultMaxPushTargetFolders` (256 each) and `DefaultMaxKeyBytes` (64 MiB);
  `KeyService.Limits` and the type `Limits`; `ErrSecurityGroupLimit` and
  `ErrPushTargetLimit`, which wrap `Bad_ResourceUnavailable`;
  `KeyService.LimitRefusals`, the number of refusals. A server with
  `EnableSecurityKeyService` logs refusals at Warn, at most once a minute.

---

## v1.53.1

**Date:** 2026-12-04
**Previous release:** v1.53.0

A client whose server answers Publish requests with errors keeps a bounded number of
goroutines for them and does not recover its subscriptions at the speed of the server.
Closes GHSA-5wq6-g48q-498r. No API changes.

### Fixed

- client: the errors that Publish responses report for a subscription with the default
  `DeliveryBlock` are handed to its channel by at most one goroutine of the subscription,
  one at a time; the client started a goroutine for every error and subscription, each
  waiting until the application read the channel. An error that arrives while one waits
  for the channel replaces the one waiting after it, and is counted in
  `DeliveryStats().Dropped`, which was always 0 with `DeliveryBlock`. The application
  gets the first error and the latest one. Data notifications are delivered as before:
  the client waits for the channel, and none is dropped. With a delivery queue errors
  are queued as before.
- client: a recovery of the subscriptions that the server asks for by answering a
  Publish request with `Bad_SubscriptionIdInvalid` waits, from the fourth in a row on, 10
  ms and then twice as long each time, up to a second, until a Publish request succeeds.
  The first wait is logged at Warn. The client recovered at once every time, so a server
  that answered every Publish request so kept the client reconnecting as fast as it
  answered.

### Tests

- A server that answers every Publish request with `Bad_SubscriptionIdInvalid` and
  every Republish with `Bad_MessageNotAvailable`, with subscriptions whose consumers do
  not read: the goroutines of the client stay bounded, and the recoveries take at least
  the time of their waits. Unit tests of the coalescing, the counter and the waits.

---

## v1.53.0

**Date:** 2026-12-04
**Previous release:** v1.52.3

The client and the server validate the uses of the application instance certificate of
their peer, the step Certificate Usage of OPC 10000-4 §6.1.3 Table 100, against OPC
10000-6 §6.2.2 Table 50, with one implementation for both roles: the server for the
certificate of a client at OpenSecureChannel, at each renewal of the SecurityToken and at
CreateSession; the client for that of the server at OpenSecureChannel, each renewal,
CreateSession, when it connects again and for a certificate it takes from the endpoints it
fetches again. An application instance certificate with the cA flag TRUE gets the
backward interoperability of Table 50. Certificates that were accepted before may be
refused: check [docs/upgrading.md](docs/upgrading.md#to-v1530) before the upgrade
([security guide](docs/security.md#certificate-usage)).

### Breaking

- client, server: a peer application instance certificate is refused with
  `Bad_CertificateUseNotAllowed` when the certificate indicates that a use of Table 50 is
  mandatory, which Table 100 does not let an application suppress: a critical keyUsage
  or extendedKeyUsage that lacks a use the table asks for (RSA digitalSignature,
  nonRepudiation, keyEncipherment and dataEncipherment; ECC digitalSignature; self-signed
  also keyCertSign; RSA extendedKeyUsage serverAuth for a server and clientAuth for a
  client, or anyExtendedKeyUsage). A keyUsage without digitalSignature or, RSA,
  keyEncipherment is refused whether it is critical or not: the SecureChannel signs with
  the key and encrypts the OpenSecureChannel messages with an RSA key "even if the
  SecurityMode is Sign" (OPC 10000-6 §6.7.4). The client checked digitalSignature, and
  keyEncipherment for SignAndEncrypt and opc.https only; the server checked no use of a
  client certificate. The server tells the client the StatusCode, as Table 100 does not
  map it to `Bad_SecurityChecksFailed`. Who is affected: certificates made with Go
  (`x509.CreateCertificate`, which marks keyUsage critical) that are self-signed without
  `x509.KeyUsageCertSign`, RSA certificates without keyEncipherment used in Sign mode, and
  RSA certificates whose critical extendedKeyUsage lacks the role they are used for. No
  option accepts them: the certificate itself makes the use mandatory. A server
  application that must accept them for a while validates with a
  `WithClientCertificateValidator` of its own.
- client, server: an application instance certificate with the cA flag TRUE is refused
  with `Bad_CertificateUseNotAllowed` when its revocation is not checked: "If revocation
  checks are disabled then a Certificate with the cA flag set to TRUE should not be
  accepted" (Table 50). The revocation is not checked with SuppressRevocationStatusUnknown
  (`opcua.TrustListValidation`, `server.WithTrustListValidation`) and, on the client,
  without a `TrustList`: `TrustedCertificates` has no revocation lists. Accepted, it is
  logged at Warn and reported as a warning event ("it shall write a warning to the
  log"). `opcua.ServerCertificateCAFlag(opcua.CAFlagAccept)` and
  `server.WithClientCertificateCAFlag(server.CAFlagAccept)` restore the acceptance
  without a revocation check, with the warning; `CAFlagRefuse` disables backward
  interoperability ("It should be possible to disable backward interoperability in
  configuration").

### Added

- `opcua.StrictServerCertificateUsage()` and `server.WithStrictClientCertificateUsage()`
  refuse a peer certificate for the usage errors that may be suppressed too (a
  non-critical extension that lacks a use, a missing extension). By default they are
  accepted, logged at Warn and reported: "Suppressed validation errors are always
  reported" (OPC 10000-4 §6.1.3).
- `opcua.ServerCertificateCAFlag`, `server.WithClientCertificateCAFlag` and the
  `CAFlagPolicy` values `CAFlagAcceptWithRevocation` (default), `CAFlagAccept` and
  `CAFlagRefuse`. `New` refuses the server options with a `ClientCertificateValidator`,
  which decides for itself, and with `WithInsecureAcceptUntrustedClientCertificates`.
- Security events `opcua.SecurityEventCertificateWarning` and
  `server.SecurityCertificateWarning`: a peer certificate accepted with a suppressed
  validation error (its StatusCode in `Status`) or with the cA flag TRUE (`Status`
  Good). The server reports them for each validation of the certificate, with its
  thumbprint, and logs the suppressed errors of CreateSession also when auditing is off.

### Fixed

- pubsub/security: a write of the `SecurityGroupStore` by `AddSecurityGroup`,
  `RemoveSecurityGroup`, `InvalidateKeys` or `ForceKeyRotation` that returns an error,
  panics or ends its goroutine (`runtime.Goexit`) leaves the SecurityGroups and their keys
  as they were, as before, and now also records that the store may not hold them, as
  `UpdateConfiguration` already did. `SettleUpdate` writes all SecurityGroups again; it did
  nothing after such a change. The next change writes them together with itself, and is
  not made while the store refuses. A restart from either state the store may hold gives
  every SecurityGroup SecurityTokenIds after those of every key that was handed out.
- pubsub/security: while the `SecurityGroupStore` may not hold the SecurityGroups,
  `KeyPusher.ConnectSecurityGroup` and an `UpdateConfiguration` that changes only push
  targets write them first, and return `Bad_InternalError` without a change when the store
  refuses that: a push target is connected only to a SecurityGroup the store holds.
- pubsub/security: the same for the `PushTargetStore` of a `KeyPusher`: a write by
  `AddPushTarget`, `RemovePushTarget`, `AddFolder`, `RemoveFolder`, `ConnectSecurityGroup`
  or `DisconnectSecurityGroup` that does not return nil is written again by `SettleUpdate`
  or the next change.
- pubsub/security: a `PushTargetStore` that panics or ends its goroutine while
  `NewKeyPusher` restores it leaves no function registered with the `KeyService`.
- interop: the self-signed certificate of the discovery peer has keyCertSign (Table 50).

### Known limitations

- pubsub/security: the `SecurityGroupStore` and the `PushTargetStore` are still called
  with the lock of the KeyService or the KeyPusher held; a store that does not return
  holds them up. Staged writes outside the lock come with the callback-isolation work
  (engineering policy 1.8, ADR-0020) in a later release ([docs/pubsub.md](docs/pubsub.md)).

---

## v1.52.3

**Date:** 2026-12-04
**Previous release:** v1.52.2

### Security

- client, server, uapolicy: a certificate that issued another certificate of a chain
  needs the authority of a CA, not only the cA flag TRUE, which OPC 10000-6 §6.2.2
  Table 50 accepts in application instance certificates for backward interoperability.
  It has that authority with the cA flag TRUE, keyCertSign in its keyUsage if it has
  one, also cRLSign if its keyUsage has keyEncipherment, dataEncipherment or
  keyAgreement, and a keyUsage with keyCertSign and cRLSign if it has a URI in its
  subjectAltName. A chain through any other certificate is refused with
  `Bad_CertificateIssuerUseNotAllowed`, which no option suppresses, whether that
  certificate is trusted, comes from IssuerCertificates or was presented by the peer.
  An application instance certificate with the cA flag TRUE is still accepted as the
  certificate of its own application. CA certificates with the keyUsage of a CA, also
  with a URI, and CA certificates without a keyUsage and without a URI are not
  affected. This applies to `TrustedCertificates`, `TrustList`,
  `WithClientCertificateTrustList`, `WithClientTrustList`, push management and
  `uapolicy.VerifyCertificate` / `VerifyCertificateChains`
  ([security guide](docs/security.md#which-certificates-issue-certificates)).
  No API changes.

### Fixed

- client: an application that closes the channel of a subscription while the
  subscription is in use, which `Subscribe` documents it must not do, no longer ends the
  program. The send that finds the channel closed panicked on a goroutine of the client
  with the default `DeliveryBlock`; with a delivery queue the subscription went on
  without delivering. With any delivery the client now recovers that panic, and only
  that one, where it sends, and stops that subscription: it logs an error once, discards
  and counts the notifications in `DeliveryStats().Discarded` (with `DeliveryBlock` too),
  and cancels the subscription as `Subscription.Cancel` does, deleting it on the server
  (OPC 10000-4 §5.14.8); a later `Cancel` of the application gets
  `Bad_SubscriptionIdInvalid`. The other subscriptions and the Publish requests of the
  client are not affected. The client never closes the channel and reports nothing on
  it. Acknowledgements, sequence numbers and Republish are unchanged: messages are
  acknowledged as they are received, with any delivery. Nothing changes for an
  application that keeps the channel open; that path allocates nothing more.

---

## v1.52.2

**Date:** 2026-12-03
**Previous release:** v1.52.1

Application code that panics or ends its goroutine (`runtime.Goexit`) while the server,
the PubSub runtime or the PubSub key service calls it leaves none of their locks held:
each is released with `defer`, and what it guards is either unchanged or completed by the
next call. Where it was practical, the application code now runs after the lock is
released. No API changes.

### Fixed

- server: `SetHistorian` asks the new provider for its Aggregates before it changes
  anything, and holds the lock of HistoryRead only while it replaces the provider. An
  `AggregateFunctionLister`, an `EventHistoryProvider` or another observer of the
  AggregateFunctions folder that panics or ends its goroutine leaves the historian as it
  was, or replaced with its folder completed by the next call; HistoryRead and the next
  `SetHistorian` go on.
- server: `AddCondition` releases the lock of the condition's events with `defer`, so an
  observer of its first event that panics or ends its goroutine leaves the condition
  usable, and its next transitions are reported.
- server: the NodeVersion of a node and the ConfigurationVersion of the server are
  updated, and their lock released, before the application is told of the change. The
  PubSub information model (the mirror of a configuration, the SecurityGroups and push
  targets of the SKS) changes its nodes under its lock and reports the model change after
  it; a change that is interrupted is completed, not duplicated, by the next one.
- pubsub: the runtime releases its lock with `defer` wherever it can call application code
  with it held (`WithNamespaceArray`, `WithDataTypeEncodings`, a transport's QoSLimiter
  or address): when a connection, a writer group, a reader or the queues with their own
  credentials open their transport or fail to, when a connection's subscriptions are in
  place, in `Close`, and when a cycle of a writer group is planned. The goroutine that
  was ended is started again as for other application code (`ErrCallbackExited`), and the
  transport it opened is closed.
- pubsub/security: a `SecurityGroupStore` or `PushTargetStore` that panics or ends its goroutine
  while `KeyService` or `KeyPusher` stores a change leaves no lock held and the change
  not made; the SecurityGroups, keys, push targets and folders stay as they were, and the
  next change or `SettleUpdate` stores them again. `UpdateConfiguration` and its undo do
  the same.

---

## v1.52.1

**Date:** 2026-12-03
**Previous release:** v1.52.0

### Fixed

- server: the warning logged when a request or CloseSession names no session no longer
  carries the AuthenticationToken the client sent. The token is a secret (Part 4 §7.35),
  also when the server knows no session by it. The warning stays at Warn and names the
  request by its `secure_channel_id` and `request_id` instead
  ([OBSERVABILITY.md](OBSERVABILITY.md#what-is-never-logged)).
- client: the Debug line of a Publish request names the number of acknowledgements
  instead of the whole request, and Republish no longer logs its request a second
  time. The header of a request, which carries the AuthenticationToken, is written
  when it is sent, after these lines, so no token was logged; logging by field keeps
  it that way.

### Tests

- Regression tests with recognizable tokens and captured JSON loggers: the session
  broker (unknown and closed tokens, with and without a request), a live server
  refusing Read and CloseSession with an unknown token at Debug, and a live client
  subscription at Debug. None finds the token in its raw, base64, hex, NodeID string
  or JSON form in the log.

---

## v1.52.0

**Date:** 2026-12-03
**Previous release:** v1.51.0

The interop suite runs against opcua-interop v0.24.0 and adds o6-python 3.1.1 as a peer.

The UA XML decoder accepts the content of an XmlElement and the XML body of an
ExtensionObject exactly when the UA XML encoder writes it. Check
[docs/upgrading.md](docs/upgrading.md#to-v1520) before the upgrade.

A client subscription can hand its notifications to the application through a bounded
queue of its own, so that a consumer that falls behind no longer holds up the other
subscriptions of the client: what does not fit is dropped by an explicitly chosen policy
and counted. Without it nothing changes: the client waits for the channel, as it always
did, and the documentation now says so
([client guide](docs/client-guide.md#delivery-to-the-channel)).

The server calls no code of the application with a lock of its subscriptions, its sessions
or its resource accounting held: `ResourceMetrics.OnLimit` is told after the fact, on a
goroutine of its own, and the filters of MonitoredItems are checked against the address
space before the subscriptions are locked. An `OnLimit` that blocks, panics or ends its
goroutine holds up no request, subscription or connection. Check
[docs/upgrading.md](docs/upgrading.md#to-v1520) before the upgrade.

### Breaking

- ua: `DecodeXML` refuses the content of an XmlElement, and the body of an ExtensionObject
  whose type is not registered, that `EncodeXML` refuses: one with a declaration
  (`<!DOCTYPE …>`, `<!ENTITY …>` or any other `<!…>` that is not a comment or a CDATA
  section) or an XML declaration (`<?xml …?>`). The document is `Bad_DecodingError`. The
  content of an XmlElement is an element (OPC 10000-6 §5.3.1.9) and the Body of an
  ExtensionObject holds a single element (§5.3.1.16); a declaration is part of neither.
  Such a value was decoded and could not be encoded in UA XML again. This holds in every
  place that holds one: a Variant, an array or matrix, a DataValue, an ExtensionObject in
  an ExtensionObject and the fields of a structure. A NodeSet2 Value that holds one is not
  imported, as other Values that cannot be decoded: `ImportNodeSetXML` logs a warning and
  the Variable has no value. Text, comments, CDATA sections, processing instructions and
  whole elements are accepted as before, and the body of an unknown type is kept and
  written back unchanged. UA Binary and UA JSON carry an XmlElement as text and do not
  parse it, as before. No option restores the earlier behaviour: it accepted values that
  the library cannot write in the encoding they were read from.
- server: CloseAndUpdate and AddCertificate of a TrustList whose certificate group has the
  Purpose ApplicationCertificateType (push management, and the TrustList objects of
  `ServeTrustList`), and UpdateCertificate, check the uses of each certificate: the step
  Certificate Usage of Part 4 §6.1.3 Table 100, which these Methods run with the rest of
  the validation (Part 12 §7.8.2.5, §7.8.2.6, §7.10.5). An application instance
  certificate needs the keyUsage of Part 6 §6.2.2 Table 50 (RSA digitalSignature,
  nonRepudiation, keyEncipherment and dataEncipherment; ECC digitalSignature; self-signed
  also keyCertSign) and, RSA, the extendedKeyUsage serverAuth or clientAuth (serverAuth
  for the certificate of the server itself; anyExtendedKeyUsage too). A CA certificate
  needs keyCertSign and cRLSign (Part 6 §6.2.4 Table 52 with RFC 5280 §4.2.1.3). "This
  error may be suppressed unless the Certificate indicates that the usage is mandatory":
  a critical extension that lacks a use refuses the certificate with
  `Bad_CertificateUseNotAllowed`, or `Bad_CertificateIssuerUseNotAllowed` for an issuer
  in its chain, and so does a CA keyUsage without keyCertSign, critical or not (RFC 5280
  §6.1.4 (n)). The TrustList, a transaction and the staged changes stay as they were.
  A non-critical extension that lacks a use, or a missing extension, is ignored as
  Part 12 demands ("All suppressible errors shall be ignored; however, they may be
  logged as warnings"), logged at Warn and audited as an AuditCertificateMismatchEventType
  with Status TRUE. The certificates of the user and HTTPS groups, whose rules Part 12
  does not define, are not checked; nor is the SecureChannel. Who is affected: servers
  with `WithPushManagement` or `ServeTrustList` whose managers push certificates with a
  critical keyUsage or extendedKeyUsage that lacks what the tables ask, among them
  self-signed certificates without keyCertSign made with Go, which marks keyUsage
  critical. Trust lists that the application sets (`PushManagement.TrustList`,
  `SetGroupTrustList`, `SetClientTrustList`) and the certificates the library makes are
  not affected. See [docs/upgrading.md](docs/upgrading.md#to-v1520).
- server: `ResourceMetrics.OnLimit` is called after the limit was reached, counted and
  the locks were released, on a goroutine of the server for it, one call at a time in the
  order the limits were reached. It was called on the goroutine that reached the limit,
  for the queue kinds with locks of the subscription held. When it runs now the refusal is
  made, `ResourceUsage().Rejected` counts it, and the response with the refused status may
  have been sent; it may come after `Server.Close` returned, for limits reached before.
  It may call any method of the server. While it does not return, up to 1024 reports wait
  and the calls beyond them are dropped and counted (`Server.LimitReportsDropped`);
  `Rejected` counts every limit. No option restores the synchronous call: it ran code of
  the application under the locks of the protocol, and one that did not return held them
  for good. Consumers: an `OnLimit` that increments counters, as OBSERVABILITY.md shows,
  needs nothing. One that reads the state of the server at the moment of the limit, or
  blocks to slow the server down, sees the later state and slows nothing. opcuactl and
  opcua-interop do not implement `ResourceMetrics`.

### Added

- client: `SubscriptionParameters.Delivery` and `DeliveryQueueSize`, and
  `SubscriptionBuilder.DeliveryQueue(size, policy)`. With `DeliveryDropNewest` or
  `DeliveryDropOldest` and a positive size, the subscription has a queue of that many
  notifications and one goroutine that hands them to its channel in the order received;
  the client never waits for the channel, and drops the newest or the oldest notification
  when the queue is full. The goroutine ends with `Subscription.Cancel` and `Client.Close`,
  which wait for it. A size of 0 or less with such a policy, or a size with the default
  `DeliveryBlock`, is an error of `Subscribe`: no queue is unbounded. Acknowledgements,
  sequence numbers, Republish and the recovery after a reconnect do not depend on the
  delivery; a notification the queue drops is not reported to the server or as a lost
  NotificationMessage. A channel the application closed is recovered from and logged on
  the goroutine of the queue.
- client: `Subscription.DeliveryStats` with `DeliveryStats` (`Queued`, `Delivered`,
  `Dropped`, `Discarded`) and `DeliveryPolicy.String`. The first drop of a subscription is
  logged at Warn.
- server: `Server.LimitReportsDropped`, the number of `OnLimit` calls not made because
  1024 reports already waited for an `OnLimit` that did not return.

### Changed

- server: the errors that certificate management ignores when it validates a certificate
  (CloseAndUpdate, AddCertificate, UpdateCertificate) are logged at Warn also with
  auditing off; they were logged with the audit events only.

### Fixed

- server: the DataChangeFilter of CreateMonitoredItems and ModifyMonitoredItems is checked
  against its Variable (the DataType, the Value and the EURange that a value function or a
  `NameSpace` of the application gives), and an EventFilter against the types of the
  NameSpaces, before the MonitoredItems are locked and without the lock of the request.
  They were checked with both held, so a value function that called back into the
  subscriptions (`ChangeNotification`, `EmitEvent`) did not return, and a slow one held up
  the publishing of every subscription. An item deleted between the check and the change
  is `Bad_MonitoredItemIdInvalid`, as before.
- server: the logger is called after the lock of the subscriptions, of the sessions or of
  the secure channels is released when DeleteSubscriptions deletes a subscription, a
  session is looked up or closed with an unknown AuthenticationToken, and a channel is
  registered or one is closed to make room. A handler that panicked there left the lock
  held, and one that was slow held up the requests of every session.

### Documentation

- `Client.Subscribe` said that a notification that does not fit in the channel is dropped
  and counted. The client waits for the channel instead, and meanwhile processes no
  Publish response of any of its subscriptions; nothing is dropped or counted. The godoc,
  API.md, the client guide (core capacities and
  [delivery to the channel](docs/client-guide.md#delivery-to-the-channel)), ERRORS.md and
  [OBSERVABILITY.md](OBSERVABILITY.md#subscription-delivery-client) describe what it does.
- The callbacks of the application that the server still calls with a lock held, and
  why, are listed in [SECURITY.md](SECURITY.md#callbacks-of-the-application).

### Tests

- Interop: the adapter images are those of opcua-interop v0.24.0, each pinned by the digest
  of its manifest, and o6-python 3.1.1 is a new peer with a ledger of its own
  (`interop/testdata/ledger-o6-python.json`). o6 is a Python layer over open62541 and not
  independent of it: its rows show that go-opcua works with that layer, not with a second
  independent implementation ([INTEROP.md](INTEROP.md#go-opcua--o6-python)).
- `TestSecurityEventsGuarded` (internal/secobs) checks from the source of the server, the
  client, PubSub and pubsub/sks that every security event is built or prepared only behind
  an observer guard, with fixtures of each accepted guard and of its absence; it found that
  the Puller of pubsub/sks prepared the GetSecurityKeys events for a runtime without a
  `SecurityObserver`, which it no longer does (`sks.Config.ReportTo` nil reports nothing).

---

## v1.51.0

**Date:** 2026-12-03
**Previous release:** v1.50.0

Application code that the library calls and that fails by panicking or by ending its
goroutine (`runtime.Goexit`) refuses, fails only what it was called for and leaves nothing
held: the request is answered and audited as it happened, locks and places are released,
and the goroutines of the library go on. [SECURITY.md](SECURITY.md#callbacks-of-the-application)
has the contract; check [docs/upgrading.md](docs/upgrading.md#to-v1510) before the
upgrade.

The server, the client and the PubSub runtime report typed, keyed security events to an
observer that is set with `WithSecurityObserver`: through a bounded queue with a drop
counter, never waited for, and nothing at all without one
([OBSERVABILITY.md](OBSERVABILITY.md#security-events)).

### Added

- server: `WithSecurityObserver(o, SecurityObserverOptions)` reports `SecurityEvent`s:
  connections accepted and closed; channels opened, renewed, refused and closed; sessions
  created, activated, refused and closed; identity tokens rejected; the refusals of the
  operations of a request with the check that decided (`DecisionCheck`), and with
  `Decisions` the allowed ones; limits reached; with `Responses` each response prepared
  and sent; GetSecurityKeys of the SKS of the server; push management calls; the audit
  events that gdsserver, fxserver and the application report with `ReportAuditEvent`,
  auditing on or off. `SecurityKeys` correlate them by connection, SecureChannelId and
  TokenId, a session observation id that is not the AuthenticationToken, RequestId and
  RequestHandle. `Server.ReportSecurityEvent` and `Server.SecurityEventsDropped`.
- client: `WithSecurityObserver(o, queueSize)` reports `ClientSecurityEvent`s: server
  certificates accepted or refused; OpenSecureChannel, CreateSession, ActivateSession
  and other requests refused for security reasons; notification messages lost; reverse
  connections refused. `Client.SecurityEventsDropped`.
- pubsub: `WithSecurityObserver(o, SecurityObserverOptions)` reports the received
  messages the runtime drops by reason (security, unknown key, security mode, replay,
  sequence, version, decode, chunk) with the PublisherId, WriterGroupId and DataSetWriterId
  they claim and the SecurityGroup, refused and admitted ActionRequests, and the
  GetSecurityKeys calls of pubsub/sks; the receive path only counts, and the counts are
  reported every `FlushInterval` and at Close. `PubSub.ReportSecurityEvent` and
  `PubSub.SecurityEventsDropped`.
- pubsub/sks: `Config.ReportTo` reports the GetSecurityKeys calls of a KeySource to the
  SecurityObserver of a runtime; the Puller sets it.
- uasc: `SecureChannel.SecureChannelID` and `SecureChannel.SecurityTokenID`.
- errors: `ErrCallbackPanicked` and `ErrCallbackExited`, wrapped by the errors of the
  client when an `OnUntrustedCertificate` handler or a monitor `MsgHandler` panics or ends
  its goroutine.
- pubsub: `ErrCallbackExited`, the error of a connection or writer group whose goroutine
  application code ended, and `Counters.CallbackExits`, which counts them.

### Changed

- server: application code that panics in one operation of a Write, Call, HistoryUpdate or
  node management request (an `AccessController`, a Guard, a Method handler, a
  `HistoryProvider`, a `NameSpace`) fails that operation with `Bad_InternalError`; the
  others are carried out and the request is answered with their results. The whole
  request failed with a ServiceFault `Bad_InternalError`, also when operations before it
  were done. Code that ends its goroutine fails its operation and those after it; the
  operations before it are answered and audited as done.
- server: a Method whose handler panics or ends its goroutine is reported as a call
  refused with `Bad_InternalError` (`AuditRefusedCalls`, `RegisterAuditedMethod`).
- server: a `ClientCertificateValidator` that panics, ends its goroutine or returns
  `Bad_InternalError` refuses the certificate; the client is told
  `Bad_SecurityChecksFailed` (Part 4 §6.1.3 Table 100), the `SessionObserver` and the
  audit event `Bad_InternalError`.
- A callback of the client that ends the goroutine of the connection monitor ends the
  connection: the client closes its session and secure channel and then reports
  `Closed`; it does not reconnect. `Client.Close` reports `Closed` once the secure channel
  and the connection are closed.

### Fixed

- server: a request whose application code ends its goroutine is answered, with the
  results of what it did or a ServiceFault `Bad_InternalError`, and gives back its
  in-flight place. With `WithParallelSessions(false)` the dispatcher is started again.
  `ServerMetrics` and the `SessionObserver` change no outcome: a request is answered and
  audited as handled when they fail after the handler returned, and an ActivateSession
  as done.
- server: an OpenSecureChannel whose `ClientCertificateValidator` panics or ends its
  goroutine is refused, its connection closed and its place released; it is reported to
  the `SessionObserver` and audited as refused. So is a channel whose certificate is
  checked again (`SetClientTrustList`, push management) and the channels after it, and a
  session whose application certificate is checked again.
- server: the goroutine that reaps timed-out sessions is started again when a
  `SessionObserver`, `RoleMapper` or `SessionEndGuard` ends it, and the sessions it took
  out are reported; a session whose identity expired and whose `RoleMapper` ends its
  goroutine is closed. A connection whose `SessionObserver` ends its goroutine is closed.
- server: a MonitoredItem whose `AccessController` or value function ends its goroutine
  reports `Bad_InternalError` and is not sampled any more; the other items are sampled.
  An event item receives no more events. A subscription whose goroutine is ended is
  deleted and logged.
- server: a Guard that panics refuses with `Bad_InternalError`; the OperationGuards that
  allowed the operation are told it is over, also when a Guard ends its goroutine. A
  `ValueWriter` that ends its goroutine fails its operation and the later ones of the
  request, which is answered.
- server: a `RoleSetStore` that panics fails the change with `Bad_InternalError`; one that
  ends its goroutine changes nothing, and the next change of the RoleSet is made.
- server: a FileType handle is not left reserved or locked when a `FileBackend` or its
  content panics or ends its goroutine; a panic of the content's Close at the end of a
  session, or of `FileConfig.OnChange`, is logged.
- server: a push management `Store` that panics in ApplyChanges fails it as a Store error
  does (`Bad_InternalError`, nothing applied, transaction discarded).
- gds/gdsserver: when `Config.SelfAdmin` panics or ends its goroutine during
  FinishRequest, the lock of the GDS is released and the request can be finished later.
- uafx/fxserver: a `ControlAuthorizer` or `CMAuthorizer` that panics refuses with
  `Bad_InternalError`. An EstablishConnections whose application code panics or ends its
  goroutine is rolled back as when a command fails, and audited and logged with
  `Bad_InternalError`; so is a CloseConnections that does not complete (the elements
  closed before stay closed).
- uafx/fxstore: a Domain takes a Store Apply that panics or ends its goroutine as an
  unknown outcome, fenced until Settle, and a Load that panics as a failure.
- uafx/fxcm: an Observer that panics is recovered and logged and changes nothing the
  Manager does; a server whose monitoring an Observer ended is monitored again.
- pubsub: a connection or writer group whose goroutine application code ended (a
  DataSetHandler, TargetWriter, event handler, DataSource, KeySource, transport or option
  hook) goes to Error with `ErrCallbackExited` and starts again after its RetryInterval
  with a new transport, where it stayed Operational and received or published nothing.
  The callbacks queued after it still run. An `ActionHandler` that ends its goroutine is
  answered `Bad_InternalError`, and its exchange no longer counts toward
  `ActionOptions.MaxConcurrent`.
- pubsub/sks: the refresh of a `KeySource` and the `Puller` go on after application code
  (Dial, OnUpdate, OnError, DefaultSecurityKeyServices) panics or ends its goroutine; a
  Dial that panics fails the fetch.
- pubsub/security: a `KeyPusher` push whose Dial, PushSession, OnError or OnChange panics
  or ends its goroutine is tried again after the RetryInterval of the target.
- client: an `OnUntrustedCertificate` handler that panics refuses the certificate, with an
  error that wraps `errors.ErrCallbackPanicked`; one that ends its goroutine refuses it
  too, the secure channel being opened or checked again is closed, and `Connect` closes
  the client. A `uasc` `RenewalCertificateValidator` that panics or ends its goroutine
  refuses the renewal.
- client: a `WithConnStateHandler`, `WithSubscriptionRecoveryHandler` or `ClientMetrics`
  that panics is recovered and logged and changes no result. The session keep-alive, the
  reads of the server state and the renewal of an issued token go on after a callback
  ends their goroutine, and a Publish request whose goroutine ends gives its place back.
- uacp: a `ReverseListenerConfig.Filter` that panics or ends its goroutine refuses the
  connection: it is answered `Bad_TcpEndpointUrlInvalid`, closed, counted in `Rejected`
  and gives back its handshake place.
- monitor: a `MsgHandler` that panics or ends its goroutine no longer stops the delivery of
  later messages or the client's other subscriptions; the `ErrHandler` gets an error that
  wraps `errors.ErrCallbackPanicked` or `errors.ErrCallbackExited`.

### Documentation

- `ServerMetrics.OnResponse` and `OnError` are called after the handler returned and the
  request was audited, before the response is queued: they tell that the response was
  prepared, not that it was sent ([OBSERVABILITY.md](OBSERVABILITY.md#metrics)).
- `ResourceMetrics.OnLimit` must return: for the queue kinds it is called with locks of
  the subscription held.

---

## v1.50.0

**Date:** 2026-12-03
**Previous release:** v1.49.1

A GDS with `Config.AutoApprove` approves the renewals of what was approved, and every
other certificate request waits for its CertificateAuthority.

Secure defaults for the trust of client applications.

The Roles Part 81 and Part 12 recommend become the defaults of the UAFX connection
Methods and of every push certificate management Method.

How a server treats the answers of the decision points of the application: the
`AccessController` and its optional interfaces, the Guards, `CallPrivilege`, the
`PubSubAuthorizer`, the `PushAuthorizer`, the Authorizers of `RoleManagement`,
`FileConfig`, `FileDirectoryConfig` and `TrustListConfig`, the `security.Authorizer` of a
KeyService and the `ControlAuthorizer` and `CMAuthorizer` of `uafx/fxserver`. Check
[docs/upgrading.md](docs/upgrading.md#to-v1500) before the upgrade.

### Breaking

- gds/gdsserver: `Config.AutoApprove` approves a certificate request at once only when
  the application has a certificate of the same certificate group and type that carries
  everything the new one gets: its ApplicationUri, its subject and each of its host
  names and IP addresses. That certificate must have been issued by the GDS for a
  request that `GDS.ApproveRequest` approved, or that AutoApprove approved this way, and
  be neither revoked (RevokeCertificate, UnregisterApplication, or on the CRL of its CA)
  nor expired. Every other request waits for `GDS.ApproveRequest` and FinishRequest
  returns `Bad_NothingToDo` until then (Part 12 §7.9.5): the first request of an
  application, a request of a CertificateAuthorityAdmin, and a request for a host name
  or IP address that only the record has. An application may still change its own
  DiscoveryUrls (Part 12 §6.5.7); the names it gets that way are no longer certified
  without an approval. AutoApprove approved every request. No option restores that: it
  is not safe, since it certified host names that nobody approved. Certificates issued
  and requests approved before v1.50.0 do not record how they were approved: those
  certificates authorize nothing, and those requests wait for approval again.
- gds/gdsserver: the ApplicationUri and the application name (the common name of a
  certificate whose request names no subject) of a certificate are fixed when the
  request is made, as its host names already were. FinishRequest issues the certificate
  that was approved, whatever UpdateApplication changed between the approval and the
  issuance. The application name was taken when the certificate was issued. No option
  restores that: what is issued has to be what was approved.
- A server without `WithClientTrustList`, `WithClientCertificateTrustList`,
  `WithClientCertificateValidator` or `WithPushManagement` validates the application
  certificates of clients against an empty trust list, which trusts none of them
  ("applications shall never communicate with another application that they do not
  trust", OPC 10000-4 §6.1.3). OpenSecureChannel with a SecurityPolicy other than None is
  refused with `Bad_SecurityChecksFailed` (Table 100), over `opc.tcp` and `opc.wss`, and so
  is CreateSession over `opc.https` and `opcua+uajson`. Before, such a server accepted every
  certificate. The server starts with the empty list, and `Server.SetClientTrustList`
  gives it one later, which applies to open channels as before. SecurityPolicy None is not
  affected. Restore: `server.WithInsecureAcceptUntrustedClientCertificates()`.
- UAFX: `fxserver.EnableConnections` gives EstablishConnections and CloseConnections
  RolePermissions where nothing else decides who may call them: Call for the Role
  ConnectionAdmin of the UAFX Data namespace and Browse for every session (OPC 10000-81
  §6.2.4.1, §6.2.5.1). RolePermissions of the Methods, of their NodeSet or the
  DefaultRolePermissions of their namespace (OPC 10000-3 §4.9.3) are kept. Other sessions
  get `Bad_UserAccessDenied`. Restore: give the sessions ConnectionAdmin in the
  RoleMapper, or set RolePermissions; `ConnectionOptions.LegacyConnectionPermissions`
  leaves the Methods without and logs a warning.
- Push management: GetCertificates, CreateSelfSignedCertificate and DeleteCertificate,
  which the server adds to ServerConfiguration, have the RolePermissions namespace 0 gives
  UpdateCertificate (SecurityAdmin, OPC 10000-12 §7.2), unless they have others.
  `PushManagement.Authorizer` decides about the calls they allow, as for the other push
  Methods. Restore: `PushManagement.LegacyMethodPermissions` leaves the three Methods
  without RolePermissions, as before, and logs a warning; or give the Role an Authorizer
  allows Call in the RolePermissions of the three Methods.
- A refusal of an `AccessController` or a Guard no longer replaces the result that the
  specification gives every user. The server checks, after the RolePermissions of the
  session and before asking the application: that the node of a namespace of the server
  exists (`Bad_NodeIdUnknown`), its AccessRestrictions (`Bad_SecurityModeInsufficient`,
  OPC 10000-3 §8.56), the AccessLevel of a Value (`Bad_NotReadable`, `Bad_NotWritable`),
  the WriteMask of another Attribute (`Bad_NotWritable`, `Bad_AttributeIdInvalid`), the
  history bits of AccessLevel, the Executable Attribute of a Method (`Bad_NotExecutable`,
  OPC 10000-4 §5.12.2.4) and that the Method has a handler (`Bad_MethodInvalid`). This
  holds for Read, Write, HistoryRead, HistoryUpdate, Call, Browse,
  TranslateBrowsePathsToNodeIds, BrowseNext and Query (AccessRestrictions with
  ApplyRestrictionsToBrowse), the node management services and CreateMonitoredItems and
  the samples of data items, whose `Bad_SecurityModeInsufficient` is again the result of
  CreateMonitoredItems and whose `Bad_NotReadable` is the status the Publish responses
  report (§5.13.2.1). The application is not asked about an operation the server refuses
  anyway. Without an `AccessController` of the application and without Guards nothing
  changes. No option restores the former order.
- An answer of a decision point that is neither `ua.StatusOK` nor a Bad code (a Good
  subcode or an Uncertain code) refuses the operation with `Bad_UserAccessDenied`, where it
  was the result of the operation that was not carried out. Its audit event has Status
  false. A `security.Authorizer` refuses with `Bad_UserAccessDenied` when its error is a
  StatusCode without the Bad bit.
- What a decision point gets is a copy of its own: `Session.Roles()` (the NodeIds too) and
  `Session.Identity()` return copies, `MethodCallerFromContext` returns a new copy on each
  call, every Authorizer and `CallPrivilege` of the server is handed a copy of the
  `MethodCaller`, and the Authorizer of a KeyService one of the `security.Caller`. Changing
  it changes nothing that the server checks or records afterwards, such as the
  encryption required for inline PubSub credentials or the RolePermissions of a
  SecurityGroup.
- An operation that a decision point of the application allows is not carried out when the
  session of the request was ended while it was asked (`Bad_SessionClosed`) or the server
  is closing and the context of the request ended (`Bad_Shutdown`): the items of Read,
  Write, HistoryRead and HistoryUpdate, Call, Browse, BrowseNext,
  TranslateBrowsePathsToNodeIds, the node management services and CreateMonitoredItems.
  What the request did before stays done; a Write of several nodes is not a transaction.

### Added

- gds/gdsserver: `Approval` (`ApprovalNone`, `ApprovalAdministrator`, `ApprovalRenewal`)
  tells how a request was approved, in `Request.Approval`, `IssuedCertificate.Approval`
  and `PendingRequest.Approval`; `Request.ApplicationURI` and `Request.ApplicationName`
  hold what the certificate gets of the record. `MemoryStore` and `FileStore` keep them,
  and the files of earlier versions load. A `Store` of the application has to keep them
  too; one that does not makes the GDS hold requests for approval.
- `server.WithInsecureAcceptUntrustedClientCertificates()` accepts the application
  certificate of every client, as servers without a trust list did before. It restores only
  the decision of trust: the signature that proves the possession of the key, the
  certificate of CreateSession being that of the SecureChannel and its ApplicationUri are
  still checked (Part 4 §5.7.2), and a session whose certificate it accepted does not get
  the Role TrustedApplication (OPC 10000-3 §4.9.2). `Server.Start` logs a warning; `New`
  fails when it is combined with a trust list, a validator or push management.
- `server.(*Server).SetRolePermissionsUnlessConfigured`: RolePermissions a specification
  recommends for a node, given only when it has none of its own or of its NodeSet, no
  HasNoPermissions and its namespace no DefaultRolePermissions (OPC 10000-3 §4.9.3,
  §5.2.9; OPC 10000-6 §F.3).
- `fxserver.ConnectionOptions.LegacyConnectionPermissions`.
- `server.PushManagement.LegacyMethodPermissions`.

### Changed

- examples/gds-pull approves the requests with `GDS.ApproveRequest` instead of
  `Config.AutoApprove`.

### Fixed

- `Session.ClientApplicationURI` and `MethodCaller.ClientApplicationURI` return the
  ApplicationUri the client sent with CreateSession also when the server keeps no
  diagnostics (`WithServerDiagnostics(false)`), where they were empty.
- `CheckBrowse` gets the context of the request for Browse, BrowseNext,
  TranslateBrowsePathsToNodeIds and the References they return, as the other methods of an
  `AccessController` do, where it got a context that was never cancelled.

### Documentation

- `ClientCertificateValidator` is documented as a delegated decision: it replaces the
  validation against the trust list and has to make the checks of Table 100 itself; the
  server makes the checks that do not depend on trust whatever it answers.
- `PushManagement.Authorizer`, `ControlAuthorizer` and `CMAuthorizer` are documented as
  delegated decisions: each replaces the Role the library asks for by default and is
  asked only after the RolePermissions, AccessRestrictions, AccessController and Guards
  of the Call service ([docs/security.md](docs/security.md#rolepermissions-what-to-configure)).

---

## v1.49.1

**Date:** 2026-12-02
**Previous release:** v1.49.0

The file directory decides about both paths of MoveOrCopy, the tree of a JSON document is
bounded by the size of the document, and the values and events of audit go only where
their rights are known. No API changes. Check [docs/upgrading.md](docs/upgrading.md#to-v1491)
before the upgrade.

### Breaking

- server: `FileDirectoryConfig.Authorize` is asked for both paths of MoveOrCopy (OPC
  10000-20 §4.3.6): with op `MoveOrCopy` for the file or directory that is moved or copied,
  for a move also with op `Delete` for it, and then with op `MoveOrCopy` for the target, as
  before. Every question has to be allowed; a refused one is `Bad_UserAccessDenied`, the
  code §4.3.6 gives, and nothing is moved or copied. A path that `Authorize` refuses is therefore refused as the
  source of a copy or a move too, and so is a rename where it refuses `Delete`. It was
  asked for the target only. No option restores that: it is not safe, since `Authorize`
  was not asked about the path a copy reads and a move removes.
- ua: the tree that a JSON document is parsed into takes at most 32 bytes of memory for
  each byte of the document and 16 MiB more. The parser counts it before it builds
  anything, and a document beyond it is `Bad_EncodingLimitsExceeded`. Only a document
  with hundreds of thousands of values of one character, such as `[0,0,0]`, goes beyond
  it; numbers of more digits, strings and objects stay within it. The arrays of the tree
  have exactly their size, so every JSON document is parsed with less memory. No option
  restores the earlier behaviour.
- server: the OldValue and NewValue of an AuditWriteUpdateEventType are
  `Bad_UserAccessDenied` for every session when the address space does not hold its
  SourceNode, deleted since the Write or never there: whether the user may read it cannot
  be checked (Part 4 §7.22.3). They were shown to the sessions the `AccessController`
  allowed. A node of a namespace that holds no Nodes, such as a `MapNamespace`, is decided
  by the `AccessController` as before. No option restores the earlier behaviour.
- server: an event that the application reports with `Server.ReportAuditEvent` is
  published by a PubSub PublishedEvents only if its filter lets the AuditEventType or a
  subtype through, whatever the EventType of the event; a client that configures such a
  PublishedEvents needs the right to receive audit events. With a filter narrowed to other
  EventTypes the event is not published, as a session without that right does not
  receive it in an Event subscription. No option restores the earlier behaviour.

---

## v1.49.0

**Date:** 2026-12-02
**Previous release:** v1.48.1

Budgets of the memory and work of a server as a whole, kept where it accepts something.
Check [docs/upgrading.md](docs/upgrading.md#to-v1490) before the upgrade.

### Added

- `WithMaxQueuedBytes` (default 3 GiB) bounds what the subscriptions of a server hold
  together: the queues of their monitored items and the values those compare with or
  aggregate, the items themselves, and the NotificationMessages kept for Republish, also of
  subscriptions whose session ended. What the server accepted it keeps: a retransmission
  queue keeps its messages until they are acknowledged or it is full, and a subscription
  whose session ended lives its lifetime (OPC 10000-4 §5.14.1.1). Beyond the budget the
  queues overflow as full ones do (§5.13.1.5); while it is used up, CreateSubscription and
  each item of CreateMonitoredItems are `Bad_OutOfMemory` ("Not enough memory to complete
  the operation", Part 4 §7.38.2, Table 178), and a NotificationMessage has at most 64 KiB
  of notifications, the rest following with moreNotifications (§5.14.5.2). Each
  subscription may always use 1/16 of the budget divided by `WithMaxSubscriptions`.
- `ResourceUsage.QueuedBytes` and `QueuedBytesLimit`; `LimitAdmissionRejected` counts the
  refusals of the budget.
- `WithMaxRequestsInFlight` and `WithMaxRequestBytesInFlight` bound the requests a server
  has received and not answered yet, over `opc.tcp`, `opc.wss`, `opc.https` and
  `opcua+uajson` together (defaults: `WithMaxConnections` × `WithMaxPendingResponses`, and
  1 GiB of decoded requests). Beyond them a request waits and its connection is not read;
  nothing is refused. A connection, or a Session or address on `opc.https` and
  `opcua+uajson`, below its fair share is still admitted, up to twice the limit, and its
  first request always.
- `LimitRequestBackpressure` (`request_backpressure`) counts each request that waits;
  `ResourceUsage.RequestsInFlight` and `RequestBytesInFlight` are the gauges.
- `ua.DecodeServiceMemory` and `uasc.MessageBody.Memory`: about how much memory a decoded
  service message holds.
- `WithHandshakeRate(perSecond, burst)` paces the asymmetric cryptography a server does for
  clients that have not authenticated yet: OpenSecureChannel with a security policy other
  than None, the signatures of CreateSession and ActivateSession, and the TLS handshakes of
  `opc.wss` and `opc.https`. All listeners share one token bucket (default 200 a second,
  burst 2 per connection and 4 per session of the configured limits, 2400). Renewals and
  ActivateSession go first, and a renewal is never refused; waiting new connections take
  turns by IP address. A new handshake that finds no token within 10 s is refused:
  OpenSecureChannel with `Bad_TcpServerTooBusy` ("A Server can control the how frequently a
  Client reconnects by waiting to return this error", OPC 10000-6 §7.1.5), CreateSession
  and ActivateSession with `Bad_ResourceUnavailable` (Part 4 §7.38.2, within their
  TimeoutHint), a TLS handshake fails. Channels and sessions already established are never
  closed.
- `LimitHandshakeDelayed` (`handshake_delayed`) and `LimitHandshakeRefused`
  (`handshake_refused`).
- `uasc.Config.OpenSecureChannelAdmission` is called before the asymmetric work of each
  OpenSecureChannel chunk with a security policy other than None.

---

## v1.48.1

**Date:** 2026-12-02
**Previous release:** v1.48.0

### Fixed

- A server with PubSub no longer stalls PubSub configuration Methods under heavy configuration
  churn. Each change started a background note of the new configuration version that cleared
  its pending flag before it waited for the PubSub transaction, so changes queued up to one
  goroutine each, every one computing a digest of the whole configuration once it got the
  lock; Methods behind them could wait past the client's request timeout. The note now clears
  the flag only once it holds the transaction, so at most one note waits and it covers all
  changes made before it reads the configuration.

---

## v1.48.0

**Date:** 2026-12-02
**Previous release:** v1.47.0

Bounds of the memory and the commitments of a server, set when it accepts them. Check
[docs/upgrading.md](docs/upgrading.md#to-v1480) before the upgrade.

### Changed

- CreateSubscription and ModifySubscription revise the parameters so that
  RevisedPublishingInterval × RevisedLifetimeCount is at most one hour, the default
  MaxSubscriptionLifetime of UA-.NETStandard; before, the clamps allowed more than 11 years. The
  LifetimeCount is lowered to the intervals that fit, the MaxKeepAliveCount to a third of them
  (the LifetimeCount stays at least three times it, OPC 10000-4 §5.14.2.2), and a
  PublishingInterval above 20 minutes to 20 minutes ("may negotiate this value up or down to meet
  its own constraints", §5.14.2.2, §5.14.3.2). A Subscription whose Session ends is still kept
  for its whole revised lifetime; durable Subscriptions keep the limit of
  `WithDurableSubscriptions`. `WithMaxSubscriptionLifetime` grants longer lifetimes.
- At `WithMaxSessions`, CreateSession closes the oldest Session that is not activated, of any
  channel: "the Server shall close the oldest Session that is not activated before reaching the
  maximum number of supported Sessions" (OPC 10000-4 §5.7.2). It does so before it closes a
  Session whose SecureChannel is gone. The oldest is the one created first; an activated Session
  is never closed for a new one.
- A SecureChannel holds at most 4 Sessions that are not activated
  (`WithMaxUnactivatedSessionsPerChannel`); a CreateSession beyond it closes the oldest of them on
  that channel. It does not apply on `opc.https` and `opcua+uajson`, whose clients share a
  channel.
- An ActivateSession whose Session was closed while the request was handled fails with
  `Bad_SessionIdInvalid`, instead of succeeding for a Session the server no longer keeps.
- Browse and Query continuation points are bounded in memory: about 16 MiB per Session for each
  of the two (`WithMaxContinuationPointBytesPerSession`) and 128 MiB for all Sessions
  (`WithMaxContinuationPointBytes`). A new point that does not fit frees the earlier points of its
  own Session, oldest first (OPC 10000-4 §7.9); when that is not enough, the Browse operation is
  `Bad_NoContinuationPoints` and the QueryFirst `Bad_OutOfMemory`. BrowseNext and QueryNext are
  never refused. 100 Sessions holding 10 points each of a node with 10000 References hold about
  118 MiB, down from about 690 MiB.
- Sent NotificationMessages beyond the 10 newest of a Session are kept in the retransmission
  queue in their UA Binary encoding and decoded again for Republish: the same messages for the
  same time (OPC 10000-4 §5.14.1.1), with the same access check and the same encoding as when
  first sent. A full queue of 1 MiB messages of small values takes about 200 MiB instead of about
  1 GiB. A message the decoder of the library would not take back the same way stays decoded. A
  Session whose client leaves more than 10 messages unacknowledged costs one more encoding per
  further message.

### Added

- `Server.ResourceUsage()`: gauges of what the server's limits bound (connections, Sessions and
  those not activated, Subscriptions and orphaned ones, MonitoredItems, queued Publish requests,
  continuation points and their memory), and `Rejected`, how often each `LimitKind` was reached.
- A `WithMetrics` value that also implements `ResourceMetrics` gets `OnLimit(kind, transport)`
  each time a limit refuses or drops something; existing `ServerMetrics` implementations are
  unaffected ([OBSERVABILITY.md](OBSERVABILITY.md#resource-limits)).
- `WithMaxSubscriptionLifetime`, `WithMaxUnactivatedSessionsPerChannel`,
  `WithMaxContinuationPointBytesPerSession`, `WithMaxContinuationPointBytes`; zero or negative
  selects the default.

### Fixed

- ServerDiagnosticsSummary.SessionAbortCount counts Sessions closed after too many refused user
  identity tokens, "closed due to errors" (OPC 10000-5 §12.9); it was always 0.
- Deleting a node no longer searches all References of its type from the start: closing a
  Session (CloseSession, timeout, or making room at `WithMaxSessions`) deletes its diagnostics
  nodes in a fraction of the time when there are many Sessions. The remaining References of a
  node keep their order when one is removed.

---

## v1.47.0

**Date:** 2026-12-02
**Previous release:** v1.46.0

Check [docs/upgrading.md](docs/upgrading.md#to-v1470) before the upgrade.

### Changed

- A Responder of PubSub Actions over a broker answers at the `action-response` topic of the
  request queue (OPC 10000-14 §7.3.4.7.10) and at the topics that
  `pubsub.WithActionResponseTopics` names, no longer at any other topic by default. A request
  with another ResponseAddress is rejected before its Action runs. Part 14 lets a Requestor
  name any ResponseAddress (Table 204); this is a policy of the library, so that a request
  cannot make a Responder publish with its rights where it was not configured to.
  `WithActionResponseTopics("#")` takes any topic, except those of the runtime and those that
  begin with `$`, as before.

### Fixed

- Values decoded from a message no longer share memory with it: a ByteString, and a NodeId
  or Guid that holds bytes, is a copy, so a value that is kept (an AuthenticationToken, for
  example) no longer keeps the whole message in memory. `ua.Buffer.ReadBytes` returns a copy.
- The server keeps a queued Publish request without its SubscriptionAcknowledgements: they are
  processed on receipt (OPC 10000-4 §5.14.1.2), and only their results wait for the response.

---
## v1.46.0

**Date:** 2026-12-01
**Previous release:** v1.45.0

Check [docs/upgrading.md](docs/upgrading.md#to-v1460) before the upgrade.

### Added

- `transport.QoSLimiter`: the QoS that a broker has, for transports of your own; the MQTT
  transport implements it (`Conn.MaximumQoS`, `Conn.GrantedQoS`).

### Changed

- PubSub over MQTT never lowers a delivery guarantee. A WriterGroup, DataSetWriter or
  DataSetReader is in the Error state with `Bad_NotSupported` while the broker does not have
  the QoS of its RequestedDeliveryGuarantee, as the Maximum QoS of an MQTT 5.0 broker or the
  QoS granted to a subscription says: "If the selected delivery guarantee cannot be applied,
  the WriterGroup shall set the state to Error" (OPC 10000-14 §6.4.2.3.4; §6.4.2.5.4 and
  §6.4.2.6.4 for the others). It runs again once the broker has it.
- The MQTT transport fails a Send above the Maximum QoS of the broker, and does not send a
  message again above that of a new connection (MQTT 5.0 §3.2.2.3.4).

### Fixed

- A DataSetReader that needs a higher QoS than the reader that already subscribed to its
  queue raises the QoS of the subscription.

---

## v1.45.0

**Date:** 2026-12-01
**Previous release:** v1.44.0

Check [docs/upgrading.md](docs/upgrading.md#to-v1450) before the upgrade.

### Added

- `Subscription.ID`: the id of a subscription, which may be read while it is recreated.
- `gdsserver.PendingRequest.SubjectName` and `CertificateRequest`: what an administrator compares with the record of the application before `GDS.ApproveRequest`. The GDS does not compare them.
- `gdsserver.Issuer.History` and `ScheduledCRL`, `RevokedCertificate.Listed`, `Config.RevocationRetention` (`DefaultRevocationRetention`, 10 years).
- `server.WithMaxConnections`: the SecureChannels, and the connections of opc.https and of opcua+uajson, that a server keeps (1000).
- `uacp.Conn.PeerCertificates`: the certificates of the TLS peer of an opc.wss connection.
- `opcua.VerifyServerHostName`: the server certificate has to name the host of the endpoint URL (OPC 10000-4 §6.1.3).
- `server.Server.UpdateValue`: a Method writes a part of a value with the rights of its caller, without undoing the write of another part.
- `server.Server.CheckPubSubDisable` and `CheckPubSubRemove`.
- `opcua.Client.ChannelEncrypted`, `uamethod.ErrNotEncrypted` and `fxcm.EncryptedSession`.
- `security.KeyRing.ReplaceKeys`, `security.KeyService.AuthorizedSecurityKeys` and `pubsub.WithDefaultSecurityKeyServices`.
- `server.WithMaxQueuedPerSession`: what the queues of the event and data items of a session hold together, 4194304 fields by default.
- `server.Historian.SetMaxBytes` and `server.DefaultHistoryMaxBytes`: the bytes of one history.
- `server.MemoryDirectory.MaxEntries`, `MaxBytes` and `MaxFileSize`, `server.DefaultMemoryFileSize`, `DefaultMemoryDirectoryEntries` and `DefaultMemoryDirectoryBytes`; `filetransfer.DefaultReadLimit`.
- `pubsub.WithActionResponseTopics`: the topics of a broker a Responder of Actions may answer at.

### Changed

- A client with AutoReconnect takes a new server certificate from GetEndpoints only when it is for the application it knows, from its configuration or from its first session, and for the host of the endpoint. It keeps the last certificate and endpoint list until a session with the new one is created. With `InsecureSkipVerify` it keeps the certificate it was given.
- `Node.References` and `Client.BrowseAll` return at most 1048576 references (`Bad_ResponseTooLarge` beyond, `Node.BrowseAll` streams more); a server may return 1000 results without a reference in a row.
- The client slows down when the server answers every Publish request with a fault, recreates a subscription that ends again at most once per `ReconnectInterval`, and asks for at most 10000 missed notification messages in one recovery.
- UA Binary: the memory of the values of a message is bounded by its length, 16 bytes for each byte and 16 MiB more; a message beyond it is `Bad_EncodingLimitsExceeded`. Messages with a value in a few bytes are within it up to some 100000 values. The binary bodies in a JSON or XML document, the matrices of a JSON document and the arrays of dynamic Structures count too, and elements of a Structure without fields count 256 bytes ([docs/encodings.md](docs/encodings.md#limits-and-hostile-input)).
- The encrypted chunks of an OpenSecureChannel exchange have at most 64 blocks of the key together.
- The nonces of an OpenSecureChannel exchange with an RSA policy have its SecureChannelNonceLength (OPC 10000-4 §5.6.2.2, OPC 10000-6 §6.7.4), otherwise `Bad_NonceInvalid`. A client refuses a renewal that is answered for another SecureChannel (`Bad_SecureChannelIdInvalid`).
- UA Binary: a NodeId with the flags of an ExpandedNodeId, or with a format that OPC 10000-6 §5.2.2.9 does not have, is refused; the encoder writes no flags in a NodeId.
- UA XML: an XmlElement, or the XML body of an ExtensionObject, that is not well-formed or has a declaration of a document is an encoding error (`Bad_EncodingError`).
- The work to decrypt the blocks of a Basic128Rsa15 ciphertext does not depend on which of them is invalid.
- An audit event in an event history keeps its EventType, SourceNode and AttributeId in a HistoryUpdate Replace or Update, and `server.HistoricalEvent.Audit` is set for every event of an AuditEventType.
- A Method is called with the Roles that the session has once the call is allowed: the AccessController and the Guards are asked again when the Roles changed meanwhile, and the call of a session that was closed is Bad_SessionClosed. The RoleSet checks its caller with the configuration it changes.
- A Write that waits for an earlier one of its session before a ValueWriter gets it is checked again then: the session (Bad_SessionClosed), the Variable and the rights to write it.
- An OperationGuard learns that a HistoryUpdate is over (WriteDone) once the HistoryProvider returned.
- A Variable that AddNodes adds begins with the Value of its VariableType or InstanceDeclaration if the user may read it there, with null otherwise.
- DeleteNodes authorizes the deletion of the NodeVersion Property of a node as that of the node, and deletes neither if one is refused.
- A Role that AddRole adds never has the NodeId of a Role that was removed, which permissions may be configured for: after a RemoveRole, and in a RoleSet restored from its store, the NodeId ends with a UUID.
- The Changes of ModelChangeEvents and SemanticChangeEvents are those of the nodes that the session may browse, also in a HistoryRead; an event without others is not sent.
- `gds.PullClient` does not call StartSigningRequest, StartNewKeyPairRequest and FinishRequest, and `gds.Client` not UpdateCertificate, CreateSigningRequest and the Methods of the KeyCredentials, on a channel that is not encrypted (OPC 10000-12 §7.9.3 to §7.9.5, §7.10.5, §7.10.10, §8.6.3, §8.6.6 to §8.6.8), whatever the arguments. `gds.ErrNotEncrypted` names the way out, and is `Bad_SecurityModeInsufficient`, the status of servers for such a call. There is no option to turn it off.
- GDS: RegisterApplication, and UpdateApplication with another ApplicationUri, refuse an ApplicationUri that is not in the form that a certificate of it has (`URN:a`, which is `urn:a`), and one that a record has written in another way (`Bad_EntryExists`). A stored record with such a URI is found, read, updated and unregistered, but gets no certificate (`Bad_RequestNotAllowed`).
- GDS: RevokeCertificate ends the open requests of the application, and FinishRequest checks the rights of its caller, and the request, when the certificate is issued too.
- GDS: QueryApplications and QueryServers do not hold up other calls, and have a bound of work and of the size of the result ([server guide](docs/server-guide.md#global-discovery-server-pull-model)): a page with its NextRecordId, or `Bad_QueryTooComplex`.
- GDS: a revoked certificate that has expired leaves the CRL once a regularly scheduled CRL that was signed after its expiry listed it (RFC 5280 §3.3). The CRL that a revocation makes is not one, and does not delay the next. What the CRL lists no longer stays revoked in a record of its own, after a restart too, and is listed again when the clock was set back. An expiry that a record of an earlier version does not have is completed from the certificates of the registered applications.
- GDS: a CA of `Config.Issuers` with the key of the stored one, as that of a renewed certificate, keeps its revocations and goes on with its CRL number. The revocations of a CA that one with another key replaces stay in the Store and go on when the key is configured again.
- `gds.DecodePrivateKey` refuses an encrypted PEM key of more than 2000000 PBKDF2 iterations (10000000 before).
- At the limit of its connections a server closes the oldest unused SecureChannel that has no Session (OPC 10000-4 §5.6.2.1), or the connection of opc.https or opcua+uajson that has had no request for the longest time; without one it refuses the new connection, with `Bad_TcpServerTooBusy` on opc.tcp and opc.wss. A listener has at most 256 connections in the handshake.
- opc.https and opcua+uajson: the requests of Sessions and the others have shares of their own of what may be in flight, and bounded backlogs (`Bad_ResourceUnavailable` beyond); the requests that are read and decoded at the same time are bounded too (HTTP status 503). A request never gets the id of one that the server has not answered yet.
- A Session is kept alive by the requests on its own channel only, and by an ActivateSession that succeeds; 10 in a row that fail close it.
- A CreateSession whose client certificate is refused closes no Session to make room.
- A change of the trust list of the DefaultHttpsGroup applies to the open connections of opc.https, opc.wss and opcua+uajson too (OPC 10000-12 §7.10.9).
- The semaphore file of a registered server is looked for on the host of the discovery server only, with a bound on the time.
- `Server.Start` fails with `Bad_InvalidState` while the server runs, and before it listens for a reverse connect target that is not valid and for a closed server with PubSub.
- UAFX: two addresses are aliases of one server for `fxcm.Manager` only when the ApplicationUri of both is known (authenticated or configured), or only reported by both.
- UAFX: `fxcm.Manager` refuses a run on a server whose NamespaceArray has more than 512 entries or 32 KiB (`FxErrorResolvingNamespacesError`, `Bad_EncodingLimitsExceeded`).
- UAFX: `uafx.ReadLog` returns at most 100000 records (`ErrCall` with the records it has beyond), and ends on a server whose continuation points do not go on.
- UAFX: the ConnectionManagerLog has one record for each set a call names and its result, and one for all the elements that are no set, instead of one for every element.
- UAFX: the GetRecords Method of an AutomationComponentLog and of the ConnectionManagerLog is for the Roles SecurityAdmin, ConfigureAdmin and ConnectionAdmin (OPC 10000-26 §5.11), unless the application gives it RolePermissions.
- UAFX: for a ServerAddress or SecurityKeyServer without a ServerUri the sessions of `fxcm.ClientDialer` go to the host of the Address, whatever host GetEndpoints names, and over a secured channel the certificate of the server has to be for it (`Bad_CertificateHostNameInvalid`). Its `Options`, `opcua.InsecureNoSecurity` among them, no longer make the channel less secure than the SecurityMode of the ServerAddress asks for.
- The PubSubConfiguration file needs an encrypted channel for Open in each mode, Read, Write and CloseAndUpdate (`Bad_SecurityModeInsufficient` otherwise): the inline credentials of a broker are in it in clear, so that a round trip keeps them. opc.https counts where it does for the other operations that need encryption. The channel of each call counts, not that of Open. This is a policy of the library: Part 14 §9.1.3.7.1 defines the access through FileType and does not ask for it. There is no option to turn it off. RolePermissions and `WithPubSubAuthorizer` apply as before, but the Authorizer is not asked for Close, so that a handle can be released when the rights are gone.
- A PubSub configuration whose objects name different Security Key Services for the same SecurityGroupId is refused: `pubsub.Validate`, `pubsub.New` and every change of a runtime, the configuration Methods and CloseAndUpdate (`Bad_ConfigurationError`), UAFX EstablishConnections, and a stored configuration, with which a server does not start. Objects that name the same one share the SecurityGroup as before: redundant sets in any order, inherited and default SecurityKeyServices count ([docs/pubsub.md](docs/pubsub.md#one-sks-for-a-securitygroupid)). It is a safeguard of this implementation, which has keys by SecurityGroupId alone; Part 14 §6.2.5.4 tells SecurityGroups apart by SecurityGroupId and SKS ApplicationUri.
- [Inline credentials](docs/security.md#inline-credentials) of a PubSub configuration, such as the password of a broker, need an encrypted channel: the PubSub configuration Methods, UAFX EstablishConnections and the ConnectionManagerConfiguration file answer `Bad_SecurityModeInsufficient` otherwise; without a credential they work over any channel as before. The client functions (`uamethod`, `remote.Client`, `sks.SetSecurityKeys`, `uafx.EstablishConnections`, `fxcm.Manager`) refuse before they send anything (`uamethod.ErrNotEncrypted`), with UpdateCredential and SetSecurityKeys too. A `uamethod.Caller` or `fxcm.Session` without the method `ChannelEncrypted` counts as not encrypted.
- UAFX CloseConnections needs, for the PubSub components it disables or removes, the rights of their Disable and Remove Methods, and checks them, and the ControlAuthorizer, for all endpoints of the call before it changes anything ([docs/uafx.md](docs/uafx.md#rights-of-closeconnections)). It is a policy of the library, not a rule of Part 81. The CleanupTimeout, aborted calls and the recovery after a restart need none.
- The queues of data items, also of durable subscriptions, and the raw values of AggregateFilters count to the limits that a subscription and a session have for event queues; beyond them they overflow, and a value that has no room in an empty queue is Bad_OutOfMemory. An AggregateFilter that dropped raw values reports it with the Overflow bit. The Aggregates of an item are calculated without holding up the others.
- A history of the `Historian` has at most 16 MiB of values, or 64 bytes for each value of `EnableNode` or `EnableEvents`: the oldest go beyond it, and a HistoryUpdate of a value larger than all of it is Bad_OutOfMemory. An update does not search the history for each value, and lets others in between.
- A QueryFirst has at most 100 NodeTypes and 1000 DataToReturn (Bad_TooManyOperations), and a response about 1 MiB of values: the rest follows with QueryNext.
- SetPublishingMode, TransferSubscriptions and DeleteSubscriptions with more SubscriptionIds than the server keeps subscriptions, and more than 1024, are Bad_TooManyOperations.
- A client makes a `MemoryFile` at most 16 MiB large, a `MemoryFile.MaxSize` of zero was no bound before; a `MemoryDirectory` has at most 4096 files and directories and 64 MiB of files.
- `filetransfer` `ReadAll` and `ReadAllAndClose` without a limit read at most 64 MiB.
- The server finds the subtypes of a type once, not for each question about them.
- Imports of NodeSets run one after the other, a namespace that the program adds meanwhile does not get the nodes of the document, and its nodes have the defaults of their Model from the beginning.
- PubSub: a new sender of secured messages no longer takes the MessageNonce record of another one: beyond 4096 senders (16384 ActionRequests without RequestorId) per connection, kind of message and SecurityGroup the messages of a new one are ignored.
- Actions over a broker: a request whose ResponseAddress is a topic the runtime of the Responder publishes or takes requests at, or begins with `$`, is ignored.
- `sks.EndpointDialer`: for an SKS without an ApplicationUri the client connects to the host of its URL, not to another one GetEndpoints names, and the certificate of the SKS has to be for that host (`Bad_CertificateHostNameInvalid`). Its Options no longer make the channel less secure than SignAndEncrypt.
- `sks.KeySource` waits at least `Config.MinRetry` between two scheduled GetSecurityKeys calls, whatever KeyLifetime the SKS gives.

### Fixed

- A session whose server certificate the client refuses is closed on the server.
- A server certificate that is refused, or seen in a CreateSession, on a channel that was replaced meanwhile does not count for the channel that replaced it.
- A request or response whose context ends between its chunks is aborted on the wire (OPC 10000-6 §6.7.3), and the SecureChannel goes on.
- The first chunk of a message with sequence number 0 is part of it.
- opc.https: the answer to a request that is refused has a write timeout too.
- RemoveCertificate keeps the CRLs of another CA of the same name, and those that a renewed certificate of the CA verifies (OPC 10000-12 §7.8.2.7).
- `SetGroupTrustList` is not refused for the transaction of a Session that has ended.
- A server that is started again after Close serves clients again. A Start that fails for PubSub stops discovery and the certificate alarms.
- UAFX: the monitor of `fxcm.Manager` polls every server by itself, so that one that does not answer does not delay the others.
- UAFX: an operation of `fxcm.Manager` that waits for the session another one dials ends with its own context, and dials itself when the dial failed only because the other one ended.
- UAFX: the client functions find the Methods and LogObjects of a server that pages its Browse results.
- Writes of elements of one array, by Write with an IndexRange and by the SetConfigurationDataCmd of EstablishConnections, do not undo each other.
- SetSecurityKeys: the keys of one Security Key Service no longer mix with or replace those of another for the same SecurityGroupId. When the configuration names another one, its first push replaces the whole list.
- GetSecurityKeys: the decision and the keys are of the same SecurityGroup. One that is removed, replaced or modified while the Authorizer decides gives no keys (`Bad_UserAccessDenied`, `Bad_NotFound`), and an unknown SecurityGroup is `Bad_NotFound` in `KeyService.Authorize` too.
- CloseAndUpdate: the elements for SecurityGroups and push targets need what a call of their Method on its Object does, in folders below the root folder as well: its RolePermissions, AccessRestrictions, AccessController and Guards.
- A change of the PubSub configuration that is refused and undone delivers nothing to the targets of the DataSetReaders it added, and its Responders execute no Action requests: they wait until the change stands, as its WriterGroups do.
- Inline credentials are null in the audit events of the UAFX Methods, of the calls of a ConnectionManager and in the Events of an `fxcm.Observer`, at any depth in those of the PubSub Methods, also of refused calls. The password in the URL of a broker is not in errors, logs, the Variable Url and discovery announcements.
- `GetEndpoints`, `FindServers`, `FindServersOnNetwork` and `DiscoverServers` with one slice of options may be called at the same time: they wrote to its spare capacity.
- PubSub: the MessageNonce of a message is checked with the KeySource that verified it, also when that is removed or replaced meanwhile.
- PubSub: where several secured readers match a message, the keys of each of their SecurityGroups are tried, not those of the first alone; the same for Action messages. RawData is decoded with the DataSetMetaData of a reader that takes the message, a secured one first.
- mDNS: the browser sends no queries for an instance with a record TTL below 10 s.
- `remote.Client`: `ReadConfiguration` maps the NamespaceIndexes of the file, which are those of its Namespaces, to the NamespaceArray and refuses one without namespace. Methods, Status and State are those with a BrowseName of namespace 0, and the NodeIds of the Methods are looked up again in another session.
- MQTT: Publish, Subscribe and Unsubscribe return when their ctx ends while the broker does not read.

---

## v1.44.0

**Date:** 2026-12-01
**Previous release:** v1.43.0

Documentation, examples and tests; stricter limits on what peers send, and corrections that tighten access. Upgrading is recommended to everybody.

### Added

- [docs/upgrading.md](docs/upgrading.md): what to check before an upgrade, by what you run, for v1.44.0, v1.43.0 and the earlier releases that changed defaults.
- Testable Example functions in nine packages: connections with mutual trust, trust lists with revocation lists, user names and issued tokens, reads, writes, browsing, Methods, subscriptions, events and acknowledgement, history, structures, files, roles, reverse connect, UA JSON transports, PubSub with message security and MQTT, the Security Key Service, push certificate management.
- `examples/quickstart` and `examples/pki`: the programs of the README and the certificates of all examples. [examples/README.md](examples/README.md) is an index by capability. The CI builds the example programs and runs their tests (job `examples`).
- `server.WebSocketOrigins` and `uacp.Listener.AllowOrigins`: the web pages of other hosts that may open a WebSocket.
- `gdsserver.Config.MaxCertificates` (`DefaultMaxCertificates`, 64): the certificates of an application that have not expired. `RevokedCertificate.NotAfter`.
- `server.Server.CheckPubSubEnable` and `CheckWriteValue`: what a caller may do, for code that acts for it.
- `uadp.Reassembler.AddOfGroup`, `uadp.RawDataTypes` (`NewRawDataTypes`, `Forget`) and `DecodeOptions.RawDataTypes`, and `pubsub.PubSub.ReplaceKeySource`.
- `uacp.Conn.IsWebSocket` and `uasc.SecureChannel.IsWebSocket`.
- `jsonmsg.MetaDataIndexes` (`NewMetaDataIndexes`, `Forget`) and `DecodeOptions.Indexes`: the indexes of a DataSetMetaData, kept for its messages. `security.StoredGroup.Instance` and `StoredTarget.Instances`.
- `server.HistoricalEvent.Audit`: the event was an audit event, for providers of event history.

### Changed

- The example programs sign and encrypt by default, with the certificates of `examples/pki`; `-insecure` connects without security. Their flags are the same in every program but the deprecated ones. Those that have no security say so.
- README: a quick start that is secure and is tested, with the capabilities, the evidence and the limits in short. Its lists are in [docs/features.md](docs/features.md), the comparison with other stacks in [docs/comparison.md](docs/comparison.md).
- A server refuses a WebSocket that a browser opens for a page of another host, unless `WebSocketOrigins` lists it. Clients that send no `Origin` are not affected.
- The UAFX Methods act with the rights of their caller: EstablishConnections enables what the caller may enable and stores Variables it may write, an endpoint owns the PubSub components its call created, and the file of the ConnectionManager has no secrets for callers that may not write it, and null values for the properties of the sets.
- EventFilters have at most 1024 SelectClauses and 4096 operands, also in a HistoryUpdate; their evaluation and Like patterns are bounded, per item and for the items of a session together. The QueueSize of an event item is at most 2^20 fields, and the queues of a subscription and of a session have a budget beyond which they overflow. A NotificationMessage has about 1 MiB, or what the client accepts; the rest follows with MoreNotifications, and an event field its client cannot take is Bad_ResponseTooLarge. ConditionRefresh does not hold up other Methods.
- HistoryRead at times, of annotations and of events is paged per node and per request; its times, fields and filter steps are bounded, and a continued event read returns at most the values of its own NumValuesPerNode.
- Certificate validation: at most 16 presented and 128 verified certificates, RSA keys up to 16384 bits, no SHA-1 or MD5 signatures in chains with Ed448.
- Dynamic decoding bounds fields and nesting; a client bounds the DataTypes it keeps.
- Shelving Methods need the rights of the ShelvingState and its Method too (the AccessController is asked for that pair), and so do the Methods PubSub Actions call. Endpoints of role rules match the transport.
- Comments have up to 64 KiB. Audit events of failed operations are bounded; AuditRefusedCalls and ObserveRefusedCalls get at most 64 arguments of 4096 bytes, larger ones as null.
- DeleteNodes and `NodeNameSpace.DeleteNode` unregister Method handlers. The history of a deleted Variable is Bad_NodeIdUnknown with a Historian, and is not that of a Node a client adds with its NodeId; nodes that only a HistoryProvider knows have the defaults of their namespace, and NodeManagement does not change the diagnostics nodes of sessions. FileDirectory adds no entry with the NodeId of another node, and the file of a UAFX ConnectionManager has 32 handles.
- CloseSession of a session that ended is Bad_SessionIdInvalid. A NaN publishing interval is revised.
- The PubSub Methods of a server need a Session; the DefaultSecurityKeyServices, and nodes that do not exist yet, are covered by the access checks. The Variables of a mirrored DataSet follow its DataSetMetaData.
- PubSub over UDP binds the receiving socket of a multicast address to its group, not on Windows.
- MQTT drops messages with too many User Properties, waits after protocol errors and bounds the time to close (2 s). AMQP checks credit and session window, limits the frame size and waits after short connections.
- `security.NewKeyPusher` fails when a connection of a removed SecurityGroup cannot be removed from its Store. A Puller follows a change of the SecurityKeyServices during its first fetch, and leaves a KeySource of the application alone.
- A server refuses a Hello with a ReceiveBufferSize below 1024 bytes (OPC 10000-6 §7.1.2.3). A DataSetMetaData from the network has at most 65535 fields, 4096 Structures, Enumerations and simple DataTypes each, 1024 namespaces, and 4 MiB of DataTypes and namespaces ([docs/pubsub.md](docs/pubsub.md)).
- Discovery and GDS: bounds on the size of a registration and on the certificates of an application; a CRL leaves out certificates that have expired (RFC 5280 §3.3); a change of the ApplicationUri drops the open requests of an application.
- A server that registers with an LDS-ME is listed under the URL it registered, whatever another host announces with mDNS; host names are compared completely. A certificate that expired before it was revoked is on one CRL.

### Deprecated

- `sksstore.Schema` stays 1; `sksstore.CurrentSchema` (2) is the version of the records the package writes.
- Three example programs: `crypto`, which `security` and `ExampleClient_DetachSession` replace; `server_test`, a server with obsolete security policies, which `quickstart/server` and `server.ExampleEnableSecurity` replace; `server/server.go`, which accepts one connection without speaking OPC UA.

### Fixed

- opc.https: the HTTP statuses 502, 503 and 504 are a lost connection, as they are for a WebSocket upgrade. A server answers 503 while it closes; the client took it for an answer, and its subscriptions ended without an error or a recovery.
- A Publish request that the server refuses for good ends publishing, and every Subscription gets a notification with that `Error`. The publish loop paused without one.
- A client with message security and no server certificate fails in `Connect` with `errors.ErrNoCertificate` and the options that give it (`SecurityFromEndpoint`, `RemoteCertificate`); it was "no certificate found in DER blob", without a sentinel.
- Documentation: connection snippets in docs/security.md and docs/client-guide.md that `NewClient` or `Connect` refuses (no opt-in for policy None, no server certificate or trust list); counts and versions in docs/FEATURE-STATUS.md and docs/interop-gaps.md; a README server whose Variable was not below the Objects folder.
- `examples/read` did not wait between retries.
- The text of a NodeId of namespace 0 with a semicolon in its String identifier (`s=a;b`, OPC 10000-6 §5.1.12) is parsed; `ParseNodeID` refused what `String` had written, in JSON too. A new fuzz target found it.
- PubSub over UDP refuses a `MulticastTTL` above 255 at once. The BSDs and macOS took its low byte, 0 for 256.
- Secure conversation: messages have the chunks of one type and one sender; bounds of partial messages and of the tokens kept; a SecurityMode counts once the certificate is accepted; a server that gives a token no lifetime gets the one that was asked for.
- A client uses a new channel once it has accepted the server certificate, also while it reconnects, and creates a new session on a server that has another certificate than the session.
- A client on an opc.https or opc.wss connection that does not read its responses, or sends part of a request, holds up no other client.
- Client: bounds of acknowledgements that wait or that a server refuses and of errors reported at once; a PubSubConfiguration file of a server is read up to 16 MiB.
- Client and server: the scalar accessors of a Variant return the zero value for arrays and nil Variants; a NodeClass that is an array is refused.
- Server: a panic while an event is delivered does not affect the other items. A NotificationMessage goes to the session whose rights were checked. A Publish request of a session that lost its last subscription is answered. HTTPS and opcua+uajson sessions use the application certificate in use when they are created.
- Server: the value function of a Variable may use its node while a client writes the Value.
- A client closes its channel within 5 seconds, also when the server does not read.
- JSON documents: the memory of the elements in arrays is bounded by the size of the document, and few are decoded at the same time; a request whose HTTP client has gone is not decoded or handled.
- A request that cannot be sent within the RequestTimeout ends the connection, also one with a longer timeout of its own, such as Publish.
- `AcceptReverse` waits for another pending connection of the server when one is refused.
- PubSub: secured chunks, MessageNonces and their records are kept per SecurityGroup and key; the offsets of a DataSet and its absent fields are bounded; RawData DataTypes and the indexes of JSON messages are resolved once per DataSetMetaData; a RawData field of a DataType without content is refused; MessageNonce numbers and the records of Action requests of a PublisherId go on when the Address of a connection changes; responses to Action requests are sent beside receiving, with at most 256 per connection waiting.
- Security Key Service: a push checks its connection after it read the keys, and the store of push targets forgets removed SecurityGroups; a push target is connected again only to the SecurityGroup it was connected to, not to one added later with the same id. Stores of `sksstore` have schema 2: schema 1 is read, earlier versions of the library refuse schema 2.
- UAFX ConnectionManager: an endpoint without CreationTime is checked by its ConnectionManager before it is closed or enabled; a Browse result that is not complete proves no absence; records are checked before they are written. A run and the Monitor follow a changed NamespaceArray of a running system; where the evidence about an endpoint cannot be read, or the server shows another ApplicationUri (with a Store), the step sends nothing and fails with Bad_InvalidState. A CleanupTimeout that is not a number is refused. PubSub components with a '/' in their names have records of their own; those of earlier versions are moved when the store is opened.

### Tests

- Fuzz targets for texts of ExpandedNodeIds and Variants, certificate subject names (gds, server), peer certificates against a trust list, and file reads: 112 targets.
- Chaos: sessions (access rights that change under load, serial Methods, issued tokens that expire, moved and durable subscriptions, Views that change, a shared file system), trust lists replaced under load, subscriptions over opc.https and opc.wss, the UAFX connection log, key pushes of a Security Key Service that fail.

---

## v1.43.0

**Date:** 2026-11-30
**Previous release:** v1.42.1

Phase 2 of docs/roadmap.md, the items of phase 3, the persistence items of phase 4, the server, client and limits slices of phase 5 and its PubSub inventory, the first three items of phase 6 and the datagram QoS (validation of the configuration of both sides; no delivery).

- Generated Method contracts, with their pilot, Part 20 files. A generator emits typed contracts of Methods from the NodeSet; a public FileType and FileDirectoryType on the server and in a new client package `filetransfer` are built on them, and the four FileType implementations of the library (the TrustLists of push management and `ServeTrustList`, the PubSubConfiguration file, the UAFX ConnectionManagerConfiguration) and the clients of their files now share them.
- The server gives every Structure, Union, Enumeration and OptionSet DataType its DataTypeDefinition Attribute, from the Definition of the NodeSet it imports. A client decodes the Structures and Unions it has no Go type for with that Attribute, opt in (`opcua.DynamicTypeDecoding`).
- HistoryRead processed with the Part 13 Aggregates: the new package `server/aggregate` calculates every standard Aggregate of OPC 10000-13 §5.4.3, for the built-in `*Historian` and for any `HistoryProvider` that has raw reads only. Its evidence is Annex A: the tests calculate all 1358 rows of the 159 example tables of AggregateExamples.csv (pinned in `schema/manifest.json`); 1294 match the file in value, timestamp and StatusCode, and the 64 others are rows where the file conflicts with a clause and the package follows the clause, each listed with it. A monitored item with an AggregateFilter (Part 4 §7.22.4) calculates the same Aggregates the same way, once per publishing interval.
- History Annotations and change audit events. The server keeps Annotations (Part 11 §5.1.2, §6.6.6) of the nodes with the Annotations Property: HistoryUpdate UpdateStructureDataDetails (§6.9.3) writes them, HistoryRead ReadAnnotationDataDetails (§6.5.6) and a raw read of the Property read them, the raw values at their times carry the ExtraData bit, and the AnnotationCount Aggregate (Part 13 §5.4.3.20) counts them; the client has helpers for both services. With auditing on, the server reports the audit events of Write (AuditWriteUpdateEventType, Part 4 §6.5.8), HistoryUpdate (the AuditHistoryUpdateEventType subtypes, Part 11 §5.8) and NodeManagement (the AuditNodeManagementEventType subtypes, Part 4 §6.5.7), for successful and failed calls.
- The client session keep-alive while idle: a connected client keeps its session open when it sends nothing, and notices a connection that is gone without being closed (on by default, `SessionKeepAlive(0)` turns it off).
- The server reports changes of its address space in GeneralModelChangeEvents and SemanticChangeEvents and maintains the NodeVersion of its nodes, and it has a NamespaceMetadata Object for each namespace, whose DefaultRolePermissions and DefaultAccessRestrictions apply to the nodes without their own.
- The managed RoleSet of OPC 10000-18, opt in (`server.WithRoleManagement`): AddRole and RemoveRole, the Role Methods and the Properties of the roles, with the roles granted at ActivateSession next to those of the RoleMapper and applied to the active sessions on every change; the client package `rolemgmt`. Without the option the roles come from the RoleMapper alone, as before.
- The Methods of the Server Object (OPC 10000-5 §9): GetMonitoredItems, ResendData, SetSubscriptionDurable and RequestServerStateChange, served on the Server Object and called with typed contracts generated for ServerType, from `*opcua.Client` and `*opcua.Subscription`. A durable subscription lives in memory, for up to 24 hours by default, with queues of up to 10000 values.
- Every Mandatory Property of the ServerCapabilities (OPC 10000-5 §6.3.2) has a value: ServerProfileArray, LocaleIdArray, MinSupportedSampleRate, MaxHistoryContinuationPoints and SoftwareCertificates had none.
- The first slice of phase 5: a Profile and ConformanceUnit inventory. The Micro Embedded Device 2025 Server Profile and the Standard UA Client 2025 Profile, from a pinned export of the OPC Foundation profile database, with every ConformanceUnit mapped to the tests and interop ledger rows that exercise it, in `docs/profiles.md`. With this slice alone neither Profile had every mandatory ConformanceUnit evidenced (the third slice, below, completes the server Profile).
- The client slice of phase 5: mandatory ConformanceUnits of the Standard UA Client 2025 Profile closed. The client keeps one Publish request per Subscription and one more outstanding, fills a sequence number gap in a live session with Republish, splits the requests of every service by the OperationLimits of the server, and documents its capacities and time synchronization (docs/client-guide.md); tests show case-sensitive NodeIds and BrowseNames, a DerivedSignatureKeyLength of 0 for SecurityPolicy None, and a client against a server without type nodes.
- The discovery and fallback slice of phase 5: three mandatory ConformanceUnits of the Standard UA Client 2025 Profile. `WatchServers` and `WatchEndpoints` detect new servers and changed endpoints, and `Client.WatchValues` reports value changes with a Subscription or, from a server without Subscriptions, with Read alone; all three are opt in.
- The client security slice of phase 5: the client applies a whole pulled trust list, revocation lists included, and can be told to accept a valid server certificate that is not trusted (opt in).
- The second slice of phase 5: the mandatory server ConformanceUnits of the Micro Embedded Device 2025 Server Profile. 27 of its 30 are evidenced now, where 16 were, and none is missing. Every Variable serves AccessLevel, UserAccessLevel, Historizing and AccessLevelEx, and WriteFullArrayOnly is honoured. The ServerCapabilities limits and the Server Object Properties have values, GetEndpoints filters by profileUris, every ServiceFault carries its requestHandle, a timed-out Publish request is answered with Bad_Timeout, and the capacities and the time synchronization are documented. It left three units partial: SemanticChange Bit, Default ApplicationInstance Certificate and Session Multiple, which the third slice closes.
- The third slice of phase 5: the three partial server ConformanceUnits. The server serves its sessions in parallel (Session Multiple), creates a default certificate (`server.WithDefaultCertificate`, Security Default ApplicationInstance Certificate) and sets the SemanticsChanged bit for a value from a data source (Base Info SemanticChange Bit). All 30 mandatory ConformanceUnits of the Micro Embedded Device 2025 Server Profile are evidenced, and the server lists the Profile in its ServerProfileArray when its configuration keeps them.
- The limits slice of phase 5 and its PubSub inventory. The claim of a server depends on the limits it is configured with, and ServerCapabilities.ConformanceUnits lists the evidenced ConformanceUnits the configuration provides. The Publisher and the Subscriber UDP UADP Periodic Fixed 2022 Profile of OPC 10000-14 are in the inventory of `docs/profiles.md`: 13 of 14 and 14 of 15 mandatory ConformanceUnits are evidenced, the others partial (no PriorityMappingTable, so a DatagramQos is refused); neither Profile is claimed, and nothing is certified by the OPC Foundation.
- Push certificate management that survives a restart (phase 4 of docs/roadmap.md): the new package `server/pushstore` keeps the trust lists, certificates and keys of every certificate group in a directory, writes each ApplyChanges in one atomic write and restores it in `server.New`; a failed ApplyChanges applies nothing and discards its transaction (Part 12 §7.10.2).
- The PubSub configuration of the server survives a restart (phase 4 of docs/roadmap.md; "The latest configuration shall be persisted by the OPC UA Server and shall be available after a restart", OPC 10000-14 §9.1.2), opt in (`server.WithPubSubStore`): the new package `server/pubsubstore` writes each change made with the configuration Methods, the PubSubConfiguration file or the Go API in one atomic write and restores it when the server starts. `Start` stores the initial configuration before it activates the runtime, and fails if it cannot; a stored configuration with nothing in it stays one, and one that does not load is never written over. A write that fails undoes the change, and so does a Security Key Service that does not store its part of it (§9.1.3.7.6): the original configuration and ConfigurationVersion stay, in the runtime and the store. A component with 0:NotPersisted TRUE is not written; the components a UAFX EstablishConnections call creates stay with `uafx/fxserver`, whose changes write the ConfigurationVersion only.
- The managed RoleSet survives a restart (phase 4 of docs/roadmap.md), opt in (`server.WithRoleSetStore`): the new package `server/rolestore` keeps the roles AddRole added and the Identities, Applications and Endpoints of every role in a directory, writes each change in one atomic write after it succeeded and restores the roles, with their NodeIds, when the server starts. A write that fails changes nothing and fails the change with `Bad_InternalError`.
- The SecurityKeyServer of the UAFX ConnectionManager (phase 6 of docs/roadmap.md; OPC 10000-81 §6.7.3.2, §6.7.3.3, E.5), opt in (`fxcm.Options.SecurityKeyServer`): an establish run adds the SecurityGroups of a set to its SKS, a remote one over SignAndEncrypt or a KeyService of the process, before it configures the AutomationComponents, and names the SKS in the SecurityKeyServices of the secured groups and readers; the AutomationComponents pull their keys from it (`fxserver.ConnectionOptions.SecurityKeys`, `sks.Puller`); the removal of the Connections removes the SecurityGroups the Manager added, which it keeps in its Store across a restart. A set with UsePushModel has its PubSubKeyPushTargets added to the SKS and its SecurityGroups connected to them instead (OPC 10000-14 §8.6, §8.7), after its AutomationComponents are configured. Without the option the SecurityKeyServer of a set is not used, as before.
- The UAFX AutomationComponentLog and ConnectionManagerLog (phase 6 of docs/roadmap.md; OPC 10000-81 §6.2.2, §6.7.2; OPC 10000-26 §5), opt in (`fxserver.ConnectionOptions.Log`, `fxserver.ConnectionManagerOptions.Log`): LogObjects with GetRecords, fed by the EstablishConnections and CloseConnections calls and the cleanups of an AutomationComponent, and by the Edit and Process calls, the calls and failures of the runs, the transitions, the changes of state of monitored Connections and the SelectionList writes of a ConnectionManager; the Manager passes a SpanContext with its calls (`fxcm.Options.TraceCalls`), so that the records of the AutomationComponents follow those of the ConnectionManager. The records are kept in memory unless the log has a Store (below); no Logging Facet of Part 84 is claimed. Without the options nothing changes.
- The UAFX ConfigurationData survives a restart (phase 6 of docs/roadmap.md; OPC 10000-81 §5.4, §6.4.6), with `fxserver.ConnectionOptions.Store`: every ConfigurationData folder gets SetStoredVariables, ClearStoredVariables and ListStoredVariables (§6.4.6.3 to §6.4.6.5), SetConfigurationDataCmd stores the Variables it writes for a persistent ConnectionEndpoint (§6.2.4.3.7), and `EnableConnections` applies the stored values again before the endpoints are restored ("The FunctionalEntity shall apply the stored values to the configuration variables after a power cycle", §6.4.6.3). This closes the deviation of §6.2.4.3.7 that LIMITATIONS.md recorded. Without a Store nothing changes.
- Datagram QoS: validation of the configuration of both sides (phase 6 of docs/roadmap.md; OPC 10000-14 §5.4.6.4, §6.4.1.1.1, §6.4.1.2.5, §6.4.1.2.6, §6.4.1.3.5, §6.4.1.3.6, §6.4.1.6.2, §6.4.1.6.3; OPC 10000-81 §6.2.4.3.9.2, §6.2.7, §6.2.8, §6.4.2, §6.4.4, §6.4.5). QoS delivery is not implemented: datagram communication is best effort only. The PubSub runtime checks the QosCategory and DatagramQos of WriterGroups, DataSetReaders and PubSubConnections and refuses what it cannot provide, which without a PriorityMappingTable (OPC 10000-22) is every QosCategory, where it sent best effort. A DataSetReader can have a best-effort `DatagramDataSetReaderTransportDataType`, which was refused as not supported. SetCommunicationConfigurationCmd of a UAFX AutomationComponent also checks the WriterGroup of a publishing endpoint against the SupportedQos of the PublisherCapabilities of the AutomationComponent, its FunctionalEntities and their OutputData, and the DataSetReader of a subscribing endpoint against that of the SubscriberCapabilities and the InputData, and refuses a QoS they lack with `Bad_ConfigurationError` before anything is applied.
- The push model of the PubSub Security Key Service (phase 6 of docs/roadmap.md; OPC 10000-14 §5.4.5.3, §8.6, §8.7), opt in: `security.KeyPusher` pushes the keys of SecurityGroups with SetSecurityKeys to push targets over SignAndEncrypt, at every key change, half a KeyLifetime after it and every RetryInterval after a failure, and `server.SKSKeyPusher` has the push targets in the address space with their Methods.
- The Security Key Service and its targets follow more of OPC 10000-14: SetSecurityKeys takes keys from the SKS of the SecurityKeyServices only (§9.1.3.3), InvalidateKeys and ForceKeyRotation of a SecurityGroup (§8.4.2, §8.4.3), AddSecurityGroupFolder and RemoveSecurityGroupFolder (§8.5.4, §8.5.5), a signed channel for the configuration Methods (§8.5.2, §8.5.3). See Behaviour changes.
- CloseAndUpdate of the PubSubConfiguration file changes the SecurityGroups and PubSubKeyPushTargets of the Security Key Service and the top-level fields DefaultSecurityKeyServices and ConfigurationProperties (OPC 10000-14 §6.2.12, §8.6.2, §9.1.3.7): one operation with the rest of the update, with the authorization of the Methods that make the same change. See `docs/pubsub.md`, SecurityGroups and push targets, and Behaviour changes.

- The server requires current revocation lists, as the client does (OPC 10000-4 §6.1.3): a client or user certificate of a CA is accepted only with the current revocation list of every CA of its chain, on every transport, at every renewal and when a trust list changes. **Servers whose clients have certificates of a CA need its revocation lists before they are upgraded**, see Behaviour changes.
- The server enforces the RolePermissions and DefaultRolePermissions of the nodes under every `AccessController` (OPC 10000-3 §5.2.9), by default and without an option. **Servers whose clients configure PubSub, the Security Key Service or certificates, receive audit events, or use imported NodeSets with RolePermissions need to give them the Roles before they are upgraded**, see Behaviour changes and docs/security.md.

### Added

- pubsub: `PubSub.BeginChange`, `PubSub.BeginUndo`, `Change` (`End`, `Holds`) and `PubSub.StandingConfiguration`: a change of the configuration in several steps, or one that may be undone, whose WriterGroups neither publish nor use a GroupVersion before it ends; `PubSub.GroupVersion`, `PubSub.RestoreGroupVersions`, `PubSub.GroupLayout`, `WithGroupLayout` and `StoredGroupLayout` (the layout a stored GroupVersion is of), `EventGroupVersionChanged`, `ErrGroupVersionExhausted` and `ErrGroupVersionLower`; `LastGroupVersion`, `PubSub.CheckGroupVersions` (whether a configuration has its GroupVersions, without a change), `PubSub.GroupVersionMark` and `PubSub.RestoreGroupVersionMark` (the greatest one given out, for those of groups the runtime does not know) and `PubSub.FillNamespaces`. See "Distribution and fixed layout" of docs/pubsub.md.
- server: `ErrPubSubOutcomeUnknown`, which a `PubSubConfigurationStore` wraps when it does not know whether it stored a configuration, as `server/pubsubstore` does; `PubSubChange.Unsettled(settled func() bool)`, for a `PubSubConfigurationHook` that does not know it of its own store; `Server.HoldPubSubConfiguration`, which keeps the WriterGroups of several changes from publishing until the durable records of all of them are written; `ErrPubSubVersionExhausted`; `Server.CheckPubSubConfigurationChange`, whether the PubSub configuration can be changed in several steps and back again, and `Server.UndoPubSubConfiguration`, a change that undoes one.
- pubsub/security: `KeyService.CheckUpdate`, the check of `UpdateConfiguration` without its changes, and `KeyService.SettleUpdate`, which writes the stores of the KeyService and the KeyPusher after one that failed.
- server: `MethodAccessController`, an optional interface of an `AccessController` that is also asked for the Object of a Call; the `RBACAccessController` is one. CheckCall stays to be asked, and both have to allow the call.
- server: `CallPrivilege` and `Server.SetCallPrivilege`, a function that decides about the calls of one Method that its RolePermissions refuse, for "Privileges which are assigned to Sessions using mechanisms other than the well-known Roles" (OPC 10000-12 §7.2), such as the ApplicationSelfAdmin of a GDS, which `gds/gdsserver` gives with it. The RolePermissions of the Object, the AccessRestrictions, the `AccessController` and the Guards decide as without it.
- server: `Server.ObserveRefusedCalls`, the calls of a Method that the Call service refuses before its handler runs, for a log that is kept with auditing off too. It gets the calls of Sessions only.
- server: `UserHistoryProvider`, an optional interface of a `HistoryProvider` that is told the user of a HistoryUpdate, and `Historian.ForUser`.
- client: `AuthIssuedTokenSource(IssuedTokenSource)`, a source of issued tokens (JWTs) that expire, in place of the one token of `AuthIssuedToken`: the client asks it for the token of each ActivateSession (connect, reconnect, `Client.ActivateSession`) and, when connected, activates its session with a new token before the old one expires ("Clients should renew the token with ActivateSession before the expiration time", OPC 10000-4 §7.40.6; OPC 10000-6 §6.5.2.3). A source that fails or does not return costs no session: a renewal is tried again, a reconnect waits for the next attempt, and `Close` waits for neither. Neither a token nor the text of the error of the source is logged.
- server: `WithClientTrustList(*ua.TrustListDataType)`, the server's equivalent of the client's `TrustList`, and `Server.SetClientTrustList`, which replaces the list while the server runs (with push management that of the DefaultApplicationGroup) and closes the channels and sessions it does not accept. `Server.SetGroupTrustList` replaces the list of any group of push management, for a server that pulls its trust lists.
- server: `WithTrustListValidation(ua.TrustListValidationOptions)` for application certificates, `PushManagement.HTTPSTrustListValidation` and `UserTokenTrustListValidation`, and `CertificateGroup.TrustListValidation`: SuppressRevocationStatusUnknown and SuppressIssuerRevocationStatusUnknown (OPC 10000-12 §7.8.2.10), separately for the certificate and its issuers. What is suppressed is logged at Warn and audited as AuditCertificateRevokedEventType with Status true ("Suppressed validation errors are always reported via auditing", OPC 10000-4 §6.1.3). A revocation cannot be suppressed.
- client: `WithDefaultCertificate(certFile, keyFile string)`, the default ApplicationInstanceCertificate of a client (OPC 10000-6 §6.2.2 Table 50; ConformanceUnit Security Default ApplicationInstance Certificate of the Standard UA Client 2025 Profile): created on the first `NewClient` with the ApplicationUri of `ApplicationURI` (else a URN of the host and `ApplicationName`) and extendedKeyUsage clientAuth, read on every later one and never replaced; a certificate or key of another option takes precedence. It shares the code of `server.WithDefaultCertificate`. All 48 mandatory ConformanceUnits of the Profile are evidenced now (docs/profiles.md); nothing is certified by the OPC Foundation.
- client: `AllowObsoleteSecurityPolicies(policies...)` and `errors.ErrObsoleteSecurityPolicy`; `ua.IsObsoleteSecurityPolicy`; `uasc.Config.ObsoleteSecurityPolicies`; `server.RegisterObsoleteSecurityPolicies` for the registration with a discovery server (Security Policy Required of the Standard UA Client 2025 Profile). See the behaviour changes.
- server: sessions served in parallel, "Servers shall ensure that the Sessions operate in parallel (for example a long running operation shall not block another Session)" (ConformanceUnit Session Multiple, OPC 10000-7). Each request runs on a goroutine of its own, after the requests of its session that arrived before it (OPC 10000-6 §6.7.1 lets a receiver process Messages in another order). One lock still guards the work of the services; a request releases it while it waits for application code: a Method of `RegisterMethod`, the value function of a Read or a sample, a `HistoryProvider`, the `AccessController` of these and of CreateMonitoredItems, the validators of certificates and user tokens. A Read keeps the lock for stored values and those of the server, so that values another session changes together are read together, as before. `WithParallelSessions(enabled bool)`, on by default. `Server.RegisterSerialMethod` registers a Method that is called with the lock; the Methods of the module are registered with it.
- server: `WithDefaultCertificate(certFile, keyFile string)`, the default ApplicationInstanceCertificate (OPC 10000-6 §6.2.2 Table 50; ConformanceUnit Security Default ApplicationInstance Certificate). `New` reads the PEM files, and on the first start creates them: a self-signed RSA 2048 certificate for the ApplicationUri, with the host names of the endpoints, valid for 365 days, and a PKCS #8 key readable by its owner only. It refuses half a pair, a key of another certificate, a certificate for another ApplicationUri, one without exactly one URI (OPC 10000-6 §6.2.2), and one outside its validity period or with an invalid self-signature (OPC 10000-4 §6.1.3 Table 100), replaces no file, and does nothing when another option sets a certificate. docs/security.md describes it.
- server: the SemanticsChanged bit and the SemanticChangeEvent for a Property with the SemanticChange bit whose value a data source changes: "Servers that support Event Subscriptions shall generate a SemanticChangeEvent whenever a Property with SemanticChange flag set changes" (OPC 10000-3 §5.6.2; §9.33; the bit: OPC 10000-4 §7.38.1). `Server.ChangeNotification` on the Property compares its value with the one the server last saw.
- server: the DataTypeDefinition Attribute (AttributeId 23) of the DataTypes of namespace 0 and of every model `ImportNodeSetXML` imports. "The Attribute shall be mandatory for DataTypes derived from Structure and Union", with a StructureDefinition, and "for DataTypes derived from Enumeration, OptionSet and subtypes of UInteger representing an OptionSet", with an EnumDefinition (OPC 10000-3 §5.8.3, Table 16). "The DataTypeDefinition Attribute can be populated from the DataTypeDefinition belonging to a UADataType" (OPC 10000-6 §F.12), which lists only the fields the DataType adds: the importer follows the HasSubtype Reference to the supertype, in the document or already in the address space (namespace 0, a model imported before or a DataType a program gave the Attribute), and puts its fields first, "this list shall begin with the fields of the baseDataType followed by the fields of this StructureDefinition" (Part 3 §8.48).
  - StructureDefinition: BaseDataType is the direct supertype; DefaultEncodingId the DataTypeEncoding with the BrowseName `0:Default Binary` (Part 3 §5.8.3), null for an abstract DataType ("If the DataType is abstract the DefaultEncodingId shall be null", §8.48) and for one without that encoding; StructureType from IsUnion, IsOptional and AllowSubTypes by OPC 10000-6 §F.12 Table F.13, over the inherited fields as well, as "the subtypes extend the EncodingMask defined for the parent" (Part 6 §5.2.7); a StructureField per field with its Name, Description, DataType (an alias resolved, BaseDataType when absent), ValueRank, ArrayDimensions (one 0, "unknown", per dimension when the NodeSet gives none; null for a scalar, Part 3 §8.51), MaxStringLength and IsOptional, which is the field's IsOptional in a StructureWithOptionalFields, its AllowSubTypes in a StructureWithSubtypedValues or UnionWithSubtypedValues and false otherwise (§8.51). Union (`i=12756`) and its subtypes are unions.
  - EnumDefinition: an EnumField per field with its Name, Value, DisplayName and Description (Part 3 §8.50, §8.52); for an OptionSet the Value is the number of the bit, as the NodeSet writes it. A subtype of an Enumeration without a Definition of its own has the fields of its supertype.
  - A Definition that cannot be mapped is logged at Warn and the DataType has no Attribute; the import goes on. These are a combination of flags Table F.13 does not have ("Any combination of flags that does not have a mapping is invalid and an error should be raised"), a field DataType that is no NodeId or alias, a ValueRank that is neither -1 nor ≥ 1 ("It shall be Scalar (-1) or a fixed rank Array (>=1)", §8.51), ArrayDimensions with another number of dimensions than the ValueRank or that are not UInt32s, a Definition with fields on a DataType that is no Structure, Enumeration or OptionSet (Part 6 §F.11) and a Structure whose supertype has no StructureDefinition.
- `server/aggregate`: `Request` (Aggregate, Start, End, ProcessingInterval, `Config`) with `Check`, `Intervals`, `Interval`, `Window`, `Calculate` and `CalculateIntervals`; `Config` with `DefaultConfig`, `Valid`, `Override` and `AggregateConfiguration`; `Supported`, `Functions`, `Name` and `Description`. It implements the intervals of Part 13 §5.4.2.2 (Table 49, reverse reads, ProcessingInterval 0), Interpolated and Simple Bounding Values (§3.1.8, §3.1.9) with sloped and stepped interpolation and extrapolation, the PercentValues and PercentTime StatusCode calculation (§5.4.3.2), the Partial bit (§5.3.3.2), the EffectiveEndTime of a 1 ms resolution (§5.4.2.4) and the result types of Table 50.
- `ua`: the HistorianBits of Part 4 §7.38.1, Table 177: `StatusCodeHistorianCalculated`, `StatusCodeHistorianInterpolated`, `StatusCodeHistorianDataLocation`, `StatusCodeHistorianPartial`, `StatusCodeHistorianExtraData`, `StatusCodeHistorianMultiValue` and `StatusCodeHistorianBits`.
- server: `AggregateConfigProvider` (the configuration of a Variable's Aggregates) and `AggregateFunctionLister` (the Aggregates of a `ProcessedHistoryReader`); `Historian.SetAggregateConfig`, `Historian.AggregateConfig` and `Historian.AggregateFunctions`.
- server: the AggregateFunctions folder of the HistoryServerCapabilities organizes the Aggregates of the history provider (Part 11 §5.7.2) and follows `SetHistorian`; the AggregateFunction Objects have the Description of Part 13 Table 5 (mandatory, §4.2.2.2).
- server: the AggregateFilter of a data monitored item (Part 4 §7.22.4). The item keeps its samples as raw values. When the publishing timer expires it queues one value per completed interval: "The MonitoredItem only reports values for intervals that have completed when the publish timer expires". The value is calculated as a HistoryRead over the same raw values would calculate it ("in the same manner as a historical read with the Partial Bit set", Part 13 §4.3.2). Its ServerTimestamp is the end of the interval. The `AggregateFilterResult` returns the revised startTime, processingInterval and aggregateConfiguration:
  - a processingInterval of 0 becomes the publishing interval (Part 13 §5.4.3.1), at least 100 ms and twice the revised sampling interval (Part 4 Table 147), at most a day;
  - the startTime becomes the first boundary startTime + n × processingInterval after the creation;
  - the configuration of the Variable comes from the history provider (Part 13 §4.3.1).
- server: the AggregateFunctions folder of the ServerCapabilities (Part 5 §6.3.2), "an entry point to browse to all AggregateFunctions supported by the Server", organizes the 37 Aggregates of `aggregate.Functions()`; a monitored item can use all of them but AnnotationCount.
- `server/aggregate`: the AnnotationCount Aggregate (Part 13 §5.4.3.20, Table 68): the number of Annotations in each interval, an Int32 with the Calculated bit and the StartTime of the interval, Partial for an incomplete interval (§5.3.3.2) and `Bad_NoData` before the first and after the last raw value; no bounding values. `Request.CalculateWithAnnotations` and `Request.CalculateIntervalsWithAnnotations` take the Annotations next to the raw values, by their SourceTimestamp (Bad ones are not counted); `Calculate` counts none. `HistoricalOnly` reports the Aggregates Table 5 describes as applying "to Historical Aggregates only", AnnotationCount. `Functions` holds all 37 standard Aggregates.
- server: Annotations (Part 11 §5.1.2). `Server.EnableAnnotations` adds the Annotations Property (BrowseName `0:Annotations`, DataType Annotation `i=891`, ValueRank -2, AccessLevel CurrentRead, HistoryRead and HistoryWrite, a null value, PropertyType) to a Variable or Object; a Property is `Bad_NodeClassInvalid`. The optional provider interface `AnnotationHistoryProvider` (`UpdateAnnotations`, `ReadAnnotations`, `ReadRawAnnotations`), implemented by `*Historian` for the nodes it keeps history of. The InsertAnnotationCapability of the HistoryServerCapabilities reports it.
  - HistoryUpdate UpdateStructureDataDetails (§6.9.3) on the node or on its Property: Insert `Good_EntryInserted` / `Bad_EntryExists`, Replace `Good_EntryReplaced` / `Bad_NoEntryExists`, Update either Good, Remove `Good` / `Bad_NoEntryExists`; in the Historian an Annotation older than the oldest value of a full history is `Bad_OutOfRange`. §6.9.3 leaves what makes an Annotation unique to the server, with a timestamp as one example; the server takes its SourceTimestamp. A value that is no Annotation is `Bad_TypeMismatch`, one without a SourceTimestamp `Bad_InvalidArgument`; an empty annotationTime is the time of the update, an empty userName the user of the session.
  - HistoryRead ReadAnnotationDataDetails (§6.5.6): one DataValue per reqTime in the order of the request, `Bad_NoData` for a time without one; `Bad_HistoryOperationUnsupported` for a node without the Property or a provider without Annotations. ReadRawModifiedDetails on the Property returns the Annotations of a range in time order, with continuation points (§5.1.2); IsReadModified is `Bad_HistoryOperationUnsupported`.
  - The raw values at a time with an Annotation have the ExtraData bit (Part 4 §7.38.1, Table 177).
  - HistoryRead processed with AnnotationCount reads the Annotations of an `AnnotationHistoryProvider`, for the Historian and for a provider with raw reads only.
- server: change audit events, with auditing on (`WithAuditing`, `SetAuditing`), "for both successful and failed Service invocations" (Part 4 §6.5.7, §6.5.8), to the Server object and the sessions an `EventAccessController` allows. Each carries ActionTimeStamp, Status, ServerId, ClientAuditEntryId and ClientUserId (Part 5 §6.4.3).
  - AuditWriteUpdateEventType (Part 4 §6.5.8, Part 5 §6.4.25), one per WriteValue: SourceName `Attribute/Write`, SourceNode the node, AttributeId, IndexRange, OldValue (read before the write, limited to the IndexRange) and NewValue.
  - The AuditHistoryUpdateEventType subtypes (Part 11 §5.8, Part 5 §6.4.26), one per HistoryUpdateDetails: SourceName `Attribute/HistoryUpdate`, ParameterDataTypeId the DataType of the details; AuditHistoryValueUpdateEventType, AuditHistoryAnnotationUpdateEventType, AuditHistoryEventUpdateEventType, AuditHistoryRawModifyDeleteEventType, AuditHistoryAtTimeDeleteEventType and AuditHistoryEventDeleteEventType with their fields. OldValues are the values the provider held before a Replace, Update or delete. The EventIds of inserted events are in the Message, as Part 11 §5.8.1 asks for the EventId of an inserted event.
  - The AuditNodeManagementEventType subtypes (Part 4 §6.5.7, Part 5 §6.4.19 to §6.4.23), one per call of AddNodes, DeleteNodes, AddReferences or DeleteReferences: SourceName `NodeManagement/<Service>`, SourceNode the Server object, the whole parameter of the call; Status is false when an item failed.
  - `WithChangeAuditing(enabled bool)` turns them off and on; on by default.
- client: `HistoryReadAnnotations` and `HistoryUpdateStructureData`, the low-level calls with the full details, and `ReadAnnotations` and `UpdateAnnotations` with `HistoryAnnotation` (Time, Annotation, Status), which follow continuation points and return a Bad status of the node as the error.
- `cmd/methods` (run by `make gen`, checked by `make check-gen`): emits the
  contracts of the Methods of the ObjectTypes `cmd/methods/config.go`
  selects, from the InputArguments and OutputArguments of the pinned
  NodeSet, into `uamethod/methods_gen.go`.
- Package `uamethod`: for FileType and FileDirectoryType (OPC 10000-20
  §4.2, §4.3), a `Method` value per Method (NodeIds of the Method and its
  ObjectType, clause, Mandatory, `InputArguments` / `OutputArguments`),
  Input and Output structs with `Pack` and `Unpack` (the argument count,
  built-in type and ValueRank checks of the Call service, as
  `*ArgumentError` with `Bad_ArgumentsMissing`, `Bad_TooManyArguments` or
  `Bad_TypeMismatch`), and `Call<Type><Method>` functions for a client
  (`*CallError` for a Bad result).
- `server`: `AddFile`, `ServeFile` and `NewFile` serve a FileType Object
  (`FileObject`): per-session handles closed at the end of the session,
  the Open rules of §4.2.2 (Table 4 modes, several readers, one writer,
  `Bad_NotWritable` / `Bad_NotReadable`), Read, Write, GetPosition,
  SetPosition, the Properties Size, Writable, UserWritable, OpenCount,
  MaxByteStringLength, MimeType and LastModifiedTime; `FileConfig` with
  Modes, MaxHandles, Authorize and OnChange; backends `MemoryFile`,
  `OSFile`, `SnapshotFile` or your own `FileBackend`; `OpenBytes` and
  `CloseAndTake` for subtypes with Methods of their own.
- `server`: `AddFileDirectory` serves a file system of FileDirectoryType
  Objects (§4.3) with CreateDirectory, CreateFile, Delete and MoveOrCopy,
  on a `MemoryDirectory`, an `OSDirectory` (`os.OpenRoot`) or your own
  `DirectoryBackend`, with an Authorize hook per operation and path.
- Package `filetransfer`: the client of FileType (`NewObject`, `Open`,
  `Read`, `Write`, `Position`, `SetPosition`, `Close`, `ReadAll`,
  `WriteAll`, `Info`, `io.Reader` and `io.Writer` adapters, `Attach` for a
  handle of OpenWithMasks or CreateFile, `ObjectFunc` for an own call path)
  and of FileDirectoryType (`NewDirectory`, `Entries`, `CreateDirectory`,
  `CreateFile`, `Delete`, `MoveOrCopy`).

- server: the Methods of the Server Object (OPC 10000-5 §9, Optional in §6.3.1), on `i=2253` and through the declarations of ServerType: `GetMonitoredItems` (§9.1) returns the serverHandles and clientHandles of the MonitoredItems of a subscription; `ResendData` (§9.2, Part 4 §6.7) puts the last value sent of every data MonitoredItem in Reporting mode in the next Publish response, or the value queued ("If no value is queued for a data MonitoredItem, the last value sent is repeated"); `SetSubscriptionDurable` (§9.3, Part 4 §6.8) makes a subscription without MonitoredItems durable and sets its LifetimeCount from the revisedLifetimeInHours ("The revisedLifetimeInHours is used to set the LifetimeCount of the Subscription"); `RequestServerStateChange` (§9.4) passes a change of state to the application. The first three answer `Bad_SubscriptionIdInvalid` for an unknown subscription and `Bad_UserAccessDenied` for a session that does not own it ("The Method was not called in the context of the Session that owns the Subscription"); `SetSubscriptionDurable` answers `Bad_InvalidState` for a subscription with MonitoredItems.
- server: `WithDurableSubscriptions(DurableSubscriptions{MaxLifetimeInHours, MaxQueueSize, Disabled})`: the longest lifetime of a durable subscription (24 hours by default; lifetimeInHours 0 "requests the highest lifetime supported by the Server") and the largest queue of its MonitoredItems (10000 values by default, where other subscriptions have 100). ModifySubscription of a durable subscription revises the lifetime between the minimum of every subscription (at least three times the keep-alive count, Part 4 §5.14.2.2) and the longest lifetime ("ModifySubscription does not change the durable mode of the Subscription"). Durable means in memory: the subscription outlives its session for its lifetime and TransferSubscriptions takes it over with its queues; a restart loses it (LIMITATIONS.md).
- server: `WithServerStateChange(ServerStateChangeFunc)` with `ServerStateChange{State, EstimatedReturnTime, SecondsTillShutdown, Reason, Restart}`: the application accepts a RequestServerStateChange with `ua.StatusOK` or refuses it with a Bad code; the library never stops or restarts the server. Only a user with the ConfigureAdmin or SecurityAdmin role, or another Role that the RolePermissions of the Method name (below), may call it ("The Client shall provide credentials with administrative rights"), else `Bad_UserAccessDenied`, and the AccessRestrictions of the Method in the NodeSet (SigningRequired) refuse a channel without signing with `Bad_SecurityModeInsufficient`. Without a handler, and for a value that is no ServerState, the answer is `Bad_InvalidState` ("The requested state was not accepted by the server").
- server: `Server.SetServerState(ServerStateChange)` and `Server.EstimatedReturnTime()`: the ServerStatus State, SecondsTillShutdown (counting down to the shutdown), ShutdownReason and the EstimatedReturnTime Property (`i=12885`) of a change, also for the application without the Method. A Restart with a SecondsTillShutdown other than 0 goes to Shutdown first ("the server changes it state to SHUTDOWN_4 before the restart if secondsTillShutdown is not 0"); the EstimatedReturnTime of RUNNING_0 is the null DateTime (§9.4).
- client: `Client.GetMonitoredItems`, `Client.ResendData`, `Client.SetSubscriptionDurable`, `Client.RequestServerStateChange`, and `Subscription.GetMonitoredItems` (with the item ids `Monitor` returned), `Subscription.ResendData` and `Subscription.SetDurable`. A Bad result is a `*uamethod.CallError` that `errors.Is` matches with its StatusCode.
- uamethod: the contracts of the four Methods of ServerType (`ServerTypeGetMonitoredItems`, `ServerTypeResendData`, `ServerTypeSetSubscriptionDurable`, `ServerTypeRequestServerStateChange`, with their Input and Output types and `Call` functions), generated by `cmd/methods` with LocalizedText arguments (a nil `*ua.LocalizedText` is the null LocalizedText).
- server: `WithServerProfiles(uris ...string)` sets the ServerProfileArray of the ServerCapabilities, the URIs of the Profiles of OPC 10000-7 the server supports ("limited to the Profiles the Server supports in its current configuration", OPC 10000-5 §6.3.2); without the option the array holds the Profiles the inventory of `docs/profiles.md` evidences and the configuration provides; with no URIs the array is empty too. `WithLocaleIDs(locales ...string)` sets the LocaleIdArray, the LocaleIds "known to be supported by the Server"; without it the array is `["en"]`, the locale of the texts the server writes.
- server: `WithConformanceUnits(units ...*ua.QualifiedName)` sets the ConformanceUnits Property of the ServerCapabilities (Optional, `i=24101`; "limited to the ConformanceUnits the Server supports in its current configuration", OPC 10000-5 §6.3.2). Without the option the Property lists the evidenced units of the server targets of `docs/profiles.md`, mandatory and optional, that the configuration provides, as QualifiedNames of namespace 0 (no clause names the NamespaceIndex); with no units the array is empty. A nil unit is an error of `server.New`.
- `internal/profiles` and `internal/cmd/profiles` (run by `make gen`, checked by `make check-gen`): the Profiles of OPC 10000-7 v1.05 from the Released UACore 1.05 export of the OPC Foundation profile database (`internal/profiles/testdata/ProfileSet_UACore_1.05.xml`, retrieved 2026-11-28, with its URL and SHA-256 in `ProfileSet_UACore_1.05.source.json`; the export states no license and is listed, with the vendored UA-Nodeset files, in the new `THIRD_PARTY_NOTICES.md`), expanded through the Profiles they include; `internal/profiles/inventory.json` gives each ConformanceUnit of the targets a status (evidenced, partial or missing), tests, verified rows of the interop ledgers, documents and a note. The generator renders `docs/profiles.md` and `server/server_profiles_gen.go`, the Profiles whose mandatory ConformanceUnits, and those of their included Profiles, are all evidenced. Micro Embedded Device 2025 Server: 16 of 30 mandatory ConformanceUnits evidenced, 10 partial, 4 missing. Standard UA Client 2025: 33 of 48 evidenced, 12 partial, 3 missing. These are the numbers of the first slice.
- `internal/profiles`: the roles publisher and subscriber and, as targets, the Publisher and the Subscriber UDP UADP Periodic Fixed 2022 Profile (`http://opcfoundation.org/UA-Profile/Publisher/UDP-UADP-Periodic-Fixed2022`, `…/Subscriber/UDP-UADP-Periodic-Fixed2022`), which the pinned UACore 1.05 export contains. `server/server_profiles_gen.go` lists the mandatory units of each evidenced server Profile and the evidenced server units. docs/pubsub.md documents the PubSub capacities (Documentation - PubSub Capacities).
- server/pushstore: `OpenDir(ctx, dir, Options{Owner, Limits})` and `Open(ctx, fxstore.Store, Options)`: the store of push certificate management on one `fxstore.Domain` (namespace `push`, schema 1) of an `fxstore.FileStore` or any backend. It implements `server.CertificateBatchStore`, `CertificateLoadStore`, `CertificateGroupStore` and `CertificateDeleteStore`; `Settle` and `Status` resolve and report a write with an unknown outcome, `GroupName` maps a certificate group NodeId to its BrowseName. Records `tl/<group>` (LastUpdateTime and the TrustListDataType in UA Binary) and `cert/<group>/<type>` (DER certificate, PKCS #8 key, DER issuers, or a deletion); the directory 0700, the files 0600. See docs/server-guide.md and docs/security.md.
- server: `CertificateBatchStore` (`StoreChanges(ctx, CertificateChanges)`: every change of one ApplyChanges or ResetToServerDefaults in one call) and `CertificateLoadStore` (`LoadCertificates`, applied by `New` on top of the configuration, which stays the target of ResetToServerDefaults; an invalid stored trust list or certificate fails `New`), with `CertificateChanges`, `CertificateGroupTrustList` and `CertificateGroupChange` (groups by BrowseName, which does not depend on the namespace table).
- server: `WithPubSubStore(PubSubConfigurationStore)` persists the PubSub configuration of `WithPubSub` (OPC 10000-14 §9.1.2). `PubSubConfigurationStore` (`LoadPubSubConfiguration`, `StorePubSubConfiguration`, with the NamespaceArray of the server) is written once per change, in the PubSub transaction, after the `PubSubConfigurationHook` accepted it: every configuration Method of §9.1.3 (Enable and Disable included), CloseAndUpdate of the PubSubConfiguration file (§9.1.3.7.6), `UpdatePubSubConfiguration` and `Revert`, `ChangePubSubConfiguration` and `ChangePubSubConfigurationThen`. A write that fails reconciles the runtime back, gives the hook the undo as a Revert and fails the change with `ua.StatusBadInternalError` (§9.1.3 has no result code for a store failure). The restore runs once, before the first change, `BuildPubSubModel` or `Start`, replaces the configuration of `WithPubSub` when the store holds one, gates the SecurityGroup of every restored secured WriterGroup, ReaderGroup and DataSetReader (§7.2.3, §7.2.4.4.3), and fails them all while it cannot run. A component with 0:NotPersisted TRUE (§6.2.2 Table 4, the Boolean in namespace 0) is not written, nor what is below it, nor a DataSetWriter of a PublishedDataSet that is not written; a configuration not valid without them is `ua.StatusBadConfigurationError`.
- server: `PubSubComponentOwner` and `Server.SetPubSubComponentOwner`: the components an owner keeps are left out of the store, with what is below them; `Server.PersistPubSubConfiguration(ctx)` writes the configuration of the runtime now, for changes made on `Server.PubSub()` directly and for components an owner let go.
- server/pubsubstore: `OpenDir(ctx, dir, Options{Owner, Limits})` and `Open(ctx, fxstore.Store, Options)`: the `server.PubSubConfigurationStore` on one `fxstore.Domain` (namespace `pubsub`, schema 1) of an `fxstore.FileStore` or any backend, with `Settle`, `Status`, `Close` and `ErrNamespace`, `ErrClosed`. Records `root` (the Enabled of PublishSubscribe and the Names of the PublishedDataSets and PubSubConnections in order), `pds/<h>` and `conn/<h>` (the NamespaceArray of the record and the structure in UA Binary); the NodeIds and QualifiedNames are mapped to the namespaces of the server by URI when they are loaded, but for those of a DataSetMetaDataType with namespaces of its own (OPC 10000-5 §12.31, OPC 10000-14 §6.2.3.2.2). The directory 0700, the files 0600. A write with an unknown outcome fences the store; `Settle`, or the next write, writes the configuration before it back. See docs/server-guide.md and docs/security.md.
- uafx/fxserver: `Connections` implements `server.PubSubComponentOwner`, and `EnableConnections` registers it, with or without `ConnectionOptions.Store`: the components EstablishConnections creates are restored by the component records of a persistent ConnectionEndpoint and go with a non-persistent one (Part 81 §5.5.5), never by the server's store. `EnableConnections` restores the server's store before it adopts and restores endpoints (an `ErrConnections` when that fails), and each EstablishConnections and CloseConnections hands what its call added that no endpoint uses to the server's store (docs/uafx.md, docs/architecture.md). Nothing changes without `server.WithPubSubStore`.
- server: `WithRoleSetStore(RoleSetStore)` persists the managed RoleSet of `WithRoleManagement` (OPC 10000-18). `RoleSetStore` (`LoadRoleSet`, `StoreRoleSet`, with the NamespaceArray of the server) is written once per change, after it succeeded in memory and before the Method, Write or function returns: AddRole and RemoveRole (§4.2.2, §4.2.3), AddIdentity to RemoveEndpoint (§4.4.5 to §4.4.10), a Write of ApplicationsExclude or EndpointsExclude (§4.4.1) and the `RoleSet` methods; it gets the roles that are not Fixed. A write that fails leaves the RoleSet as it was and fails the change with `ua.StatusBadInternalError`, the error of the store in the chain (none of the result codes of §4.2.2 to §4.4.10 covers a store failure: a library interpretation). The restore runs once, at `Start` before the server listens or at the first change through `Server.RoleSet()` before it, maps the namespaces of the stored roles to the NamespaceArray by URI, keeps the NodeId identifier of an added role (Part 3 §5.2.2), checks the stored rules as the Methods do, and fails `Start` and every change while it cannot run (fail closed). An AddRole whose NodeId a restored role has already, as the namespace index in it may have changed, gets the suffix `#2`, `#3`, … `New` refuses `WithRoleSetStore(nil)` and `WithRoleSetStore` without `WithRoleManagement`. Nothing changes without the option.
- server/rolestore: `OpenDir(ctx, dir, Options{Owner, Limits})` and `Open(ctx, fxstore.Store, Options)`: the `server.RoleSetStore` on one `fxstore.Domain` (namespace `roles`, schema 1) of an `fxstore.FileStore` or any backend, with `Settle`, `Status`, `Close` and `ErrNamespace`, `ErrClosed`. Records `root` (the keys of the roles in order) and `role/<h>` (flags, the namespace URIs of the NodeId and the BrowseName, and the NodeId, Name, Identities, Applications and Endpoints in UA Binary). The directory 0700, the files 0600. A write with an unknown outcome fences the store; `Settle`, or the next write, writes the roles before it back. See docs/server-guide.md and docs/security.md.
- uafx/fxcm: `Options.SecurityKeyServer` and the interface `SecurityKeyServer` (`AddSecurityGroup`, `RemoveSecurityGroup`), with `RemoteSKS` (a `Dialer`; AddSecurityGroup, GetSecurityGroup and RemoveSecurityGroup of OPC 10000-14 §8.3.3, §8.5.2, §8.5.3, one SignAndEncrypt session with the SecurityPolicyUri and ServerUri of the set per operation, Part 81 §9.3) and `LocalSKS` (a `security.KeyService`); `Manager.SecurityGroups` and `SecurityGroupRecord`, the SecurityGroups the Manager added, kept as `sks/` records with `Options.Store`; `ErrSKSConnection`. An establish run fails every Connection of the set before any AutomationComponent is called when the SKS step fails (Part 81 §10.19 NOTE): ExternalSksConnectionError without a session (transient, so `Retry` takes it), ExternalSksProcessingError when the SKS refuses, ConnectionConfigurationSetInvalid for a SecurityGroup it cannot add (§10.25). A RemoveConnections run that closed every endpoint removes the SecurityGroups the Manager added that no other set in use lists; a failure is ExternalSksConnectionError or ExternalSksProcessingError, and the next RemoveConnections run tries again.
- uafx/fxcm: the push model of the SecurityKeyServer of a set (OPC 10000-81 §9.3 UsePushModel, §6.8.2 PubSubKeyPushTargets, §6.7.3.2, §6.7.3.3, §13.4, E.5). The interface `SecurityKeyPushServer` (`AddPushTarget`, `DisconnectSecurityGroups`, `RemovePushTarget`), which `RemoteSKS` implements with AddPushTarget, ConnectSecurityGroups, DisconnectSecurityGroups and RemovePushTarget of OPC 10000-14 §8.6.3, §8.6.4, §8.7.2 and §8.7.3, and `LocalSKS` with its new field `KeyPusher`; `Manager.PushTargets` and `PushTargetRecord`, what the Manager added to the push targets, kept as `push/` records with `Options.Store`. An establish run checks the targets before any AutomationComponent is called and adds the SecurityGroups, the targets and their connections as its last step (E.5: "it is recommended that the ConnectionManager establishes the Connections on the AutomationComponents before updating the SKS"), also when it kept the endpoints in place; a failure fails every Connection of the set, with the rollback of RollbackOnError. A RemoveConnections run that closed every endpoint removes the targets the Manager added that no other set in use has, and disconnects the SecurityGroups it connected that no other set connects. `Bad_NotSupported`: a SecurityKeyServer without the push model, PubSubKeyPushTargets with UsePushModel FALSE, a PushTargetFolder, PushTargetProperties.
- uafx/fxcm: an establish run with `Options.SecurityKeyServer` fills the empty SecurityKeyServices of the secured WriterGroups, ReaderGroups and DataSetReaders of a SecurityGroup of the set with the SKS of the set as OPC 10000-14 §6.2.5.4 Table 40 describes it: the ServerUri as the ApplicationUri, the Address as the DiscoveryUrl, ApplicationType SERVER (pull), SignAndEncrypt, the SecurityPolicyUri, no EndpointUrl.
- pubsub/sks: `Puller` (`NewPuller`, `Sync`, `SecurityGroups`, `Close`) and `PullerOptions` (`Dial`, `Interval`, `Source`, `OnError`), `DefaultPullInterval`: a KeySource for every SecurityGroupId of a secured group or reader whose SecurityKeyServices name a pull SKS, set in the runtime and removed when the group goes; a first fetch that fails is retried with backoff. `EndpointDialer` (`Options`, `Certificate`, `AuthType`) opens the SignAndEncrypt session of an element of SecurityKeyServices and checks its ApplicationUri; `ErrEndpoint`.
- uafx/fxserver: `ConnectionOptions.SecurityKeys` starts a `sks.Puller` on the PubSub runtime of the server, closed by `Connections.Close`.
- opcua: `WithSpanContext(ctx, *ua.SpanContextDataType)`: the requests sent with the context carry the SpanContext as the parameter `SpanContext` of the AdditionalHeader of their RequestHeader (OPC 10000-26 §5.6.4, OPC 10000-4 §7.32), added to the AdditionalParametersType that is there; a SpanId of 0 is not sent. server: `MethodCaller.SpanContext`, the SpanContext of the request of a Method call.
- uafx/fxserver: `LogOptions` (`MaxRecords`, default `DefaultLogMaxRecords` 1000; `MaxStorageDuration`; `MinimumSeverity`; `MaxReturnRecords`, default `DefaultLogMaxReturnRecords` 100), `Log` (`Node`, `Add`, `Records`), `ErrLog`, `SeverityInformation`, `SeverityWarning` and `SeverityError`. A LogObject of LogObjectType (OPC 10000-26 §5.2 Table 1) with GetRecords and the MaxRecords, MaxStorageDuration and MinimumSeverity Properties, organized by the Logs folder (§7.3); a full log deletes its oldest record (§5.2), and generates a LogOverflowEventType event when that record is younger than the MaxStorageDuration (§6.4). GetRecords (§5.3) returns the records oldest first, with stateless continuation points, and the fields of the RequestMask (§5.8); EndTime before StartTime and a MinimumSeverity outside 1 to 1000 are `Bad_InvalidArgument` (the text of §5.3) with `Bad_OutOfRange`, which Table 3 names for the second, in the inputArgumentResult of the argument (OPC 10000-4 §5.12.2.4, Tables 61 and 62), a continuation point of another log or whose record was deleted `Bad_ContinuationPointInvalid`, one with other arguments `Bad_InvalidArgument`.
- uafx/fxserver: `ConnectionOptions.Log` and `Connections.Log`: the AutomationComponentLog of every AutomationComponent (Part 81 §6.2.2), or the members its instance lacks, with a record for every EstablishConnections and CloseConnections call, with the TraceContext of the SpanContext of the call (OPC 10000-26 §5.6.3), and for every cleanup (§6.6.2); the audit events of §8.3 and §8.4 then have the ConditionClassId LogEntryConditionClassType.
- uafx/fxserver: `ConnectionManagerOptions.Log` and `ConnectionManager.Log`: the ConnectionManagerLog (Part 81 §6.7.2), with a record per set of every EditConnectionConfigurationSets and ProcessConnectionConfigurationSets call (§6.7.4, §6.7.5), per Connection of every EstablishConnections and CloseConnections call of the Manager (§6.7.3.2), per failure of a run (EstablishConnectionErrorEventType, CloseConnectionErrorEventType, §8.10, §8.11), per transition with a HasEffect (§6.9.2) and per SelectionList write (§6.8.2); the events of §8.4 and §8.6 then have the ConditionClassId LogEntryConditionClassType. It needs `fxcm.Options.TraceCalls` (`ErrLog` otherwise).
- uafx/fxcm: `Options.TraceCalls`: a TraceId per run and a SpanId per call, passed as the SpanContext of every EstablishConnections and CloseConnections call (Part 81 §6.7.2). `Event.Connections`, `Event.CommandMask` and `Event.Trace` on an `EventCall`; `Event.Failures` (`RunFailure`: the `EndpointRef` and the `Failure`) on the EventTransition at the end of a run. `Event.StateChanges` (`ConnectionStateChange`): the changes of the ConnectionState of monitored Connections, each once.
- uafx/fxserver: the records of the logs survive a restart ("LogRecords will be retained following a restart", OPC 10000-26 §5.1; the ConformanceUnit LogObject Persistent Storage of the Logging Facets, OPC 10000-84 Tables 20 and 48), opt in: `LogOptions.Store` (a `fxstore.Store` of its own), `LogOptions.StoreTimeout` and `LogOptions.OnStoreError`. The records are written after the call that made them, in batches, and deleted with those MaxRecords and MaxStorageDuration delete; a write that fails fails no call, is reported and made again (`Log.StoreStatus`, `LogStoreStatus`), and `Log.Flush` waits for the Store. A start restores the records with their fields, Times and order; those older than MaxStorageDuration are deleted (§5.2).
- uafx/fxserver: the Variables Qos of a PubSubCommunicationFlowConfiguration and ReceiveQos of a SubscriberConfiguration (OPC 10000-81 §6.13.3.2, §6.13.3.3, Tables 98 and 100) when the set has them, with their Selections and RestrictToList, read and, in edit, written. uafx/fxcm: a commit reflects a changed Qos onto the TransportSettings of the WriterGroups and DataSetReaders (E.6.2, E.6.5); see Behaviour changes.
- uafx: `AutomationComponentLog`, `ConnectionManagerLog`, `GetRecords` (`GetRecordsRequest`, `GetRecordsResult`, `MaxLogTime`) and `ReadLog`, which follows the continuation points.
- `cmd/methods` reads the NodeSet of a family with the NodeSet of namespace 0 and resolves the DataTypes of the arguments across both: the built-in type of a subtype by its supertypes, a Structure of another namespace as an ExtensionObject (OPC 10000-6 §5.2.2.15), NodeIds by namespace URI, not index. The contracts of another namespace go into a package of their own, and the clauses of the GDS NodeSet (reference.opcfoundation.org/GDS/docs/…) are OPC 10000-12.
- Package `gds/gdsmethod`: the contracts of DirectoryType (FindApplications, RegisterApplication, UpdateApplication, UnregisterApplication, GetApplication, QueryApplications, QueryServers; OPC 10000-12 §6.5.3 to §6.5.11) and CertificateDirectoryType (StartSigningRequest, StartNewKeyPairRequest, FinishRequest, RevokeCertificate, GetCertificateGroups, GetCertificates, GetTrustList, GetCertificateStatus, CheckRevocationStatus; §7.9.2 to §7.9.11), generated into `gds/gdsmethod/directory_gen.go` from the GDS NodeSet 1.05.07: a `*uamethod.Method`, Input and Output structs with `Pack` and `Unpack`, and a `Call<Type><Method>` function each. An ApplicationRecordDataType (§6.5.5) is an `*ua.ExtensionObject` (`gds.EncodeApplicationRecord`, `gds.DecodeApplicationRecord`).
- Package `uamethod`: `NewMethod` and `Argument` build the contract of a Method of another namespace (a DataType named by its namespace URI), `Method.PackArguments` and `Method.UnpackArguments` pack and unpack its arguments with the checks of the generated `Pack` and `Unpack`, and `Method.ArgumentsIn(ns)` gives its Argument structures with the namespace index of a server.
- Package `uafx/fxmethod`: the contracts of the Methods of OPC 10000-81, generated into `uafx/fxmethod/ac_gen.go` and `cm_gen.go` from the UAFX NodeSets 1.00.04: AutomationComponentType (EstablishConnections, CloseConnections; §6.2.4, §6.2.5), FunctionalEntityType (Verify; §6.4.3), FxAssetType (VerifyAsset; §6.3.3), ControlGroupType (EstablishControl, ReleaseControl, ReassignControl; §6.5.3 to §6.5.5), ConfigurationDataFolderType (SetStoredVariables, ClearStoredVariables, ListStoredVariables; §6.4.6.3 to §6.4.6.5), ConnectionManagerType (EditConnectionConfigurationSets, ProcessConnectionConfigurationSets; §6.7.4, §6.7.5) and ConnectionManagerConfigurationType (CloseAndUpdate; F.3.3). A structure of the UAFX Data namespace is an `*ua.ExtensionObject` (`uafx.EncodeStructure`, `uafx.DecodeStructure`). Verify and VerifyAsset are contracts only.
- `cmd/methods` reads the NodeSets a family requires besides its own and that of namespace 0, takes an array of Byte as a `ua.ByteArray`, and a family can name the clause of a Method whose Documentation names none, or that of another version.
- Package `di/dimethod`: the contracts of the Methods of LockingServicesType of the DI model (InitLock, ExitLock, RenewLock, BreakLock; OPC 10000-100 §7.5 to §7.8), generated into `di/dimethod/locking_gen.go` from the DI NodeSet 1.05.0, whose clauses (reference.opcfoundation.org/DI/…) are OPC 10000-100. Package `uamethod`: the contracts of LogObjectType (GetRecords, ReleaseContinuationPoint; OPC 10000-26 §5.3, §5.4) in `uamethod/log_gen.go`; ReleaseContinuationPoint is a contract only.
- Package `uamethod`: `Method.ArgumentsFor`, the Argument structures with the index of each namespace of their DataTypes, and `Method.NullArguments`, the null value of an argument in place of an empty Variant (OPC 10000-6 §5.1.9, §5.1.11). `Unpack` takes a ByteString for an input argument that is an array of Byte ("A Server shall accept a ByteString if an array of Byte is expected", OPC 10000-4 §5.12.2.4, Table 62).
- server: `InvalidArguments(ctx, results)` and `ArgumentStatus(ctx, err)`, for a `MethodHandler` that refuses input arguments itself: the result is `Bad_InvalidArgument` with `results`, one StatusCode per input argument in their order (Good, or `Bad_TypeMismatch`, `Bad_OutOfRange`, `Bad_DecodingError`), as the inputArgumentResults of the call ("The inputArgumentResults contain the specific status code for each invalid argument", OPC 10000-4 §5.12.2.4, Tables 61 and 62); `ArgumentStatus` does that for an error of the `Unpack` of a generated contract.
- uafx/fxserver: the storage of configuration Variables (OPC 10000-81 §6.4.6, the ConformanceUnit UAFX ConfigurationDataFolder VariableStorage of Part 84 Table 6), with `ConnectionOptions.Store`. The ConfigurationData folder of every FunctionalEntity and SubFunctionalEntity has SetStoredVariables, ClearStoredVariables and ListStoredVariables ("If storage is supported, SetStoredVariables, ClearStoredVariables, and ListStoredVariables shall be supported", §6.4.6.2); the instance's own Methods are served, the missing ones added with the Arguments of the ConfigurationDataFolderType. SetStoredVariables stores the current values of configuration Variables of the FunctionalEntity and its SubFunctionalEntities in one write of the store: `Bad_InvalidArgument` for another Variable, `Bad_NotSupported` for one with the NonVolatile bit of AccessLevelEx (Table 52; OPC 10000-3 §8.58), one the server has no node of (a Variable of a MapNamespace or another NameSpace that serves its own values) or one whose value does not encode, `Bad_ResourceUnavailable` when the store does not commit, Uncertain when one is Bad (Table 51). ClearStoredVariables removes records (`Bad_NotSupported` for a NonVolatile Variable or one without a record, §6.4.6.4), ListStoredVariables returns the NodeIdValuePairs of the stored Variables with their stored values (§6.4.6.5), without those the caller may not read (library interpretation). A write with an unknown outcome is `Bad_InternalError` and is undone once the store is settled (decision C3-D13). After `Connections.Close` SetStoredVariables and ClearStoredVariables are `Bad_InvalidState`. `EnableConnections` applies the stored values, as the server writes, before it restores the endpoints, and fails with `ErrConnections` when a NodeId it needs for a Method is taken. The records are `sv/` keys of the "ac" namespace of the store, with the NamespaceArray they were written with.
- uafx/fxserver: `Connections.StoredNotApplied` (`StoredVariable`) lists the stored Variables the start did not apply, for example because they are gone, and `Connections.Discard` removes one; `ConnectionOptions.ApplyStoredValue` takes the stored value of a Variable with a ValueWriter, in place of the node.
- uafx/fxserver: `PersistenceStatus.StoredVariables` and `StoredNotApplied` (the stored Variables, and those the start did not apply: a namespace or the Variable missing, NonVolatile, or a value of another type; their records stay), `QuarantinedEndpoint.StoredVariable` (a stored record that does not decode: it fences nothing and can only be discarded).
- uafx: `SetStoredVariables`, `ClearStoredVariables` and `ListStoredVariables`, the client of the storage Methods of a ConfigurationData folder.

- client: `WatchServers` and `WatchEndpoints`, iterators that call FindServers and GetEndpoints at an interval and yield the new servers (by ApplicationUri, OPC 10000-4 §5.5.2.1) and the endpoints added and removed (by the fields of §5.5.1 and the server certificate): the ConformanceUnits Discovery Client Find Servers Dynamic and Discovery Client Get Endpoints Dynamic. One call at a time in the goroutine of the loop, `DefaultDiscoveryWatchInterval` (a minute) apart by default and at least 100 ms; the context or `break` ends them. `ServersChange`, `EndpointsChange`.
- client: `Client.WatchValues`, an iterator over the values of nodes and their changes, with a Subscription, and with Read alone when the server answers CreateSubscription or CreateMonitoredItems with Bad_ServiceUnsupported, Bad_NotImplemented or Bad_NotSupported: the ConformanceUnit Subscription Client Fallback. The Reads run in the goroutine of the loop, `DefaultWatchInterval` (1 s) apart by default and at least 10 ms, and report a changed status or value (STATUS_VALUE, OPC 10000-4 §7.10); the context, `break` or `Client.Close` ends the watch and the Subscription is deleted. `ValueChange`. `Subscribe`, `SubscriptionBuilder` and the `monitor` package are unchanged.
- client: `MaxPublishRequests(n)` and `DefaultMaxPublishRequests` (10): the largest number of Publish requests the client keeps outstanding (ConformanceUnits Subscription Client Basic and Subscription Client Publish Multiple; OPC 10000-4 §5.14.5.1).
- client: `Client.TranslateBrowsePathsToNodeIDs`, the TranslateBrowsePathsToNodeIds service with one result per path (OPC 10000-4 §5.9.4).
- client: `TrustList(*ua.TrustListDataType)` validates server certificates against a whole trust list (OPC 10000-12 §7.8.2.8), TrustedCrls, IssuerCertificates and IssuerCrls included, with the steps and StatusCodes of OPC 10000-4 §6.1.3 Table 100: `Bad_CertificateChainIncomplete`, `Bad_CertificateUntrusted`, `Bad_CertificateTimeInvalid`, `Bad_CertificateIssuerTimeInvalid`, `Bad_CertificateRevocationUnknown`, `Bad_CertificateIssuerRevocationUnknown`, `Bad_CertificateRevoked` and `Bad_CertificateIssuerRevoked` (ConformanceUnit Pull Model for Global Certificate and TrustList Management). `TrustListValidation` suppresses a missing revocation list (OPC 10000-12 §7.8.2.10), and `Client.SetTrustList` replaces the list of a running client and closes a connection whose server certificate it no longer accepts (OPC 10000-4 §6.1.7).
- client: `OnUntrustedCertificate(UntrustedCertificateHandler)` and `InsecureAcceptAnyValidCertificate()`, both opt in: what happens to a server certificate that is valid but not trusted (ConformanceUnit Security Administration). Chain, signatures, validity, revocation (with `TrustList`), key usage, host name and ApplicationUri are still checked. The default stays to refuse it.
- uapolicy: `IsSelfSigned(*x509.Certificate)`.
- Package `uamethod`: the contracts of ConditionType, DialogConditionType, AcknowledgeableConditionType, AlarmConditionType, ShelvedStateMachineType and AlarmMetricsType (OPC 10000-9 §5.5 to §5.8, §9.4) in `uamethod/alarms_gen.go`, and `Method.Events` with `EventType`: the EventTypes of the AlwaysGeneratesEvent references of a Method, "the types of Events Methods have to generate on each Method call" (OPC 10000-3 §7.16). Of the generated Methods only those of OPC 10000-9 have such references.
- pubsub/security: `KeyPusher` (`NewKeyPusher`, `KeyPusherConfig`, `PushTarget`, `PushTargetState`, `PushTargetError`, `PushSession`, `MinRequestedKeyCount`, `DefaultPushTimeout`, `ErrPusherClosed`), the push model of an SKS (OPC 10000-14 §8.6, §8.7) with or without a server: push targets and their folders, ConnectSecurityGroup, DisconnectSecurityGroup, TriggerKeyUpdate, the times of the last push and error, and `OnChange`. A goroutine per target, so that one that does not answer does not delay another; Close cancels and joins them. `OpConfigurePushTargets`, `OpConnectSecurityGroup` and `OpDisconnectSecurityGroup` are the operations an Authorizer is asked about; `Authorize` takes a Sign channel for them ("at least a signed communication channel", §8.6.3 to §8.7.3).
- pubsub/sks: `PushDialer`, the `Dial` of a `KeyPusher`: a SignAndEncrypt session at the EndpointUrl of a target, with a check of its ApplicationUri ("The push operation shall fail if the ApplicationUri of the connected target Server does not match", §8.6.1) and the identity of its UserTokenType.
- server: `SKSKeyPusher(p)`, an option of `EnableSecurityKeyService`: AddPushTarget, RemovePushTarget, AddPushTargetFolder and RemovePushTargetFolder of PublishSubscribe.KeyPushTargets (`i=25440`) and of every folder, and a PubSubKeyPushTargetType Object per push target with its eight Properties, ConnectSecurityGroups, DisconnectSecurityGroups, TriggerKeyUpdate and HasPushedSecurityGroup References. Invalid arguments are Bad_InvalidArgument with a result per argument.
- uasc: `Config.RenewalCertificateValidator`, called by a client channel with the server certificate before every renewal of its SecurityToken (OPC 10000-4 §6.1.7); `opcua.Client` sets it to its validation of a new connection.
- uapolicy: `VerifyCertificateChainsAt`, `VerifyCertificateChains` at a given time.
- pubsub/security: `KeyService.InvalidateKeys` and `KeyService.ForceKeyRotation` (OPC 10000-14 §8.4.2, §8.4.3): new keys beyond the SecurityTokenId of the last future key, and the next key before the KeyLifetime of the current one ends. A `KeyPusher` pushes the keys of the group to all its targets at once. The operations `OpInvalidateKeys`, `OpForceKeyRotation` and `OpConfigureSecurityGroupFolders`.
- server: the Methods InvalidateKeys and ForceKeyRotation of every SecurityGroup of `EnableSecurityKeyService`, and AddSecurityGroupFolder and RemoveSecurityGroupFolder (§8.5.4, §8.5.5) of PublishSubscribe.SecurityGroups and every SecurityGroupFolder; RemoveSecurityGroupFolder removes the SecurityGroups and folders in it, and needs the authorization to remove each group. `SKSConfiguration(config)`, an option of `EnableSecurityKeyPush`: the PubSub configuration whose SecurityKeyServices name the SKS, for a runtime other than that of the server. The Methods of SecurityGroups and folders have the RolePermissions of AddSecurityGroup (SecurityKeyServerAdmin) on every Object.
- server: SupportedSecurityPolicyUris of PublishSubscribe.SecurityGroups (`i=25439`) with `EnableSecurityKeyService`: "The Property shall be provided at the root SecurityGroupFolder. The default SecurityPolicyUri is the first array element" (OPC 10000-14 §8.5.1).
- pubsub/security and the new package `pubsub/sksstore`: the SecurityGroups of a KeyService and the push targets of a KeyPusher survive a restart, opt in (`OpenKeyService`, `KeyPusherConfig.Store`; the interfaces `SecurityGroupStore` and `PushTargetStore` with `StoredGroup` and `StoredTarget`; `sksstore.OpenDir`, `sksstore.Open`). Each change is durable before it is made; one the store refuses is `Bad_InternalError` and changes nothing. The store has no keys: restored groups have new keys with SecurityTokenIds beyond those they had, as after InvalidateKeys (OPC 10000-14 §8.4.2), and the push targets get them at once. `docs/pubsub.md`, SKS persistence.
- server: ReferenceSecurityGroup and ReferencePushTarget of CloseAndUpdate and `UpdatePubSubConfiguration` (OPC 10000-14 §6.2.12.2, §6.2.12.3, §9.1.3.7.2) on a server with `EnableSecurityKeyService` and `SKSKeyPusher`. Removals first, then SecurityGroups, then push targets; the Name (or SecurityGroupId) and the ApplicationUri are the keys; ElementMatch is `Bad_InvalidArgument`. Another SecurityPolicyUri or KeyLifetime invalidates the keys (§6.2.12.2); an added or modified push target gets its first push (§8.6.2). Each element needs the Operations, the channel and the AccessController decision of the Methods that make the change. The update is undone when a later part of it fails, and by `Revert`. Without the service or a KeyPusher the result is `Bad_NotSupported`.
- server: the PubSubConfiguration file has the SecurityGroups (without keys), PubSubKeyPushTargets (without identities), DefaultSecurityKeyServices and ConfigurationProperties. The last two are applied as §9.1.3.7.6 says, are the values of the Properties of PublishSubscribe, and are kept by `WithPubSubStore`. `Server.PubSubDefaultSecurityKeyServices` and `sks.PullerOptions.DefaultSecurityKeyServices`: the SKS of the groups without SecurityKeyServices (§6.2.12.4), for the pull and for the caller check of SetSecurityKeys (§9.1.3.3).
- server: `WithPubSubDefaultSecurityKeyServices` and `WithPubSubConfigurationProperties`, the top-level fields of the PubSub configuration a server starts with (OPC 10000-14 §6.2.12.4), until CloseAndUpdate changes them (§9.1.3.7.6) or `WithPubSubStore` restores a configuration. The first checks the ApplicationUri, ApplicationType and SecurityMode of Table 40 (§6.2.5.4).
- pubsub/security: `KeyService.UpdateConfiguration` with `ConfigurationUpdate` changes SecurityGroups and push targets as one and returns its undo; `ErrConfigurationChanged`, `CheckSecurityGroup`, `KeyPusher.CheckPushTarget` and `GroupEvent.Modified`.
- pubsub/security and server: the RolePermissions and GroupProperties of a SecurityGroup and the PushTargetProperties of a push target (OPC 10000-14 §6.2.12.2, §6.2.12.3), in the PubSubConfiguration file, `SecurityGroupConfig.RolePermissions`, `SecurityGroupConfig.GroupProperties` and `PushTarget.Properties`. "If the user used to call this Method does not have the Call Permission set for the RolePermissions parameter" GetSecurityKeys is `Bad_UserAccessDenied` (§8.3.2), next to the Authorizer, which they do not replace: `KeyService.Authorize` checks both. A property with the name of a credential is not in the file. `pubsub/sksstore` keeps them with the URIs of their namespaces (`Options.Namespaces`, `ErrNamespace`).
- pubsub and server: the KeyCredentials of brokers (OPC 10000-14 §6.4.2.2, OPC 10000-12 §8.6.5), selected by the ResourceUri and AuthenticationProfileUri of a connection: `server.WithKeyCredentials`, with a KeyCredentialConfigurationType Object for each (no secret, no CredentialId), `Server.SetKeyCredential`, and `pubsub.WithKeyCredentials` for a runtime without a server. A credential is sent to the brokers of its EndpointUrls only. mqtt-username and amqp-sasl-plain; a connection without one that fits stays in the Error state. The ServiceStatus Property has the result of the last time a connection was opened with it (`pubsub.KeyCredential.OnAttempt`).
- server: the push model of KeyCredentials (OPC 10000-12 §8.6): `server.WithManagedKeyCredentials` serves CreateCredential, UpdateCredential and DeleteCredential for the SecurityAdmin role over an encrypted channel, with the audit events of §8.6.9 and §8.6.10 without the secret. GetEncryptingKey (§8.6.6) gives the certificate of the server or an ephemeral key, and UpdateCredential takes a secret that is encrypted for it (§8.6.7, §8.5.6, OPC 10000-4 §7.40.2.4, §7.40.2.5), under the SecurityPolicies of the endpoints; the signing certificate of an EccEncryptedSecret has to be one the server trusts. `uamethod` has the contracts of KeyCredentialConfigurationFolderType and KeyCredentialConfigurationType. The RolePermissions of the audit EventTypes keep the events to SecurityAdmin, with any AccessController.
- gds: the client of the push model of KeyCredentials (OPC 10000-12 §8.6): `Client.CreateKeyCredential`, `Client.UpdateKeyCredential`, `Client.DeleteKeyCredential`, `KeyCredentialUpdate`, `Client.GetEncryptingKey` and `EncryptingKey.Encrypt`; `KeyCredentialConfiguration`. With `KeyCredentialUpdate.Encrypt` a secret that cannot be encrypted is not sent.
- pubsub: the credentials of single queues (OPC 10000-14 §6.4.2.3, §6.4.2.5, §6.4.2.6): the queues of a WriterGroup, DataSetWriter or DataSetReader with a ResourceUri or AuthenticationProfileUri of its own have a transport that authenticates with the KeyCredential it selects. A connection whose queues all have one, and that has none itself, is not opened without credentials (§6.4.2.2.1). The ActionRequests of a WriterGroup are received and their responses sent with its credentials, and a request that arrives with others is not for it; the ActionMetaData have those of the DataSetWriter for its MetaDataQueueName.
- pubsub/sks: `EndpointDialer.KeyCredentials`, the user name and password of an SKS whose UserIdentityTokens have USERNAME, from the KeyCredential whose ResourceUri is its ApplicationUri (OPC 10000-14 §6.2.5.4 Table 40), over SignAndEncrypt and to its EndpointUrls only; `ErrKeyCredential`. `Server.KeyCredentials` is the lookup of a server. `pubsub.ProfileUserNamePassword`, `pubsub.KeyCredential.IsFor`.
- server/pubsubstore: the record `top`, the DefaultSecurityKeyServices, ConfigurationProperties and ConfigurationVersion, where there are any.
- uamethod: the contracts of SecurityGroupType, `SecurityGroupTypeInvalidateKeys`, `SecurityGroupTypeForceKeyRotation`, `CallSecurityGroupTypeInvalidateKeys` and `CallSecurityGroupTypeForceKeyRotation`.

- pubsub: the fixed layout of UADP NetworkMessages (OPC 10000-14 §6.3.1.3, §6.3.1.4, A.2.1), in `docs/pubsub.md`, "Distribution and fixed layout". The ConfiguredSize, NetworkMessageNumber and DataSetOffset of a DataSetWriter and the GroupVersion, NetworkMessageNumber and DataSetOffset of a DataSetReader are applied; a NetworkMessage without PayloadHeader carries several DataSetMessages, published and received ("the Subscriber must know the number and size of DataSetMessages from the DataSetReader configuration", §7.2.4.4.2 Table 154), with the security variants.
- pubsub/transport/udp: `DefaultPort`, `ParseURL`, `Multicast`, `Broadcast` and `Conn.Unicast`; broadcast addresses; the Address of a WriterGroup (OPC 10000-14 §6.4.1.3.4, §7.3.2), in `docs/pubsub.md`, "UDP addresses".
- server: `IssuedTokenOwner` and `WithIssuedTokenOwner`, the owner of an issued token, the ClientUserId of its session (OPC 10000-5 §6.4.3). A JWT announced with `WithIssuedTokenPolicy(IssuedTokenTypeJWT, …)` needs none. See the behaviour changes.
- pubsub/uadp: `MessagePosition` and `DecodeOptions.Layout` for the DataSetMessages of a NetworkMessage without PayloadHeader, and `DecodeOptions.MessageError` for the DataSetMessages of a NetworkMessage that cannot be decoded; `MessageSize`, `Overhead`, `MaxMessages` and `MaxPayloadSize`. pubsub/message: `DataSetMessage.ConfiguredSize` and `DataSetMessage.DataSetOffset`, which `uadp.Encode` and `uadp.EncodeChunks` apply.
- pubsub/uadp: the RawData field encoding with its padding, default values and restrictions (OPC 10000-14 §7.2.4.5.11, §6.2.4.2 Table 34), in `docs/pubsub.md`, "RawData"; `CheckRawData` and `ErrRawData` tell whether DataSetMetaData meets the restrictions. pubsub: `Field.MaxStringLength` and `Field.MaxArrayLength`. server: the `FieldMetaData` of a published Variable has its ArrayDimensions and the MaxStringLength of its Property.
- pubsub: the timing of a UADP WriterGroup inside its PublishingInterval (OPC 10000-14 §6.3.1.1.1, §6.3.1.1.5, §6.3.1.1.6), in `docs/pubsub.md`, "Timing in the PublishingInterval": every element of PublishingOffset, SamplingOffset, PublishingIntervals aligned to the system clock. The DataSetClassId filter of a DataSetReader (§6.3.1.4.4) is applied.
- pubsub: a WriterGroup or DataSetReader with a HeaderLayoutUri of OPC 10000-14 Annex A is checked against the layout (§6.2.6.6, §6.2.9.8).
- server: `Server.ReportEvent` reports one event at the Server Object ("All Events of the Server shall be accessible subscribing to the Events of the Server Object", OPC 10000-5 §8.3.2), at the notifiers given and at those that refer to them with HasNotifier (OPC 10000-3 §7.18), once at each and with one EventId, Time and ReceiveTime.
- uafx/fxserver: with auditing on, an AuditClientUpdateMethodResultEventType event (OPC 10000-5 §6.4.37) for every EstablishConnections call of the ConnectionManager ("the ConnectionManager shall generate an Event of AuditClientUpdateMethodResultEventType for all calls of the EstablishConnections Method and shall pass the AuditEntryId as part of the Method invocation", OPC 10000-81 §6.7.3.2) and every CloseConnections call, in `docs/uafx.md`, "Audit events of the calls". No argument of these Methods is for a key, a password or a private key.
- uafx/fxserver: a CloseConnectionErrorEventType event (OPC 10000-81 §8.11) for every error a CloseConnections call returned; with the ConnectionManagerLog it is one record, with a GroupingId.
- uafx/fxcm: `Event.Time`, `AuditEntryID`, `ServerURI`, `Namespaces`, `ObjectID`, `MethodID`, `InputArguments` and `OutputArguments` of an `EventCall`, `Event.Failures` of an `EventCall` of CloseConnections, and `RunFailure.Node`.
- server: `WithIssuedTokenExpiry` and `IssuedTokenExpiry`, when an issued token that is no JWT expires, and `WithIdentityExpiryDelay`, how long after the expiration of its token a session keeps the identity. See the behaviour changes.
- uapolicy: `EncryptRSASecret`, `DecryptRSASecret` and `IsRSASecret`, the RsaEncryptedSecret of OPC 10000-4 §7.40.2.4; uasc: `SecureChannel.EncryptIssuedToken`.
- pubsub: the Force key reset bit (OPC 10000-14 §7.2.4.4.2 Table 154) of a received DataSetMessage or Action message makes the Subscriber fetch keys, after the verification of the signature and the MessageNonce check: `security.KeyRequester`, implemented by `sks.KeySource` (`RequestKeys`, at most one fetch per MinRetry). A Publisher does not set it (LIMITATIONS.md).
- server: `ErrConditionSeverity`, the error of `AddCondition` and the `Condition` updates for a Severity that is not "from 1 to 1000" (OPC 10000-5 §6.4.2).
- server: the audit events of certificate management (OPC 10000-12), with auditing on: CertificateUpdateRequestedAuditEventType (§7.10.26, with a null PrivateKey) and CertificateUpdatedAuditEventType (§7.10.27) of push management, and TrustListUpdateRequestedAuditEventType (§7.8.2.12) and TrustListUpdatedAuditEventType (§7.8.2.13) of its TrustLists and of those of `ServeTrustList`, the TrustLists of `gdsserver` among them. There was none of them.
- server: `AllowInvalidUserTokenPadding` accepts a password in the legacy format whose padding is not zero ("Administrators shall be able to configure Servers to accept UserIdentityTokens with invalid padding", OPC 10000-4 §7.40.2.2).
- server: `EventSourceAccessController` (`CheckReceiveEventsFrom`), an `AccessController` that decides which sessions receive an event by its EventType and its SourceNode (OPC 10000-3 §8.55); the `RBACAccessController` implements it. The `AccessController` interface and `EventAccessController` are unchanged.
- server: `ImportNodeSetXML` imports the UAView nodes of a NodeSet, with ContainsNoLoops, EventNotifier and their References (OPC 10000-3 §5.4); they were left out. The view of a Browse request is evaluated, see below.
- server: `AttributeAccessController`, an optional interface of an `AccessController` that is asked for the Attributes other than the Value with their AttributeId, and `RBACAccessController.Attributes`, the checks of the RolePermissions as one (OPC 10000-3 §8.55).
- server: `TrustListConfig.Purpose`, the Purpose of the certificate group of a TrustList of `ServeTrustList` (OPC 10000-12 §7.8.3.1). With ApplicationCertificateType CloseAndUpdate and AddCertificate validate its certificates; `gds/gdsserver` sets it for its DefaultApplicationGroup.
- server: `PushManagement.OnReset`, called after a ResetToServerDefaults, for the application to restart the server.
- pubsub: the Address of a DataSetReader (`DatagramDataSetReaderTransportDataType`), which "overwrites the Address on the PubSubConnection" (OPC 10000-14 §6.4.1.6.1): the reader takes DataSetMessages from that address only. An Address that cannot be opened puts the readers in Error until it is. A UDP address another connection receives from is refused (§7.3.2.1 to §7.3.2.3).
- pubsub/jsonmsg: the UaTypeId of the VerboseEncoding is left out, and added by the decoder, with a DataSetMetaData that has its own Namespaces (OPC 10000-14 §6.2.3.2.2, OPC 10000-5 §12.31) and for a Go type known by the DefaultEncodingId of its StructureDescription only (§7.2.5.4.2).
- server: Views. Browse, BrowseNext, QueryFirst and QueryNext evaluate the view of the request (OPC 10000-4 §5.9.2, §7.44, B.2.2) and the filter operator InView the View of its operand (§7.7.3): the Nodes of a View are those that forward hierarchical References lead to from it (OPC 10000-3 §5.4).
- server: AddNodes takes the NodeAttributes of all NodeClasses and GenericAttributes (OPC 10000-4 §7.24.2 to §7.24.10), adds the HasTypeDefinition Reference and takes a ReferenceType of any namespace. AddReferences adds References to Nodes of other servers, by TargetServerUri or ServerIndex, and adds the URIs to the ServerArray (§5.8.3, OPC 10000-5 §6.3.1), at most 1000; DeleteReferences deletes them.
- server: `HistoryAccessController` (`CheckReadHistory`, `CheckUpdateHistory`), an optional interface of an `AccessController` that is asked for the history of a node with the permission it needs, and `RBACAccessController.History`, the checks of the RolePermissions as one (OPC 10000-3 §8.55). See Behaviour changes.
- server: `ImportNodeSetXML` takes a ReferenceType given by its NodeId without an Alias that is not of the NodeSet itself (OPC 10000-6 §F.4); the import failed.
- server: TranslateBrowsePathsToNodeIds and the RelativePaths of a Query and of filters follow the References to and from the Nodes of a `MapNamespace` or another `NameSpace` without Nodes (OPC 10000-4 §7.30).
- server: `ProcessedIntervalReader`, an optional interface of a `ProcessedHistoryReader` that calculates some of the intervals of a read, for the continuation points of a processed read (OPC 10000-11 §6.5.4.2); the `Historian` has it. `server/aggregate`: `ValuesAt`, the values at given times, stored or Interpolated (OPC 10000-11 §6.5.5.2).
- server: `Server.AuditRefusedCalls` with `RefusedCallReport`, the audit events of the calls of a Method that the Call service refuses before its handler runs, and `Server.RegisterAuditedMethod`, a Method with an AuditUpdateMethodEventType event for every call, whose arguments a function can make null ("for both successful and failed service invocations", OPC 10000-4 §6.5.9).
- server: the ConfigurationVersion Property of the NamespaceMetadata (OPC 10000-5 §6.3.13) of a namespace with a Variable whose AccessLevelEx has the Constant bit; each change of the Value of such a Variable changes it (OPC 10000-3 §8.58).
- server: the NoSubDataTypes, NonVolatile and Constant bits of AccessLevelEx (OPC 10000-3 §8.58), set by the application or by the AccessLevel of a NodeSet, "specified as AccessLevelEx" (OPC 10000-6 §F.8).
- ua: `RegisterEnumInfo`, with `EnumInfo` and `EnumValue`, registers an Enumeration, with the names the VerboseEncoding and XML write, or an OptionSet (OPC 10000-6 §5.3.3, §5.4.4.2); those of `uafx` are registered, generated from its NodeSets (`uafx/enums_gen.go`).
- ua: structures with optional fields and unions in JSON and XML (OPC 10000-6 §5.3.6, §5.3.7, §5.4.7, §5.4.8). The option `optional` of the struct tag, `opcua:"Name,optional"`, marks an optional field, `DataTypeInfo.Union` a union; `EncodeJSON` and `EncodeXML` write the EncodingMask and the SwitchField, the decoders read and check them. A pointer to a simple type, such as `*int32`, is decoded; it was encoded only. The structures of `uafx` have both, generated by `cmd/uafx`.
- pubsub: `WithNamespaceArray(func() []string)`, the NamespaceArray of the NodeIds and QualifiedNames in JSON messages (OPC 10000-6 §5.4.2.10, §5.4.2.14, OPC 10000-14 §6.2.3.2.2). The runtime of `server.WithPubSub` has the one of the server.
- server: `FileObject.RegisterFileMethod(objectID, methodID, name, handler)` registers a Method of FileType of a file from `Server.NewFile`, with the audit events of the Methods that write it.
- uafx/fxserver: the Variables SecurityKeyServer, SecurityGroups and PubSubKeyPushTargets of a ConnectionConfigurationSet (OPC 10000-81 §6.8.2 Table 89, Optional), for a set whose SecurityKeyServer is not null. Address, SecurityPolicyUri and ServerUri of the SecurityKeyServer are SelectionLists (§9.3.2 Table 122), written as the others of the set; the value of SecurityKeyServer has their values. UsePushModel and the two arrays are read-only. Library interpretation: the properties of a SecurityGroup and of a push target are shown with their keys and null values, as they may hold a secret of the vendor and no clause restricts who reads the Variables.
- ua: `Buffer.KeepForeignTypes` and `ExtensionObject.DecodeForeign`, which leave the ExtensionObjects of other namespaces in a message encoded until their TypeIds are mapped to the NamespaceIndexes here (OPC 10000-14 §6.2.3.2.2).
- pubsub/uadp: `NamespaceArray` of `EncodeOptions` and `DecodeOptions`, the namespaces of the NamespaceIndexes of the fields, which are mapped from and to the Namespaces of the DataSetMetaData (OPC 10000-14 §6.2.3.2.2).
- server: `Historian` deletes modified values: a DeleteRawModified with `isDeleteModified` removes the modifications whose values are in the time domain, as ReadModified returns them, and no raw value; `Bad_NoData` when there is none (OPC 10000-11 §6.9.5.3). It was `Bad_HistoryOperationUnsupported`.
- server: `EventHistoryFields`, optionally implemented by an `EventHistoryProvider`: the fields it stores of the events of an EventType (OPC 10000-11 §5.4.2, §6.9.4.2).
- ua: structures with a field of an abstract DataType or that allows subtypes in JSON and XML (OPC 10000-6 §5.1.7, §5.1.8): the option `subtypes` of the `opcua` tag makes a field of an interface, a pointer to a structure or a slice of those an ExtensionObject; `DataTypeInfo.NamespaceURI` gives the NodeIds of a type whose NamespaceIndex depends on the server, written as `nsu=` (§5.1.12).
- uafx: the JSON and XML encodings decode the fields of an abstract DataType (`ConnectionConfigurationSetConf`, `AutomationComponentConfigurationConf`).
- uafx/fxcm: `LocalSKS` applies the RolePermissions, GroupProperties and SecurityGroupFolder of the SecurityGroups of a set (OPC 10000-14 §6.2.12.2, §8.3.2; OPC 10000-81 E.5); they were `Bad_NotSupported`, and still are with `RemoteSKS`, whose AddSecurityGroup has no argument for the first two (§8.5.2), and with a `SecurityKeyServer` that does not implement `SecurityGroupOptions`. The RolePermissions only restrict who gets the keys.
- uafx/fxcm: `RemoteSKS` adds a SecurityGroup or push target to its SecurityGroupFolder or PushTargetFolder (OPC 10000-14 §6.2.12.2, §6.2.12.3, §8.5.1, §8.7.1) if the SKS has the folder, which was `Bad_NotSupported`; it adds and removes no folders, as their removal takes what others added to them (§8.5.5, §8.7.5). `LocalSKS` applies the PushTargetFolder and the PushTargetProperties. See [docs/uafx.md](docs/uafx.md#the-securitykeyserver-of-a-set).
- `opcua.DynamicTypeDecoding` decodes the JSON bodies of a server with the UA JSON mappings (OPC 10000-6 §5.4.2.16, §5.4.6 to §5.4.8), and `ua.WithDynamicTypes` those `ua.DecodeJSON` reads; `uasc.Config.JSONTypes` is the hook. Such a response was refused, as it still is without the option or with a DataType that cannot be resolved. The UaTypeId is the DataType ("This is the NodeId of a DataType Node", Table 40): the decoded value has the TypeId of the Default Binary encoding (OPC 10000-3 §8.48). ua: a Decimal in the JSON of a Variant (§5.4.3) is decoded, with and without the option.
- ua: `WithDataTypeEncodings(DataTypeEncodings)`, the DataTypes and DataTypeEncodings (OPC 10000-3 §5.8.3) with which `EncodeJSON` writes, and `DecodeJSON` reads, the UaTypeId of the types without a registered DataTypeID (OPC 10000-6 §5.4.2.16). uasc: `JSONCodec` with `Encode` and `Decode`, the JSON messages with these `Encodings`, and `Config.JSONEncodings` for a client SecureChannel. pubsub: `WithDataTypeEncodings`; pubsub/jsonmsg: `EncodeOptions.Encodings` and `DecodeOptions.Encodings`. The server, its PubSub runtime and the client (with the types it loaded) set them. `ua.DynamicTypes.DecodeExtensionObject` and `Client.DecodeExtensionObjects` decode a body whose TypeId is the DataType, as a JSON message has it.
- pubsub: `PubSub.DiscoverConnections(ctx, ConnectionProbe{...})` asks a Publisher for its PubSubConnections on the discovery channel of a UADP datagram connection and returns the PubSubConnectionDataTypes it announces, with their WriterGroups and DataSetWriters if asked for (OPC 10000-14 §7.2.4.6.8, §7.2.4.6.12.2, §7.2.4.6.12.4 Table 182), with the security the ConnectionProbe asks for. Nothing of it is applied to the runtime. The mandatory unit PubSub Parameters Discovery Extended of the Subscriber UDP UADP Periodic Fixed 2022 Profile is evidenced with it. See [docs/pubsub.md](docs/pubsub.md#uadp-discovery).
- client, server: `IssuerCertificates(certs...)` sends the issuers of the application instance certificates after them, in GetEndpoints, OpenSecureChannel and CreateSession (OPC 10000-6 §6.2.6, "applications have the option of including a partial or complete chain whenever they pass a Certificate"), so that a peer whose lists have only one CA of the chain can validate it (OPC 10000-4 §6.1.3). Off by default: open62541 1.5.10 and async-opcua 0.19.0 clients cannot connect to a server that sends issuers. An OpenSecureChannel message carries as many as fit its chunk (§6.7.2.3, MaxSenderCertificateSize). Thumbprints and signatures stay those of the certificate (OPC 10000-4 §6.1.8). With `WithPushManagement` the server also takes the CA certificates of the trust list of the DefaultApplicationGroup, in which the issuers of a certificate of UpdateCertificate "are already required to be" (OPC 10000-12 §7.10.5; its IssuerCertificates stay ignored).
- uapolicy: `CertificateChain(certificate, issuers)`, a certificate followed by its issuers (OPC 10000-6 §6.2.6). uasc: `Config.Certificate`, `Config.LocalIdentity` and `SecureChannel.LocalCertificate` may have such a chain.
- client: `MonitorServerState(interval, handler)`, opt in, reads the ServerStatus of a connected client every interval (OPC 10000-4 §6.7, the ConformanceUnit Session Client Detect Shutdown) and calls the handler with a `ServerStateEvent` when the State changes. In the state Shutdown ("an indication to Clients connected to the Server to orderly disconnect from the Server", OPC 10000-5 §12.6) the client goes to `Disconnected` and closes its session and secure channel. With `AutoReconnect` it comes back after SecondsTillShutdown, at most five minutes, then in longer and longer intervals up to 30 s ("slow retry logic", §6.3.1), with a new session to which its subscriptions are transferred or in which they are created again. In any other state, Failed included, it stays connected ("The recovery procedure from this situation is vendor-specific", §12.6). Without the option nothing changes. See [docs/client-guide.md](docs/client-guide.md#server-state).
- client: `WaitForEstimatedReturnTime(limit)`, opt in, reads the EstimatedReturnTime of the server with its state and makes the reconnect wait for it, up to the limit, after the client left a server in Shutdown or lost the connection to a server that announced one ("This time can be used to trigger the Client to start its reconnect logic with some delay", OPC 10000-5 §6.3.1; the ConformanceUnit Base Info Client Estimated Return Time). It includes `MonitorServerState`.
- client: `Client.Cancel(ctx, requestHandle)`, the Cancel service (OPC 10000-4 §5.7.5, the ConformanceUnit Session Client Cancel), and `WithRequestHandle(ctx)`, a context whose requests have a requestHandle of their own ("This Client defined handle can be used to cancel the request", §7.32), which it returns. The requests of one context are cancelled together; a cancelled request fails with `Bad_RequestCancelledByClient` and is not retried by the `RetryPolicy`. See [docs/client-guide.md](docs/client-guide.md#cancelling-a-request).
- client: `Client.Impersonate(ctx, auth...)` changes the user of the session with an ActivateSession (OPC 10000-4 §5.7.3.1, the ConformanceUnit Session Client Impersonate). The session and its subscriptions stay; the new identity, given with the Auth options of `NewClient`, is the one a reconnect activates, in a new session too. The session keeps its identity when the server refuses the new one. Without a usable response, which identity the session has is unknown: the connection is handled as lost and the reconnect goes back to the old one. A secret that an ECC policy protects gets its ephemeral key with one more activation of the old identity when the session has none (OPC 10000-6 §6.8.2). See [docs/client-guide.md](docs/client-guide.md#changing-the-user).
- uasc: `SecureChannel.NewSessionUserTokenSignatureWithKey`, the UserTokenSignature with the key of a user certificate that is not the one of the channel's configuration.
- pubsub: `WithDefaultPublisherID` and `PubSub.DefaultPublisherID`, the default PublisherId of the application (OPC 10000-14 §6.2.7.1), which the runtime creates with the MAC address of a network interface if it is not set. `server.WithPubSub` gives the runtime that of the server (MAC address and port, else from the ApplicationUri), and the DefaultDatagramPublisherId Property of the PublishSubscribe Object (§9.1.3.2) has its value. `ConnectionProbe.PublisherID` may be it or the PublisherId of one of the PubSubConnections.
- pubsub: `PubSub.PublisherID` returns the PublisherId of a PubSubConnection, also when it is the default one.
- pubsub: cyclic PubSubConnection announcements, for a PubSubConnection with a DiscoveryAnnounceRate (OPC 10000-14 §6.4.1.2.3, "the interval in seconds used for cyclic sending of discovery announcement messages related to this connection"; §7.2.4.6.1, §7.2.4.6.8). The default 0 is none, as before. They are announcements of the application, with its default PublisherId and SequenceNumbers, in the discovery domain of the connection, without ReaderGroups, WriterGroups, DataSetWriters and properties, and have the MinInterval, Rate and chunking of the answers to probes. Each connection of a domain is announced at its own rate, and those due together in one announcement: a library interpretation, as Part 14 does not say what several rates mean. See [docs/pubsub.md](docs/pubsub.md#uadp-discovery).
- client: `NewNetworkBrowser` finds the servers that announce themselves with mDNS, for a client without a Local Discovery Server with the MulticastExtension (OPC 10000-12 §4.3.4, Annex C, the ConformanceUnit Discovery Client Find Servers on Network using mDNS): `NetworkBrowser.Servers` is the table of their opc.tcp and opc.wss DiscoveryUrls and capabilities. See [docs/client-guide.md](docs/client-guide.md#discovery-servers).

### Changed

- Interop: opcua-interop v0.22.1, with node-opcua 2.189.0 (was 2.187.32). Its adapters show the fields of the structures their stack decoded, its UA-.NETStandard client selects the UA JSON endpoints (`--transport-encoding json`), its UA-.NETStandard server shows the State of its PubSub components, and its node-opcua client checks the server certificate against its trust list.
- server: a HistoryRead `ReadProcessedDetails` reads `aggregateType[i]` for node `i` (Part 11 §6.5.4.2); it read the first Aggregate for every node.
- uafx/fxcm: the ConnectionConfigurationSets are copied and stored without the former workaround for CommunicationLinks with a RawBody. The stored bytes are the same.
- server: for a provider without `ProcessedHistoryReader` the server calculates the Aggregates from `ReadRaw`, over one ProcessingInterval beyond the request on each side, following the provider's continuation points.
- client: `HistoryReadProcessed` asks for source timestamps (TimestampsToReturn Source, Part 13 §5.4.3.1); it asked for Both.
- The TrustList objects of push management and `ServeTrustList`, the
  PubSubConfiguration file and `fxserver`'s ConnectionManagerConfiguration
  use `server.FileObject` for their FileType Methods; `gds.ReadTrustList`,
  `gds.WriteTrustList`, `remote.ReadConfiguration` and
  `remote.UpdateConfiguration` use `filetransfer` (their errors stay
  `*gds.Error` and `*remote.Error`).
- `opcua.DynamicTypeDecoding(true)`: the values of `Read` (`ReadValue`, `ReadValues`, `Node.Value`), the output arguments of `Call` and `CallMethod`, the results of `HistoryReadRawModified`, `HistoryReadProcessed`, `HistoryReadAtTime` and `HistoryReadEvent` and the data changes and events of subscriptions hold, for a binary ExtensionObject of a type without a registered Go type, a `*ua.DynamicStructure` decoded with the StructureDefinition of its DataType (OPC 10000-3 §5.8.3, §8.48 to §8.52). The client finds the DataType of the encoding by its inverse HasEncoding Reference and reads the DataTypeDefinition, BrowseName and IsAbstract of it and of the DataTypes of its fields, and the supertypes of the DataTypes without a StructureDefinition to find their built-in type (Part 3 §5.8.2), in Reads of 30 operations and Browses of 10 nodes (below MaxNodesPerRead and MaxNodesPerBrowse, Part 5 §6.3.11, of the go-opcua server). The DataTypes are kept by namespace URI for the lifetime of the client, and given the indexes of the current namespace table; "the content of this Attribute shall not be changed once it had been provided to Clients" (§5.8.4). An encoding the server cannot resolve is not asked again until the namespace table changes; a failed request is tried again with the next value. A registered Go type comes first, also for a field. A value that cannot be decoded keeps its `RawBody`, and the call does not fail; a Read result that is decoded keeps the status of the server instead of `StatusBadDataTypeIDUnknown`.
- `Client.LoadDataTypes`, `Client.DecodeExtensionObjects` and `Client.DynamicTypes`: resolve DataTypes, decode values on request (also without the option), and make values to write or pass to a Method (`DynamicTypes().New(dataTypeID)`, `Set`, `ua.NewExtensionObject(v)`).
- `ua.DynamicTypes`, `ua.DynamicType`, `ua.DynamicStructure`, `ua.DynamicMatrix` and `ua.UndecodedBody`: the OPC UA Binary codec of a StructureDefinition, for use without a client. Structures (OPC 10000-6 §5.2.6, a nil field is its default value), optional fields with the UInt32 EncodingMask (§5.2.7; bits of no optional field are an error), Unions with the UInt32 SwitchField (§5.2.8; a value beyond the fields is an error), the subtyped values of Table F.13 (a Structure in an ExtensionObject, any other DataType in a Variant), arrays and inline matrices (§5.2.5, Table 28), Enumerations as Int32 (§5.2.4), OptionSets of a UInteger and of the OptionSet Structure, simple DataTypes as their built-in type, Number, Integer, UInteger and BaseDataType in a Variant (§5.1.6), Structure and Decimal in an ExtensionObject (§5.1.7, §5.1.10), nested ExtensionObjects of the set. Every array length is checked against the remaining input before the slice is allocated, nesting is bounded by `ua.MaxBinaryNestingDepth`, and a body must be consumed to its end. An ExtensionObject in a field that nothing decodes keeps its body as a `[]byte` Value, so that the Structure encodes back unchanged.
- The JSON and XML encoders write a `*ua.DynamicStructure` as a binary body (OPC 10000-6 §5.4.2.16, §5.3.1.16), and `ua.ExtensionObjectTypeID` gives its DefaultEncodingId.
- Not supported by the dynamic decoding: a DataTypeDictionary (OPC 10000-5 Annex D) and JSON-encoded bodies of the UA JSON transports (the JSON decoder fails on an ExtensionObject of an unknown type with a JSON body, as before). Both are in LIMITATIONS.md.

- client: `SessionKeepAlive(d)`, the session keep-alive. When the session of a client that `Connect` connected has had no request for half the revised session timeout, or for `d` when that is shorter, the client reads the State of the ServerStatus (`i=2259`). "Clients shall be prepared to submit requests in a timely manner to prevent the Session from closing automatically" (OPC 10000-4 §5.7.2.1), and without a Subscription "the connection can be monitored by periodically reading the State Variable" (Part 4 §6.7). Every request of the session counts, Publish requests too. A keep-alive without response within the `RequestTimeout` (`Bad_Timeout`), or answered with `Bad_SessionClosed`, which a server returns to the outstanding requests of a session it terminates (§5.7.2.1), is handled as a lost connection: `Disconnected`, then with `AutoReconnect` the recovery of a broken connection. Any other answer changes nothing. `SessionKeepAlive(0)` turns it off, a negative interval is an error, and an interval at or above the revised session timeout is replaced by half of it. Neither clause says when to send the request or what to do when it fails; that is this client's design (docs/client-guide.md, Session keep-alive).
- server: GeneralModelChangeEvents (Part 3 §9.32, Part 5 §6.4.32) for the AddNodes, DeleteNodes, AddReferences and DeleteReferences services and for the Go API (`NodeNameSpace.AddNode`, `DeleteNode`, `Node.AddRef`, `AddReference`, `AddObject`, `AddVariable`, `RemoveRef`), and for a change of the DataType of a Variable or VariableType by Write or `Node.SetAttribute`. "Only those Nodes of the AddressSpace having a NodeVersion shall trigger a ModelChangeEvent", and "every time a ModelChangeEvent is issued for a Node, its NodeVersion shall be changed" (Part 3 §9.32.2): the server increments the NodeVersion Property of each node it reports (Part 3 §5.5.1, §5.6.2) and reports no node without one. Each change is a ModelChangeStructureDataType with the verbs NodeAdded, NodeDeleted, ReferenceAdded, ReferenceDeleted and DataTypeChanged, both ends of a bidirectional Reference (Part 5 §12.16). The events go to the Server Object, with SourceName `Server` and Severity 1 (Part 3 §9.32.3, Part 5 §6.4.31). Our choices: a service request, or a call of the Go API, is one event with each node once and its verbs ORed (the compression of Part 3 §9.32.4, §9.32.7); a node added or deleted keeps its NodeVersion; a NodeVersion is a decimal counter; a change of the ValueRank or ArrayDimensions of a Variable, which changes its NodeVersion (Part 3 §5.6.2) but has no verb, is a BaseModelChangeEvent without Changes; an import reports nothing.
- server: `NodeNameSpace.AddNodeVersion(n)` gives a node a NodeVersion Property, "0"; `WithNodeVersionOnAddNodes(true)` gives one to every node AddNodes adds (off by default), and DeleteNodes deletes it with its node.
- server: SemanticChangeEvents (Part 3 §9.33, Part 5 §6.4.33, §12.17): when the Value of a Property whose AccessLevel has the SemanticChange bit changes, by Write or `Node.SetAttribute`, the server reports the node owning the Property and sets the SemanticsChanged bit of the next data change Notification of each monitored item of that node (Part 3 §5.6.2, Part 4 §7.38.1); a Notification a full queue drops passes the bit on. The NodeVersion does not change (Part 3 §9.33.2).
- server: a NamespaceMetadata Object (Part 5 §6.3.13) in the Namespaces Object of the Server for every namespace of a `NodeNameSpace` that has none from its NodeSet, created at `Start` or, for a namespace added later, at once, with the NodeId `s=NamespaceMetadata` (numeric in the namespace of the session diagnostics, whose string NodeIds name sessions). It has the mandatory Properties, NamespaceVersion, NamespacePublicationDate and ModelVersion from the `Model` of the imported NodeSet (null without one), IsNamespaceSubset FALSE for a namespace of the program and TRUE for one an import added ("If the completeness is unknown, this Property shall be set to TRUE"), and the static NodeId Properties empty; the server fills the missing Properties of a NodeSet's own Object the same way.
- server: `Server.SetNamespaceDefaults(uri, NamespaceDefaults)` and `Server.NamespaceDefaults(uri)`: the DefaultRolePermissions, DefaultUserRolePermissions and DefaultAccessRestrictions of a namespace, published in its NamespaceMetadata Object and applied to its nodes without RolePermissions or AccessRestrictions of their own (Part 3 §4.9.3, §5.2.9 to §5.2.11): both under every `AccessController`. "The DefaultRolePermissions Property ... shall only be readable by administrators" (Part 3 §5.2.9): ConfigureAdmin and SecurityAdmin; DefaultUserRolePermissions is reduced to the roles of the session. A node imported with `HasNoPermissions` is exempt (Part 6 §F.3). Defaults other than empty ones are an error for a `MapNamespace`, whose nodes have no permissions.
- server: `WithRoleManagement(RoleManagement)` serves the RoleSet of OPC 10000-18 v1.05.06 (`Server.ServerCapabilities.RoleSet`, §4.3) from a configuration in memory, and `Server.RoleSet()` gives the application the same configuration (`Roles`, `Role`, `AddRole`, `RemoveRole`, `AddIdentity`, `RemoveIdentity`, `AddApplication`, `RemoveApplication`, `AddEndpoint`, `RemoveEndpoint`, `SetApplicationsExclude`, `SetEndpointsExclude`; the result codes of the Methods as errors). Opt in: without it nothing changes.
  - AddRole (§4.2.2) adds an Object of RoleType below the RoleSet with its six Properties and six Methods, in the namespace `RolesNamespaceURI`, with ApplicationsExclude and EndpointsExclude TRUE; `Bad_AlreadyExists` for a role that exists (a well-known name with the OPC UA namespace URI too), `Bad_InvalidArgument` for an empty name or a NamespaceUri outside the NamespaceArray, `Bad_NotSupported` past `MaxRoles` (default 64). RemoveRole (§4.2.3) removes it and "all Permissions associated with the Role": its RolePermissions on every node and in the DefaultRolePermissions of every namespace; a role of namespace 0 is `Bad_RequestNotAllowed`.
  - AddIdentity, RemoveIdentity, AddApplication, RemoveApplication, AddEndpoint and RemoveEndpoint (§4.4.5 to §4.4.10) and the Writes of ApplicationsExclude and EndpointsExclude (§4.4.1), with `Bad_InvalidArgument` for a rule of §4.4.3 that is not valid, `Bad_AlreadyExists`, `Bad_NotFound`, `Bad_ResourceUnavailable` past `MaxEntries` (default 256), `Bad_RequestNotAllowed` for Anonymous, AuthenticatedUser and TrustedApplication (§4.3) and for an Anonymous rule on SecurityAdmin, ConfigureAdmin or SecurityKeyServerAdmin (§4.4.1).
  - All of it needs an encrypted channel (`Bad_SecurityModeInsufficient`) and the SecurityAdmin role (`Bad_UserAccessDenied`), or what `RoleManagement.Authorizer` allows (§4.2.2).
  - At ActivateSession a session gets the roles of the RoleMapper, then the roles whose Identities, Applications and Endpoints it complies with (§4.4.1), each once, with the defaults of §4.3; a change of a role re-evaluates the roles of every active session at once ("the Role assignment to active Session shall be re-evaluated and applied", §4.4.1). The rules: UserName, Thumbprint (SHA-1 of the user certificate, Part 6 §3.1.1), X509Subject (§4.4.3 Table 10, the subject or the issuing CA of the user certificate), Application and TrustedApplication (a Client Certificate the server validated on a signed channel), Anonymous, AuthenticatedUser, and Role and GroupId from the `roles`, `groups` and `iss` claims of a JWT (Part 6 §6.5.2.3; `Bad_NotSupported` without `IssuedTokenTypeJWT`).
  - With auditing on, a change by a Role Method reports a RoleMappingRuleChangedAuditEventType event (§4.5), AddRole, RemoveRole and refused calls an AuditUpdateMethodEventType event.
- Package `uamethod`: the contracts of RoleSetType (AddRole, RemoveRole) and RoleType (AddIdentity, RemoveIdentity, AddApplication, RemoveApplication, AddEndpoint, RemoveEndpoint), generated into `uamethod/roles_gen.go` from the pinned NodeSet (OPC 10000-18 §4.2.2, §4.2.3, §4.4.5 to §4.4.10).
- Package `uamethod`: the contracts of TrustListType (OpenWithMasks, CloseAndUpdate, AddCertificate, RemoveCertificate; OPC 10000-12 §7.8.2.3, §7.8.2.5 to §7.8.2.7) in `uamethod/trustlist_gen.go`, and of PubSubConfigurationType (ReserveIds, CloseAndUpdate; OPC 10000-14 §9.1.3.7.5, §9.1.3.7.6) and PubSubKeyServiceType (GetSecurityKeys, GetSecurityGroup; §8.3.2, §8.3.3) in `uamethod/pubsub_gen.go`. The TrustList handlers of `ServeTrustList` and of push certificate management, ReserveIds and CloseAndUpdate of the PubSubConfiguration file, GetSecurityKeys and GetSecurityGroup of the SKS, and the clients `gds.Client.ReadTrustList`, `WriteTrustList`, `AddCertificate`, `RemoveCertificate`, `remote.Client.ReserveIDs`, `UpdateConfiguration` and `sks.GetSecurityKeys` use them in place of argument positions written by hand. `cmd/methods` takes the clause of a Documentation URL with an anchor (`Part12/7.8.2/#7.8.2.3`) and packs an array of NodeIds with the null NodeId for a nil element.
- Package `uamethod`: the contracts of ServerConfigurationType (UpdateCertificate, CreateSelfSignedCertificate, DeleteCertificate, GetCertificates, ApplyChanges, CreateSigningRequest, CancelChanges, GetRejectedList, ResetToServerDefaults; OPC 10000-12 §7.10.5 to §7.10.13) in `uamethod/serverconfig_gen.go`, and of SecurityGroupFolderType (AddSecurityGroup, RemoveSecurityGroup, AddSecurityGroupFolder, RemoveSecurityGroupFolder; OPC 10000-14 §8.5.2 to §8.5.5), PubSubKeyPushTargetType (ConnectSecurityGroups, DisconnectSecurityGroups, TriggerKeyUpdate; §8.6), PubSubKeyPushTargetFolderType (AddPushTarget, RemovePushTarget, AddPushTargetFolder, RemovePushTargetFolder; §8.7) and PublishSubscribeType (SetSecurityKeys, AddConnection, RemoveConnection; §9.1.3.3 to §9.1.3.5) in `uamethod/securitygroup_gen.go`. The push certificate management Methods of the server, AddSecurityGroup and RemoveSecurityGroup of the SKS, SetSecurityKeys of `EnableSecurityKeyPush`, and the clients `gds.Client.UpdateCertificate`, `CreateSigningRequest`, `CreateSelfSignedCertificate`, `DeleteCertificate`, `GetCertificates`, `GetRejectedList`, `sks.SetSecurityKeys` and the `fxcm.RemoteSKS` use them in place of argument positions written by hand. `cmd/methods` names the argument IpAddresses `IPAddresses`.
- Package `uamethod`: the contracts of the PubSub configuration model in `uamethod/pubsubmodel_gen.go`: DataSetFolderType (AddPublishedDataItems, AddPublishedEvents, AddPublishedDataItemsTemplate, AddPublishedEventsTemplate, RemovePublishedDataSet, AddDataSetFolder, RemoveDataSetFolder; OPC 10000-14 §9.1.4.5.2 to §9.1.4.5.8), PubSubConnectionType (AddWriterGroup, AddReaderGroup, RemoveGroup; §9.1.5.3 to §9.1.5.5), WriterGroupType (AddDataSetWriter, RemoveDataSetWriter; §9.1.6.4, §9.1.6.5), ReaderGroupType (AddDataSetReader, RemoveDataSetReader; §9.1.6.10, §9.1.6.11), PubSubStatusType (Enable, Disable; §9.1.10.2, §9.1.10.3) and PubSubDiagnosticsType (Reset; §9.1.11.3). The PubSub configuration Methods of the server (`WithPubSub`), AddConnection and RemoveConnection among them, and the `pubsub/remote` client use them in place of argument positions written by hand. AddPublishedEvents, AddPublishedEventsTemplate, AddDataSetFolder and RemoveDataSetFolder are contracts only.
- Package `rolemgmt`: the client of the RoleSet (`New`, `NewRoleSet`, `Roles`, `Role`, `AddRole`, `RemoveRole`) and of a role (`Config`, `AddIdentity`, `RemoveIdentity`, `AddApplication`, `RemoveApplication`, `AddEndpoint`, `RemoveEndpoint`, `SetApplicationsExclude`, `SetEndpointsExclude`).
- gds/gdsserver: the DirectoryType and CertificateDirectoryType Methods of the Directory unpack and pack their arguments with the contracts of `gds/gdsmethod`; their transactions and access checks are unchanged, their results for arguments of the wrong type are those of OPC 10000-4 (see Behaviour changes). `gds.PullClient` calls them with these contracts too; what it sends is unchanged.
- uafx, uafx/fxcm and uafx/fxserver: the Methods of the AutomationComponent, ControlGroups, ConfigurationData folders and ConnectionManager unpack and pack their arguments with the contracts of `uafx/fxmethod`, in the handlers and in the client functions, in place of argument positions and types written by hand. What a client sends is unchanged; the results of refused arguments are in Behaviour changes. An error of `uafx.DecodeEstablishConnectionsRequest` is also a `*uamethod.ArgumentError` with the argument and its StatusCode.
- uafx and uafx/fxserver: the Methods of the Locks of ControlGroups and ConnectionConfigurationSets, GetRecords of the logs and `uafx.GetRecords` use the contracts of `di/dimethod` and `uamethod` in place of argument code written by hand. The results of the Methods of the Locks over the wire are unchanged. `server`: the argument code of the PubSub configuration and alarm Methods takes the null values from `uamethod.Method.NullArguments`, with the same results.
- client: the errors for the key usage and the URI of a server certificate wrap `Bad_CertificateUseNotAllowed` and `Bad_CertificateUriInvalid` (OPC 10000-4 §6.1.3).
- server: the trust list of push management is validated by `internal/trustlist`, which the client shares; its results are the same.
- server: the alarm Methods unpack and pack their arguments with the contracts of `uamethod`, and their audit events are those of the AlwaysGeneratesEvent references of the Methods, in place of argument positions and a table written by hand. The client alarm calls pack their arguments with the contracts; what they send and the errors they return are unchanged.
- docs and comments: the clauses of OPC 10000-4 are cited by their 1.05 numbers (Discovery 5.5 to Subscription 5.14, common types 7.1 to 7.44, Query in Annex B.2), where part of them had the numbers of 1.04.
- The arguments of the Methods of the server, the GDS Directory and UAFX are checked in one place, `internal/methodargs`, against their generated contracts; `gds/gdsmethod`, `uafx/fxmethod` and `di/dimethod` pack theirs there as well. No exported API changes.
- The Transitions of the shelving and exclusive limit state machines (`server`) and the mandatory children that `uafx.Inspect` looks for are generated from the NodeSets by `cmd/methods`, in place of lists written by hand; they are the same ones.
- uafx/fxcm: the States and Transitions of ConnectionConfigurationSetStateMachineType, with their numbers, states and effects (OPC 10000-81 §6.9.2 Tables 91 to 93), are generated from the NodeSet by `cmd/methods` (`uafx/fxcm/statemachine_gen.go`).

### Behaviour changes

- client (specification fixes, OPC 10000-4 §5.7.2.2, §5.7.3.2: "This number shall have a length between 32 and 128 bytes inclusive. The Client shall check the length"; security): a ServerNonce of another length, in the response to CreateSession or ActivateSession, fails with Bad_NonceInvalid, where it was taken. On a channel with mode None, where nothing else uses it, it is checked when it protects a user token.
- client (a specification fix, OPC 10000-4 §7.41: with mode None "Clients shall not use UserTokenPolicies that require encryption" with ECC policies; security): a user name or issued token under an ECC policy on a channel with mode None is `errors.ErrInvalidSecurityConfig`, and `SecurityFromEndpoint` prefers another UserTokenPolicy with security.
- server (a specification fix, OPC 10000-4 §5.7.2.2: "If the SecurityMode is not None, the Server shall verify that this ApplicationInstanceCertificate is the same as the one it used to create the SecureChannel"; security): CreateSession on opc.tcp or opc.wss whose clientCertificate is not that of the SecureChannel is refused with `Bad_SecurityChecksFailed`, before a session exists; it was accepted when the validator accepted it. The issuers that may follow either certificate are not compared, and neither for ActivateSession on another channel ("the same Certificate", §5.7.3.1), where a client that sent its certificate with the issuers once and without them the other time was refused. On opc.https nothing is compared: the certificates of the channel "may be different" (§6.1.8).
- client (a specification fix, OPC 10000-4 §5.7.2.2: "For SecureChannels that use the ApplicationInstanceCertificate the Client shall verify that this Certificate is the same as the one it used to create the SecureChannel"; security): on opc.tcp and opc.wss with a mode other than None, a CreateSession response whose serverCertificate is not that of the SecureChannel fails `Connect` and `CreateSession` with `Bad_SecurityChecksFailed`, also with `InsecureSkipVerify`, and the client closes the session; it was accepted when the trust list accepted the certificate. The issuers that may follow either certificate are not compared. On opc.https nothing is compared ("may be different", §6.1.8).
- server (a specification fix, OPC 10000-4 §6.1.7, "should execute ApplicationInstanceCertificate checks for the Session at a rate used for SecureChannel renewals"; OPC 10000-6 §7.4.1): the application certificate of a session of opc.https is validated again every hour and when the session is activated again, by the trust list or the `WithClientCertificateValidator`. One that expired, that has no current revocation list any more or that the validator refuses now closes the session and its subscriptions, with an audit event; the ActivateSession fails with the StatusCode of the validation. The validator is called for this without a request; one that panics accepts nothing.
- client (a specification fix, OPC 10000-4 §6.1.7): on opc.https with a SecurityPolicy the client validates the server certificate again after each 75 % of `Lifetime` (45 minutes by default), as it does with a renewal elsewhere, and closes the connection when it is refused; with AutoReconnect it returns when a certificate is accepted. The certificate is the one of the CreateSession response, which `PeerCertificate` and `SetTrustList` use too, where it was that of the endpoint ("may be different", §6.1.8); a session whose certificate is refused is not activated again.
- server (a specification fix, OPC 10000-6 §7.4.1: "The SecurityMode is set to Sign unless the SecurityPolicy is None; in this case the SecurityMode shall be set to None"): the opc.https endpoints and sessions of a SecurityPolicy have the mode Sign, with UA Binary and UA JSON; they had the strongest one enabled, SignAndEncrypt as a rule. See docs/security.md, opc.https and the security mode.
  - Endpoints: a policy is offered on opc.https if Sign is enabled for it, None if None is. One with SignAndEncrypt alone is left out, with a warning in the log, and `Start` fails with `errors.ErrInvalidSecurityConfig` when opc.https has no policy left. That is the policy of this library, not a requirement of OPC UA. Add `EnableSecurity(policy, ua.MessageSecurityModeSign)`, which enables Sign on opc.tcp and opc.wss too, or use opc.tcp or opc.wss. Endpoints that clients discover over opc.https change accordingly.
  - Clients select the endpoint that is advertised: one with a fixed `SecurityMode(SignAndEncrypt)`, or an endpoint saved before, does not find it any more; use `SecurityMode(Sign)` or `SecurityFromEndpoint`. Those that need the UA secure conversation with SignAndEncrypt use opc.tcp or opc.wss.
  - Operations that need an encrypted channel are available over opc.https as before with a policy that has Sign and SignAndEncrypt enabled: nodes with EncryptionRequired, push management (ServerConfiguration, its CertificateGroups and TrustLists), the Methods and Writes of the managed RoleSet, the KeyCredential Methods, GetSecurityKeys, SetSecurityKeys and GetSecurityGroup of an SKS, and the certificate requests and TrustList Writes of a GDS. With a policy that has Sign alone, and with None, they are `Bad_SecurityModeInsufficient` as before.
  - Nodes with SigningRequired are accessible over opc.https with a policy other than None, as before: a deliberate interpretation of OPC 10000-3 §8.56 for this transport (OPC 10000-4 §7.20, OPC 10000-6 §7.4.1), see docs/security.md.
  - Not available over opc.https, as the clause names SignAndEncrypt: the sessions of `sks.EndpointDialer` (OPC 10000-14 §6.2.5.4), `sks.PushDialer` (§8.6.1) and `fxcm.RemoteSKS` (OPC 10000-81 §9.3), which find no endpoint there.
  - An anonymous session of opc.https does not move to another channel ("shall fail if the SecureChannel is using Sign", OPC 10000-4 §5.7.3.1).
  - The Endpoints of managed roles: an entry with Sign includes or excludes the opc.https endpoint now. One with SignAndEncrypt does not include it any more; it still excludes it (EndpointsExclude). A RoleMapper or an AccessController of the application, the diagnostics and the audit events see the mode Sign.
- server (a specification fix, OPC 10000-4 §7.40.4: "The Server shall specify a SecurityPolicy for the UserTokenPolicy if the SecureChannel has a SecurityPolicy other than None and the MessageSecurityMode is not SIGNANDENCRYPT"): the UserName token policies of opc.tcp and opc.wss endpoints with the mode Sign name the SecurityPolicy of the endpoint in GetEndpoints and CreateSession; it was null, which selects the same one. The PolicyIds and the tokens the server accepts do not change. The client compares endpoints it saved before with those of the server (OPC 10000-4 §5.7.2): read them again.
- client and server (a specification fix, OPC 10000-4 §7.40.4 Table 189, "Invalid configuration shall be rejected"; security): with the mode Sign the client sends no password and no issued token for a UserTokenPolicy with the SecurityPolicy None over opc.https (`errors.ErrInvalidSecurityConfig`), as over opc.tcp and opc.wss; a UserTokenPolicy without a SecurityPolicy uses that of the endpoint.
- client: the RSA certificate of a server on opc.https that declares KeyUsage needs KeyEncipherment for every policy: the secrets of user tokens are encrypted with it. It was needed for endpoints with SignAndEncrypt, which opc.https does not have any more.
- server (a specification fix, OPC 10000-3 §8.55, Call: "if this bit is set on the Object or ObjectType Node passed in the Call request and the Method Instance associated with that Object or ObjectType"; OPC 10000-4 §5.12.2.2; security): Call needs the Call permission of the Object, too, where the one of the Method decided alone, and the AccessRestrictions of the Object (§8.56). Where the MethodId is the Method of the ObjectType and the Object has its own, the permissions, AccessRestrictions and Executable of both count. A call that they refuse is `Bad_UserAccessDenied`, `Bad_SecurityModeInsufficient` or `Bad_NotExecutable`. Objects without RolePermissions and AccessRestrictions are not concerned; grant Call on the Objects of your own that have RolePermissions.
- server (a specification fix, OPC 10000-14 §9.1.3.7.6: "The user has not the rights to access the element"; security): a client that adds or modifies a PublishedDataSet with CloseAndUpdate, or an application with `Server.UpdatePubSubConfiguration` for the session of a Method call, needs the rights to what it publishes: to read the variables of PublishedDataItems, to receive the events of the notifier and of every EventType that the filter of PublishedEvents lets through, the RolePermissions of the audit EventTypes whichever the AccessController (OPC 10000-2 §4.14.1), and to call the Methods of a PublishedActionMethod. Otherwise the ReferencesResult of the element is `Bad_UserAccessDenied` (`Bad_SecurityModeInsufficient` for the AccessRestrictions), and nothing is applied with RequireCompleteUpdate. A configuration of the Go API is not checked.
- server (OPC 10000-14 §9.1.3.7.6, "The user has not the rights to access the element", and §9.1.6.4, "The Session user does not have rights to create the DataSetWriter"; security): a client that adds or modifies a DataSetWriter, with CloseAndUpdate, `Server.UpdatePubSubConfiguration` for its session, AddDataSetWriter, AddWriterGroup or AddConnection, needs the rights to the PublishedDataSet of the writer, also of one that others configured: to read its variables, receive its events and call its Action Methods. An ElementModify that changes whom a connection or group reaches (TransportProfileUri, Address, TransportSettings, SecurityMode, SecurityGroupId, SecurityKeyServices, properties) needs them for each of its writers, and the rights to write the TargetVariables of each of its readers. `Bad_UserAccessDenied`, or the status of the node, otherwise; these were not checked. The clauses do not say which rights an element needs: this is the interpretation of the library.
- server (a specification fix, OPC 10000-3 §8.55; security): an `AccessController` that embeds an `RBACAccessController`, and is no `AttributeAccessController` or `HistoryAccessController` itself, needs the permissions of the Attributes other than the Value (Browse, ReadRolePermissions, WriteAttribute, WriteRolePermissions, WriteHistorizing) and of the history (ReadHistory, InsertHistory, ModifyHistory, DeleteHistory) as well, next to its CheckRead and CheckWrite, which decided alone. An embedded controller of `NewRBACAccessController(nil)` is bound to the server, as one that is not embedded is.
- server (a specification fix, OPC 10000-3 §8.55, §8.56; OPC 10000-4 §5.8.4; OPC 10000-100 §7.5; security): the Node Management services apply the AccessRestrictions of the nodes they change (`Bad_SecurityModeInsufficient`) and ask the Guards for them (`Bad_Locked`). The node at the other end of a Reference is authorized as well where that end changes: by AddReference or RemoveReference, if it has RolePermissions, and under an AccessController that is no NodeManagementAccessController also by CheckWrite, outside of namespace 0. A Reference that DeleteNodes with deleteTargetReferences may not remove stays, and the result is `Uncertain_ReferenceNotDeleted`.
- server (an interpretation of OPC 10000-3 §6.4.2 and §8.55, Browse; security): AddNodes with a TypeDefinition that the user may not browse is `Bad_TypeDefinitionInvalid`, as the new node would get the Attributes and the hierarchy of the type. AddReference of the TypeDefinition is not needed (OPC 10000-4 §5.8.3.2: "the Node to which the Reference is to be added").
- server (a specification fix, OPC 10000-4 §7.22.3: "the Server shall set the event field to Bad_UserAccessDenied if the value is not accessible to the user associated with the Session", and OPC 10000-2 §4.14.1; security): the OldValue, NewValue, OldValues and NewValues of the audit events of Write and HistoryUpdate are `Bad_UserAccessDenied`, and null in a whereClause, for a session that may receive the event and may not read the Attribute that was written or the history; live, at Publish and Republish and from the event history. In the OldValues of the audit event of a HistoryUpdate of events, the values of such an event are `Bad_UserAccessDenied`.
- server (OPC 10000-3 §5.2.10, "specifies the Permissions that apply to a Node for all Roles granted to current Session"): the UserRolePermissions of a node whose RolePermissions were removed are the DefaultUserRolePermissions of the namespace without the Permissions that the RolePermissions of its NodeSet do not grant the session, which apply as well (OPC 10000-6 §F.3); they listed Permissions that the server refuses. What is granted does not change.
- server (a specification fix, OPC 10000-3 §8.56, §5.7; OPC 10000-14 §9.1.3.7.2; security): the AccessRestrictions of target and published variables apply to the channel of the client that configures them. The Method of a PublishedActionMethod is called only if it is Executable and UserExecutable and the Guards, which get no session, allow it. `Server.ReservePubSubIDs`, `Server.UpdatePubSubConfiguration` and the operations of a CloseAndUpdate on SecurityGroups and push targets need what the Call of the Method they stand for needs: the Call permission and AccessRestrictions of its Object as well, Executable and UserExecutable, and the Guards.
- server (a specification fix, OPC 10000-3 §5.2.11, §5.6.2; security): `Node.SetAttribute` takes AccessRestrictions as a UInt16 and AccessLevel and UserAccessLevel as a Byte only, and is `Bad_TypeMismatch` for another type (`uint32(ua.AccessLevelTypeCurrentRead)` becomes `byte(ua.AccessLevelTypeCurrentRead)`). An Attribute of another type that a node was created with restricts everything, the history as the Value. AccessRestrictions that are set on an imported node, also by a client, are its own: the DefaultAccessRestrictions of the namespace do not replace them.
- server (OPC 10000-3 §8.55; security): a `NodeManagementAccessController` of the application does not decide alone about namespace 0 any more: adding, deleting and referencing its nodes also needs the permissions of the nodes (AddNode, DeleteNode, AddReference, RemoveReference), granted explicitly, as under the `RBACAccessController`. AddNodes below a node of namespace 0 into another namespace is as before.
- server (OPC 10000-2 §4.14.1: "the ability to subscribe for Audit Events is restricted to appropriate users and/or applications"; OPC 10000-3 §8.55; security): an event whose EventType is a subtype of the AuditEventType, also of another namespace, is an audit event for the `EventAccessController`. An audit EventType without RolePermissions of its own needs ReceiveEvents of the nearest supertype that has some, the AuditEventType at last, live and in the history.
- server (a deliberate interpretation of OPC 10000-3 §8.55 and §8.56 with OPC 10000-2 §3.1.1; security): the AccessRestrictions of the EventType and of the SourceNode of an event, their own or the DefaultAccessRestrictions of their namespaces, apply next to those of the EventNotifier: live, to queued notifications, to Republish and to HistoryRead of events, by the channel that the receiving Session has then. A Session whose channel does not fulfil them does not receive the event. A null SourceNode restricts nothing.
- server (OPC 10000-6 Annex F.3; OPC 10000-3 §4.9.3; security): an imported node with RolePermissions, of its own or the default ones of its Model, and no UserAccessLevel or UserWriteMask stays closed under a type that embeds the `DefaultAccessController`, as under the `DefaultAccessController` itself. `Node.SetAttribute` opens it.
- server (OPC 10000-4 §5.7.3.1 and §5.7.3.2; security): `FileConfig.Authorize` decides each use of a handle as well as its Open, with the user identity and the Roles that the Session has then, and is called more often. A handle it refuses ends with the status it returned, and what was written with it and not kept yet is dropped.
- server (OPC 10000-3 §4.9.3, §5.2.9 and §5.2.11; security): a node of namespace 0 that the server replaces by a copy of its own (the nodes of the PubSub model and of the diagnostics among them) keeps its access: the DefaultAccessRestrictions of the namespace apply to it. The copies that `Node.AddObject` and `Node.AddVariable` add have the RolePermissions and the `ValueWriter` of the node, and the DefaultAccessRestrictions of its namespace.
- server (OPC 10000-3 §5.2.11 and §5.6.2; security): a Write of EnabledFlag needs the AccessRestrictions and the AccessLevel of the node, besides the Role.
- server (OPC 10000-3 §4.9.3 and §5.2.11; security): `SetNamespaceDefaults` returns an error for a `NameSpace` implementation whose `Node` does not return its own Objects or Root, as for a `MapNamespace`.
- server (OPC 10000-3 §5.2.9; OPC 10000-6 Annex F.3; security): the Variables of namespace 0 that the server builds itself (ServerStatus with its components, NamespaceArray, the OperationLimits) have the RolePermissions of the standard NodeSet, as the nodes it imports: Browse and Read for Anonymous, which every Session has. A Write without the Write permission is `Bad_UserAccessDenied` where it was `Bad_NotWritable`.
- server (a specification fix, OPC 10000-3 §5.2.9: "If this Attribute is available for a Node, then Client access to the Node shall be limited to the Permissions granted by this Attribute and any AccessLevels or AccessRestrictions that are set", §4.9.3, §8.55; security): the RolePermissions of a node, or else the DefaultRolePermissions of its namespace, limit Read, Write, HistoryRead, HistoryUpdate, Browse, TranslateBrowsePathsToNodeIds, Query, Call, Node Management and the MonitoredItems of every session, and the events it receives, under every `AccessController`, the `DefaultAccessController` and one of the application included, where they did under the `RBACAccessController`. An `AccessController` narrows the access. There is no option to turn it off. A node without RolePermissions, in a namespace without default ones, stays up to the `AccessController`. Refused with `Bad_UserAccessDenied` now, or left out of the References and the events, for a session without the Role:
  - The nodes of namespace 0, as the standard NodeSet grants them: the PubSub configuration Methods and the PubSubConfiguration file, and the UAFX connections that configure PubSub for their client, need ConfigureAdmin; the Methods of the Security Key Service need SecurityKeyServerAdmin, SetSecurityKeys that or SecurityKeyServerPush; push certificate management and the Roles of the RoleSet with their Properties and Methods need SecurityAdmin; audit events go to SecurityAdmin; RolePermissions and DefaultRolePermissions are read by the Roles that they name for it. An Authorizer of the application (`WithPubSubAuthorizer`, `PushManagement.Authorizer`, `RoleManagement.Authorizer`, that of the KeyService) decides about the calls that these allow.
  - The nodes with RolePermissions of imported NodeSets, of their own or the default ones of their Model, those that `Node.SetAttribute` and `NewNode` gave RolePermissions, and the namespaces with `SetNamespaceDefaults`.
  - The GDS (`gds/gdsserver`): certificate requests and revocation need CertificateAuthorityAdmin, or are those of the application itself, as before; the Methods that its NodeSet gives a Role, and the Values that it gives nobody, are refused by the server.
  - Node Management needs AddNode, AddReference, RemoveReference and DeleteNode where RolePermissions are set, also under a controller of the application.
  - UserAccessLevel, UserWriteMask and UserExecutable tell what the RolePermissions give the session under every controller. `ServerCapabilities.ConformanceUnits` lists Security Role Server Authorization under every controller.
  - **Upgrade.** Give the administrators their Roles with `WithRoleMapper` or `WithRoleManagement`; to keep the access of others, set the RolePermissions of the nodes with `Node.SetAttribute`, or the defaults of a namespace of the application or of an imported NodeSet, in the place of those of its Model, with `Server.SetNamespaceDefaults`; give a privilege that is no Role with `Server.SetCallPrivilege`. [docs/security.md](docs/security.md#rolepermissions-what-to-configure) has the table of functions and Roles.
- server (OPC 10000-3 §5.2.9, "If the administrator wishes to remove overridden Permissions, an empty array shall be written to this Attribute"; OPC 10000-6 §F.3, "the RolePermissions are the minimum requirements", "the AccessRestrictions are the minimum required"; security): a node whose RolePermissions are removed needs the DefaultRolePermissions of its namespace and those of the NodeSet it comes from, where it was open without defaults; the AccessRestrictions of its NodeSet apply whatever is written to the Attribute. RolePermissions of a NodeSet that name Roles the server does not know grant nobody anything, where the node was one without RolePermissions; those of a ReferenceType are imported. A node that only a removed Role (RemoveRole, OPC 10000-18 §4.2.3) had RolePermissions for stays closed.
- server (a specification fix, OPC 10000-14 §8.3.2, "the Call Permission set for the RolePermissions parameter for the related SecurityGroupType Object"; security): GetSecurityKeys needs the Call permission of the SecurityGroup Object too, if it has RolePermissions or its namespace default ones, next to the RolePermissions of the configuration of the group.
- server, gds/gdsserver (OPC 10000-6 §F.3, "Implementors can add additional Roles that have privileges equivalent to the Roles specified"; OPC 10000-14 §8.8): a Role that the RolePermissions of the node name, beyond those of the NodeSet, may call RequestServerStateChange and the KeyCredential Methods, read the SessionSecurityDiagnosticsArray, the security diagnostics of other sessions and the TransactionDiagnostics, and write EnabledFlag, where the server asked for the well-known Role as well; not Anonymous, AuthenticatedUser and TrustedApplication. The GDS takes the RolePermissions its Methods have at the time of the call, not those at `Attach`. docs/security.md has the Roles of an application for each function.
- server (a specification fix, OPC 10000-3 §4.9.1, OPC 10000-18 §4.3): the server assigns the roles that follow from the authentication of a session itself, with and without a `RoleMapper` or the managed RoleSet. See docs/security.md, The roles of a session.
  - Every activated session has Anonymous ("always assigned to all Sessions"), one with an authenticated user AuthenticatedUser too, and one whose application certificate the server validated, on a channel that is at least signed, TrustedApplication. Without `WithRoleManagement` an authenticated session had AuthenticatedUser or what the `RoleMapper` returned, and no session TrustedApplication. `DefaultRoleMapper` returns Anonymous and AuthenticatedUser for a user, where it returned AuthenticatedUser.
  - Wider: permissions that RolePermissions or DefaultRolePermissions grant to Anonymous apply to authenticated sessions, those of AuthenticatedUser to the sessions a `RoleMapper` gave other roles or none, and those of TrustedApplication to the sessions of trusted applications, wherever the roles are checked; UserRolePermissions, DefaultUserRolePermissions, `Session.Roles`, `MethodCaller.Roles`, CurrentRoleIds of audit events and the diagnostics list them. Check nodes that grant Anonymous more than AuthenticatedUser or a role of your own. The role Anonymous is no proof that a session has no user: an `AccessController` that took it for one looks at `Session.Identity`.
  - Narrower: AuthenticatedUser or TrustedApplication that a `RoleMapper` returns for a session that does not meet the condition is ignored. An anonymous session that a `RoleMapper` made AuthenticatedUser is not.
  - TrustedApplication, and the Application and TrustedApplication rules and the Applications of the managed RoleSet, follow from the result of the validation of the certificate of the session, where the configuration of a validator decided; the certificate has to be that of the SecureChannel (OPC 10000-4 §5.7.2.2). A session of opc.https with a SecurityPolicy complies with them if the server validated its certificate ("shall check application Certificates during the CreateSession / ActivateSession handshake", OPC 10000-6 §7.4.1), where none did. The ApplicationUri is that of the certificate of the session.
- server (a specification fix, OPC 10000-18 §4.4.1): with the managed RoleSet and `WithRoleMapper` the CustomConfiguration of the roles is TRUE, as "the assignment of the Role to Sessions is vendor specific", but for Anonymous, AuthenticatedUser and TrustedApplication, which the server assigns itself. It was FALSE, with which a role without Identities "cannot be granted to any Session". The roles the sessions get are the same.
- pubsub, server and uafx/fxserver (specification fixes, OPC 10000-14 §6.3.1.1.2, OPC 10000-4 §7.43): the GroupVersion of a UADP WriterGroup follows the layout of its NetworkMessages ("reflects the time of the last layout change of the content of the NetworkMessages published by the WriterGroup"), where it stayed the configured one, or the time the group was added. With it every mandatory ConformanceUnit of the Publisher UDP UADP Periodic Fixed 2022 Profile is evidenced (docs/profiles.md).
  - A DataSetWriter added, removed or with another DataSetWriterId, DataSetOffset or ContentMask, another NetworkMessageContentMask, and DataSetMetaData with another ConfigurationVersion or other types give the group the VersionTime of the change, or the last GroupVersion plus one if that is greater ("the new value shall be greater than the previous value"). Enable and Disable, the PublishingInterval, the security and the addresses do not. A change that would need one of the last 256 of the UInt32, which are for undoing changes, fails before it is made (`ErrGroupVersionExhausted`, `Bad_ConfigurationError`).
  - A configured GroupVersion is taken as it is unless it, or a greater one, was used for another layout: a change of the layout that keeps the configured GroupVersion gets a new one. **Subscribers with a configured GroupVersion refuse the messages of a publisher whose layout changes until they have the new one; readers of this library take it from the announcement.** The old layout that comes back gets a new one too.
  - A change that gives a WriterGroup a lower GroupVersion than it has is refused with `Bad_ConfigurationError`, in CloseAndUpdate and `UpdatePubSubConfiguration` in the reference result of the element (found by its name or its WriterGroupId). 0 leaves it to the server.
  - GroupHeader, DataSetWriter configuration announcements, the PubSubConfiguration file, the GroupVersion Property, which now reports data changes, the store and the UAFX records have the same value. A restart of an unchanged configuration has the exact GroupVersion it had, with `WithPubSubStore`; the store also has the greatest one given out, so that a WriterGroup that is removed and, after a restart, added again has a greater one. Without a store, and for a GroupVersion that is configured for a removed group, there is no such guarantee (LIMITATIONS.md).
  - While a change of the PubSub configuration is in progress, the store's write included, the WriterGroups it adds and those whose DataSetWriters it changes do not publish and the file shows the configuration before. One that is refused leaves the GroupVersions as they were.
  - `WithPubSubStore`: after a write with an unknown outcome the server stores the configuration it has again, at once and then in the background until it succeeds; the WriterGroups of the change do not publish before. A WriterGroup with DataSetWriters that are not written (0:NotPersisted, or owned by another) is stored with its GroupVersion and the layout it is of, under a GroupProperties key of the store: a restart without them has another layout and a greater GroupVersion, which is stored before it is published; one that has them back when the server starts keeps it.
  - uafx/fxserver: the component records have the GroupVersion that was published last and the layout it is of; records of earlier versions without the layout are read as of the layout of their DataSetWriters and stay as they are until they change. A WriterGroup an EstablishConnections changes does not publish between the change of its layout and the commit point of the call, and the groups a restore or `RetryRestore` adds do not publish before it is complete, so that a crash does not lose a GroupVersion that was published. An EstablishConnections that is rolled back after its commit point leaves a greater GroupVersion than the one it gave. Call `EnableConnections` before `Server.Start`, or a WriterGroup of the server with DataSetWriters of endpoints has a greater GroupVersion after each restart. An unknown outcome of a record of a WriterGroup or its DataSetWriters keeps the group from publishing until the store is settled, and the comparison of a component with its record leaves the GroupVersion out.
- server: the access of the nodes of a NodeSet. `UserAccessLevel`, `UserWriteMask` and `UserExecutable` are "Not used" (OPC 10000-6 Annex F); this server deliberately lets one that is present restrict, and only restrict. See docs/security.md, Access of imported nodes.
  - Wider: a Variable of the application with CurrentWrite in its `AccessLevel` and no `UserAccessLevel` is writable by clients, where it was read-only; the same holds for `WriteMask` and `UserWriteMask`, without the bits of the attributes that decide about the access. Nodes of type definitions, nodes with a BrowseName of a model of the OPC Foundation, SelectionListType Variables and nodes with RolePermissions under the `DefaultAccessController` stay closed; no Variable of the DI and UAFX models or of a Role becomes writable. Review the AccessController of a server that imports such a NodeSet, or set `UserAccessLevel="1"`.
  - Narrower: `UserAccessLevel` and `UserWriteMask` never exceed `AccessLevel` and `WriteMask`; `Executable="false"` of a UAMethod is applied (Call is `Bad_NotExecutable`).
  - Call of a Method whose UserExecutable is FALSE is `Bad_UserAccessDenied`, as Read tells (OPC 10000-3 §5.7); so is one whose NodeSet has `UserExecutable="false"`.
- server, `MapNamespace` (specification fixes, OPC 10000-4 §5.11.4.2, OPC 10000-3 §5.6.2): a Write of a value whose type is not that of the key is `Bad_TypeMismatch`; every type was taken, and a Write changed the DataType of the key. The DataType and the ValueRank of a key are those of its value for every type of a Variant, where a key with another value than a string, bool, int, int32 or float had the DataType BaseDataType, and an array the ValueRank Scalar. A key keeps its type when a client writes a null value. A Write to a key the map does not have is `Bad_NodeIdUnknown` (§5.11.4.4), and one of the Value of its Objects node `Bad_AttributeIdInvalid`; each added a key. A ByteString is taken for an array of Byte. `SetValue` and `Data` are the application's own and take any value.
- server (a specification fix, OPC 10000-4 §5.11.4.2): a Write of a matrix of structures is checked as one of an array is, also for NoSubDataTypes (OPC 10000-3 §8.58); structures of any type were taken. So is a matrix of Variants for a Variable with an abstract DataType, which was refused unless the current value was one, and then not checked.
- pubsub, UADP publisher (specification fixes, OPC 10000-14):
  - `AscendingWriterId` fills up each NetworkMessage up to MaxNetworkMessageSize ("shall fill up each NetworkMessage", §6.3.1.1.3), where one that was too large was halved; so does `Undefined`.
  - More than 255 DataSetMessages, and DataSetMessages that exceed 65535 bytes together or of which one does, go to separate NetworkMessages ("If the payload size exceeds 65535, the DataSetMessages shall be allocated to separate NetworkMessages", §7.2.4.5.3), where more than 255 and one DataSetMessage above 65535 bytes were an encode error that lost all. A payload of several DataSetMessages above 65535 bytes, which was sent, is split too.
  - A NetworkMessage whose header carries the DataSetClassId has the DataSetMessages of one class only, and one with PromotedFields one DataSetMessage (Tables 97 and 154); the DataSetClassId in the header of a NetworkMessage with several was null.
  - Without PayloadHeader `AscendingWriterId` puts several DataSetMessages into a NetworkMessage, where each had its own. A subscriber needs the DataSetOffsets; `AscendingWriterIdSingle` keeps them apart.
  - The ConfiguredSize, NetworkMessageNumber and DataSetOffset of a DataSetWriter, which had no effect, are applied (§6.3.1.3). A DataSetMessage larger than its ConfiguredSize is sent as not valid, a layout that cannot be sent as configured is an encode error.
  - A DataSetMessage that cannot be encoded is left out of its NetworkMessage, where the whole NetworkMessage was lost; without PayloadHeader all are lost, as before, unless its size is configured.
  - RawData fields have the layout of §7.2.4.5.11: arrays are padded to their ArrayDimensions, Unions and Structures with optional fields to their largest size, the ByteStrings of an OptionSet to the length of its highest bit, nested fields as well. A matrix is the number of its dimensions, the dimensions and the elements (OPC 10000-6 §5.2.5), where it was the dimensions and the elements. A subscriber of an earlier version, and a peer that does not pad, reads such fields wrong; scalars, strings with MaxStringLength and arrays without ArrayDimensions are as before.
  - A RawData DataSet that does not meet the restrictions of §7.2.4.5.11 (a String or ByteString without MaxStringLength, an array without ArrayDimensions, an abstract DataType, a NodeId, LocalizedText or the like) is sent as not valid and counts as failed, where it was sent: "The DataSetMessage valid bit 0 in DataSetFlags1 shall be set to false if the fields do not fulfil these requirements". Set the MaxStringLength and the ArrayDimensions of the DataSetMetaData.
  - A RawData writer sends key frames only ("RawField encoding shall only be applied to Data Key Frame DataSetMessages"), where it sent delta frames between them. Events are encoded as Variant also with the RawData bit ("The fields of Event DataSetMessages shall be encoded as Variant", §7.2.4.5.7).
  - A RawData field with a Bad status or without value is sent as its default value, where its DataSetMessage was not sent, and the Status of the DataSetMessage header is Bad, Uncertain_SubNormal or Uncertain as Table 34 says. Without Status in the DataSetMessageContentMask a DataSetMessage with a default value is sent as not valid.
  - A field with an Uncertain status in the Variant encoding is sent as a DataValue with the value and the status (Table 34), where its status was lost.
  - A UADP WriterGroup with a PublishingOffset or a positive SamplingOffset publishes in PublishingIntervals that begin at multiples of the interval since the epoch (§6.3.1.1.1), where they began at its start, and applies every PublishingOffset, where the first one delayed the cycle. A NaN or infinite offset is a configuration error.
  - PicoSeconds above 9999 are sent as 9999 and read as 9999, and are not sent without their Timestamp.
- pubsub, UADP subscriber (specification fixes, OPC 10000-14):
  - The GroupVersion, NetworkMessageNumber and DataSetOffset of a DataSetReader, which had no effect, are applied (§6.3.1.4.1 to §6.3.1.4.3). A reader with a GroupVersion refuses NetworkMessages of another one and those without; a reader with a NetworkMessageNumber takes the NetworkMessages with that number; a reader with a DataSetOffset takes, without PayloadHeader, the DataSetMessage at that offset, where every reader of the group took the first one. A reader whose settings do not match its publisher received messages and receives none now.
  - Another MinorVersion than that of the DataSetMetaData of the reader, beside the same MajorVersion, makes the reader ask for the DataSetMetaData; the message is taken as before. In a message without MajorVersion it is refused and counts as VersionMismatch ("used as consistency check with the DataSetMetaData available on the Subscriber side", Table 162; §6.2.3.2.6).
  - A DataSetReader with a GroupVersion that receives messages of another one asks for the DataSetWriter configuration of its writer and takes the GroupVersion, and the NetworkMessageNumber and DataSetOffset it has, from the announcement with the GroupVersion of the messages ("takes proper action to request and/or apply the related meta data whenever the version changes", ConformanceUnit PubSub Subscriber DataSet Configuration Change; §7.2.4.6.9, §7.2.4.6.12.2), where it refused them until it got a new configuration. The configuration keeps the configured values. Announcements that come without a probe are taken with `DiscoveryOptions.Disabled`, too.
  - A UADP DataSetReader with a PublishingInterval and a ProcessingOffset processes a DataSet (DataSetHandlers, target variables, mirror) at the ProcessingOffset of the PublishingInterval, on a goroutine of its own, where it did when it was received ("when the received DataSet need to be processed", §6.3.1.4.9). A ProcessingOffset of 0 beside a ReceiveOffset is the beginning of the interval; both 0 and a negative one change nothing. A NaN or infinite PublishingInterval, ReceiveOffset or ProcessingOffset is a configuration error. See `docs/pubsub.md`, "Timing in the PublishingInterval".
  - PublisherIds are equal if their DataTypes and values are ("PublisherIds are only equal if they have the same DataTypes and equal values", Table 154), for readers, discovery and Actions, where the values decided: a reader for UInt16 7 does not take the messages of UInt32 7. JSON, which carries strings, is as before.
  - A NetworkMessage with a reserved bit in ExtendedFlags2 or GroupFlags is a decode error, where the bits were ignored; a reserved bit in DataSetFlags2 costs the DataSetMessage.
  - A DataSetMessage that cannot be decoded fails for the readers that take it, where the whole NetworkMessage failed for every reader.
  - The fields of a DataSetMessage with a Bad Status in its header have this status and no value, and RawData fields have an Uncertain one (Table 34).
  - A DataSetReader with a DataSetClassId, which had no effect, takes the NetworkMessages that carry it only (§6.3.1.4.4).
- pubsub (specification fixes, OPC 10000-14 §7.2.3, §7.2.4.6.3 Table 168): the first SequenceNumber is 0, where it was 1 ("The SequenceNumber starts at 0 and shall be incremented by exactly one for each message"): of the NetworkMessages of a WriterGroup, the DataSetMessages of a DataSetWriter in UADP and JSON, the discovery announcements of a PublisherId and chunked Action messages. `ReceivedDataSet.SequenceNumber` is 0 for the first message. A keep-alive carries the next number, as before. The UADP DataSetMetaData announcements on a broker count with the announcements of the PublisherId, where they had the number of the last NetworkMessage. The MessageNonces start at 1 as before (Table 156), and a writer that is removed and added again goes on.
- pubsub (a specification fix, OPC 10000-14 §6.2.5.2): a ReaderGroup with a SecurityMode on a connection with a JSON profile is a `*ConfigError` (`Bad_ConfigurationError`), as a WriterGroup and a DataSetReader are; the mode was ignored, as JSON messages have no security.
- pubsub and pubsub/jsonmsg, the VerboseEncoding and the content masks of JSON (specification fixes, OPC 10000-14):
  - In the VerboseEncoding a field of a concrete DataType has no UaType and UaTypeId also without RawData and is the Value itself, with the types of the DataSetMetaData (§7.2.5.4.2, §7.2.5.4.3 Table 186), where they were written. Fields of an abstract DataType or of the ValueRanks Any and OneOrMoreDimensions are whole Variants without RawData and lose the UaType with it; enumerations are `"name_value"` and StatusCodes have a Symbol (OPC 10000-6 §5.4.4.2, §5.4.2.12). Without DataSetMetaData the UaType stays. `Decode` takes matrices with Dimensions and enumeration strings by the DataSetMetaData. The Payloads of Actions are as before.
  - A DataSetReader with a metadata queue and no DataSetMetaData yet discards DataSetMessages with fields without UaType (`VersionMismatches`), RawData ones too, where it delivered values with the types of their JSON form: the DataSetMetaData is "the information necessary to decode DataSetMessages" (§6.2.9.4). `message.Field.Untyped` (new) tells such a field.
  - PublisherId and WriterGroupName are not repeated in the DataSetMessages of a NetworkMessage whose header has them ("shall be omitted" there, Table 185). A keep-alive without DataSetMessageHeader is `{}`, where it was an encode error, and is decoded as one.
  - A WriterGroup with SingleDataSetMessage sends a NetworkMessage for each DataSetMessage, where several in one were an encode error, and one with DataSetClassId a NetworkMessage for each DataSetClassId, where the id was left out of those with several DataSetMessages ("If DataSetMessages have different DataSetClassIds they must be sent in individual NetworkMessages", §6.3.2.1.1 Table 107).
- server: a change of the PubSub configuration with a NodeId whose namespace index the server does not have fails with `Bad_ConfigurationError` when the configuration is persisted (`WithPubSubStore`), where it was stored and the next start failed.
- server/pubsubstore: `StorePubSubConfiguration` refuses such a NodeId (`ua.StatusBadConfigurationError`). `LoadPubSubConfiguration` names every PublishedDataSet and PubSubConnection with a namespace that is missing (`Bad_ConfigurationError`, `ErrNamespace`) and returns the others beside the error, where it returned the first error only; a server still does not start with it (OPC 10000-14 §9.1.2).
- pubsub and pubsub/jsonmsg, the JSON mapping (specification fixes, OPC 10000-14 §6.2.4.2 Tables 32 and 35):
  - A DataSetMessage with an Uncertain field in the Variant encoding has the Status Uncertain, where it was Good and the status of the field was lost ("A uncertain status is ignored on the field level and results in a header status of Uncertain"). A reader gives an Uncertain Status of the header to the fields that are not Bad, and a Bad one to every field, without value. open62541 1.5 does not read a Status above 65535.
  - The RawData bit of the DataSetFieldContentMask "only affects the presence of UaType and UaTypeId" and "can be combined with the other bits": with a StatusCode or timestamp bit the fields are DataValues without UaType, where the other bits were ignored. A Bad field with the RawData bit is its StatusCode, where it was null; `Decode` takes a Bad StatusCode object in place of the value of a field of another type.
  - The RawData bit is ignored with FieldEncoding1 ("The RawData bit of the DataSetFieldContentMask shall be ignored", §6.3.2.3.1 Table 112), where the UaType was left out; FieldEncoding1 and FieldEncoding2 together are the CompactEncoding, where the VerboseEncoding was sent. A configuration with neither bit, such as the default one, sends what it did. For values without UaType set FieldEncoding2 alone.
  - The fields of events are in the Variant encoding (or RawData) with a DataSetFieldContentMask that has DataValue bits, where they were DataValues ("If bits for DataValue encoding are set, the Variant encoding shall be used", §7.2.5.4.1). With the layouts JSON-DataSetMessage and JSON-NetworkMessage the DataSetFieldContentMask of such a DataSetWriter is refused unless it is 0 or 0x20 (Tables A.19 and A.21).
- pubsub, discovery (specification fixes, OPC 10000-14 §7.2.4.6.12.2, §7.3.2.1):
  - A UDP connection without a DiscoveryAddress has the default one, `opc.udp://224.0.2.14:4840` ("the default DiscoveryAddress"), unless its Address is a loopback IP address or that group; it had none. It joins the group, answers the probes it receives there, and probes there for DataSetMetaData and DataSetWriter configurations, in turn with a multicast or broadcast connection address; a unicast connection, which could not discover anything, does so now, also with `DiscoverAction`. Failing to open it is logged at debug level only. `DiscoveryOptions.Disabled` turns it off with the rest of discovery.
  - An announcement that a probe asks for within `DiscoveryOptions.MinInterval` of the last one, or over the `Rate`, is sent when that has passed ("A Publisher shall delay subsequent announcements"), where the probe was dropped and the subscriber had to repeat it. Probes for different DataSetWriters of a WriterGroup meanwhile are answered by one DataSetWriter configuration announcement, duplicates are discarded. `DiscoveryRequestsIgnored` counts the probes that are not answered at once.
  - A reader stops probing for a DataSetMetaData that is announced with a Bad status ("until all needed announcements are received or denied"), until its messages have the next version; it probed every `MaxProbeInterval`.
- pubsub, the discovery announcements of the application (specification fixes, OPC 10000-14 §7.2.4.6.2, §7.2.4.6.3 Table 168, §7.2.4.6.8, Table 182):
  - The OPC UA Application information, Publisher endpoint and PubSubConnection announcements have the default PublisherId ("Publishers shall use the default PublisherIds as defined in 6.2.7.1") and its SequenceNumbers, where they had those of the connection the probe arrived on. A probe for them may name it, or the PublisherId of any of the connections of the discovery domain. A Subscriber that compares the PublisherId of these announcements with that of a connection finds it in the PubSubConnectionDataTypes.
  - A PubSubConnection announcement "contains an array of PubSubConnections configured in the OPC UA Application", those that run in the discovery domain it goes to (transport, discovery address and network interface), where it had the one the probe arrived on. Those of other domains are left out on purpose, see LIMITATIONS.md. The .NET layout has an announcement of each.
  - A PubSubConnection with a DiscoveryAnnounceRate is itself announced at it, without a probe, where only the DataSetMetaData and DataSetWriter configurations of its WriterGroups were (§6.4.1.2.3). `DiscoverConnections` no longer takes such an announcement without WriterGroups for all that a Publisher has: it sends its probe, and waits twice the MinInterval for what else comes if the first announcement has none.
  - Several connections that receive one probe send one announcement of each of the three kinds, where each connection sent its own; the MinInterval and the delayed announcements of §7.2.4.6.12.2 are those of the discovery domain, and another connection sends what waits if one stops.
- server (a specification fix, OPC 10000-14 §9.1.3.2, §9.1.3.7.5): ReserveIds and `ReservePubSubIDs` return the default PublisherId ("the DefaultDatagramPublisherId [...] is also used when the PublishedId is automatically assigned by the PubSub application or returned in ReserveIds"), a UInt64 or for the JSON message mapping a String (§6.2.7.1), where they returned that of the first connection with one, else a UInt64 of the ApplicationUri. CloseAndUpdate and SetCommunicationConfigurationCmd give a connection without a PublisherId the same; ReserveCommunicationIds of `uafx/fxserver` returns it, and a `uafx/fxcm` set with null PublisherIds has it on both sides. A connection that has its PublisherId keeps it.
- pubsub and pubsub/transport/udp, UDP addresses (specification fixes, OPC 10000-14 §6.4.1.3.4, §7.3.2):
  - A second connection with the same Address (Url, NetworkInterface) is a `*ConfigError` (`Bad_ConfigurationError`) for a multicast group, a broadcast address and `opc.udp://localhost:port` ("A PubSubConnection for UDP shall have a unique Address across all PubSubConnections of an OPC UA Application", §7.3.2.1; "All DataSetWriters and DataSetReaders that send to and receive from the multicast IP address shall be configured on one PubSubConnection", §7.3.2.2). **Before the upgrade:** put the WriterGroups and ReaderGroups of such connections into one; a server with `WithPubSubStore` does not start with them. The PublisherId of the one connection is that of all its DataSetWriters. Connections to a unicast host, the library's destination for WriterGroups without an Address of their own, are not checked.
  - A Responder of Actions on a UDP unicast connection answers an ActionRequest without ResponseAddress to the IP address and port it came from ("the sender IP address and port of the ActionRequest is used", §7.3.2.3), where it answered to the address of its own connection. `CallAction` sends a ResponseAddress with a RequestAddress, as before.
  - An `opc.udp` URL without a port has the port 4840, where it was an error ("By default, the IANA registered OPC UA port for UDP communication shall be used").
  - The Address of a WriterGroup (`DatagramWriterGroupTransport2DataType`) is the destination of its messages and announcements, where it was refused. On a multicast or broadcast connection it puts the WriterGroup in Error (§7.3.2.2), and so does its absence on a connection to `localhost` or without a host (§7.3.2.3): such a connection, which sent to 127.0.0.1, needs the Address of the WriterGroup or an explicit host (`opc.udp://127.0.0.1:4840`). An Address of a type that is not known is a `ConfigError`.
  - A connection to `localhost` or without a host that has a NetworkInterface receives on the address of that interface only, where it received on every address ("only configured if the Subscriber should listen only on the configured interface").
  - A broadcast address, 255.255.255.255 or that of an IPv4 network of the host, is received on the wildcard address by every subscriber of a host and answers discovery probes like a multicast group; a subscriber could not bind it.
  - Announcements above 4096 bytes are chunked on UDP without a DiscoveryMaxMessageSize, where one datagram took up to 65507 bytes (§7.3.2.1).
  - A secured announcement that no SecurityGroup of the readers it may be for verifies is ignored, where it counted in `Counters.DecodeErrors`: it names its group only once decrypted, and another WriterGroup of the Publisher may be secured with keys the Subscriber does not have. The keys of every such SecurityGroup are tried, where only those of the first reader were.
- pubsub, UADP discovery on datagram transports (specification fixes):
  - The DataSetMetaData of a DataSetWriter added to a running runtime, the DataSetWriter configuration of one added or removed and the ActionMetaData of an added Action writer are announced without a probe, whatever the DiscoveryAnnounceRate (OPC 10000-14 §7.2.4.6.4, §7.2.4.6.9, §7.2.4.6.11), in the next PublishingInterval and before its data. `DiscoveryOptions.Disabled` turns it off.
  - The DiscoveryAnnounceRate sends the DataSetWriter configuration of the group too (§6.4.1.2.3, §6.4.1.3.7; ConformanceUnit PubSub Publisher MetaData Discovery Option Periodic), and the first DataSetMetaData before the first data.
  - A reader of a datagram connection whose configured DataSetMetaData has fields and no ConfigurationVersion keeps it when the announced one has the same fields, where it took the version and refused the publisher once that changed. It is a DataSetMetaData for every version, as it was for the messages.
  - A reader without DataSetMetaData probes for it once it receives messages, where it probed when it started (ConformanceUnit PubSub Subscriber MetaData Discovery Option Request).
- pubsub (a specification fix, OPC 10000-14 §6.2.6.6, §6.2.9.8): a WriterGroup or DataSetReader with a HeaderLayoutUri of Annex A whose parameters are not those of the layout is refused ("If a layout is selected, all affected parameters shall be set to the values defined for the layout"), by `Validate`, `New`, the methods that add a component, the configuration Methods, CloseAndUpdate and EstablishConnections, where the URI had no effect. A persisted configuration of this kind does not start: set the parameters, or remove the HeaderLayoutUri. The parameters of a reader that are 0 and other URIs are not checked.
- server (a specification fix, OPC 10000-14 §9.1.3.2, §9.1.3.7.6): the ConfigurationVersion of the PubSub configuration, the Property of PublishSubscribe and the field of the PubSubConfiguration file, is the time of the last change ("The ConfigurationVersion is updated to the current time after successful execution of CloseAndUpdate"), where it had no value. Each change in the PubSub transaction makes it greater (OPC 10000-4 §7.43), and `WithPubSubStore` keeps it, in the same write as the configuration ("shall be either loaded from persisted configuration or time synchronization shall be available", §7.43): a restart of the same configuration, that of a `PubSubComponentOwner` (UAFX) included, has the exact version, another one, as without the components that have NotPersisted TRUE, a greater one that is stored first. The last 65536 of the UInt32 are for changes that bring an earlier configuration back; another change that has no version, or none for what may have to undo it, fails with `Bad_ConfigurationError` (`ErrPubSubVersionExhausted`) before anything is changed, EstablishConnections and CloseConnections included. None is wrapped or given out twice. The version "reflects the time of the last change" of the PubSubConfiguration2DataType (§6.2.12.4), so it also follows the Methods of the Security Key Service that change the SecurityGroups or push targets, which fail with `Bad_ConfigurationError` without one, and, soon after, the changes an application makes on the runtime (`Server.PubSub()`), the KeyService or the KeyPusher directly; with `WithPubSubStore` those are written in the background. See docs/pubsub.md, PubSubConfiguration file.
- server: the PubSubConfiguration file keeps the SecurityGroups and push targets it has when the application closes the `SecurityKeyService`, and the ConfigurationVersion stays the same, "the time of the last configuration change" (OPC 10000-14 §9.1.3.2). They were gone from the file, and the next change noticed, or the next start, gave the configuration another version. The changes the application makes to the `KeyService` and the `KeyPusher` after that are not in the file. CloseAndUpdate does not change them, as before (`Bad_NotSupported`).
- server: after `SecurityKeyService.Close` the Methods that change SecurityGroups, push targets or their folders (AddSecurityGroup, RemoveSecurityGroup, AddPushTarget, RemovePushTarget, those of the folders, ConnectSecurityGroups and DisconnectSecurityGroups) are `Bad_NotSupported`, "the Method is not supported for the Object instance" (OPC 10000-4 §5.12.2.4 Table 61), and change nothing. They changed the `KeyService` or the `KeyPusher`, but not the address space and the file, and AddSecurityGroup, AddPushTarget and AddPushTargetFolder then returned `Bad_InternalError`. Those in progress end as before, and Close detaches the server when they have. GetSecurityKeys, GetSecurityGroup, InvalidateKeys, ForceKeyRotation and TriggerKeyUpdate go on.
- server: with `WithPubSubStore` the namespace of the PubSub information model is registered before the configuration is restored, so that the configuration may have names in it.
- pubsub, Actions over UDP unicast (a specification fix, OPC 10000-14 §7.3.2.3): a Requestor with the connection Address `opc.udp://localhost[:port]` (or without a host) and no `ActionTarget.ResponseAddress` sends as ResponseAddress the IP address the request leaves from with the port of its connection. It sent `opc.udp://localhost[:port]`, which a Responder on another host cannot use and a go-opcua one refused, or none, so that the responses went to a port it does not receive on. A Responder with such an Address no longer takes the same ResponseAddress as its own address: `localhost` is taken from its own host only.
- pubsub (a specification fix, OPC 10000-14 §7.2.3 and §7.2.4.4.3.2 Table 156): a DataSetWriter, WriterGroup or PubSubConnection that is removed and added again in a runtime goes on with the sequence numbers of its DataSetMessages and NetworkMessages and, under the same SecurityTokenId, of its MessageNonces ("every time a new message is sent the sequence number is incremented by exactly one"), where they started over. That is what a change at run time through the PubSubConfiguration file, such as another layout of a writer, does: subscribers ignored the messages of the changed writer as older ones until two MessageReceiveTimeouts without a message, or until the number was reached again, and secured ones until the next token with `WithNonceSequencePerToken`.
- pubsub (a specification fix, OPC 10000-14 §6.2.7.2): MessageSettings of a WriterGroup or DataSetReader of another message mapping than that of the TransportProfileUri of the connection are refused: "The TransportProfileUri parameter … indicates the transport protocol mapping and the message mapping used". A JSON WriterGroup on a UADP broker profile, a UADP one on a JSON profile and a JSON DataSetReader on a datagram profile were accepted. A WriterGroup made with `pubsub.WriterGroup` has UADP settings: on a JSON connection use `JSONWriterGroup`, or leave the MessageSettings null.
- pubsub: a connection whose `WithTransportConfig` hook panics is in Error and tries again, where the program ended; a `FieldMetaDataResolver` that panics leaves the fields as without one, where the panic reached the caller. `Counters.Panics` counts them, and those of the log handler.
- pubsub: a `KeySource`, a `KeySourceLookup`, `DiscoveryOptions.Endpoints` or a transport (`transport.Register`) that panics no longer ends the program; `Counters.Panics` counts it. The KeySource is one without keys, the Endpoints announcement has the status Bad_InternalError, the operation of the transport fails. `PubSub.KeySource` returns the KeySource of the application as before.
- pubsub/uadp: `Encode` encodes several DataSetMessages without PayloadHeader, where it was `ErrMalformed`, and more than 255 of them. `Decode` takes a DataSetMessage that is not valid and ends within its header, which a publisher cuts to its ConfiguredSize.
- server and pubsub, Security Key Service (specification fixes, OPC 10000-14):
  - SetSecurityKeys (`EnableSecurityKeyPush`) is `Bad_UserAccessDenied` for a caller that is not "the SKS application with the ApplicationUri that matches the ApplicationUri in the SecurityKeyServices parameter of the WriterGroup, ReaderGroup or DataSetReader objects using the SecurityGroupId" (§9.1.3.3), where the Authorizer alone decided. The ApplicationUri is that of the client certificate; the objects are those of the PubSub runtime of the server (`WithPubSub`) that secure messages with the SecurityGroupId, or of the option `SKSConfiguration`. When none of them names an SKS, or none uses the SecurityGroupId, every caller is refused. A server without a runtime and without the option is as before. **Migration:** name the SKS in the SecurityKeyServices of the groups and readers that get pushed keys (§6.2.5.4 Table 40: ApplicationUri, ApplicationType CLIENT; [docs/pubsub.md](docs/pubsub.md#pushed-keys)).
  - AddSecurityGroup and RemoveSecurityGroup also run over a Sign channel ("at least a signed communication channel", §8.5.2, §8.5.3; the AccessRestrictions of the NodeSet), where they needed SignAndEncrypt, and so does `security.Authorize` for `OpAddSecurityGroup` and `OpRemoveSecurityGroup`. The AccessRestrictions of GetSecurityKeys, GetSecurityGroup and SetSecurityKeys are those of the NodeSet (SigningRequired and EncryptionRequired, 3), where they were EncryptionRequired (2).
  - RemoveSecurityGroup of a node that is no SecurityGroup is `Bad_NodeIdInvalid`, where it was `Bad_NodeIdUnknown`, which remains for a node that does not exist (§8.5.3). The Authorizer decides first, with the SecurityGroupId "" for those.
  - A SecurityGroupFolder is referenced from its parent with Organizes, where it was HasComponent (§8.5.1 Table 216).
  - `security.KeyRing.SetKeys` with a first token the ring does not hold discards all its keys: "If the FirstTokenId is unknown, the existing list shall be discarded and replaced" (§8.3.2; §9.1.3.3 for the CurrentTokenId), where it kept the current key and the past keys. A key source without future keys keeps no past key from now on, and static keys that change need lists that overlap ([docs/pubsub.md](docs/pubsub.md#security)).
  - `sks.KeySource`, and with it `sks.Puller`, calls GetSecurityKeys "at a period of half the KeyLifetime" (§8.3.2, a requirement on Publishers; a Subscriber with a KeySource does the same), where it called it only just after the key change that left one future key. It still calls it right after a key change that leaves at most one. An SKS with many future keys receives more calls.
  - `sks.Puller` applies the ConnectionProperty `0:SksPullRetryInterval`, "the interval the PubSub application shall use to retry pulling keys after an error appeared" (§6.2.7.4 Table 47), in place of the backoff of `Source`.
  - `sks.KeySource` fetches the keys when it receives a message with a token up to eight after the last one it holds, where the eight counted from the current one, so that it follows an InvalidateKeys of an SKS with many future keys.
- client and server: CreateSession checks the ApplicationUri of the peer. "The Server shall check that the ApplicationUri specified in the clientDescription matches the Client Certificate. If it does not match, CreateSession shall return Bad_CertificateUriInvalid", and the client closes the session of a server whose certificate is not for the ApplicationUri of the endpoint of the response (OPC 10000-4 §5.7.2.1); until now it compared the URI of the endpoint of `SecurityFromEndpoint` only. With policy None and, for the client, with `InsecureSkipVerify` nothing is compared. A client whose `ApplicationURI` differs from its certificate, or whose certificate has no URI, is refused: leave the option out, the certificate sets it.
- client: **the obsolete security policies Basic128Rsa15 and Basic256 are refused** with `errors.ErrObsoleteSecurityPolicy` unless `AllowObsoleteSecurityPolicies` names them. "Obsolete Security Policies shall not be enabled / usable without administrative intervention" (ConformanceUnit Security Policy Required).
  - It applies to the SecureChannel and to user identity tokens, however the policy was chosen, on every connect, reconnect and renewal, and to `uasc` client channels (`uasc.Config.ObsoleteSecurityPolicies`). Each policy is allowed on its own; the server certificate is validated as before; each use is logged at Warn.
  - Without the name of a policy, `opcua.SelectEndpoint`, `SelectEndpointForTransport` and `ua.SelectEndpoint` skip the obsolete ones, also with the option, and select no weaker mode in place of one the server ranks higher.
  - `SecurityFromEndpoint`: a UserTokenPolicy with an obsolete policy gives way to a later one of the type with another policy, not to one with None.
  - server: the registration with a discovery server refuses them too (`RegisterObsoleteSecurityPolicies`), and does not go without security in their place with `RegisterInsecure`. The endpoints of a server are as before: `EnableSecurity` is the administrative step.
  - **Migration:** a client of a server that offers only these policies gives `AllowObsoleteSecurityPolicies("Basic256")` and names the policy where it selects the endpoint ([docs/security.md](docs/security.md#obsolete-security-policies)).
- server (a specification fix, ConformanceUnit Session Multiple of OPC 10000-7): application code the server calls for a request may be called concurrently for different sessions, where one goroutine called all of it in turn: Method handlers, value functions, history providers, the AccessController and the validators. Requests of different sessions are no longer handled in the order they arrived; those of one session are. `RegisterSerialMethod` keeps one Method serial, and `WithParallelSessions(false)` restores the behaviour of v1.42 for the server. A value function of a monitored Variable is called without the lock of the MonitoredItems, so samples of one item that overlap in time keep the one begun last.
- server: `Server.ChangeNotification` of a Property with the SemanticChange bit in its AccessLevel reports a semantic change when its value differs from the one last seen, or none was seen (a SemanticChangeEvent, and the SemanticsChanged bit on the data items of the parent), where it only sampled the Property. `WithModelChangeEvents(false)` turns this off, with the other change events.
- server: the ServerProfileArray is `http://opcfoundation.org/UA-Profile/Server/MicroEmbeddedDevice2025` for a server with an opc.tcp endpoint, a certificate and a SecurityPolicy other than None, unless `WithParallelSessions(false)` or `WithModelChangeEvents(false)` is set or a limit is below a minimum of its units (next entry) ("limited to the Profiles the Server supports in its current configuration", OPC 10000-5 §6.3.2); it was empty for every server. `WithServerProfiles()` with no URIs restores the empty array.
- server: a server configured below a minimum of a mandatory ConformanceUnit does not claim the Profile (its ServerProfileArray is empty): `WithMaxSessions(1)` (Session Multiple), a limit of 1 monitored item per subscription, per session or in all (Monitor Items 2), or MaxNodesPerRead or MaxNodesPerWrite 1 in `WithOperationLimits` (Attribute Read, Attribute Write Values, "one or more Nodes"). `WithServerProfiles` still replaces the list.
- server: Read of ServerCapabilities.ConformanceUnits (`i=24101`) answers Good with a QualifiedName[], where the Property had no value (OPC 10000-5 §6.3.2). `WithConformanceUnits()` with no units gives the empty array.
- server, Call (a specification fix, OPC 10000-4 §5.12.2.2 and §5.12.2.4): an input argument of the wrong type makes the result `Bad_InvalidArgument`, "if at least one input argument broke a constraint (e.g. wrong data type, value out of range)", with `Bad_TypeMismatch` (Table 62) in the inputArgumentResults of each wrong argument, where the result was `Bad_TypeMismatch`, a code Table 61 does not list for the operation. The inputArgumentResults are empty in every other result ("This list is empty unless the operation level result is Bad_InvalidArgument"), where a successful call, `Bad_ArgumentsMissing` and `Bad_TooManyArguments` had one `Good` (or `Bad_ArgumentsMissing`) per argument. The output arguments of a handler that returns a Bad status are dropped ("The list shall be empty if the statusCode Severity is Bad"); a handler with outputs to return with an error returns a status of Severity Uncertain. `uamethod.StatusOf` gives `Bad_InvalidArgument` for an input argument of the wrong type, the Status of the `*uamethod.ArgumentError` staying `Bad_TypeMismatch`. The check now applies to the Methods of the NodeSets as well (the ServerType, alarm, PubSub, SKS, push and GDS Methods and those of imported models), whose InputArguments give the DataTypes of namespace 0 as Two Byte and Four Byte NodeIds, the DataEncodings of a NUMERIC NodeId (OPC 10000-6 §5.2.2.9): the check knew the full Numeric encoding only, and checked the number of their arguments alone, so their handlers answered `Bad_TypeMismatch` for a wrong type. An empty Variant, "a null value" that applications "shall not" tell from the null of a DataType (OPC 10000-6 §5.1.9), is taken for an array argument (null and empty arrays are the same, §5.1.11) and for one of a nullable built-in type (Table 1), and the handler decides; for Boolean, the integer and floating-point types and StatusCode it is a wrong type. A Method with arguments of `SetMethodArguments` refused an empty Variant for every type. A client that tested the result of a Call for `Bad_TypeMismatch` tests for `Bad_InvalidArgument`, or looks at the inputArgumentResults. There is no option that restores the old results, as with the other specification fixes of this release.
- ua, ExtensionObject (binary): `Encode` writes `RawBody` when `Value` is nil, so an object Decode could not decode keeps its body; it wrote the TypeId without a body. A `Value` that is set takes precedence, as before. An object with the mask Binary or XML and neither a Value nor a RawBody is encoded with the null length (-1), as Decode reads it, where it was encoded without a body: set the mask to `ExtensionObjectEmpty` for no body. Servers and clients hand on the bodies they used to drop: a Read of a Variable after a Write, the arguments of a Method, audit events, stored PubSub configurations and UAFX ConnectionConfigurationSets. That the library is lossless here is its own requirement; OPC 10000-6 §5.2.2.15 lets a decoder skip a type it does not recognize. The bodies are bounded by the message limits, as all values are.
- ua, ExtensionObject (binary, a specification fix): an XML body is the UTF-8 text after one Length (OPC 10000-6 §5.2.2.15 Table 25). The library wrote and read a second length within it: it failed a whole message with a conforming XML body, and no conforming peer could read the ones it wrote. The text is not parsed and not changed. The server sent nine values of the UAFX NodeSets (FX AC and FX CM: FxVersion, AggregatedHealth, RelatedEndpoint, ServerAddress and others) that way, `server/testdata/nodeset_golden.txt` records them without the second length. There is no option for the old form; a body in it decodes to an `*XMLElement` that begins with the four bytes of the length.
- ua, ExtensionObject (binary): a body of length zero is looked up as any other. A registered structure without fields decodes to its Go type (its Value was nil): a data change item with a filter that is the abstract MonitoringFilter is refused (`Bad_MonitoredItemFilterInvalid`) where it was taken for no filter. Otherwise RawBody is empty, not nil; it stays nil for the null length.
- ua, ExtensionObject: a TypeId with a NamespaceUri other than that of namespace 0, or with a ServerIndex, is no type of this server; its body stays a RawBody. It was decoded as the type with the same identifier ("the NamespaceIndex inside the NodeId shall be ignored", OPC 10000-6 §5.2.2.10). The JSON and XML encoders write the URI instead of dropping it.
- ua, ExtensionObject (XML DataEncoding): an object with a TypeId and no Body keeps its TypeId in both directions (OPC 10000-6 §5.3.1.16: both elements are optional); it was read and written as the null object.
- ua, ExtensionObject (JSON and XML): an object with a RawBody is written with its body (`UaEncoding` 1, `<ByteString>`); it was written as null. An empty binary body of a registered type that has fields decodes to an object with an empty RawBody, as in binary; it was an error. A `[]byte` Value with the mask XML is written as XML, not as a binary body.
- ua: the zero `ExtensionObject{}` encodes as the null ExtensionObject (TypeId `i=0`, no body); it was an error. `NewExtensionObject(XMLElement(...))` has the mask XML, as with a pointer.
- ua: `ExtensionObject.Decode` resets Value and RawBody of the object it decodes into.
- server: Read of the DataTypeDefinition Attribute of a Structure, Union, Enumeration or OptionSet DataType returns its StructureDefinition or EnumDefinition, where it returned `Bad_AttributeIdInvalid` for every DataType; 250 DataTypes of namespace 0 have it, and every DataType of the GDS, DI and UAFX models. Read of it on BaseDataType, Structure, Enumeration, Number and the other abstract, built-in and simple DataTypes still returns `Bad_AttributeIdInvalid`: the Attribute is optional for them (Part 3 §5.8.3) and the NodeSet has no fields for them. A value written to the Attribute, or set with `Node.SetAttribute`, replaces the imported one as before. A new server builds the definitions of namespace 0 at start (about 2 % more allocations in `BenchmarkNewServer`).
- `Historian.ReadProcessed` calculates all 37 Aggregates with the rules of Part 13: `Count` is an Int32 (Table 69), not a UInt32; StatusCodes carry the Aggregate bits and the InfoType DataValue (Calculated, Interpolated, Partial, MultipleValues), so a processed value is no longer exactly `Good`; Bad and Uncertain raw values change the status as the PercentDataBad and PercentDataGood of the configuration say; an interval after the end of data is Bad_NoData (or extrapolated, for Interpolative and TimeAverage and Total).
- Processed reads: an unsupported Aggregate is `Bad_AggregateNotSupported` (was `Bad_HistoryOperationUnsupported`); startTime equal to endTime, a missing time and a negative ProcessingInterval are `Bad_InvalidArgument` (were `Bad_HistoryOperationInvalid`); an endTime before the startTime reads backwards and a ProcessingInterval of 0 gives one interval (both were refused); an invalid aggregateConfiguration is `Bad_AggregateInvalidInputs`.
- HistoryRead: a `ReadProcessedDetails` whose aggregateType does not have one entry per node to read is the service result `Bad_AggregateListMismatch`; TimestampsToReturn Server or Neither is `Bad_TimestampsToReturnInvalid` per node.
- A custom provider with `ReadRaw` only now answers processed reads instead of `Bad_HistoryOperationUnsupported`, and the AggregateFunctions folder lists the Aggregates for it.
- A monitored item with an AggregateFilter is created where it was refused with `Bad_MonitoredItemFilterUnsupported`. An Aggregate the server does not calculate is `Bad_AggregateNotSupported`, an attribute other than Value `Bad_FilterNotAllowed`, and an invalid aggregateConfiguration `Bad_MonitoredItemFilterInvalid`. TimestampsToReturn Server or Neither is `Bad_TimestampsToReturnInvalid` for the item (Part 13 §5.4.3.1); Both is accepted.
- The Description of the AggregateFunction Objects in namespace 0 is set, and the AggregateFunctions folder of the ServerCapabilities organizes them. `server/testdata/nodeset_golden.txt` is rewritten for both: the digests of those 38 nodes (37 Aggregates and the folder) change, with 74 more References of namespace 0, and nothing else.
- server: with auditing on (`WithAuditing(true)` or `SetAuditing(true)`), Write, HistoryUpdate and the NodeManagement services report audit events where they reported none; a client that monitors the events of the Server object receives them. `WithChangeAuditing(false)` restores the behaviour of v1.42. With auditing off (the default) nothing changes.
- server: HistoryUpdate UpdateStructureDataDetails and HistoryRead ReadAnnotationDataDetails on a node with the Annotations Property are served, where they were `Bad_HistoryOperationUnsupported`; a node without it answers as before. HistoryRead processed with AnnotationCount answers per interval, where it was `Bad_AggregateNotSupported`: with no Annotations, or a provider without Annotations, each interval with data counts 0. A monitored item with an AggregateFilter of AnnotationCount is still `Bad_AggregateNotSupported`.
- Read with a length of zero is `Bad_InvalidArgument` on every file
  (OPC 10000-20 §4.2.4, Table 6: "Only positive values are allowed"); the
  TrustList, PubSubConfiguration and ConnectionManagerConfiguration files
  returned an empty ByteString.
  A client that wants the old result treats `Bad_InvalidArgument` of a Read
  of length 0 as an empty read.
- ConnectionManagerConfiguration: an Open for writing beside another handle
  is `Bad_NotWritable` and an Open for reading beside a writer
  `Bad_NotReadable` (§4.2.2), not `Bad_InvalidState`; a negative Read
  length is `Bad_InvalidArgument` (§4.2.4), not `Bad_InvalidState`; an Open
  outside a session is `Bad_SessionIdInvalid`. A client that matched
  `Bad_InvalidState` matches the new codes.
- Specification and resource-lifecycle fix, with no option to restore the
  old behaviour: the end of a session closes its file handles and cancels
  its push transaction at once. "When a client opens a file it gets a file
  handle that is valid while the session is open" (OPC 10000-20 §4.2.2),
  and OpenCount is "the number of currently valid file handles" (§4.2.1);
  "Transactions are automatically cancelled when the Session that created
  it is closed" (OPC 10000-12 §7.10.2), and "all pending changes are
  discarded" (§7.10.9). The TrustList, push and PubSubConfiguration files
  kept the handles of an ended session, with their buffers and the lock of
  a writer, until the next Open or OpenCount found them; a push transaction
  of an ended session stayed in the TransactionDiagnostics until another
  session started one. Neither was ever applied. Now a CloseSession, a
  session timeout, `Server.CloseSession`, a session the server reclaims and
  the shutdown of the server release the handles, buffers and locks of
  every FileType object of the server (TrustLists, push certificate groups,
  PubSubConfiguration, ConnectionManagerConfiguration, `AddFile`,
  `AddFileDirectory`), discard what was written without CloseAndUpdate,
  and end the push transaction with `Bad_SessionClosed`. A renewed
  SecureChannel and a broken connection after which the client activates
  the session again keep its handles.
- The `gds` and `pubsub/remote` clients check the output arguments of the
  FileType Methods against their declarations: an Open whose FileHandle is
  not a UInt32, or a Read whose Data is not a ByteString, is an
  `*uamethod.ArgumentError` (`Bad_TypeMismatch`); a Read result of another
  type was taken as the end of the file. `gds.ReadTrustList` beyond 64 MiB
  says `filetransfer: the file exceeds 67108864 bytes`.
- The `gds` (`ReadTrustList`, `WriteTrustList`), `pubsub/remote` (`ReserveIDs`, `UpdateConfiguration`) and `pubsub/sks` (`GetSecurityKeys`) clients check the output arguments of OpenWithMasks, CloseAndUpdate, ReserveIds and GetSecurityKeys against their declarations: "The size and order of this list matches the size and order of the output arguments defined by the OutputArguments Property of the Method" (OPC 10000-4 §5.12.2.2). More outputs than declared, an output of another built-in type, or a scalar where an array is declared (and the reverse) is an `*uamethod.ArgumentError` (`Bad_TooManyArguments`, `Bad_TypeMismatch`), wrapped in `sks.ErrBadResponse` for GetSecurityKeys. Extra outputs used to be ignored; `ReserveIDs` and `UpdateConfiguration` took an output of another type as an empty list, and `UpdateConfiguration` left out a ConfigurationValue that was not a PubSubConfigurationValueDataType. `UpdateConfiguration` still takes a CloseAndUpdate result without ConfigurationObjects, and still leaves out a null ConfigurationValue. What the clients send is unchanged. The Call service checks the arguments against the InputArguments Property before a handler runs (§5.12.2.4, Tables 61 and 62; see the next entry); the checks of the handlers, which now are the generated ones (`Bad_ArgumentsMissing` and `Bad_TooManyArguments` for the count, `Bad_InvalidArgument` from `uamethod.StatusOf` for the built-in type and the ValueRank), only matter for a handler called without that check.
- server, push certificate management and SKS (a specification fix, OPC 10000-4 §5.12.2.2): an input argument of another built-in type or ValueRank of UpdateCertificate, CreateSigningRequest, CreateSelfSignedCertificate, DeleteCertificate and GetCertificates (OPC 10000-12 §7.10), of AddSecurityGroup and RemoveSecurityGroup (OPC 10000-14 §8.5.2, §8.5.3) and of SetSecurityKeys (`EnableSecurityKeyPush`, §9.1.3.3) makes the result `Bad_InvalidArgument` ("if at least one input argument broke a constraint (e.g. wrong data type ...)"), where the handlers returned `Bad_TypeMismatch`, a code of an inputArgumentResult (Table 62), not of the operation (Table 61). A multi-dimensional array where the declaration has an array with one dimension ("OneDimension (1): The value is an array with one dimension", OPC 10000-3 §5.6.2) is refused the same way. A client that matched `Bad_TypeMismatch` of these Methods matches `Bad_InvalidArgument`.
- The `gds` push client (`UpdateCertificate`, `CreateSigningRequest`, `CreateSelfSignedCertificate`, `GetCertificates`, `GetRejectedList`) checks the output arguments against the declarations of OPC 10000-12 §7.10 (OPC 10000-4 §5.12.2.2): more outputs than declared or an output of another built-in type is an `*uamethod.ArgumentError` (`Bad_TooManyArguments`, `Bad_TypeMismatch`) wrapped in a `gds:` error, where extra outputs were ignored and a wrong type was a `gds:` error without a status. A null Variant where GetCertificates or GetRejectedList declare an array is still an empty list. What the `gds`, `pubsub/sks` (`SetSecurityKeys`) and `fxcm.RemoteSKS` clients send is unchanged.
- `gds.PullClient` checks the output arguments of the Directory and CertificateDirectory Methods against the declarations of OPC 10000-12 §6.5 and §7.9 (OPC 10000-4 §5.12.2.2): more outputs than declared, an output of another built-in type, or a scalar where an array is declared (and the reverse) is an `*uamethod.ArgumentError` (`Bad_TooManyArguments`, `Bad_TypeMismatch`) wrapped in a `gds:` error, where extra outputs were ignored, a wrong type was a `gds:` error without a status, FindApplications took a single record and GetApplication an array of one. A null Variant is still the null or empty value, except for the record of GetApplication and the UpdateRequired of GetCertificateStatus, which stay errors.
- server, `WithPubSub` (a specification fix, OPC 10000-4 §5.12.2.2 and §5.12.2.4, Tables 61 and 62): an argument of AddConnection, AddWriterGroup, AddReaderGroup, AddDataSetWriter, AddDataSetReader, AddPublishedDataItems or AddPublishedDataItemsTemplate that is another Structure than declared, a null Structure (also a null element of VariablesToAdd) or a Structure of an unknown DataType is `Bad_InvalidArgument` with `Bad_TypeMismatch` in the inputArgumentResults of every such argument, where the result was `Bad_TypeMismatch` without inputArgumentResults. The size mismatches of FieldNameAliases, FieldFlags and VariablesToAdd (OPC 10000-14 §9.1.4.5.2, §9.1.4.5.4) stay `Bad_InvalidArgument` and now have `Bad_OutOfRange` inputArgumentResults. An empty Variant for a NodeId or a String is their null value (OPC 10000-6 §5.1.9): `Bad_NodeIdUnknown` for the Remove Methods, where it was `Bad_TypeMismatch`.
- server, `WithPubSub` (a specification fix): RemovePublishedDataSet (OPC 10000-14 §9.1.4.5.6), RemoveDataSetWriter (§9.1.6.5) and RemoveDataSetReader (§9.1.6.11) are `Bad_NodeIdInvalid` (for RemoveDataSetWriter: "The DataSetWriterNodeId is not a NodeId of a DataSetWriter") for the NodeId of an existing Node that is something else, where they were `Bad_NodeIdUnknown`. An unknown NodeId, and a writer or reader of another group, stay `Bad_NodeIdUnknown`, as do RemoveConnection and RemoveGroup, whose clauses list that code only.
- The `pubsub/remote` client checks the output arguments of the configuration Methods against the declarations of OPC 10000-14 §9.1.3 to §9.1.6 (OPC 10000-4 §5.12.2.2): more outputs than declared or an output of another type is an error that wraps an `*uamethod.ArgumentError` (`Bad_TooManyArguments`, `Bad_TypeMismatch`), where extra outputs and a ConfigurationVersion or AddResults of another type were ignored. Null outputs after the NodeId stay accepted. What the client sends is unchanged.
- server, Call (a specification fix, OPC 10000-4 §5.12.2.2 and §5.12.2.4): an input argument whose DataType is of another namespace is checked against the built-in type of its supertypes in namespace 0, by the HasSubtype References of the address space; a Structure of a companion specification is an ExtensionObject ("Structured DataTypes are represented in a Server address space as sub-types of the Structure DataType", OPC 10000-6 §5.1.8). A value of another built-in type makes the result `Bad_InvalidArgument` with `Bad_TypeMismatch` in its inputArgumentResult before the handler runs, where the Call service passed every argument of a DataType outside namespace 0 to the handler. A DataType the address space does not know, BaseDataType and Enumerations are not checked, as before. A ByteString is taken for an array of Byte, of namespace 0 and of its subtypes ("A Server shall accept a ByteString if an array of Byte is expected", Table 62), where the check of the arguments of namespace 0 refused it; an array of Byte is not taken for a ByteString. The check runs before the handler and so before the access checks a handler makes itself.
- gds/gdsserver (a specification fix, OPC 10000-4 §5.12.2.4, Tables 61 and 62): an input argument of the wrong type of any of the 16 Directory and CertificateDirectory Methods makes the result `Bad_InvalidArgument` ("one or more of the input arguments are invalid"), with the inputArgumentResults "the specific status code for each invalid argument" in the order of the arguments: `Bad_TypeMismatch` ("does not have the correct data type") for the wrong ones, Good for the others. The Directory answered `Bad_TypeMismatch` as the result of the operation, a code Table 61 does not list, with no inputArgumentResults. An ApplicationRecordDataType argument (RegisterApplication, UpdateApplication) that is not an ExtensionObject is refused by the Call service; a null one or a Structure of another DataType is `Bad_TypeMismatch`, one that does not decode `Bad_DecodingError` (Table 62: "an input argument with a Structure DataType cannot be decoded"), both in the inputArgumentResult, where the result of the operation was `Bad_TypeMismatch` or `Bad_DecodingError`. A null Variant of a String argument (the ApplicationUri of FindApplications, the names and URIs of QueryApplications and QueryServers, the SubjectName, PrivateKeyFormat and PrivateKeyPassword of StartNewKeyPairRequest) is the null String, which "applications shall not" tell from a null Variant (OPC 10000-6 §5.1.9), where it was `Bad_TypeMismatch`: FindApplications answers `Bad_InvalidArgument` for it, as for an empty ApplicationUri. `Bad_ArgumentsMissing`, `Bad_TooManyArguments` and the results of the GDS for valid arguments are unchanged; refused arguments change nothing (no transaction, store write or certificate request). There is no option that restores the old results.
- client, with `opcua.DynamicTypeDecoding` only (nothing changes without it): a Read result of a type that is decoded has the status of the server, not `StatusBadDataTypeIDUnknown`, and the first value of a new type costs a Browse, and a Read and a Browse per batch of DataTypes, during the call (in the publish loop for a subscription; while a reconnect recovers the subscriptions only the types resolved before are used, and a value is left undecoded rather than wait for a resolution in progress).

- client: a client that `Connect` connected sends a Read of the ServerStatus State when its session has been idle for half the revised session timeout (10 minutes with the default `SessionTimeout` of 20 minutes, if the server keeps it), where its session used to time out on the server; a connection that is gone without being closed now ends in `Disconnected` (and a reconnect with `AutoReconnect`) at the next keep-alive, where it was noticed at the next request of the application only. `SessionKeepAlive(0)` restores the behaviour of v1.42.1. `ClientMetrics` counts the keep-alive as a `Read`.
- server: model change events are on (Part 3 §9.32.2 "shall"): a node with a NodeVersion Property, from its NodeSet or `AddNodeVersion`, gets a new NodeVersion with each change of its References, and a GeneralModelChangeEvent goes to the Server Object; a Property with the SemanticChange bit gives SemanticChangeEvents and the SemanticsChanged bit. A server without such nodes sees no difference. `WithModelChangeEvents(false)` restores the behaviour of v1.42.
- server: the RolePermissions and AccessRestrictions of the `Model` of an imported NodeSet are the defaults of the nodes of its model ("The list of default RolePermissions for all Nodes in the model", Part 6 §F.2 Table F.1), where they were ignored: a node without RolePermissions is checked against them, and every service applies the AccessRestrictions to a node without its own. None of the NodeSets the library ships (namespace 0, GDS, DI, UAFX) has them. Other defaults, or none, are set with `Server.SetNamespaceDefaults`, and RolePermissions of a node replace the default ones. A namespace without defaults behaves as before.
- server: Browse of the Namespaces Object (`i=11715`) of a started server lists a NamespaceMetadata Object for every `NodeNameSpace` of the program and of the imports, where it listed only those of the NodeSets.
- server: Read of `Server_ServerStatus_SecondsTillShutdown` (`i=2992`) returns a UInt32 and of `Server_ServerStatus_ShutdownReason` (`i=2993`) a LocalizedText, the DataTypes of the ServerStatusDataType (OPC 10000-5 §12.10), where both returned an Int32 0. Specification fix, with no option to restore the old behaviour.
- server: Read of the EstimatedReturnTime Property of the Server Object (`i=12885`) returns the null DateTime ("If no estimate is known, a null DateTime shall be provided", §9.4) or the time `SetServerState` set, where it returned no value.
- server: Read of the Mandatory ServerCapabilities Properties without a value in the NodeSet answers Good, where it was `Bad_AttributeIdInvalid` (OPC 10000-5 §6.3.2): ServerProfileArray (`i=2269`) the String[] of `WithServerProfiles`, or the Profiles the inventory evidences; LocaleIdArray (`i=2271`) `["en"]` or `WithLocaleIDs`; MinSupportedSampleRate (`i=2272`) 0, the "minimum supported sample rate, including 0", as a sampling interval of 0 is exception-based sampling (OPC 10000-4 §5.13.1.2); MaxHistoryContinuationPoints (`i=2737`) 100, what the server keeps per session; SoftwareCertificates (`i=3704`) the empty SignedSoftwareCertificate array. Specification fix: a Mandatory Property has a value of its DataType; no option restores the error.
- server: Read of MaxBrowseContinuationPoints (`i=2735`) and MaxQueryContinuationPoints (`i=2736`) returns a UInt16, the DataType of OPC 10000-5 §6.3.2, where it returned a UInt32; a limit above 65535 is published as 65535. Specification fix, with no option to restore the old behaviour; a client that asserted a `uint32` reads a `uint16`.
- server: Call of GetMonitoredItems, ResendData, SetSubscriptionDurable and RequestServerStateChange on the Server Object answers as above, where it was `Bad_MethodInvalid`. `DurableSubscriptions{Disabled: true}` restores it for SetSubscriptionDurable; RequestServerStateChange without `WithServerStateChange` changes no state (`Bad_InvalidState`); GetMonitoredItems and ResendData have no option, as they answer only the session that owns the subscription and change nothing but what it is sent.
- server: a MonitoredItem of a durable subscription is revised to a queue of up to `DurableSubscriptions.MaxQueueSize` (10000), where every item had at most 100; only subscriptions a client made durable are affected.
- server: an ApplyChanges that fails, because the `PushManagement.Store` cannot write or because a certificate to delete is in use, discards its transaction and applies nothing ("When ApplyChanges is called the Server verifies that all the changes are consistent and can be applied without errors. If any errors are found then all changes are discarded", OPC 10000-12 §7.10.2); it kept the changes pending for another ApplyChanges. The result stays `Bad_InternalError` (store) or `Bad_InvalidState` (in use), with the errors in the TransactionDiagnostics, whose Result is now that of the discarded transaction. With `ApplyImmediately`, a change that cannot be stored is not made. Specification fix, with no option to restore the old behaviour; a client makes the changes again.
- server: ApplyChanges and CancelChanges of push certificate management return the result codes of OPC 10000-12 §7.10.9 and §7.10.11. Without an active transaction both are `Bad_NothingToDo` ("There is no active transaction"), where they were Good. From a session other than the one that created the transaction both are `Bad_SessionIdInvalid` ("The session is not valid for the active transaction"), where they were `Bad_TransactionPending`. ApplyChanges is `Bad_InvalidState` while a TrustList is open for writing: "No changes are applied and ApplyChanges can be called again after the TrustList is closed". It used to apply the changes. A client that calls ApplyChanges after a change that returned applyChangesRequired true is not affected. The `gds` client returns the codes as errors; opcuactl already takes `Bad_NothingToDo` as nothing to apply, as open62541 and node-opcua answer. Specification fix, with no option to restore the old results.
- server: AddSecurityGroup of the SKS (`EnableSecurityKeyService`) of a SecurityGroup it has with the same parameters returns its SecurityGroupId and NodeId with `Good_DataIgnored`, as OPC 10000-14 §8.5.2 asks for a SecurityGroup that exists with the same parameters, where it was `Bad_NodeIdExists`; other parameters remain `Bad_NodeIdExists`.
- uafx/fxserver, SetConfigurationDataCmd of a persistent ConnectionEndpoint (a specification fix, OPC 10000-81 §6.2.4.3.7: "If the ConnectionEndpoint related to ConfigurationData has IsPersistent set, SetStoredVariables (see 6.4.6.3) shall be called for all Variables indicated by Key and having the NonVolatile bit in the AccessLevelEx Attribute not set"): the Variables the command writes are stored, in one write of the store per endpoint configuration, and applied again by `EnableConnections` after a restart, where they were not stored. A store that does not commit fails the command with `Bad_ResourceUnavailable`, an unknown outcome with `Bad_InternalError`, in the ConfigurationDataResult of each Variable to store (library interpretation: Table 14 has no code for it; decision C3-D13, which `fxcm` reads), and the call is aborted (§6.2.4.3.11); the values written stay (Table 21), and stored values stay when a later command fails. CloseConnections leaves the stored values (§6.2.5.2: what happens to the ConfigurationData of a closed Connection is vendor-specific); ClearStoredVariables removes them. With a Store, an EstablishConnections with IsPersistent TRUE and SetConfigurationDataCmd therefore writes the store once more, before its commit point. The records are `sv/` keys, which a version before v1.43.0 does not know: it quarantines them, and such a record fences EstablishConnections on every AutomationComponent until it is discarded (`Connections.Discard`).
- client, Publish (a specification fix, OPC 10000-4 §5.14.5.1): the client keeps one Publish request per Subscription and one more outstanding, at most `MaxPublishRequests` (10), where it kept one whatever the number of Subscriptions. After `Bad_TooManyPublishRequests` (§5.14.5.3) it keeps no more than the server held for the rest of the session. `MaxPublishRequests(1)` restores one request.
- client, Republish (a specification fix, OPC 10000-4 §5.14.1.1, §5.14.6): a sequence number gap in a live session, in a NotificationMessage or a keep-alive, is filled with Republish of the missing numbers the server lists as available (§5.14.5.2), delivered in order before the message and acknowledged, where it was only logged. A number the server no longer has (`Bad_MessageNotAvailable`, §5.14.6.3) is skipped with a Warn log.
- client, Publish acknowledgements: each Publish request carries the pending acknowledgements and its response answers for them (results matched by position, §5.14.5.2); the acknowledgements of a request that fails are sent with the next one. A keep-alive no longer takes the expected sequence number back, and a message older than the expected one is dropped and acknowledged again.
- client, Publish responses: the responses are processed in the order the secure channel receives them, whatever order the goroutines that wait for them run in, so a message that was received never counts as missing. While a missing message is republished, the messages of the same subscription wait for it and those of the other subscriptions are delivered. When the Republish fails, the messages received are delivered nevertheless, in order. `Bad_SubscriptionIdInvalid` for such a Republish (OPC 10000-4 §5.14.6.3) recreates that subscription, after its received messages are delivered, or without `AutoReconnect` is an error on its channel; it does not change the connection state or transfer the other subscriptions. `Client.Republish` called by the application is as before.
- server, Publish (a specification fix, OPC 10000-4 §5.14.1.1 and §5.14.1.2, state table row 11): a subscription that has nothing to send when it gets a Publish request (the notifications it was waiting with are gone) answers with a keep-alive, which uses up no sequence number and is not retransmitted, and a wake without a notification sends nothing. It sent a NotificationMessage without notifications, with a sequence number of its own, which a client takes for a keep-alive and then misses.
- client, Read, Write, Browse and BrowseNext (a specification fix, OPC 10000-5 §6.3.11, ConformanceUnit Base Info Client Honour Operation Limits): a request with more operations than the MaxNodesPerRead, MaxNodesPerWrite or MaxNodesPerBrowse of the server is sent as several requests and the results are joined in order, with their DiagnosticInfos; the limits are read once per session, in one extra Read, when a request has more than one operation. A limit the server does not publish is no limit. A split request fails as a whole when one of its requests fails; a split Write is not atomic, so the values of the earlier requests are written.
- server: Read of the AccessLevel, UserAccessLevel, Historizing and AccessLevelEx Attributes of a Variable that does not store them now returns a value. This is a specification fix (OPC 10000-3 §5.6.2, Table 13: all four are Mandatory, and Historizing defaults to FALSE). Before, a Variable made with `NewVariableNode`, an imported Variable without Historizing and every Variable of a `MapNamespace` returned `Bad_AttributeIdInvalid`.
  - AccessLevel defaults to CurrentRead|CurrentWrite.
  - UserAccessLevel defaults to the AccessLevel.
  - Historizing defaults to false.
  - AccessLevelEx carries the AccessLevel in its first 8 bits (§8.58). It also has the bits 8 to 13 (NonatomicRead, NonatomicWrite, WriteFullArrayOnly, NoSubDataTypes, NonVolatile, Constant) an application sets with SetAttribute or a NodeSet states in the AccessLevel (Part 6 §F.8); the other bits are 0.
- server: a Write with an IndexRange to a Variable whose AccessLevelEx sets WriteFullArrayOnly now returns `Bad_WriteNotSupported`. The bit "Indicates if Write of IndexRange is supported" (OPC 10000-3 §8.58), and OPC 10000-4 §5.11.4.2 gives this status when an IndexRange write is not possible. Before, the range was merged into the array.
- server: GetEndpoints honours profileUris (OPC 10000-4 §5.5.4.1). It returns only the Endpoints whose TransportProfileUri is in the list, and none when none matches; an empty list still returns all Endpoints. Before, the filter was ignored.
- server: a ServiceFault now carries the requestHandle of its request. This applies to a ServiceFault from the dispatcher (an unsupported service, a missing session, an error of a handler) and to one for a response that cannot be encoded ("The requestHandle given by the Client to the request", OPC 10000-4 §7.33). Before, the requestHandle was 0. A request that cannot be decoded still gets 0.
- server: a queued Publish request whose timeoutHint has elapsed is now answered with `Bad_Timeout` and is not used for a NotificationMessage. The next queued request is used instead ("If the request timed out, a Bad_Timeout Service result is sent and another Publish request is used", OPC 10000-4 §7.32). A timeoutHint of 0 never times out. Its SubscriptionAcknowledgements were processed when it was received (below). Before, every queued request was used, whatever its age.
- server: the Server Object Properties ServerArray (`i=2254`), ServiceLevel (`i=2267`) and ServerRedundancy RedundancySupport (`i=3709`) now have values (OPC 10000-5 §6.3.1, §6.3.7). Before, a Read of them failed.
  - ServerArray is the ApplicationUri of the server.
  - ServiceLevel follows the ServerState in the sub-ranges of OPC 10000-4 §6.6.2.4.2: 255 Running, 199 Test, 0 Shutdown, 1 in the other states.
  - RedundancySupport is None.
- server: the ServerCapabilities Properties MaxArrayLength (`i=11702`), MaxStringLength (`i=11703`), MaxByteStringLength (`i=12911`) and MaxMonitoredItemsQueueSize (`i=31916`) now have values (OPC 10000-5 §6.3.2). Before, a Read of them failed.
  - MaxArrayLength is `ua.MaxVariantArrayLength` (65535).
  - MaxStringLength and MaxByteStringLength are the largest request message, `uacp.DefaultServerACK.MaxMessageSize` (2 MiB).
  - MaxMonitoredItemsQueueSize is the largest QueueSize a data MonitoredItem is granted: 100, or the larger MaxQueueSize of durable Subscriptions.
- pubsub (a specification fix, OPC 10000-14 §5.4.6.4, §6.4.1.1.1, §6.4.1.2.6, §6.4.1.3.6; that the configuration is what is refused is a library interpretation, as §5.4.6.4 says only that "the communication cannot be established"): the QosCategory and DatagramQos of a `DatagramWriterGroupTransport2DataType` and a `DatagramConnectionTransport2DataType` are checked, where they were ignored and the messages went out best effort. A DatagramQos with an empty QosCategory, a null element, an abstract or other type that is no QoS structure (in a WriterGroup no TransmitQosDataType), two elements of one type, the priority category without a priority element, and any QosCategory, as the runtime provides none, are a `*ConfigError` (`Bad_ConfigurationError`) of `Validate`, `New`, `AddConnection`, `AddWriterGroup` and the configuration Methods of a server; its Path names the connection, the group and the field. A refused change leaves the running components, the reservations and the store as they are. A best-effort configuration and the delivery guarantees of broker transports are as before. There is no option to accept such a QoS. **Before the upgrade** run `pubsub.Validate` of this version on the configuration and correct it: a server given such a configuration by `WithPubSub` or `WithPubSubStore` does not start, and a persistent UAFX endpoint of a v1.42 store is quarantined; the configuration stays as it is. The procedure and the recovery are in [docs/pubsub.md](docs/pubsub.md#before-an-upgrade).
- pubsub (OPC 10000-14 §6.4.1.6): a `DatagramDataSetReaderTransportDataType` of a DataSetReader on a datagram connection is accepted when it is best effort and has no Topic; all of them were refused as a type that is not supported, so no configuration of an earlier version has one and nothing is to be checked before an upgrade. Its QosCategory and DatagramQos are checked and refused as those of a WriterGroup are, with ReceiveQosDataTypes as elements (§6.4.1.6.3); the Path names the connection, the reader group, the reader and the field. The errors of `AddDataSetReader` name the connection now.
- pubsub, server, uafx: TransportSettings that are not null and that the PubSub runtime does not execute are refused at every level (PubSubConnection, WriterGroup, DataSetWriter, ReaderGroup, DataSetReader), where several were ignored. **Configurations with previously ignored non-null TransportSettings may now produce `Bad_ConfigurationError`.**
  - Refused are a type the library does not know, with a body, with a body without bytes or without one; a known type without a decoded binary body; a type that is not for the component or for the transport (any of a ReaderGroup: OPC 10000-14 §6.4.1.4, §6.4.2.4); and a type that decodes but is not a supported standard type. Absent TransportSettings and the null ExtensionObject (`i=0`, no body, OPC 10000-6 §5.2.2.15) are accepted. The supported types, those of the broker transports too, are as before and are listed in [docs/pubsub.md](docs/pubsub.md#transportsettings).
  - The error is a `*pubsub.ConfigError` that names the full path, the encoding TypeId and the reason: `connection "c": writer group "wg": TransportSettings: encoding TypeId ns=2;i=4711: a type that is not known, with a body that was not decoded`. A value of a supported type that is refused names the field, as `TransportSettings.QosCategory`, or the structure. The Path of a TransportSettings error ends with `TransportSettings`, and that of a DataSetWriter names its connection and WriterGroup too.
  - It applies to `Validate`, `New`, the methods that add a component, the configuration Methods, CloseAndUpdate and UpdatePubSubConfiguration of a server, and EstablishConnections. Rejected updates preserve the existing communication, the reservations and the stored configuration.
  - Persisted configurations may fail restoration under the strict startup policy: a server given such a configuration by `WithPubSub` or `WithPubSubStore` does not start, and a persistent UAFX endpoint of a v1.42 store is quarantined, with its record unchanged.
  - For UAFX, "communication configuration [that] cannot be applied" is `Bad_ConfigurationError` (OPC 10000-81 §6.2.4.3.9.2). For the rest of PubSub the refusal is a defensible library policy, rather than an explicit universal rejection rule prescribed by Part 14: "If no concrete subtype is defined for the transport mapping, the field shall be null" (OPC 10000-14 §6.2.7.5.1, §6.2.6.7.1, §6.2.4.5.1, §6.2.8.2.1, §6.2.9.13.1), which does not say what becomes of another. Package `ua` decodes ExtensionObjects of unknown types as before. There is no option to ignore them.
  - **Before the upgrade** validate the configuration with `pubsub.Validate` of this version and set the TransportSettings it names to null, or remove the component: [docs/pubsub.md](docs/pubsub.md#before-an-upgrade). Versions before v1.43.0 stored TransportSettings they did not know without the body.
- pubsub, server, uafx: the other ExtensionObjects of a PubSub configuration are refused as TransportSettings are, where several were taken for absent. **Configurations with such objects may now produce `Bad_ConfigurationError`.**
  - MessageSettings of a WriterGroup, DataSetWriter or DataSetReader of an unknown type or without a decoded body (the default content masks applied), and any of a ReaderGroup, which has none (OPC 10000-14 §6.2.6.7.1, §6.2.4.5.1, §6.2.8.2.1, §6.2.9.13.1, §6.3.1.2, §6.3.2.2); a SubscribedDataSet of an unknown type (the DataSets were received and written to nothing, §6.2.10); a DiscoveryAddress of an unknown type (§6.4.1.2.1) and the Address of a DataSetReader with a TypeId and no body (§6.4.1.6.1); a DataSetSource of an unknown type, which was an empty DataSet without fields in its DataSetMetaData (§6.2.3.5). The error names the field and the TypeId, also of an Address of a PubSubConnection.
  - Broker TransportSettings: a RequestedDeliveryGuarantee NotSpecified of a WriterGroup or DataSetReader is refused ("The value NotSpecified is not allowed", §6.4.2.3.4, §6.4.2.6.4), where it was QoS 0, as is one that is not in Table 141, and one of a DataSetWriter without a QueueName, which was ignored ("Overriding the WriterGroup setting is only valid if the DataSetWriter also overrides the QueueName", §6.4.2.5.4). **Before the upgrade** set BestEffort where QoS 0 is meant. `SetWriterQueue` without a queue leaves the guarantee to the group.
  - AMQP: a WriterGroup, DataSetWriter or DataSetReader with ExactlyOnce is in the Error state ("If the selected delivery guarantee cannot be applied, the WriterGroup shall set the state to Error", §6.4.2.3.4, §6.4.2.5.4, §6.4.2.6.4; Annex B.3.5), where it was AtLeastOnce.
  - 224.0.2.14, which "shall only be used for OPC UA discovery purposes" (§7.3.2.1), is refused as the address of a WriterGroup or ReaderGroup.
  - Broker TransportSettings: a ResourceUri or AuthenticationProfileUri of a WriterGroup, DataSetWriter or DataSetReader that is not that of its connection authenticates its queue (§6.4.2.3.2, §6.4.2.5.2, §6.4.2.6.2): the component is in the Error state without a KeyCredential for it; it was ignored. One of a DataSetWriter without a QueueName or MetaDataQueueName, of Actions without a MetaDataQueueName, is refused. A PubSubConnection with one of them is in the Error state while `WithTransportConfig` gives no credentials (§6.4.2.2.2), where it connected without any. See [docs/pubsub.md](docs/pubsub.md#credentials-of-a-broker).
  - uafx/fxcm: MessageSettings without a decoded body are something adoption cannot compare, as is a SubscribedDataSet that is not TargetVariables; they were taken for none. A DataSetSource or SubscribedDataSet with a TypeId and no body is refused (`Bad_NotSupported`), where it was skipped.
- uafx/fxserver (a specification fix, OPC 10000-81 §6.2.4.3.9.2): an EstablishConnections call whose WriterGroup QoS the SupportedQos of the PublisherCapabilities lack, whose DataSetReader QoS that of the SubscriberCapabilities lack, or whose QoS the PubSub runtime cannot provide, is aborted with `Bad_ConfigurationError` in the Result of the CommunicationConfigurationResults; a call with a priority QoS of a WriterGroup was established best effort before. A SupportedQos that is there but null, empty or not readable allows no QoS; only a missing one is no restriction (§6.2.7).
- client: the services that were sent whole are split by the OperationLimits of the server as well (OPC 10000-5 §6.3.11): RegisterNodes, UnregisterNodes, AddNodes, DeleteNodes, AddReferences, DeleteReferences, HistoryRead, HistoryUpdate, CreateMonitoredItems, ModifyMonitoredItems, SetMonitoringMode, DeleteMonitoredItems and SetTriggering, where a larger request was `Bad_TooManyOperations`. The first request of a session with more than one operation, of any of these, reads the limits. A call of several requests is not atomic (docs/client-guide.md#operation-limits); `Client.Send` sends a request whole, as before.
- server, SetTriggering (a specification fix, OPC 10000-5 §6.3.11): MaxMonitoredItemsPerCall limits "the sum of the linksToAdd and linksToRemove arrays"; the server limited each list, so a request with up to twice as many links is now `Bad_TooManyOperations`.
- server, BrowseNext (a specification fix, OPC 10000-4 §5.9.3.2): a request that releases its continuation points is answered with no results, "The continuation points are released and the results and diagnosticInfos arrays are empty", where it had one result per point: Good, or `Bad_ContinuationPointInvalid` for a point that was gone, which is no error now. A client that reads `Results[0]` of such a response must not.
- gds: `Enrollment.ClientOptions` applies the whole pulled trust list (`opcua.TrustList`) where it applied only the trusted certificates. A server certificate is refused when it or an issuer is revoked, when a CA of its chain has no current revocation list in the trust list (`opcua.TrustListValidation` excuses that), and when its chain does not reach a self-signed certificate (OPC 10000-4 §6.1.3). A client that runs past the nextUpdate of the lists must read the trust list again (`Client.SetTrustList`).
- uafx/fxserver: `Bad_InvalidArgument` has the inputArgumentResults, "the specific status code for each invalid argument" (OPC 10000-4 §5.12.2.4, Tables 61 and 62), where the result had none:
  - EstablishConnections (OPC 10000-81 §6.2.4.2, Tables 8 and 9): `Bad_TypeMismatch` for a structure of another DataType, `Bad_DecodingError` for one that does not decode, `Bad_OutOfRange` for an argument that is not what Table 8 requires for the CommandMask, or for the CommandMask itself;
  - ReassignControl with a null LockContext or one that is no ConnectionEndpoint (§6.5.5, Table 70), EditConnectionConfigurationSets with an Action that is not of the enumeration (§6.7.4) and CloseAndUpdate with another number of Operations than sets in the file (F.3.3, Table F.39): `Bad_OutOfRange`.
  - An array of NodeIds or Operations of more than one dimension (the Methods declare ValueRank 1, OPC 10000-3 §5.6.2) is `Bad_InvalidArgument` with `Bad_TypeMismatch` for the argument, where the result was `Bad_TypeMismatch`, which Table 62 has for an argument, not a Method; SetStoredVariables and ClearStoredVariables took it as an empty array.
- server, alarm Methods (specification fixes of OPC 10000-9):
  - AddComment with a NULL Comment, "both locale and text are empty", is `Bad_InvalidArgument` (§5.5.6), with `Bad_OutOfRange` in the inputArgumentResult of the Comment, where it cleared the Comment. An empty text with a locale clears it.
  - A null Variant as the EventId is the null ByteString (OPC 10000-6 §5.1.9): `Bad_EventIdUnknown`, where it was `Bad_TypeMismatch`.
  - ConditionRefresh and ConditionRefresh2 with a subscription of another session are `Bad_UserAccessDenied` (§5.5.7, §5.5.8, Tables 19 and 22), where they were `Bad_SubscriptionIdInvalid`; ConditionRefresh of a subscription without event items is `Bad_NothingToDo` (Table 19), where it was Good; the copies of a RefreshStartEvent, and of a RefreshEndEvent, have the same EventId, "Each of the Event copies shall contain the same EventId" (§5.5.7).
  - Reset and Reset2 are `Bad_InvalidState` for an alarm that is not latched, is active, or is still to be acknowledged or confirmed (§5.8.5, Table 44), where only an active alarm was refused and an unlatched one ignored.
  - The shelving Methods are also called with the ConditionId as the ObjectId (§5.8.17.2, §5.8.17.4, §5.8.17.6).
  - The SelectedResponse of an AuditConditionRespondEventType is a UInt32 (§5.10.5, Table 125), where it was an Int32; `opcua.ParseAuditConditionEvent` reads both.
- client (a specification fix, OPC 10000-4 §6.1.7: "ApplicationInstanceCertificates verification shall be executed every time the SecurityToken is renewed for a SecureChannel"): the server certificate is validated before every renewal (opc.tcp and opc.wss, every 45 minutes by default) as for a new connection: the current trust list, the current time, `OnUntrustedCertificate`, `TrustListValidation`. A certificate that is no longer accepted (expired, revoked, not trusted, its issuer expired, or with `TrustList` a revocation list past its nextUpdate) closes the connection, as applications "shall never communicate with another application that they do not trust" (§6.1.3); it went on until it was lost. With AutoReconnect the client tries to connect again. `InsecureSkipVerify` validates nothing, as before. No option restores the old behaviour.
- client: an `OnUntrustedCertificate` handler is also called at renewals, and `PeerCertificate.Verified` follows the last validation.
- client (a specification fix, OPC 10000-4 §6.7: "In case of security failures, the Client shall use the GetEndpoints Service to fetch the most up to date security information from the Server"): after a security failure, of the connection or of a reconnect attempt, AutoReconnect reads the endpoints before the next attempt and uses the certificate it finds there once it validates. It reads them again when CreateSession refuses what it found, which comes over a channel without security. It did so only after `Bad_CertificateInvalid`, and once, and it does only that with `InsecureSkipVerify`.
- client (a specification fix, OPC 10000-6 §6.7.4): the channel is closed with `Bad_SecurityChecksFailed` when an OpenSecureChannel response names another certificate than the one the request was encrypted with. The signature was always verified with the key of the latter; only the certificate in the header was not compared.
- server (a specification fix, OPC 10000-4 §6.1.3 Table 100, §6.1.7; OPC 10000-12 §7.8.2.10; security): the server validates application certificates, X.509 user certificates (DefaultUserTokenGroup), TLS client certificates (DefaultHttpsGroup) and those of `VerifyGroupCertificate` as the client does with `TrustList`:
  - A certificate that a CA issued needs the current revocation list of each CA of its chain, where a CA without one was no error with push management, and `WithClientCertificateTrustList` had none at all. A list is current from its thisUpdate until its nextUpdate and without a critical extension. A certificate that is itself in the trusted certificates needs them too, unless it is self-signed: a trusted self-signed certificate needs no revocation list.
  - The chain has to end at a self-signed certificate, presented or in a list, where a trusted intermediate CA or certificate sufficed.
  - It applies to opc.tcp, opc.wss, opc.https, opcua+uajson and reverse connections, to the registrations of a discovery server, to the SKS and UAFX servers, at every renewal of a SecurityToken, at CreateSession and when a trust list changes.
  - The error a client gets is `Bad_SecurityChecksFailed` for a certificate that is invalid, untrusted, revoked, of unknown revocation status, of an incomplete chain or refused by the policy check ("If this check fails on the Server side, the error Bad_SecurityChecksFailed shall be reported back to the Client"), where it was the StatusCode of the step; also for what a `WithClientCertificateValidator` or `uasc.Config.ClientCertificateValidator` returns. An expired certificate is `Bad_CertificateTimeInvalid` or `Bad_CertificateIssuerTimeInvalid`, where it was `Bad_CertificateUntrusted`. X.509 users still get `Bad_IdentityTokenRejected`. `Rejection.Status`, the `OpenSecureChannelHook`, the audit events and the log have the detail; the audit event of the service has the EventId of the AuditCertificateEventType in its message.
  - `Bad_CertificateChainIncomplete` and `Bad_CertificatePolicyCheckFailed` are audited as AuditCertificateInvalidEventType (Table 100), where they were AuditCertificateUntrustedEventType and AuditCertificateMismatchEventType. A certificate refused when a trust list changes is audited too.
  - A push without the revocation lists of its CAs is accepted ("All suppressible errors shall be ignored", OPC 10000-12 §7.8.2.5), applied by ApplyChanges and then refuses their clients, the administrator included: it gets the response, then its channel is closed ("Note that some Clients may not be able to reconnect because they are no longer trusted", §7.10.9).
  - A changed user trust list closes the sessions whose X.509 user certificate it does not accept, with their subscriptions (§7.10.9); one whose certificate only expired goes on as an anonymous session (`WithIdentityExpiryDelay`). A changed application trust list closes the sessions of opc.https and opcua+uajson whose certificate it does not accept (§7.8.2.5).
  - **Upgrade.** Before the upgrade put the current CRL of every CA, the root included, and the issuer certificates of incomplete chains into the trust list: `WithClientTrustList` instead of `WithClientCertificateTrustList(ca)`, `TrustedCrls` and `IssuerCrls` of `PushManagement.TrustList` and `UserTokenTrustList` or of the list that is pushed. A trust list that a `pushstore` restores has to have them too; add them with a push before the upgrade, or let `Server.SetGroupTrustList` add them after the start. Where a CA has no CRL, `WithTrustListValidation` (and the options of the other groups) accepts the unknown status. Lists of self-signed certificates need nothing.
  - **Operation.** A server whose CRLs pass their nextUpdate refuses every client of the CA at the next renewal. Read the trust list from the GDS again, or push it, before that, and alert when it fails (docs/security.md, Operating a trust list with revocation).
- client: a revocation list whose thisUpdate is to come is not current ("the issue date", RFC 5280 §5.1.2.4): `Bad_CertificateRevocationUnknown` with `TrustList`, where it was used.
- gds/gdsserver: the thisUpdate of a CRL is 5 minutes before it is signed, for applications whose clock is behind, and a CRL is renewed with less than half of `CRLLifetime` left, where it was half of its own validity.
- server (a specification fix, OPC 10000-4 §6.1.7, §6.1.3): a renewal whose client certificate is refused closes the connection at once and drops the requests that still wait to be processed. The validator was called at renewals before, but the requests received until then were still processed and answered before the connection was closed.
- server: ApplyChanges that replaces the application trust list, and ResetToServerDefaults, close the open channels whose client certificate the new list does not accept, after the responses to the requests received so far, the one of ApplyChanges included (OPC 10000-12 §7.10.9: "the Server shall force existing SecureChannels affected by the changes to renegotiate and use the new Server Certificate and/or TrustLists"). They stayed up until the next renewal or the end. The sessions and subscriptions are kept for a channel that is accepted. A manager that removes its own certificate loses its connection.
- server (OPC 10000-4 §6.7: "OpenSecureChannel returns Bad_CertificateInvalid in the case of a new Server ApplicationInstanceCertificate"): an OpenSecureChannel made for an earlier certificate of the server is answered with the Error `Bad_CertificateInvalid`, where the connection was closed without one.
- client (a specification fix, OPC 10000-4 §6.7: "the Client shall only create a new Session if ActivateSession fails"): a connection lost while AutoReconnect activates the session on a new secure channel, or an ActivateSession that is not answered in time, does not cost the session any more. The client opens another channel and activates the session again; its subscriptions stay in it and are not transferred. A fault of the server leads to a new session at once, as before, and so do 10 attempts in a row without an answer: a server that closes the connection or is silent instead of answering keeps the client waiting for up to 10 times the `ReconnectInterval` or the `RequestTimeout` before the client creates a new session. When the server has processed the request and the response was lost, it refuses the repeated one on a channel with signatures, because it uses a serverNonce once (§5.7.3.1); the session is then replaced and its subscriptions transferred. The same for a password or token in an EccEncryptedSecret, whose ephemeral key is spent with the first request.
- server and gds/gdsserver, the arguments of the Methods (specification fixes of OPC 10000-4 §5.12.2.2, §5.12.2.4 Tables 61 and 62, and OPC 10000-6 §5.1.9): FileType, FileDirectoryType, TrustListType, RoleSetType, RoleType, ServerType, the SKS and its push targets, SetSecurityKeys, push certificate management and the PubSub configuration file:
  - A null Variant is the null value of an argument whose DataType has one (OPC 10000-6 §5.1.2, Table 1), where the handlers refused it as a wrong type: a null NodeId is then an unknown one, a null String an empty one, and RequestServerStateChange takes a null EstimatedReturnTime and Reason.
  - `Bad_InvalidArgument` of these Methods has the inputArgumentResults, "the specific status code for each invalid argument", of every invalid argument: `Bad_TypeMismatch` for a wrong type (a null or unknown Structure included), `Bad_OutOfRange` for a value the Method does not accept. FindApplications of the GDS with an ApplicationUri that is too long or "not a valid URI" is `Bad_InvalidArgument` (OPC 10000-12 §6.5.4), where only an empty one was. AddPushTarget takes a null UserTokenType, "The default is Anonymous" (OPC 10000-14 §8.7.2).
  - Where the clause of a Method has another result, that one is returned: `Bad_NotSupported` for Open of a TrustList with a mode it does not allow (OPC 10000-12 §7.8.2.2), for the PrivateKey of UpdateCertificate that is invalid, has no supported format or whose PFX password is wrong (§7.10.5; `Bad_InvalidArgument` or `Bad_SecurityChecksFailed` before; a key that is not the one of the certificate is still `Bad_SecurityChecksFailed`), and for StartSigningRequest with a key the GDS has no CA for (§7.9.3); `Bad_OutOfRange` for a keySizeInBits CreateSelfSignedCertificate does not support (§7.10.6); `Bad_NoMatch` for GetSecurityGroup of an unknown SecurityGroupId (OPC 10000-14 §8.3.3; `Bad_NotFound` before).
  - AddSecurityGroup (OPC 10000-14 §8.5.2): a SecurityPolicyUri the SKS does not support is `Bad_InvalidArgument`, where it was `Bad_SecurityPolicyRejected`; a null or empty one is that of PubSub-Aes256-CTR and a KeyLifetime of 0 is 1 hour, the defaults of the SKS, and a MaxFutureKeyCount + MaxPastKeyCount above 65534 is adjusted to it, where all were refused; a KeyLifetime below 100 ms (also a negative one) or above 292 years is adjusted to it ("If the requested value exceeds the limits defined by the SKS, the value is adjusted by the SKS"), where one that is negative, less than 1 ns or above 292 years was `Bad_InvalidArgument` and a shorter one than 100 ms was taken (NaN is still `Bad_InvalidArgument`); a MaxFutureKeyCount of 0 is 2, the default of the SKS ("If 0 is passed in, the SKS sets the default MaxFutureKeyCount"), where it was 0. `KeyService.AddSecurityGroup` is unchanged. CloseAndUpdate of the PubSub configuration with a null element of ConfigurationReferences is `Bad_InvalidArgument`, where it was `Bad_TypeMismatch`, which §9.1.3.7.6 has for the content of the file.
  - There is no option that restores the old results. A client that matched one of them matches the new one; the clients of the library need no change (`uafx/fxcm` takes `Bad_NoMatch` and `Bad_NotFound` of GetSecurityGroup).
- uafx/fxserver: GetRecords with the continuation point of a call with other arguments has the inputArgumentResult `Bad_OutOfRange` of ContinuationPointIn.
- uafx/fxserver: the ConnectionConfigurationSetProcessingStarted, Succeeded and Failed events (OPC 10000-81 §8.6 to §8.9) have an EventId, a Time and a ReceiveTime, the mandatory Properties of BaseEventType (OPC 10000-5 §6.4.2), which were null.
- uafx/fxcm: CommitUpdates reflects a changed Qos or ReceiveQos of a flow onto the PubSubConfigurations, which it ignored ("If any changes are made to the PubSubCommunicationFlowConfiguration, the related PubSubConnection information … will be updated", OPC 10000-81 E.6.2; "QosCategory and DatagramQos are derived from ReceiveQos and Qos", E.6.5). A QoS OPC 10000-14 does not allow (§6.4.1.1.1, §6.4.1.3.6, §6.4.1.6.3), and one that a transport or TransportSettings which are not datagram cannot hold, is a `*ConfigError`, `Bad_InvalidState` over the wire, and the set stays in edit. An AutomationComponent that cannot provide the QoS then refuses the Connection (`Bad_ConfigurationError`, §6.2.4.3.9.2).
- uafx/fxserver (a specification fix): the ToInboundFlow Reference of a ConnectionEndpointConfiguration is to its SubscriberConfiguration ("The ToInboundFlow Reference is used to link a ConnectionEndpointConfiguration to a SubscriberConfiguration", OPC 10000-81 §6.8.2; §6.13.3.2); it was to the flow.
- uafx/fxserver (a specification fix, OPC 10000-5 §7.18): the Selections Property of a SelectionList Variable of the ConnectionManager has the DataType of the Variable ("the DataType of the Selections Property array of the instance shall be the same as the DataType of the instance"); it was BaseDataType.
- uafx/fxserver (a specification fix): RenewLock and ExitLock of the Lock of a ConnectionConfigurationSet by a client that does not own it are `Bad_UserAccessDenied` ("This Method can only be called from the same Application which initiated the lock", OPC 10000-100 §7.6, §7.7, with the code of §7.2), as they are for the Locks of ControlGroups, where they answered -1, E_NotLocked ("the Object is not locked"): a set is locked to a client or "shall be locked to the ConnectionManager" (OPC 10000-81 §6.8.2). InitLock of a set stays -1, E_AlreadyLocked (§7.5). `TestConnectionManagerLock` and `TestLockArgumentResults` have the new results.
- server (security, a specification fix, OPC 10000-4 §5.7.3.1, "the Server shall verify that the Client supplied a UserIdentityToken that contains the same ClientUserId as the token currently associated with the Session", and §5.14.7.1): a session activated with an issued token moves to another SecureChannel, and its subscriptions to another session, only with a token of the same owner. Any issued token of any user was accepted for the session, and for the subscriptions any from the same client application. The owner is, as OPC 10000-5 §6.4.3 has it, the `iss` and `sub` claims of a JWT that the issued token policy announces as such, or what `WithIssuedTokenOwner` returns; a refreshed token of the same owner moves the session. Without either only the very same token does: another one gets `Bad_IdentityChangeNotSupported`, respectively `Bad_UserAccessDenied`, as another user always did. A server with opaque issued tokens that its clients refresh needs `WithIssuedTokenOwner`. Subscriptions of the same owner may now move between client applications.
- server (a specification fix, OPC 10000-5 §6.4.3): the ClientUserId of audit events, conditions and the session diagnostics is the owner of the issued token where the server knows it, not `IssuedToken` respectively empty.
- server: the claims of a JWT are matched by their exact names (RFC 7519 §10.1.1: claim names are case-sensitive). `Roles` or `GROUPS` counted as `roles` and `groups` for the managed RoleSet.
- server (a specification fix, OPC 10000-4 §5.7.3.1): an ActivateSession refused with `Bad_SecurityPolicyRejected` because of the ephemeral key it asks for leaves the session with its user and roles; the new ones were already taken.
- server (a specification fix, OPC 10000-4 §5.7.3.1): refuses an ActivateSession over a new SecureChannel with mode Sign when the user is anonymous (`Bad_IdentityTokenRejected`). A client that loses its connection there gets a new Session and transfers its Subscriptions; go-opcua's client does that on its own and loses no notification. Users that authenticate, and anonymous users of SignAndEncrypt, keep their Session.
- server (a specification fix, OPC 10000-4 §5.9.5.1): RegisterNodes copies the NodeIds of the request to the response, unknown ones too, where an unknown one came back as a null NodeId. A NodeId with an identifier longer than 4096 characters or bytes (OPC 10000-3 §8.2.4) fails the request with `Bad_NodeIdInvalid` (Table 44).
- server (a specification fix, OPC 10000-4 §6.5.10, §6.5.6): with auditing on, every TransferSubscriptions reports an AuditSessionEventType (`Session/TransferSubscriptions`, the SessionDiagnostics Object as SourceNode, OPC 10000-5 §6.4.7) and every Cancel an AuditCancelEventType, failed ones too. A request whose handler panicked is audited as the failed one the client is told about.
- server (a specification fix, OPC 10000-5 §6.4.3): the ClientUserId of an anonymous user is null in audit events and conditions, where it was `Anonymous`.
- server (a specification fix, OPC 10000-4 §6.5.4): the log entries of RegisterServer and RegisterServer2 have the Server names and isOnline, and a request that failed has one too.
- server (a specification fix, OPC 10000-4 §7.9): continuation points follow "A Server shall automatically free ContinuationPoints from prior requests from a Session if they are needed to process a new request from this Session". A Browse, QueryFirst or HistoryRead of a session that holds the maximum frees the oldest points of its earlier requests, which are `Bad_ContinuationPointInvalid` from then on; Browse and QueryFirst were `Bad_NoContinuationPoints`, and a client that gave up its points without releasing them could not browse for ten minutes. A request with more operations to halt than the maximum has `Bad_NoContinuationPoints` for "any remaining operations" of it, those included that would not have needed a point.
- server (a specification fix, OPC 10000-4 §7.9): continuation points "remain active until the Client retrieves the remaining results, the Client releases the ContinuationPoint or the Session is closed". Those of Browse and QueryFirst no longer expire after 10 minutes, and those of HistoryRead no longer after 30 seconds. MaxHistoryContinuationPoints is 100 per session; the limit was 100 of the server, where one session could make the points of another invalid.
- server (a specification fix, OPC 10000-4 §5.9.3, §5.10.4 and §7.9): BrowseNext and QueryNext return at most RequestedMaxReferencesPerNode and MaxDataSetsToReturn results, "A Server shall not return more than this number of results", and a new continuation point while there are more; they returned all the rest at once.
- server: a `Historian` keeps its continuation points until they are read on or released with `ReleaseContinuation`, which the server does for the sessions; they expired after 30 seconds and were limited to 100. An application that calls `ReadRaw` or `ReadEvents` itself releases the points it does not use. A HistoryProvider gets `ReleaseContinuation` for every point that the server does not read on.
- server (a specification fix, OPC 10000-4 §5.13.2.1): CreateMonitoredItems of a data item that the user may not read succeeds, and "the bad status Bad_NotReadable or Bad_UserAccessDenied shall be returned in the Publish response"; it was the result of the item, which was not created. Any other status stays a result of CreateMonitoredItems: `Bad_NodeIdUnknown`, `Bad_SecurityModeInsufficient` of the AccessRestrictions and what an AccessController answers besides these two. Event items are refused as before. A client that tells a denied item by the result of CreateMonitoredItems has to look at the status of its first notification.
- server (a specification fix, OPC 10000-4 §5.13.2.1 and §5.7.3.1; security): data MonitoredItems have the access rights the session has at the time. The server checked them when the item was created only, so an item kept reporting values after the user of the session was changed with ActivateSession, the Subscription was transferred to a session or channel with other rights, or the role or the permissions were taken away. The AccessController, AccessRestrictions and AccessLevel are checked before each sample, for each Publish response and for each message that is sent again: a value queued or sent under other rights is not delivered, and a Republish of such a message is `Bad_MessageNotAvailable`. An item whose rights are taken away reports the status once; "If the access rights change to read rights, the Server shall start sending data for the MonitoredItem". Items are re-evaluated at an ActivateSession of an active session, TransferSubscriptions, a change of the managed RoleSet, `Server.SetNamespaceDefaults` and `Node.SetAttribute` of AccessLevel, AccessLevelEx, UserAccessLevel and AccessRestrictions. Audit events queued for a session that may not receive them any more are dropped.
- server: `AccessController.CheckRead` is called for every sample and for every item in a Publish or Republish response, outside of requests and concurrently, also with `WithParallelSessions(false)`. It has to return promptly and must not wait for a lock that is held around `Server.ChangeNotification`. After a change of rights that only the AccessController knows of, `Server.ChangeNotification` for the node has it reported at once.
- server (specification fix, OPC 10000-14 §6.2.5.4 Table 40, §6.2.12.4): CloseAndUpdate refuses SecurityKeyServices that have no ApplicationUri, another ApplicationType than SERVER or CLIENT, or another SecurityMode than SignAndEncrypt: an added or modified WriterGroup, ReaderGroup or DataSetReader with `Bad_ConfigurationError`, the DefaultSecurityKeyServices as a whole with that status. What the configuration has already is not refused.
- server (specification fixes, OPC 10000-14 §9.1.3.7.6, §6.2.12): CloseAndUpdate applies the DefaultSecurityKeyServices and ConfigurationProperties of the file, which it ignored; the references to SecurityGroups and, with a KeyPusher, to PubSubKeyPushTargets change the Security Key Service, where they were `Bad_NotSupported`; what is read from the file has those parts. A client that writes back a file it read writes them too: DefaultSecurityKeyServices that are not empty replace those of the server. The change of a top-level field alone is ChangesApplied TRUE. SetSecurityKeys takes the keys of a group without SecurityKeyServices from the DefaultSecurityKeyServices. The same holds for EstablishConnections with a PubSub configuration, which is "according to the behaviour of the CloseAndUpdate Method" (OPC 10000-81 §6.2.4.3.9.2).
- server: the functions of `KeyService.OnChange` and `KeyPusher.OnChange` run within the PubSub transaction when CloseAndUpdate makes the change: they do not change the PubSub configuration of the server.
- server (a specification fix, OPC 10000-5 §6.4.2): an event of `EmitBaseEvent` has the EventId, the EventType (BaseEventType), the Time, the ReceiveTime and the Message (the BrowseName of the SourceNode, or of the notifier) the application left unset; they were null. The audit events of the server and of `ReportAuditEvent`, the model change events and the events of a ConditionRefresh and of a full event queue have a ReceiveTime, which was null. What the application set is not changed. An event without an EventType passed every OfType filter; it is a BaseEventType now. The event history stores the EventId the event items receive, where it made one of its own.
- server (a specification fix, OPC 10000-5 §6.4.3, OPC 10000-3 §7.18): `ReportAuditEvent` reports an event without a SourceNode with the Server Object as its SourceNode, and at the notifiers that refer to one of those given with HasNotifier.
- uafx/fxcm: each EstablishConnections and CloseConnections call has its own AuditEntryId, `fxcm:<set>:run:<n>:call:<n>` ("pass the identifier for this entry with the request", OPC 10000-4 §6.5.2); the other requests of a run keep `fxcm:<set>:run:<n>`, which the calls had too.
- uafx/fxserver (a specification fix, OPC 10000-5 §8.3.2): the processing events of the ConnectionManager (OPC 10000-81 §8.6 to §8.9) are at the Server Object too, not only at the ConnectionManager, whose EventNotifier has the SubscribeToEvents bit now (OPC 10000-3 §4.7.1).
- uafx/fxserver (a specification fix, OPC 10000-5 §6.4.27): the SourceName of AuditUpdateMethodResultEventType events is `Attribute/Call`; it was `Method/<name>`. The Message begins with the name of the Method.
- client and server (security, a specification fix, OPC 10000-4 §7.40.6, "This token shall be encrypted by the Client if required by the SecurityPolicy of the UserTokenPolicy", "If the token is encrypted, it shall use the EncryptedSecret format"): issued tokens under an RSA policy, also with mode SignAndEncrypt, are sent as an RsaEncryptedSecret (§7.40.2.4) bound to the session nonce, and the server refuses any other form with `Bad_IdentityTokenInvalid`. The client sent them as they are and the server took what came, so that with mode Sign the token could be read on the wire. The validator, the role mapper and the owner get the token of the issuer, as before. ECC policies and policy None are as before; over opc.https a secured endpoint names its policy in the IssuedToken policy and a None endpoint takes the token in clear text inside TLS. **go-opcua v1.42 and earlier is refused by this server, and its servers do not understand this client, for issued tokens under an RSA policy: update both sides together.** Tokens in the legacy format of §7.40.2.2, "used together with the USERNAME UserIdentityToken", are refused too; the server could not decrypt them before either.
- server (security, a specification fix, OPC 10000-4 §7.40.4, Table 189): a password in clear text is refused with `Bad_IdentityTokenInvalid` when the policy that applies, that of the UserTokenPolicy or of the SecureChannel, is not None. It was accepted, also with mode Sign. A password that comes as an RsaEncryptedSecret, which §7.40.4 asks of passwords of more than 64 bytes, is accepted.
- client (security, a specification fix, OPC 10000-4 §7.40.4, Table 189, "Invalid configuration shall be rejected"): a password or an issued token whose UserTokenPolicy names None is not sent over a SecureChannel with mode Sign; `errors.ErrInvalidSecurityConfig`. It was sent in clear text.
- server (security, a specification fix, OPC 10000-4 §7.40.5 and §7.40.6): "a Server shall invalidate the credentials of the Session within a configurable time after the token expires. The Session shall stay valid with the Anonymous Role. If the Server does not allow anonymous users, it should close the Session". A session kept the user of an X.509 certificate or issued token that expired. It is an anonymous session within a second, or `WithIdentityExpiryDelay`, with its MonitoredItems re-evaluated, or is closed (`SessionClosedByServer`, its subscriptions kept for a transfer) if its endpoint does not offer the Anonymous token. The server takes the expiration from the certificate, from the `exp` claim of a JWT announced with `IssuedTokenTypeJWT`, or from `WithIssuedTokenExpiry`; an issued token that has expired is refused with `Bad_IdentityTokenRejected`, whatever the validator says. A client keeps its user by activating the session with a new token.
- server (security, a specification fix, OPC 10000-6 §6.5.2.3): a JWT with a `cnf` claim is accepted over a SecureChannel with the client certificate of that thumbprint only. The claim was not looked at.
- server (security, a specification fix, OPC 10000-4 §5.14.7.1): TransferSubscriptions gives an anonymous client a subscription only when the old and the new session have the same ApplicationUri and mode Sign or SignAndEncrypt, `Bad_UserAccessDenied` otherwise: two anonymous sessions without security counted as the same user. **An anonymous client without security cannot take over a subscription any more; after the loss of its session it has to create a new one.** A renewed client certificate with the same ApplicationUri takes over.
- server (a specification fix, OPC 10000-4 §5.14.7.1, §5.7.3.1 and OPC 10000-5 §6.4.3, "the ClientUserId shall be the X509 Subject Name of the Certificate"): the users of two X.509 certificates with the same subject name are the same user, whose session moves to another SecureChannel and whose subscriptions to another session. The certificates had to be the same.
- server (a specification fix, OPC 10000-4 §5.14.7.4, Table 96): TransferSubscriptions of a subscription the session owns already is `Bad_NothingToDo`, also in its audit event; it was Good.
- server (a specification fix, OPC 10000-4 §5.14.7.2): TransferSubscriptions with sendInitialValues repeats the last value of every data MonitoredItem in Reporting mode without a queued one. The parameter was ignored.
- client: a subscription the server refuses to transfer in a reconnect, `Bad_UserAccessDenied` for instance, is recreated at once and reported as `SubscriptionRecoveryRecreated` with the status code in the `Detail`. The client took it for its own and asked to Republish it, which lost the subscription if the server did not answer that with `Bad_SubscriptionIdInvalid`.
- server (a specification fix, OPC 10000-4 §5.8 to §5.14, the service result codes): a request without operations is answered with `Bad_NothingToDo`: AddNodes, AddReferences, DeleteNodes, DeleteReferences, Browse, BrowseNext, TranslateBrowsePathsToNodeIds, RegisterNodes, UnregisterNodes, Read, HistoryRead, Write, HistoryUpdate, Call, CreateMonitoredItems, ModifyMonitoredItems, SetMonitoringMode, DeleteMonitoredItems, SetPublishingMode, TransferSubscriptions and DeleteSubscriptions. The response was Good with no results. Handlers registered with `RegisterHandler` get no such request.
- server (a specification fix, OPC 10000-3 §5.6.2 and §8.57): `NodeNameSpace.Attribute`, and with it Read and MonitoredItems, applies AccessLevel and UserAccessLevel to the Value Attribute only. Every Attribute of a Variable without CurrentRead was `Bad_NotReadable` or `Bad_UserAccessDenied`, AccessLevel itself included.
- server (security): BrowseNext and QueryNext apply the access rights their session has at the time, after a change of its user, roles or channel (OPC 10000-4 §5.7.3.1): they returned the references, and the values, that the Browse or QueryFirst had found with the rights of then. A node that may no longer be browsed is the status of the BrowseNext result and no part of a QueryNext. QueryNext reads the values it returns; deleted nodes are left out.
- server (security): CreateMonitoredItems and ModifyMonitoredItems with a deadband do not tell whether a Variable the user may not read is a Number or has an EURange. The item is created (OPC 10000-4 §5.13.2.1) and a deadband the Variable does not allow is reported as `Bad_FilterNotAllowed` or `Bad_MonitoredItemFilterUnsupported` in the Publish response when the user may read it.
- server, push certificate management (a specification fix, OPC 10000-12 §7.10.5 and OPC 10000-4 §6.1.3): UpdateCertificate validates an application instance certificate with the trust list of its certificate group, that of the transaction if it has one: the certificate or one of its issuers has to be trusted and its issuers have to be in the list (`Bad_CertificateChainIncomplete`, `Bad_CertificateUntrusted`, `Bad_CertificateRevoked`, `Bad_CertificateIssuerRevoked`); a self-signed certificate has to be trusted itself. The IssuerCertificates argument is ignored for it, not stored and not passed to the `StoreCertificate` of a push store (`issuers` is empty), and its validity period, which a server may suppress, is only logged. Before, a certificate of any CA was accepted, its issuers were stored, and an expired one was `Bad_CertificateTimeInvalid`. Clients call AddCertificate for the CA, or for the self-signed certificate, before UpdateCertificate. Certificates of other types, those of the DefaultHttpsGroup for example, are checked as before.
- server, push certificate management (a specification fix, OPC 10000-12 §7.10.6): CreateSelfSignedCertificate is for a certificate slot that is empty, counting the changes of the transaction, and `Bad_InvalidState` for one that has a certificate: DeleteCertificate and CreateSelfSignedCertificate in one transaction replace a certificate. It needs at least one DNS name or IP address, a SubjectName for other than application instance certificates, and for an HttpsCertificateType one of the names as the common name (`Bad_InvalidArgument`); without a SubjectName an application instance certificate gets the name and manufacturer of the server. The validity period begins one day before the call and is LifetimeInDays long, and what cannot be created is `Bad_NotSupported`. So is a lifetime of less than two days, 0 among them: a library interpretation, as the clause names neither a minimum nor a default, but a certificate of one day would be over when it is created. Set LifetimeInDays (`gds.SelfSignedCertificate`): 0 was 365 days before. `Bad_TransactionPending` while another session has a transaction. Before, it replaced the certificate of the slot and took over its subject and names, and the validity period began 5 minutes before the call.
- gdsserver (a specification fix, OPC 10000-12 §7.9.8): GetCertificates with a null CertificateGroupId returns the certificates of all groups of the application rather than those of the DefaultApplicationGroup, `Bad_InvalidArgument` for a group that is not one of the application, and only certificates that are valid now.
- pubsub (security, a specification fix, OPC 10000-14 §6.2.12.2 Table 89 and §5.4.5.3): keys that expired are not used for more than two KeyLifetimes after that. `security.KeyRing`, and with it `sks.KeySource`, returns the new `security.ErrKeyExpired` (which wraps `ErrNoKeys`) for them; it kept using the last key without end. A WriterGroup goes to Error and stops sending ("it shall go into Error state and shall stop sending messages secured with the expired key"), a DataSetReader goes to Error and refuses messages under the key; both recover with new keys. Keys without a KeyLifetime do not expire. An SKS or pusher that is away for longer than that now stops the communication it secures.
- ua (specification fixes, OPC 10000-6):
  - A nil pointer of a built-in type is the null value of the type (§5.1, §5.2.2), as a Value of a Variant and as an element of an array too, in the binary and the JSON encoding; `*ExpandedNodeID`, `*XMLElement` and others failed to encode. JSON Compact leaves out the Value of a Variant that is null.
  - The binary encoding of an ExpandedNodeID with a NamespaceURI has the NamespaceIndex 0: "If the NamespaceUri is present, then the encoder shall encode the NamespaceIndex as 0 in the stream" (§5.2.2.10); it was the index of the NodeID. The NamespaceUri and ServerIndex flags follow the fields, "Not present if null or empty" and "Not present if 0" (Table 21), where the flags of the NodeID decided: a URI without its flag was lost, and an empty one was written.
- server (a specification fix, OPC 10000-6 §5.2.2.10): AddNodes, AddReferences, DeleteReferences and QueryFirst resolve the NamespaceUri of an ExpandedNodeId with the NamespaceArray, "the NamespaceIndex inside the NodeId shall be ignored"; they used the index. A URI the server does not have is Bad_ParentNodeIdInvalid, Bad_NodeIdRejected, Bad_TypeDefinitionInvalid or Bad_TargetNodeIdInvalid.
- server, GDS (specification fixes, OPC 10000-5 §6.4.27): the SourceName of the audit events of the RoleSet, of Reset of AlarmMetrics and of the GDS Directory is `Attribute/Call`, where it named the method (`Method/AddIdentity`); the Message and the MethodId do. The AuditConditionEventTypes keep `Method/` and the name (OPC 10000-9 §5.10.2). A FinishRequest or RevokeCertificate that fails reports an AuditUpdateMethodEventType event: CertificateDeliveredAuditEventType and CertificateRevokedAuditEventType are "the result of" a Method "completing successfully" (OPC 10000-12 §7.9.13, §7.9.14).
- server (a specification fix, OPC 10000-9 §5.10.1, §5.10.3): with auditing on, a change of a Condition that no client requested (`Enable`, `Disable`, `Update` and the setters, a shelving that ends, a suppression group) reports the audit event of the Method of the same function, with the SourceName `Internal/Enable` and so on; it reported none.
- server, EventNotifier (specification fixes, OPC 10000-3 §5.5.1, §8.59; OPC 10000-4 §5.13.2):
  - CreateMonitoredItems refuses an event item on a Node without the EventNotifier Attribute (Bad_AttributeIdInvalid) and on an Object or View without the SubscribeToEvents bit (Bad_NotSupported); both were accepted. An application that emits events at an Object of its own sets the bit.
  - The import of a NodeSet takes the EventNotifier of its Objects, which was dropped: the Server Object has SubscribeToEvents ("The Server Object shall be the root notifier", OPC 10000-5 §8.3.2), where it read 0.
  - The EventNotifier of a Node that is not an Object or a View is Bad_AttributeIdInvalid; Variables answered a value.
  - The GDS sets the bit of the Directory, `fxserver.EnableConnections` those of the AutomationComponents and FunctionalEntities, whose events they report.
- server, event hierarchy (specification fixes, OPC 10000-3 §7.17, §7.18; OPC 10000-9 §5.12):
  - An event of a Condition, an audit event of one, ConditionRefresh and `ReportEvent` reach every notifier above the source, along HasEventSource, HasNotifier and their subtypes, once each, also when the References change later. Conditions reached their source, the configured notifiers and the Server Object only; `ReportEvent` followed HasNotifier only.
  - `ReportEvent` reports an event that is not an audit event at its SourceNode as well.
  - The source of a Condition that is a Variable or Method is the target of HasEventSource, where it was of HasNotifier, whose target is an Object.
- server, fields of Conditions (specification fixes, OPC 10000-9):
  - LastSeverity is 0 until the Severity changes: "Initially this Variable contains a zero value" (§5.5.2); it was the Severity.
  - ClientUserId is set with the Comment, "the identity of the user who inserted the most recent Comment" (§5.5.2); a call without a Comment changed it.
  - A Condition is retained "as long as any ConditionBranches require Operator input" (§5.5.2), and reports its own event when its last branch ends and Retain becomes False.
  - ConditionClassName is "the DisplayName of the ConditionClassType" (OPC 10000-5 §6.4.2), `BaseConditionClassType` by default, where it was the BrowseName or `BaseConditionClass`.
  - The SourceTimestamp of a read ConditionVariable is that of its SourceTimestamp Property (§5.3), and the Comment has one from the start.
  - "Acknowledging an Alarm shall automatically silence an Alarm" that has a SilenceState; a re-alarm sets the time of ActiveState ("The Alarm active time is set to the time of the re-alarm"), and ReAlarmRepeatCount "is reset when an Alarm returns to normal", where it was at the next activation (§5.8.2).
  - A Severity of 0 in an update, or above 1000, is refused with `ErrConditionSeverity`.
- server (security, a specification fix, OPC 10000-3 §8.55, "Browse: The Client is allowed to see the references to and from the Node", and §8.56): Browse and BrowseNext leave out the References to nodes that the session may not browse (the Browse permission of their RolePermissions, `CheckBrowse` of the AccessController, AccessRestrictions with ApplyRestrictionsToBrowse). TranslateBrowsePathsToNodeIds and the RelativePaths, operands and RelatedTo of a Query do not follow them, and a TranslateBrowsePathsToNodeIds from a node that may not be browsed has the status of browsing it, `Bad_UserAccessDenied` or `Bad_SecurityModeInsufficient`. Only the node itself was checked, and TranslateBrowsePathsToNodeIds checked nothing. **An `AccessController` whose `CheckBrowse` denies nodes hides them from their parents now**, and `CheckBrowse` is called for every Reference that is returned. A page of references holds what the session may see; a continuation point is not returned for References it may not see. TransactionDiagnostics of push management "is only visible to Clients with access to the SecurityAdmin Role" (OPC 10000-12 §7.10.3), and with `WithRoleManagement` the Properties of the roles "shall only be browseable […] by authorized administrators" (OPC 10000-18 §4.4.1): `rolemgmt` reports `Bad_NotFound` for them to other users, where it reported `Bad_UserAccessDenied`.
- client (a specification fix, OPC 10000-4 §7.40.4, "When using an RSA based SecurityPolicy and the password exceeds 64 bytes, it is encrypted and serialized as described in 7.40.2.4"): a password of more than 64 bytes is sent as an RsaEncryptedSecret; it was in the legacy format of §7.40.2.2. go-opcua servers v1.42 and earlier do not understand it.
- server (security, a specification fix, OPC 10000-4 §7.40.2.2, "Servers shall reject UserIdentityTokens with invalid padding"): a password in the legacy format followed by bytes that are not zero is `Bad_IdentityTokenInvalid`. So is one of more than 16 blocks of the RSA key, a limit of this server: each block was an operation with the private key, up to the size of a message.
- server, push certificate management (a specification fix, OPC 10000-12 §7.10.2, "When ApplyChanges is called the Server verifies that all the changes are consistent ... If any errors are found then all changes are discarded", with §7.10.5): ApplyChanges validates an application instance certificate of UpdateCertificate with the trust list that is applied with it, if that changed after UpdateCertificate. A certificate it does not validate fails ApplyChanges with the status of the validation (`Bad_CertificateChainIncomplete`, `Bad_CertificateUntrusted`, `Bad_CertificateRevoked`), with an error of its certificate group in the TransactionDiagnostics; nothing is applied.
- server (a specification fix, OPC 10000-4 §6.1.3, OPC 10000-5 §6.4.12): AuditCertificateEventType events for the certificates that UpdateCertificate and ApplyChanges refuse, for the validation errors they ignore ("Suppressed validation errors are always reported via auditing"; Status true), and for the certificate of an X.509 user identity token that does not parse or whose key does not fit the policy. The status the client is told is as before.
- ua (specification fixes, OPC 10000-6):
  - A Variant that holds a Variant is encoded as the Variant it holds, in the binary, JSON and XML encodings; it was encoded as type 24. "The value shall not be a Variant but it could be an array of Variants" (§5.2.2.16). The decoders refuse one (`Bad_DecodingError`); they accepted it. The Go values are unchanged: `NewVariant` takes a `*Variant`, and `Variant.Variant` returns it.
  - JSON: the members of a DataValue and of a DiagnosticInfo that hold their default value are not encoded, in none of the forms, also when the mask has their bit (§5.4.2.18, §5.4.2.13). A Status Good, for one, was `"Status":{}`. The mask after decoding has the bits of the members that are there. A DiagnosticInfo or DataValue with default members only is itself the default value and left out of a structure in Compact; so it is in XML.
  - JSON Verbose: a null ExtensionObject is `{}` (§5.4.2.16), where it was `null`; as an element of an array it stays `null` (§5.4.2.1).
- server, triggering (a specification fix, OPC 10000-4 §5.13.1.6): an event item in Sampling mode queues its events, and reports them when an item it is linked to triggers; it queued nothing. An item, data or event, triggers when a notification is queued for it: in Sampling mode too, "it is not reported when the triggering item triggers", and for the first time when the first notification is queued after the link was made. It triggered only when it was reported, also for notifications from before the link. A Disabled item does not trigger, and "Setting the mode to DISABLED causes all queued Notifications to be deleted" (§5.13.4.1) holds for events. ConditionRefresh queues its events for items in Sampling mode. In a Publish response the triggered items come in the order of the subscription.
- server (security, a specification fix, OPC 10000-3 §8.55, "A Client only receives an Event if this bit is set on the Node identified by the EventTypeId field and on the Node identified by the SourceNode field"): every event of a Subscription needs the ReceiveEvents permission of its EventType and of its SourceNode, when it occurs, when it is put into a Publish response and when it is sent again. Only audit events were checked, and only their EventType. An application whose nodes or namespace defaults have RolePermissions without ReceiveEvents has to add it for the roles that receive the events. Nodes without RolePermissions are not affected.
- server (security, a specification fix, OPC 10000-3 §8.56): the AccessRestrictions of a notifier hold for its event items. CreateMonitoredItems answers `Bad_SecurityModeInsufficient`, and no event is delivered over a channel that does not fulfil them; they were checked for data items only.
- server (a specification fix, OPC 10000-5 §6.4.2, "Values will range from 1 to 1 000"): the Severity of an event of the application (`EmitBaseEvent`, `ReportEvent`, `ReportAuditEvent`) is reported as 1 when it is 0 and as 1000 when it is above; it was reported as it was. The `BaseEvent` is not changed and no event is refused.
- server (a specification fix, OPC 10000-3 §8.59, "Shall always be zero"): the reserved bits of an EventNotifier read 0 whatever the application or the NodeSet set, and a Write of them is `Bad_OutOfRange`.
- client (a specification fix, OPC 10000-6 §5.2.2.10, "the NamespaceIndex inside the NodeId shall be ignored"): `Browse`, `BrowseNext` and `TranslateBrowsePathsToNodeIDs` return an ExpandedNodeId with the NamespaceURI of a namespace in `Client.Namespaces` with the index of that namespace and without the URI, and `NodeFromExpandedNodeID` resolves it; the node helpers, and the packages that follow References, took the NamespaceIndex of the NodeId, which is 0. No request is added. An id of another server (ServerIndex) or with an unknown URI is returned as the server sent it; `Walk`, `WalkLimitDedup` and `BrowseWithDepth` do not descend into it, nor take it for the node of this server with the same NodeId.
- server (a specification fix, OPC 10000-4 §5.9.4 and §7.30): TranslateBrowsePathsToNodeIds returns all the targets of a path, "a list of NodeIds", and follows each element from all the targets of the one before, with "the Node based on the type definition of the starting Node" first. It followed the first match of each element, so that a path which only another match has was `Bad_NoMatch`, and returned one target. **A caller that takes a result for one target has to look at the first one.** A Reference to a Node of another server is a target with its RemainingPathIndex and the absolute namespace URI, the status then `Uncertain_ReferenceOutOfServer`; it was no match. An empty RelativePath is `Bad_NothingToDo`, it was `Bad_BrowseNameInvalid`. More than 1000 targets are `Bad_TooManyMatches`, a path for which the server would look at more than 200 000 References (2 000 000 of the types) is `Bad_QueryTooComplex`.
- server (a specification fix, OPC 10000-4 §7.30 and A.2, "if the namespace prefix is omitted then namespace index 0 is used"): a TargetName is the BrowseName of the target, with its namespace, in TranslateBrowsePathsToNodeIds, the RelativePaths of a Query and the operands of a filter. A TargetName in namespace 0 matched the name in any namespace. **`NodeFromPath` and other paths in namespace 0 do not find the nodes of a namespace of the application any more: use `NodeFromPathInNamespace` or `NodeFromQualifiedPath`.**
- server: the References to a node have its BrowseName: after `SetBrowseName`, a `SetAttribute` of the BrowseName and a write of it, where they kept the one before, and those of `Node.AddObject` and `Node.AddVariable`, which had the name in namespace 0. `ReferenceDescription.BrowseName` of a Browse changes with it (OPC 10000-4 §7.29).
- server (a specification fix, OPC 10000-4 §7.7.4.5): the BrowsePath of a SimpleAttributeOperand follows "forward references which are subtypes of the HierarchicalReferences ReferenceType" to Objects and Variables, in the filter of a Query and the operands that are read from the address space. It followed every forward Reference.
- client: `Node.TranslateBrowsePathsToNodeIDs`, and with it the path helpers, take an `Uncertain_ReferenceOutOfServer` result that has a target in the server they ask. It was an error.
- server (security, a specification fix, OPC 10000-3 §8.55): the permission of the Attribute is checked in Read, Write, Query and the monitored items. Reading the RolePermissions needs ReadRolePermissions and the other Attributes than the Value Browse ("the Client is able to Read to Attributes other than the Value or the RolePermissions Attribute"), where Read was needed for all of them; writing Historizing needs WriteHistorizing, the RolePermissions WriteRolePermissions and the others than the Value WriteAttribute, where Write was enough. **Grant ReadRolePermissions, WriteAttribute and WriteHistorizing to the roles that are to have them.**
- server and gds/gdsserver, the TrustList Methods (specification fixes, OPC 10000-12 §7.8.2.5 to §7.8.2.7):
  - CloseAndUpdate and AddCertificate validate the certificates of a TrustList for application instance certificates with the new list ("the Server shall verify that every Certificate in the new TrustList is valid using the validation process defined in OPC 10000-4. All suppressible errors shall be ignored") and return the StatusCode of Part 4 §6.1.3, at the first failure, with the audit events of the certificates. A certificate whose issuer is not in the list is `Bad_CertificateChainIncomplete`, a revoked one `Bad_CertificateRevoked`; both were accepted. Groups of another Purpose are not validated, nor lists the application sets.
  - AddCertificate with IsTrustedCertificate FALSE is `Bad_CertificateInvalid` ("issuer Certificates cannot be added with this Method"). Write issuer certificates with their CRLs through the file: `gds.Client.WriteTrustList`.
  - AddCertificate and RemoveCertificate are `Bad_TransactionPending` while any transaction is in progress, also one of the session itself, which they continued. Call ApplyChanges in between, or make the changes with one CloseAndUpdate.
  - RemoveCertificate is `Bad_CertificateChainIncomplete` for a CA certificate that another certificate of the list needs: remove that one first, or write the list.
  - A list that gets too large is `Bad_RequestTooLarge`, where it was `Bad_EncodingLimitsExceeded`; a Write beyond MaxTrustListSize keeps the latter.
- server, push certificate management (a specification fix, OPC 10000-12 §7.10.17): the TransactionDiagnostics have the status `Bad_OutOfService` before the first transaction ("If no transaction has started the values of all Variables have a status of Bad_OutOfService"), where they had empty values and a Result of Good, and the Result has the status `Bad_InvalidState` while a transaction is in progress, where it was Good. `gds.Client.TransactionDiagnostics` returns the two as its Result.
- server, push certificate management (a specification fix, OPC 10000-12 §7.10.13): after ResetToServerDefaults "the Server shall set the ServerState to SHUTDOWN and the shutdownReason to a localized message". The State of the ServerStatus is SHUTDOWN_4 and the ServiceLevel Maintenance (0), SecondsTillShutdown counts down from 10. The server goes on serving: restart it, or call `SetServerState` with RUNNING_0.
- server, with `WithAuditing` (a specification fix, OPC 10000-4 §6.5.9): CreateSelfSignedCertificate, DeleteCertificate, ApplyChanges, CancelChanges and ResetToServerDefaults report an AuditUpdateMethodEventType event, also when they are refused; only calls that changed a certificate or a trust list had events.
- server: DeleteNodes with deleteTargetReferences is `Uncertain_ReferenceNotDeleted` for a node that is referenced from another server (OPC 10000-4 §5.8.4.4), where it was Good. The reference of a local node with the same NodeId is no longer taken for it.
- ua, JSON and the JSON DataSetMessages (specification fixes):
  - The StatusCode Good has no Code in the VerboseEncoding and the deprecated non-reversible form ("The Code is omitted if the numeric code is 0 (Good)", OPC 10000-6 §5.4.2.12 Table 37, §H.4); it was `{"Code":0}`. In both 1.04 forms a StatusCode Good of a Structure, and the Body of a Variant with it, are left out (§H.4).
  - A value of a registered Enumeration that has no name is a JSON string in the VerboseEncoding and the non-reversible form ("If the literal is not known to the encoder, the numeric value is encoded as a JSON string", §5.4.4.2); it was a number. Types that are not registered with their names are numbers, as before.
  - An OptionSet or Enumeration type of 64 bits is a JSON string ("Int64 and UInt64 values shall be formatted as a decimal number encoded as a JSON string", §5.4.2.3); it was a number. The decoder takes both.
- ua, binary (specification fixes, OPC 10000-6 §5.2.2.17): a DataValue is encoded without the members that hold their default, a null value, StatusCode Good, a null timestamp and Picoseconds without their timestamp, whatever its EncodingMask says. Picoseconds over 9999 are 9999 ("The decoder shall treat values greater than or equal to 10 000 as the value '9999'"), and the decoder ignores Picoseconds without their timestamp.
- ua: `DiagnosticInfo.UpdateMask` clears the bit of an index -1 ("An index of -1 indicates that there is no value for the string", OPC 10000-6 §5.2.2.12), which it set, and an index 0, the first string, keeps the bit it had, which was cleared.
- server and gds/gdsserver, TrustLists (specification fixes):
  - Open for writing creates or continues a transaction, unless the changes apply at once, and is `Bad_TransactionPending` while that of another Session is in progress (OPC 10000-12 §7.8.2.2); the transaction began with CloseAndUpdate.
  - AddCertificate with IsTrustedCertificate TRUE of a CA certificate is `Bad_CertificateInvalid` ("CA Certificates and their CRLs shall be managed with the Write Method on the containing TrustList Object", §7.8.2.6). A self-signed application instance certificate may be one by its basicConstraints (OPC 10000-6 §6.2.2). Write CA certificates through the file: `gds.Client.WriteTrustList`.
- server (security, specification fixes, OPC 10000-3 §8.55, OPC 10000-14 §6.2.11): the TargetVariables and the PublishedVariables of a PubSub configuration that a Session changes need the permission of their AttributeId (`AttributeAccessController`), where the Write and the Read permission of the Value decided for each.
- pubsub (a specification fix, OPC 10000-14 §7.2.4.6.3 Table 168): the discovery announcements are numbered "in the scope of a PublisherId". The connections of a PublisherId share the SequenceNumber, which goes on when they are removed and added; it was one of each connection, from 0.
- pubsub/jsonmsg: with a NamespaceArray and a DataSetMetaData with Namespaces, the NodeIds of the latter are compared by namespace URI; the same index was the same DataType.
- server, views (specification fixes, OPC 10000-4): Browse ignored the view. One that is no View is `Bad_ViewIdUnknown`, a timestamp with a View `Bad_ViewTimestampInvalid`, a viewVersion that is not the ViewVersion of the View `Bad_ViewVersionInvalid` and both `Bad_ViewParameterMismatch` (§5.9.2.3); a Node that is not in the View is `Bad_NodeNotInView` (§5.9.2.2). InView of a null operand is FALSE, where it was TRUE ("If operand[0] does not resolve to a NodeId that identifies a View Node, this operation shall always be False", §7.7.3).
- server, Browse (specification fixes, OPC 10000-4 §5.9.2): a browseDirection that is not in the enumeration is `Bad_BrowseDirectionInvalid` and a referenceTypeId that is no ReferenceType `Bad_ReferenceTypeIdInvalid`; both were Good with no References. The References of a Symmetric ReferenceType "are always considered to be in forward direction": they are returned as forward ones, once, and not with browseDirection INVERSE.
- server, `MapNamespace` (specification fixes): a NodeId that is no key is `Bad_NodeIdUnknown` in Browse and for every Attribute in Read, where Browse answered Good without References. Browse applies the browseDirection, referenceTypeId and nodeClassMask to its References.
- server (a specification fix, OPC 10000-3 §5.2.4): the BrowseName of the Objects and Root nodes of a namespace (`NodeNameSpace`, `MapNamespace`) and of the keys of a `MapNamespace` has the index of the namespace, where it had 0: a browse path to them names it (`2:http://example.com/sensors`). The Reference from the Root of a `MapNamespace` to its Objects node has the BrowseName of that node.
- server, AddNodes (specification fixes, OPC 10000-4 §5.8.2, §7.24): the NodeAttributes of all NodeClasses but Variable were ignored, and the ArrayDimensions, MinimumSamplingInterval and Historizing of a Variable. `Bad_NodeClassInvalid` for a NodeClass that is not one, `Bad_BrowseNameInvalid` for a missing name, `Bad_NodeAttributesInvalid` for attributes of another NodeClass or that are not valid, `Bad_ReferenceTypeIdInvalid` for a ReferenceType that does not exist, `Bad_ReferenceNotAllowed` for one that is not hierarchical or is abstract, `Bad_TypeDefinitionInvalid` for one that is not of the NodeClass. The ReferenceTypeId was taken as one of namespace 0, whatever its namespace. The GeneralModelChangeEvent has the HasTypeDefinition Reference.
- server, AddReferences (specification fixes, OPC 10000-4 §5.8.3): TargetServerUri and the ServerIndex were ignored: the Reference was added to the Node of this server with the same NodeId, or was `Bad_TargetNodeIdInvalid`. `Bad_ServerUriInvalid` for a TargetServerUri that is not valid or does not fit the ServerArray, `Bad_ReferenceNotAllowed` for an abstract ReferenceType, `Bad_NodeClassInvalid` for a targetNodeClass other than that of the target. DeleteReferences is `Bad_ServerIndexInvalid` for a ServerIndex that is not in the ServerArray (§5.8.5).
- server (specification fixes, OPC 10000-4): `Bad_MonitoringModeInvalid` for a monitoringMode that is not in the enumeration, of the item in CreateMonitoredItems (§5.13.2.4) and of the service in SetMonitoringMode (§5.13.4.3); `Bad_TimestampsToReturnInvalid` in ModifyMonitoredItems (§5.13.3.3); `Bad_MaxAgeInvalid` for a negative maxAge of Read (§5.11.2); `Bad_InvalidArgument` for an UpdateDataDetails whose performInsertReplace is Remove or not in the enumeration (OPC 10000-11 §6.9.2.1) and for a RegisterServer with an unknown serverType. They were taken over, ignored, or answered per value.
- uasc (specification fixes, OPC 10000-4 §5.6.2.3): a server refuses an OpenSecureChannel whose requestType is not in the enumeration with `Bad_RequestTypeInvalid`, and one that opens a channel with a securityMode that is not with `Bad_SecurityModeRejected`.
- server (security, a specification fix, OPC 10000-3 §8.55): the history of a node needs ReadHistory, InsertHistory, ModifyHistory and DeleteHistory, where it needed Read and Write under the `RBACAccessController`. A Role that has Read but not ReadHistory no longer reads history, one that has Write but none of the others no longer changes it; a Role that has ReadHistory without Read reads the history now. Add the permissions to the RolePermissions and to the DefaultRolePermissions of the namespaces. A controller of your own is asked CheckRead and CheckWrite as well, unless it implements `HistoryAccessController`.
- server (security, a specification fix, OPC 10000-3 §8.55): a HistoryRead of events returns those that the session may receive live, by ReceiveEvents on the EventType and the SourceNode and an `EventSourceAccessController`; only audit events were checked. A HistoricalEventFilter keeps the SourceNode, whatever it selects.
- server (specification fixes, OPC 10000-3 §5.2.8, §5.6.2, §5.7): UserWriteMask, UserAccessLevel and UserExecutable have what the session may do, in Read, monitored items and Query, by the RolePermissions and a controller with `AttributeAccessController` or `HistoryAccessController`, which is asked for it; they had what the node stores. They never exceed WriteMask, AccessLevel and Executable. A Query returned the UserRolePermissions of all Roles (§5.2.10); it returns those of the session.
- server (specification fixes): Call of a Method whose Executable is FALSE is `Bad_NotExecutable` (OPC 10000-4 §5.12.2.4), where the handler ran. A Method without the Attributes Executable and UserExecutable reads TRUE, they are mandatory (OPC 10000-3 §5.7).
- server: `EmitEvent` delivers to the event items of the Node; it delivered event fields to the items of its other Attributes as well (OPC 10000-4 §7.25).
- client (a specification fix, OPC 10000-6 §5.2.2.10): `QueryFirst` and `QueryNext` return the ExpandedNodeIds of their results with the index of a NamespaceURI in `Client.Namespaces`. `Node.ReferencedNodes` leaves out the targets in other servers and in namespaces the server does not have, which it returned as Nodes of the connected server; `Node.TypeDefinition` is nil for such a type, and `MethodArguments` skips such a target.
- server, the RelatedTo filter operator (specification fixes, OPC 10000-4 §7.7.3, Table 119): operand[1] is the type of the target and operand[2] the ReferenceType; they were swapped. The operator has six operands, `Bad_FilterOperandCountMismatch` otherwise: operand[4] and operand[5] decide whether the subtypes of the types and of the ReferenceType count, which they always did. With operand[3] hops the target is looked for "at the depth specified by the hop", where it was at any depth up to it, and with 0 hops at every depth, where that was 1; a value that is not "implicitly convertible to UInt32" makes the result FALSE. An operand that does not resolve makes it FALSE, where it was NULL. operand[0] and operand[1] may be other RelatedTo elements, operand[2] HasSubtype with 0 hops tells whether a type is a subtype of another, and Symmetric References are followed from both ends. The server looks at 200000 References for a candidate at most; the result is NULL beyond them.
- server, the MonitoredItem services (specification fixes, OPC 10000-4 §5.13.3 to §5.13.6): ModifyMonitoredItems, SetMonitoringMode, SetTriggering and DeleteMonitoredItems ignored the subscriptionId, which "qualif[ies] the monitoredItemId". An unknown Subscription, or one of another Session, is `Bad_SubscriptionIdInvalid` of the service, where the items of another Session were `Bad_SessionIdInvalid`; an item of another Subscription is `Bad_MonitoredItemIdInvalid`, where it was changed or deleted.
- server, event items (specification fixes, OPC 10000-4 §5.13.3, §7.22.3): ModifyMonitoredItems of an event item refuses a filter that is not valid, as CreateMonitoredItems does, and the item keeps its parameters; it ignored the filter, answered Good and changed the other parameters. No filter, or one without select clauses, is `Bad_EventFilterInvalid`. The response has the EventFilterResult. In both services a `DataChangeFilter` or an `AggregateFilter` of an event item is `Bad_FilterNotAllowed` and something that is no monitoring filter `Bad_MonitoredItemFilterInvalid` (Table 68, Table 178); they were `Bad_EventFilterInvalid`.
- server (security, a specification fix, OPC 10000-3 §8.55, AddNode "is only used in the DefaultRolePermissions and DefaultUserRolePermissions of a NamespaceMetadata"): AddNodes needs AddNode in the DefaultRolePermissions of the namespace of the new Node, and AddReference of the parent for the Reference to it, where it needed AddNode of the parent. **A server that lets clients add Nodes has to grant them with `Server.SetNamespaceDefaults`** and AddReference on the parents.
- server, AddNodes (specification fixes, OPC 10000-4 §5.8.2): the server assigns the NodeId when the requestedNewNodeId is null, which was `Bad_NodeIdInvalid`. It adds the Nodes with the ModellingRule Mandatory of the type beneath an Object or a Variable ("All Nodes with a ModellingRule of Mandatory shall be created or an existing Node shall be referenced that conforms to the InstanceDeclaration", §5.8.2.1, OPC 10000-3 §6.4.2), and DeleteNodes deletes them with it; a client that adds them itself gets `Bad_BrowseNameDuplicated` for them. A Node without a parent is `Bad_ParentNodeIdInvalid`, an Object or Variable without a TypeDefinition or with an abstract one `Bad_TypeDefinitionInvalid`, a BrowseName that the parent has by the same ReferenceType `Bad_BrowseNameDuplicated`, a NodeId of an unknown namespace `Bad_NodeIdRejected`, where it was `Bad_NodeIdUnknown`, and so is one of a namespace that keeps no Nodes (`MapNamespace`), which was Good. The DataType, ValueRank, ArrayDimensions and Value that a Variable does not specify are those of its VariableType, where it has them (§5.8.2.2).
- server (a specification fix, OPC 10000-4 §5.11.2.4, §5.11.4.4): a Read or Write of a NodeId of an unknown namespace is `Bad_NodeIdUnknown`; Read answered Bad and Write `Bad_NodeNotInView`.
- server, RelativePaths (a specification fix, OPC 10000-4 §5.9.2.2, §7.30): the References of a Symmetric ReferenceType "are always considered to be in forward direction", as in Browse: TranslateBrowsePathsToNodeIds and the paths of Queries and filters follow them from both ends, and by no element with isInverse.
- server (a specification fix, OPC 10000-3 §5.5): the Objects nodes of the namespaces (`NodeNameSpace`, `MapNamespace`) have no DataType Attribute, which Objects do not have. `server/testdata/nodeset_golden.txt` changes with them.
- server (a specification fix, OPC 10000-4 §5.14.1.2): the SubscriptionAcknowledgements of a Publish request "are processed when the Publish request is received", where the server processed them when it answered the request with a NotificationMessage: those of a request answered with a ServiceFault (`Bad_TooManyPublishRequests`) were not processed.
- server, subscription diagnostics (specification fixes, OPC 10000-5 §12.15): DataChangeNotificationsCount and EventNotificationsCount count the notifications ("one element of the monitoredItems array"), where they counted the NotificationMessages, and RepublishRequestCount also the requests answered with `Bad_MessageNotAvailable`.
- server (a specification fix, OPC 10000-4 §5.14.1.1): the retransmission queue is that of the Session, as "The Session maintains a retransmission queue size of at least two times the number of Publish requests per Session the Server supports": twice the Publish requests a Session queues, at least 200 NotificationMessages of all its Subscriptions, where each Subscription kept 10. An overflow drops the message sent first, also after the sequence number rolled over to 1, where it dropped the lowest sequence number. TransferSubscriptions moves the messages to the new Session, AvailableSequenceNumbers are in the order of sending, and the messages of a deleted Subscription are dropped. A client that does not acknowledge makes the server keep more messages than before.
- server, HistoryRead (specification fixes, OPC 10000-11 §4.5): the values of raw, modified, at-time and annotation reads have the timestamps of TimestampsToReturn only (Source: the SourceTimestamp, Server: the ServerTimestamp, Both: both), where they had all the provider returned. A stored value without a ServerTimestamp makes a read with Server or Both `Bad_TimestampNotSupported` for that node; a custom `HistoryProvider` that keeps the SourceTimestamp only answers the reads of clients that ask for Both, the default of this client, with it. The server does not change the values of the provider. Interpolated values, Bad_NoData and Bad_BoundNotFound have the time asked for as both. Processed reads are as before, without a ServerTimestamp for Source.
- server, `Historian` (specification fixes, OPC 10000-11):
  - UpdateData with Update is `Good_EntryInserted` or `Good_EntryReplaced` ("it should use", §6.9.2.4), where it was Good. A client that compares an operation result with Good needs to accept them.
  - Insert and Update of a time older than all values of a full history are `Bad_OutOfRange` (§6.9.2.2, §6.9.2.4); the value was dropped and the result Good.
  - UpdateData and UpdateAnnotations give a value without a ServerTimestamp the time of receipt (OPC 10000-4 §7.11.4).
  - DeleteRawModified records the deleted values as modifications with the update type Delete (§3.1.7, §6.5.3.3).
  - DeleteAtTime "deletes all raw values, ModifiedValues, and Annotations ... for the specified timestamps" (§6.9.6.2): it deleted one raw value. It is Good when any of them was there.
  - A raw read sets the ExtraData bit of a value with modifications (§3.1.7: "shall set the ExtraData bit in the StatusCode").
  - The modifications of a node are limited to as many as its samples, the most recent ones; they grew without a limit. `EnableNode` drops them with the samples.
- server, Write and `Server.WriteValue` (specification fixes, OPC 10000-4 §5.11.4.2):
  - The type of a value is checked against the DataType of the Variable, where it was compared with the Go type of the current value: "A Server shall return a Bad_TypeMismatch error if the data type of the written value is not the same type or subtype of the Attribute's DataType". Values of another type than the current one that the DataType allows are taken (a Double for a Number, any type for BaseDataType, a scalar or an array as the ValueRank says), where they were `Bad_TypeMismatch`.
  - A structure of another type than the DataType of the Variable is `Bad_TypeMismatch`; any structure was taken. A `NewVariableNode` with a structure as its value has the DataType of that structure: set the DataType to Structure (`i=22`) for one that takes others.
  - A value of the type of the current one is `Bad_TypeMismatch` for a Variable whose DataType attribute says another type, for example a Double with an Int32 value.
  - "A Server shall accept a ByteString if an array of Byte is expected": it was `Bad_TypeMismatch`. The Variable gets an array of Byte.
  - A `ValueWriter` gets values of the DataType only. The check comes after that of the StatusCode and the timestamps (`Bad_WriteNotSupported`), that of NoSubDataTypes as well.
- server/aggregate: the StatusCode of an Interpolated value of `ValuesAt` has the InfoType DataValue, without which "the info bits are not used and shall be set to zero" (OPC 10000-4 §7.38.1, Table 176); a value that is not a raw one has a ServerTimestamp, its time.
- server, with auditing on (specification fixes, OPC 10000-4 §6.5.9, "for both successful and failed service invocations"; OPC 10000-5 §6.4.27): a Call request that is refused as a whole reports one AuditUpdateMethodEventType event, without its arguments; for several Methods the SourceNode is the Server object and the MethodId null (library interpretation). The FileType Methods that write a file (Open for writing, Write, Close of such a handle) report an AuditUpdateMethodEventType event, for the files of `AddFile`, `ServeFile` and a FileDirectory, the TrustLists, the PubSubConfiguration and the UAFX ConnectionManagerConfiguration; the Data of a Write is null in it. CloseAndUpdate of the ConnectionManagerConfiguration reports one too. They reported none.
- server, HistoryRead (specification fixes, OPC 10000-11):
  - A read of raw or modified values without two of startTime, endTime and numValuesPerNode ("at least two of these shall be specified", §6.5.3.2) is the service result `Bad_HistoryOperationInvalid`; it read everything. TimestampsToReturn Neither is `Bad_TimestampsToReturnInvalid` (§4.5), also for raw, modified and at time reads, as the service result, and returnBounds of a modified read `Bad_InvalidArgument` (§6.5.3.3). An indexRange is `Bad_NotSupported` for the node (§6.4); it was ignored.
  - The `Historian` returns the Bounding Values of returnBounds (§4.6, Table 1), `Bad_BoundNotFound` where there is none. A read with an endTime and a count only goes backwards, one with equal times reads the value of that time, and of several values of one time the most recent one is returned with the Extra Data bit (§6.5.3.2). A read without values is `Good_NoData`.
  - ReadModified of the `Historian` follows numValuesPerNode with continuation points and orders by SourceTimestamp; the value of a replaced, updated or deleted one is "the old value that was changed" (§6.5.3.3).
  - ReadAtTime of the `Historian` interpolates ("a value shall be Interpolated from the surrounding values", §6.5.5.2), with useSimpleBounds; it returned the value before the time.
  - A processed read returns at most 10000 intervals of a node in a response, the others with a continuation point (§6.5.4.2, §6.3), where a response had all of them. The points of a page that is not read on count for MaxHistoryContinuationPoints. A provider that is a `ProcessedHistoryReader` without `ProcessedIntervalReader` answers as before.
- server (specification fixes, OPC 10000-3 §5.2.9): the RolePermissions set with `Node.SetAttribute`, written by a client or given to `NewNode` are those the server applies, and the monitored items are evaluated again; they were only stored. A value of another type is `Bad_TypeMismatch`, an empty array removes them, but not those of its NodeSet (above). A node whose WriteMask has the RolePermissions bit has the Attribute also without its own ("If the list is writable and no Permissions are set, the Server shall return an empty array"), and as UserRolePermissions those of its namespace.
- server (a specification fix, OPC 10000-3 §8.58): a Write of a subtype of the DataType of a Variable with NoSubDataTypes is `Bad_TypeMismatch`.
- server: the AccessLevel of a NodeSet with bits above 7 is taken as AccessLevelEx (OPC 10000-6 §F.8), where it was taken as out of range.
- server, gds/gdsserver and uafx/fxserver, with auditing on (specification fixes, OPC 10000-4 §6.5.9):
  - A call that the Call service refuses before the Method runs (the AccessController, the AccessRestrictions, a `Guard`, the number or type of its arguments) reports the audit event of the Method: push certificate management and TrustLists (OPC 10000-12 §7.8.2.12), the RoleSet, the alarm Methods (OPC 10000-9), the GDS Directory, EstablishConnections, CloseConnections and the Methods of the ConnectionManager.
  - More Methods report an AuditUpdateMethodEventType event for each call: RequestServerStateChange, the PubSub configuration Methods, ReserveIds and CloseAndUpdate of the PubSubConfiguration, the SecurityGroups and push targets of an SKS, SetSecurityKeys, the directories of a FileDirectory, Reset of the PubSub diagnostics, and of UAFX the Locks, the ControlGroups, SetStoredVariables and ClearStoredVariables.
  - No event has a secret: PrivateKey, password, keys and the PubSub arguments with a property that is named one are null.
- client, gds, rolemgmt, filetransfer, pubsub/remote, uafx, uafx/fxcm and uafx/fxserver (specification fixes, OPC 10000-4 §7.16, OPC 10000-6 §5.2.2.10): a Reference or the target of a browse path in another server, or in a namespace the client does not know, is passed over; the Node of the connected server with the same NodeId was taken for it. `Node.TranslateBrowsePathsToNodeIDs` and the path helpers return the first target in the server, `Bad_NoMatch` if there is none. `pubsub/remote` compares the TypeDefinition of a component with its namespace.
- ua, JSON (specification fixes, OPC 10000-6):
  - The members of a Structure that have their default value are left out in the 1.04 reversible form, "largely the same as the CompactEncoding" (§H.1, §5.4.6 Table 45); they were written.
  - The VerboseEncoding and the non-reversible form write the names of the UAFX Enumerations (§5.4.4.2), which were numbers.
- ua (a specification fix, OPC 10000-6 §5.1.4, "The Picoseconds shall be set to 0 when the DateTime value is DateTime.MinValue or DateTime.MaxValue"): Picoseconds of a timestamp at or after 9999-12-31T23:59:59Z, or of none, are neither encoded nor decoded, in any of the encodings.
- ua, binary (a specification fix, OPC 10000-6 §5.2.2.5): a negative DateTime, one before 1601, is decoded as the null DateTime; it was the last one.
- pubsub and pubsub/jsonmsg (specification fixes, OPC 10000-14 §6.2.3.2.2, OPC 10000-6 §5.4.2.10, §5.4.2.14):
  - The NodeIds and QualifiedNames of other namespaces in the JSON messages of a server have the URIs of its NamespaceArray, and those it receives become its NamespaceIndexes; both had the index of the other side. A Subscriber that does not know a URI gets the NodeId of namespace 0 with the text: give it `WithNamespaceArray`, or the DataSetMetaData its Namespaces.
  - Without a NamespaceArray they are those of the Namespaces of the DataSetMetaData, if it has any.
  - The NodeIds in a DataSetMetaData with Namespaces are of these in "ua-metadata" and "ua-action-metadata" messages ("The first entry in this array maps to NamespaceIndex 1", OPC 10000-5 §12.31), where a NamespaceArray was applied to them.
- pubsub/transport/udp, Linux: a connection receives the datagrams of the multicast group it joined only (`IP_MULTICAST_ALL` and `IPV6_MULTICAST_ALL` are 0). A socket bound to the wildcard address also received those of groups other sockets of the host had joined with the same port.
- server (specification fixes):
  - ModifySubscription, SetPublishingMode and DeleteSubscriptions answer a Subscription of another Session with `Bad_SubscriptionIdInvalid` ("not known or is not valid in the context of the Session", OPC 10000-4 §5.14.3.3, §5.14.4.4, §5.14.8.4, Table 178), where they answered `Bad_SessionIdInvalid`: the answer no longer says whether the Subscription exists.
  - A VariableType of a NodeSet, also of namespace 0, has the IsAbstract, DataType, ValueRank, ArrayDimensions and Value of the NodeSet (OPC 10000-3 §5.6.5, OPC 10000-6 Annex F), which were dropped. AddNodes of a Variable of an abstract one is `Bad_TypeDefinitionInvalid`, and the others are the defaults of its Variables (OPC 10000-4 §5.8.2.2).
  - The Objects node of every namespace, and the Root node and the keys of a `MapNamespace`, have a HasTypeDefinition Reference ("shall have exactly one type definition", OPC 10000-3 §5.5.1, §5.6.2). The Root node of a `MapNamespace` has the Attributes of an Object, it and the Objects node their NodeId, and a numeric NodeId it does not have is `Bad_NodeIdUnknown`, where it was `Bad_NodeIdInvalid` (OPC 10000-4 Table 179). `server/testdata/nodeset_golden.txt` gets these References and Attributes.
  - Event filters (OPC 10000-4 §7.22.3), of MonitoredItems, PublishedEvents and event history:
    - A WhereClause that is NULL lets no event through ("A ContentFilter which evaluates to NULL after all elements are evaluated is evaluated as FALSE", §7.7.3). An element with an error is NULL; before, unsupported operators, NULL comparisons and unknown operands let every event through.
    - The WhereClause has every operator of Table 118 (IsNull, Like, Between, InList, Cast, BitwiseAnd and BitwiseOr are new) and OfType; InView and RelatedTo are `Bad_FilterOperatorUnsupported`, an AttributeOperand `Bad_FilterOperandInvalid`.
    - The select clauses are validated (Table 145): `Bad_TypeDefinitionInvalid` without a typeDefinitionId or with one that is no EventType, `Bad_BrowseNameInvalid`, `Bad_AttributeIdInvalid` (only the Value of Variables and the NodeId of Objects), `Bad_IndexRangeInvalid`, `Bad_TypeMismatch` (a range of a scalar). The field of such a clause is null; a filter without a valid clause is `Bad_EventFilterInvalid` and its result has the StatusCodes, at CreateMonitoredItems and ModifyMonitoredItems.
    - The typeDefinitionId of a clause or operand restricts it to events of that type and its subtypes, but for BaseEventType (§7.7.4.5); it was ignored. The IndexRange is applied, with `Bad_IndexRangeNoData` for elements that do not exist.
  - Views (OPC 10000-3 §5.4, §9.32.3, §9.33.3, OPC 10000-5 §6.4.31): a View whose EventNotifier has the SubscribeToEvents bit provides the events that occur in the Objects of its content that are EventNotifiers (`ReportEvent` and conditions), and the ModelChangeEvents and SemanticChangeEvents in its context, with the View as SourceNode and the changes of its Nodes; these are reported at the Server Object too, besides those of the whole address space: filter for SourceNode. The server updates the ViewVersion Property when Nodes enter or leave the View and when it reports a ModelChangeEvent on it, unless the Property has a value function. `WithModelChangeEvents(false)` leaves the ViewVersion to the application.
  - The operators of every ContentFilter (Query too) convert their operands by OPC 10000-4 §7.7.3, Tables 121 and 122: Equals and the comparisons are FALSE if there is no conversion or it fails, compare Int64 and UInt64 exactly, DateTimes, NodeIds, LocalizedTexts and arrays by value and an array of one element with a scalar; Cast converts to every type of Table 121 (also given as a subtype of it), rounds and is NULL for a value out of range; Like is FALSE for what is no String, and `%` and `_` match line breaks; IsNull is TRUE for a null value as well as a missing one.
  - A Property that AddNodes adds gets no NodeVersion with `WithNodeVersionOnAddNodes` ("does not apply to Properties", OPC 10000-3 §5.6.2).
- uafx/fxserver (specification fixes, OPC 10000-81 §9.2.2 Table 121): the value of a ServerAddress Variable of a set is a ServerAddressDataType with the values selected in its components ("Any selected Address will be reflected in the ServerAddressDataType structure"); it was null. Its Address and ServerUri have the DataType UriString, not String. RestrictToList of its SecurityMode and SecurityPolicyUri is TRUE ("RestrictToList shall be set to TRUE"), also for a set with SecurityModeModify or SecurityPolicyUriModify TRUE: a value outside the Selection is `Bad_OutOfRange` for a client, it was accepted.
- uafx/fxcm: a set whose ReceiveQos is not one of the rows of a ReceiveQosSelection, with ReceiveQosModify FALSE, is refused (`ErrConfig`), as one whose Qos is not in its QosSelection already was (OPC 10000-81 F.1.2.3, F.1.19; library interpretation: the Selection holds the current value). Before, only clients could not write such a ReceiveQos.
- uafx/fxcm (a specification fix, OPC 10000-81 §9.3.2): a set whose SecurityKeyServer has no Address is valid: "If the SKS is co-located with the ConnectionManager", "the Address, SecurityPolicyUri, and ServerUri may be set to null or empty". It was refused (`ErrConfig`). With `LocalSKS` it is established; the Manager names no SKS in the SecurityKeyServices, which stay those of the configuration. `RemoteSKS` refuses it with `Bad_ConfigurationError` (ConnectionConfigurationSetInvalid).
- uafx/fxcm: secured endpoints with SecurityKeyServices are kept in place after a restart of the Manager (OPC 10000-81 §6.7.3.2; docs/uafx.md#persistence-of-the-connectionmanager), where they were closed and created again. Adoption compares the SecurityKeyServices of the WriterGroup, ReaderGroup and DataSetReader (OPC 10000-14 §6.2.5.4, §9.1.6.2, §9.1.8.2) with those the run would configure, every field of each EndpointDescription. An endpoint with other SecurityKeyServices, also where the configuration has none, is not adopted, nor one of a SecurityGroup the run had to add to the SKS. A configuration with TransportSettings is still never adopted: the address space does not show them completely (OPC 10000-14 §9.3.1).
- uafx/fxcm: an endpoint whose DataSetWriter or DataSetReader has other DataSetWriterProperties or DataSetReaderProperties (OPC 10000-14 §6.2.4.4, §6.2.9.12, Mandatory in §9.1.7.2 Table 288 and §9.1.8.2 Table 291) than the run would configure, with the 0:NotPersisted it sets from IsPersistent, is not adopted but closed and created again; they were not compared. Nor is one with a property whose value the AutomationComponent does not show (§6.2.2), such as a password.
- uafx/fxcm: an endpoint whose WriterGroup, ReaderGroup or PubSubConnection has GroupProperties, ConnectionProperties or LocaleIds (OPC 10000-14 §6.2.5.6, §6.2.7.4, §6.2.6.5, Mandatory in §9.1.6.2 Table 275, §9.1.5.2 Table 266 and §9.1.6.3 Table 276) that the configuration does not have is not adopted: it is closed and created again, where it was kept. 0:NotPersisted FALSE, the default (§6.2.2 Table 4), is not such a property.
- uafx/fxcm (a specification fix, OPC 10000-81 §6.16.3.2): the ConnectionManager maps every NamespaceIndex of the PubSub configuration of a set from the Namespaces of its ServerAddress to the server ("The NamespaceIndex in the PubSubConfiguration will need to be updated to reflect the NamespaceIndexes in the addressed Server"): the keys of the configuration properties and of ExtensionFields, MetaDataProperties, the NodeIds and QualifiedNames in their values, and the NodeIds of a DataSetMetaData without Namespaces. Only PublishedVariables and TargetNodeIds were mapped; the others were sent with the indexes of the set. An index outside the Namespaces, or of a namespace the server does not have, fails the AutomationComponent with ResolvingNamespacesError (`Bad_NoMatch`), as it does for a NodeId of a Variable.
- pubsub, UADP mapping: with `WithNamespaceArray` (the runtime of `server.WithPubSub` has it) the NamespaceIndexes of a DataSetMessage whose DataSetMetaData has Namespaces are mapped, those of NodeIds, ExpandedNodeIds, QualifiedNames and of the TypeIds of ExtensionObjects, also in RawData: "The Subscriber must map namespace indices in received messages if the data is processed in the context of an OPC UA Server information model", and "the same mapping may be required in the Publisher" (OPC 10000-14 §6.2.3.2.2). They were delivered, and written to TargetVariables, as the Publisher sent them, and a body was decoded as the type registered here for the index of the Publisher. A namespace that is not here makes a String NodeId or a QualifiedName of namespace 0 with the text of the JSON mapping; so does an index that the Namespaces do not have (library interpretation). A Publisher sends a field with a namespace that the Namespaces lack as Bad_EncodingError.
- pubsub: a DataSetMetaData of a PublishedDataSet without Namespaces gets those of `WithNamespaceArray`, in a server its NamespaceArray without the OPC UA namespace, when the runtime starts or the PublishedDataSet is added to one that runs: it "shall be populated with the necessary information. This includes all namespaces" (OPC 10000-14 §6.2.3.2.2, OPC 10000-5 §12.31). The array is in the configuration, the announcements and the DataSetMetaData Property from then on, and stays as it is ("A Publisher should keep the namespaces array in the DataSetMetaData unchanged"), with the same ConfigurationVersion. A value with a namespace that was registered later is sent as Bad_EncodingError in UADP messages. The RequestDataSetMetaData of Actions too.
- ua: `ExpandedNodeID.String`, and with it the NodeId and TypeDefinition in `ReferenceDescription.String` and `ReferenceDescription.MarshalJSON`, have the ServerIndex and the NamespaceUri of one that has them: `svr=1;nsu=urn:x;i=5` (OPC 10000-6 §5.1.12). They were dropped, so that nodes of different servers and namespaces had the same text. The text of one without them is as it was. `ParseNodeID` refuses the new text.
- ua, JSON and XML: an ExpandedNodeId with the NamespaceUri `http://opcfoundation.org/UA/` is written without it: those "shall only use the <identifier> form" (OPC 10000-6 §5.1.12).
- uafx: `ua.EncodeJSON` and `ua.EncodeXML` of a UAFX structure write the field names of the NodeSets (OPC 10000-6 §5.3.5, §5.4.6), and `ua.DecodeJSON` and `ua.DecodeXML` expect them: a document of an earlier version has the Go names, such as `SecurityPolicyURI`, and has to be renamed. The binary encoding does not change.
- ua, server, the NumericRange (specification fixes, OPC 10000-4 §7.27): `ParseNumericRange` and `ParseNumericRanges` refuse white space, a sign and a range with equal bounds (`"5:5"`), "the first integer shall always have a lower value than the second"; `"5"` selects one element. Only the syntax is `Bad_IndexRangeInvalid`; a range that does not fit the value (too few or too many dimensions, a scalar, no value) is `Bad_IndexRangeNoData`, for `SliceVariantRead`, `MergeVariantWrite`, Read, Write and monitored items. A Read with an IndexRange of a value with a Bad status has that status and no value, one of an Uncertain value its part, and one of another Attribute its part if it is an array or a String; each was `Bad_IndexRangeInvalid`. A Write with an IndexRange of another Attribute is `Bad_WriteNotSupported` (§5.11.4.2), one without a value `Bad_TypeMismatch`.
- server, ContentFilters (specification fixes, OPC 10000-4 §7.7.3): GreaterThan, LessThan and Between of two Strings are NULL, which selects nothing, where they were ordered: "Operands that resolve to an ordered value are restricted to" the numbers and DateTime. A String that converts to a number is compared as one, as before. The result of BitwiseAnd and BitwiseOr "matches the size of the largest operand", where it was an Int64 or UInt64; of two operands of one size and different signs it is unsigned.
- server: the operandStatusCodes of a ContentFilterElementResult are "empty if no operand errors occurred" (OPC 10000-4 §7.7.2 Table 115), where they listed Good for each operand.
- ua: `EventFilterBuilder.Where` called more than once combines the conditions with And, where all but the first had no effect ("If an element cannot be traced back to the starting element it is ignored", OPC 10000-4 §7.7.1). With a condition that has an ElementOperand the elements stay as the caller gives them.
- server: a node of `NewFolderNode` has a HasTypeDefinition reference to FolderType ("Each Object shall have exactly one type definition", OPC 10000-3 §5.5.1), where it had none. Another HasTypeDefinition added to it replaces this one.
- server: `EmitBaseEvent` and `EmitEvent` at an Object with the SubscribeToEvents bit report at the Views that support Events and have it too, as `ReportEvent` does: such a View "shall provide all Events that occur in any Object used as EventNotifier that is part of the content of the View" (OPC 10000-3 §5.4). An application that emits its events at such a View itself reports them twice there.
- server (a specification fix, OPC 10000-4 §5.14.1.1, §5.14.1.2): the publishing of a Subscription follows the state table. The first message is sent at the end of the first publishing cycle, a keep-alive if there is nothing to report; it took the maximum keep-alive count and one cycle. Later keep-alives come after MaxKeepAliveCount cycles without notifications, not one more. A keep-alive that is due without a queued Publish request answers the next one at once, not at the end of the publishing cycle; the subscription counts as LATE meanwhile (LatePublishRequestCount), and no KEEPALIVE state precedes the first message. The lifetime ends when the counter reaches the LifetimeCount, one cycle earlier than before, and ModifySubscription, SetPublishingMode, Republish, TransferSubscriptions and the MonitoredItem services reset the counter when the Subscription is assigned to the session that calls.
- uafx (a specification fix, OPC 10000-6 §5.3.6, §5.3.7, §5.4.7, §5.4.8): `ua.EncodeJSON` and `ua.EncodeXML` of a structure with optional fields write the EncodingMask (JSON: not in the Verbose forms) and only the fields that are present; those of a union, such as `ApplicationID`, the SwitchField and its field, a NULL union in JSON `{}`. Both were written as a structure in which every nil field was null or left out. A document with a field its EncodingMask or SwitchField excludes, with two fields of a union, or in JSON with a bit of no field, is refused. The encodings of structures without optional fields and unions do not change.
- server (a specification fix, OPC 10000-4 §5.14.1.2, §5.14.1.4): the notifications that did not fit into a NotificationMessage (`MoreNotifications`, with a MaxNotificationsPerPublish) go out at once with the Publish requests that are queued, or with the next one that arrives while publishing is enabled, where each waited for the next publishing interval. A message that is sent again after its connection was lost has the `MoreNotifications` of the time it is sent; it was FALSE.
- server (a specification fix, OPC 10000-3 §5.6.2, §5.6.3): a node of `NewVariableNode` (`AddNewVariableNode`, `AddNewVariableStringNode`) has a HasTypeDefinition reference, to BaseDataVariableType ("Each Variable shall have exactly one type definition"), where it had none; that of a HasProperty reference has one to PropertyType ("all Properties shall point to the PropertyType"). Another HasTypeDefinition that is added replaces it. `SetNodeClass` gives a node of `NewFolderNode` or `NewVariableNode` that becomes a Variable or an Object BaseDataVariableType or BaseObjectType, so `AddVariable` of a `NewFolderNode` has a type definition, too. Query finds these Variables by BaseDataVariableType.
- server: the audit event of a modified delete has the modified values it deletes as OldValues ("A Server should report all deleted values", OPC 10000-11 §5.8.6), read before it with the `ReadModified` of the history provider; they were null, and are for a provider without one.
- server, PubSub (a specification fix, OPC 10000-4 §7.27): the IndexRange of a PublishedVariable and the WriteIndexRange of a target variable have the results of Read and Write. `Bad_IndexRangeInvalid` is only for "invalid syntax of the NumericRange"; it was also the result for a value that could not be read (the status of the value now, `Bad_NodeIdUnknown` for a target that does not exist), for a target value that has nothing to write into (`Bad_IndexRangeNoData`), a received field without a value (`Bad_TypeMismatch`) and a target Attribute other than the Value (`Bad_WriteNotSupported`, §5.11.4.2). A range of another published Attribute is read.
- server: the audit event of an event Replace or Update has the events before it as OldValues, with the fields of the SelectClauses (OPC 10000-11 §5.8.2), read with the `ReadEvents` of the history provider; they were null. That of a delete at times has the modified values and the Annotations it deletes, too ("A Server should report all deleted values", §5.8.7; "all raw values, ModifiedValues, and Annotations", §6.9.6.2).
- server (a specification fix, OPC 10000-4 §7.12, "There are no symbolicIds provided for standard StatusCodes", "The symbolicId shall not contain StatusCodes", "The namespaceUri shall not be the standard OPC UA namespace"): the DiagnosticInfos of a response have no SymbolicId and no NamespaceUri; they had the name of the StatusCode in the namespace of OPC UA. A request that asks for symbolic ids only gets no DiagnosticInfos. The description of the StatusCode stays in the LocalizedText.
- server, HistoryUpdate of events (a specification fix, OPC 10000-11 §6.9.4.2, "If the selectClause specifies fields which are not valid for the EventType or cannot be saved by the Historian then the related operationResults entry shall indicate Good_DataIgnored", §6.9.4.3): a field that the EventType of the event and its supertypes do not declare, a ConditionId of an event that is no Condition and an Attribute other than the Value of a Variable are ignored, with `Good_DataIgnored`; they were stored. It is `Good_DataIgnored` for a null value too. A Replace without EventType is checked against the EventType of the stored event.
- server, PubSub (a specification fix, OPC 10000-3 §8.58, WriteFullArrayOnly "Indicates if Write of IndexRange is supported", with OPC 10000-4 §5.11.4.2): a target variable with a WriteIndexRange whose Variable sets WriteFullArrayOnly is not written, `Bad_WriteNotSupported`, as by the Write service; the range was merged.
- server, HistoryUpdate of events (a specification fix, OPC 10000-11 §6.9.4.2, "The selectClause shall include all mandatory fields that are configured to be stored for the EventType. If the selectClause does not include a mandatory field then the statusCode shall indicate Bad_ArgumentsMissing", §6.9.4.4): an Insert or an Update without a Mandatory field of the EventType of one of its events, its own, inherited or nested, is refused with `Bad_ArgumentsMissing` and nothing is written. The fields that are stored are those of the SelectClauses of `EventHistoryOptions.Filter`, without it all of them, for BaseEventType ReceiveTime, Message and Severity beside EventType and Time. EventId, which the server generates, and SourceNode and SourceName, which §6.9.4.2 recommends, may be left out, unless the provider names these two (`EventHistoryFields`, below). Clients that insert fewer fields need them in the SelectClauses, or the server a filter that stores fewer.
- server, HistoryUpdate of events (a specification fix, OPC 10000-11 §6.9.4.2, "If any errors occur while processing individual fields then the related operationResults entry shall indicate Bad_InvalidArgument", §6.9.4.3): a value whose DataType or ValueRank is not the one that the EventType declares for the field is `Bad_InvalidArgument`, for every field; it was for EventId, EventType, SourceNode, Time, ReceiveTime and Severity.
- server, `Historian` (a specification fix, OPC 10000-11 §6.9.4.3, "intended to replace fields in existing Event entries"): a Replace of an event keeps the stored fields that it does not give; they were removed, as they are by an Update ("the Event will be deleted and the new Event will be inserted (retaining the EventId)", §6.9.4.4).
- server, HistoryUpdate of events (a specification fix, OPC 10000-11 §6.9.4.2, "A Client can instruct the Server to choose a suitable default value for a field by specifying a value of null. If the Server is not able to select a suitable default then the corresponding entry in the operationResults array for the affected Event shall be Bad_InvalidArgument", §6.9.4.4): a null value of a field that is stored, also of an optional one, is, in an Insert or an Update, null as SourceNode ("not specific to a Node", OPC 10000-5 §6.4.2), the DisplayName of the SourceNode as SourceName, the BrowseName of the SourceNode or of the notifier as Message (OPC 10000-5 §6.4.2, also for an empty text), the BrowseName of the EventType as ConditionName and the null NodeId as BranchId and InputNode (OPC 10000-9 §5.5.2, §5.8.2); for another field `Bad_InvalidArgument`, with the field in the DiagnosticInfo. They were stored as null. A null EventType, Time, ReceiveTime or Severity has no default in a clause and is `Bad_InvalidArgument`; EventType was the BaseEventType, the times the current time, as was a ReceiveTime that was left out, which is now not stored. The EventId is generated as before.
- server, HistoryUpdate of events (OPC 10000-11 §6.9.4.2): a SourceNode that is a type (ObjectType, VariableType, ReferenceType, DataType) is `Bad_SourceNodeIdInvalid`, unless HasEventSource leads to it (OPC 10000-3 §7.17) or the event is an audit event; a null NodeId is accepted, "not specific to a Node" (OPC 10000-5 §6.4.2), it was refused. An Insert or Update needs SourceNode and SourceName (`Bad_ArgumentsMissing`) where the provider names them with `EventHistoryFields`.
- uafx, JSON and XML (a specification fix, OPC 10000-6 §5.1.7, §5.1.8, §5.4.2.16, §5.3.1.16): `ConnectionEndpointConfiguration.CommunicationLinks`, `ConnectionEndpointDefinition.Parameter`, `AutomationComponentConfigurationConf.CommunicationModelConfig` and `ConnectionConfigurationSetConf.CommunicationFlows` are written as ExtensionObjects with the TypeId; they were written as the structure alone. The decoders still read that form of the two fields with one concrete type. An ExtensionObject whose value is a UAFX structure has the DataType of the NamespaceUri as `UaTypeId`, in XML the encoding of it, instead of the TypeId given.
- ua, JSON (specification fixes, OPC 10000-6 §5.4.2.16 Table 40), also in the UA JSON mappings of client and server and in the JSON messages of PubSub:
  - The UaTypeId of an ExtensionObject in the Compact and Verbose forms "is the NodeId of a DataType Node", also of a `*ua.DynamicStructure`, of a body in UA Binary or XML, and of a Go type registered without `ua.RegisterDataTypeInfo`: it was the NodeId of the encoding. A value is mapped with its Go type, its DynamicType, or `ua.WithDataTypeEncodings`; a TypeId that none of them knows is written as it was. The decoders still take an encoding, which is never a DataType too.
  - A program that decodes JSON from a server, a Structure registered with `ua.RegisterExtensionObject` only, now finds the DataType in it: register it with `ua.RegisterDataTypeInfo`, or use `opcua.DynamicTypeDecoding`.
  - The TypeID of a decoded body is that of its encoding, as in UA Binary (§5.2.2.15), where the DataType is known. It was the UaTypeId, and a value a client wrote to a server over UA JSON was read over UA Binary with the DataType as TypeId.
  - The UaBody with a UaEncoding of 2 is "a ByteString containing an UA Binary or UA XML encoded Structure", base64; it was the text of the XML. The decoders still take the text, which begins with `<`, no character of base64. The 1.04 form has the text.
- client, server (a specification fix, OPC 10000-6 §6.7.2.3 Table 58, "This field shall be null if the Message is not signed"): the SenderCertificate of an OpenSecureChannel message with SecurityPolicy None is null; it was the application instance certificate, if there was one.
- client, server (a specification fix, OPC 10000-6 §6.7.2.3, "The Stack shall close the channel and report an error to the application if the SenderCertificate is too large for the buffer size supported by the transport layer"): an OpenSecureChannel message larger than a chunk is not sent and fails with `errors.ErrMessageTooLarge`.
- client, server: a certificate is the same one with and without its issuers (OPC 10000-6 §6.2.6) also when a SecurityToken is renewed, which the server refused, and in the comparison of the discovered endpoints with those of CreateSession, which failed with `Bad_SecurityChecksFailed`.
- server (a specification fix, OPC 10000-4 §5.12.2.2): the `MethodHandler` of a Method with HasOptionalInputArgumentDescription References may get fewer arguments than the Method declares, as many of the last ones may be left out; it checks `len(args)` (see Fixed).
- client (a specification fix, OPC 10000-5 §6.3.1): a Subscription with a MonitoredItem whose namespace URI the server no longer has is not recreated with it on another node. It reports an error that wraps `errors.ErrNamespaceNotFound` and `ua.StatusBadNodeIDUnknown`, as with an item the server refuses, and is tried again, until the server has the URI or the item is removed with `Unmonitor`. So it is for a literal of an event filter whose body has no Go type, when the array differs, and for nodes of namespace 1 of a server that has another ApplicationUri now. `Monitor` and `ModifyMonitoredItems` with an index the cached NamespaceArray does not have read it first.
- server (a specification fix, OPC 10000-4 Table 179): the Value of a Variable without a value is `Bad_NoValue` in place of `Bad_AttributeIdInvalid` (see Fixed).
- pubsub/uadp (a specification fix, OPC 10000-14 §7.2.4.6.3, §7.2.4.6.12.1): unsecured discovery probes and announcements in the spec layout, the chunks of an announcement included, have a SecurityHeader: the security bit of the ExtendedFlags1 "shall be true", and the header has neither SecurityFlags nor a SecurityTokenId, a nonce or a signature (6 bytes more, which the size of chunks accounts for). The layout of the OPC Foundation .NET stack (`message.DiscoveryLayoutDotNet`) is as before, and so is what is accepted, with and without the header.
- pubsub, server (specification fixes, OPC 10000-14 §6.2.7.1, §7.2.4.4.2):
  - A PubSubConnection with WriterGroups and no PublisherId publishes with the default PublisherId ("The default PublisherId is used if it is not assigned by a configuration tool"), a UInt64, or a String for the JSON message mapping, where `Validate`, `New`, `AddConnection`, `AddWriterGroup` and the Methods of a server refused it. It is in the NetworkMessages, the discovery announcements (numbered with those of the application) and the Action messages, and in `Configuration`, the stored configuration, the PublisherId Property and the ConfigurationValues of CloseAndUpdate. A connection that gets its first WriterGroup later gets it then, with a notification of the Property, and keeps it. One that only subscribes has none, as before. **Before the upgrade:** set `pubsub.WithDefaultPublisherID` if such a Publisher without a server shall have the same one after a restart.
  - `CallAction` takes a connection without a PublisherId; the RequestorId is the default one, and only responses with it are taken.
  - A PublisherId that is a zero UInteger or an empty String is a `*ConfigError` ("A zero UInteger and a Null or empty String are invalid PublisherIds"), where it was used. **Before the upgrade:** give such a connection a PublisherId, or none (nil) for the default one; a server with `WithPubSubStore` does not start with it.
- gds/gdsserver (specification fixes, OPC 10000-12 §6.5.10, §6.5.11): QueryApplications and QueryServers do not return records whose ServerCapabilities include NA, and UpdateApplication gives a record new identifiers, also for the discovery URLs it keeps, so that a client that asks for what follows the last one it has sees the change. FindApplications and GetApplication return them as before.
- pubsub, server (a specification fix, OPC 10000-14 §6.2.4.1, §6.2.6.1): a WriterGroupId ("shall be unique across all WriterGroups for a PublisherId") or a DataSetWriterId ("shall be unique across all DataSetWriters for a PublisherId") that another WriterGroup or DataSetWriter of the PublisherId has is a `*ConfigError` (`Bad_ConfigurationError`), in `Validate`, `New`, `AddConnection`, `AddWriterGroup`, `AddDataSetWriter`, the Methods of a server and CloseAndUpdate, where only the connection and the WriterGroup were checked. Connections without a PublisherId share the default one. **Before the upgrade:** give the WriterGroups and DataSetWriters of a PublisherId their own ids, also across connections, and their DataSetReaders the same (docs/pubsub.md, Before an upgrade); a server with `WithPubSubStore` does not start with duplicates.
- pubsub, server: that a Publisher or a server does not start with a PubSub configuration that is not valid, one in its store included, is a policy of the library; OPC 10000-14 says which configurations are not valid, not what to do with one. No id is replaced, and the store is not written. [docs/pubsub.md](docs/pubsub.md#before-an-upgrade) has how to check a configuration in Go or in a PubSubConfiguration file before the upgrade, without a server, and the recovery. The errors name the PubSubConnection, the WriterGroup, the DataSetWriter, the id, the component that has it and the PublisherId. The server logs at Warn why it refuses CloseAndUpdate, AddConnection, AddWriterGroup or AddDataSetWriter, of which a client gets a StatusCode only.
- server: `server.New` returns the error of a PubSub runtime that cannot be created, such as for a duplicate id of a connection that has the default PublisherId in its configuration and one that gets it. It was returned by `Start`, and `Server.PubSub` was nil before.
- server (a specification fix, OPC 10000-14 §9.1.3.7.5, "The reserved IDs can only be used for configuration modifications through the same Session"): a new WriterGroupId or DataSetWriterId that another Session has reserved is `Bad_ConfigurationError` in CloseAndUpdate, AddConnection, AddWriterGroup and AddDataSetWriter, where it was taken. The reservation ends when the id is used ("only valid until the ID is used in the configuration"), also by a Method.
- pubsub: `DiscoveryOptions.Endpoints` and `Application` are called one at a time, on goroutines `Close` waits for, and not under the lock of the runtime: they may call it, except `Close`.

### Fixed

- client: `SetTrustList` during a reconnect on opc.https or opc.wss with JSON counts for the new channel at once (OPC 10000-4 §6.1.7). A list set between the checks of the channel and its use was applied at the next check only, up to 45 minutes later with the default `Lifetime`.
- pubsub (OPC 10000-14 §7.2.4.6.12.2): the MinInterval of the announcements of the application holds when the connection that sent them is removed, where another one, or the same one added again, announced at once; the record of the probes other connections received no longer keeps a removed connection.
- server: a UserName or IssuedToken token of an ECC policy over opc.https failed with `Bad_IdentityTokenInvalid`, although the endpoint offers it: its EccEncryptedSecret (OPC 10000-4 §7.40.2.5) is verified with the client certificate of CreateSession, whose key the ClientSignature of ActivateSession proves (OPC 10000-6 §7.4.1), as the channel has none.
- uafx/fxserver: what a restore or EstablishConnections undoes after the server refused a change (its hook or store) is found by its path: the refused change had put the components back under new ComponentIDs, and those added or enabled before stayed. The components that a call replaced are followed through a refused change too, without a hook or a store as well: those the endpoints demand are enabled again, and the References of the endpoints name them.
- uafx/fxserver (a specification fix, OPC 10000-81 §6.2.2, §6.7.2, §8.4): the AutomationComponentLog and the ConnectionManagerLog have LogRecords for the calls of EstablishConnections, CloseConnections, EditConnectionConfigurationSets and ProcessConnectionConfigurationSets that the Call service refuses before the Method runs, with the TraceContext of the client (OPC 10000-26 §5.6.3, §5.6.4) and without arguments. A refused call of the ConnectionManager has one record for each ConnectionConfigurationSet of the server it names, one when it names none. A request without a Session has none.
- server: the UserName of a ModificationInfo of a modified read is the user of the session that made the HistoryUpdate ("The name of the user that made the modification", OPC 10000-11 §6.6.3, §6.5.3.3); it was never set. The `Historian` keeps it, a `HistoryProvider` of the application may (`UserHistoryProvider`). It is null for an anonymous session.
- server: the counters of SubscriptionDiagnosticsDataType that stayed 0 (OPC 10000-5 §12.15): DiscardedMessageCount (an overflow of the retransmission queue, and a message the session may not receive any more when it is to be sent again), LatePublishRequestCount and CurrentKeepAliveCount (the entries of the LATE and the KEEPALIVE state of OPC 10000-4 §5.14.1.2), CurrentLifetimeCount (the publishing cycles without a Publish request), MonitoringQueueOverflowCount and EventQueueOverflowCount. NextSequenceNumber follows the subscription itself: after a Publish response that could not be sent, or while diagnostics were disabled, it was that of an earlier message.
- server: when the last Subscription of a Session is deleted, by DeleteSubscriptions or because its lifetime expired, the Publish requests queued for the Session are answered with `Bad_NoSubscription` (OPC 10000-4 §5.14.8.1), where only TransferSubscriptions did so; a Publish request that arrives as the last Subscription leaves is answered too. They waited for a new Subscription, or for their timeout. A Session that is closed still answers them with `Bad_SessionClosed`.
- pubsub/uadp: a DataSetMessage whose value failed to encode (nested too deep) was sent cut off if it shared its NetworkMessage with others; it is an encode error.
- pubsub/uadp: a NetworkMessage with PayloadHeader failed as a whole if one of its RawData DataSetMessages had no DataSetMetaData or did not fit it, also when no reader takes that DataSetMessage.
- ua: `NewExpandedNodeID` with a namespace URI or a server index set the flags of the ExpandedNodeId (OPC 10000-6 §5.2.2.10) in the NodeID it was given, whose own encoding was then malformed; it has a copy now.
- pubsub: a Duration of the configuration or of an Action (TimeoutHint) that a 64-bit integer of nanoseconds does not hold is 2^61 ns, about 73 years; on amd64 it was negative, and a reader with such a PublishingInterval had no ProcessingOffset.
- pubsub: a callback of the application (the log handler, `DiscoveryOptions.Application`) that panicked while the runtime held its lock left the runtime locked, or ended the program.
- server: the attributes of a Node were read without a lock by `BrowseName`, `DisplayName`, `NodeClass` and other methods while a Write or `SetAttribute` stored one, a concurrent access of a map; the NodeClass of a Node was converted in the stored DataValue on each read; the value function of a Node was called with the Node locked (`Node.Attribute`, the InputArguments of a Call).
- server: the ModellingRules Folder of the ServerCapabilities (`i=2999`) was empty. It now organizes the five ModellingRules of namespace 0. OPC 10000-5 §6.3.2 describes the Folder as "an entry point to browse to all ModellingRules supported by the Server". `server/testdata/nodeset_golden.txt` gets these 10 references.
- ua: decoding and encoding an ExtensionObject lost its body when its type is not registered, a distinct body of length zero, and any XML body; `server.cloneConfig` and the other copies made through the binary encoding lost them too. See Behaviour changes.
- server: a refused change (by the `PubSubConfigurationHook`) and `PubSubConfigurationUpdate.Revert` brought every component back but not the Enabled of PublishSubscribe itself: a refused Disable of `i=14443` left PubSub disabled. The reconcile follows it (`server/pubsub_config_reconcile.go`).
- server: `NodeNameSpace.GetNextNodeID` set the start of its sequence with a plain store, a data race with concurrent callers (AddNodes requests of two sessions); it is a compare-and-swap.
- client: a subscription with more items than the MaxMonitoredItemsPerCall of the server (32 by default on this server), monitored in several `Monitor` calls, was not recreated after a reconnect: the recreation sent all items in one request, which the server refused with `Bad_TooManyOperations`. The same for a triggering item with more links.
- uafx/fxserver: two refreshes of the health at a time, the monitor's and that of a call, could write in another order than they read the Status of the ConnectionEndpoints, which left an old CommHealth, OperationalHealth or AggregatedOperationalHealth until the next change of a Status. They run one at a time.
- client: a connection lost again while a recovery was republishing made the client recreate the subscriptions: the missed messages were lost, though the server still held them, and the consumer received an error. The same when it was lost during TransferSubscriptions, or after a new session was created and before TransferSubscriptions was sent. The client now starts the recovery over ("the goal is to reconnect without losing information", OPC 10000-4 §6.7): it activates the session on a new secure channel, sends TransferSubscriptions again if the server has not answered it (§5.14.7), and continues with the Republish of the message it expects next (§5.14.6). The same for a request that is not answered in time, and for `Bad_SessionIdInvalid`, `Bad_SessionClosed` and `Bad_SessionNotActivated`. The recovery took `Bad_SessionIdInvalid` from Republish for success: it reported the subscription as transferred without its missed messages. A subscription is recreated when the server refuses the transfer or the republish, and after 10 losses in a row during the same request. A subscription has one `SubscriptionRecoveryEvent` for such a recovery, with everything that was republished; the events of the republished subscriptions come after the last Republish.
- client: a subscription that TransferSubscriptions answers with `Bad_NothingToDo` ("already owned by the Session", OPC 10000-4 §5.14.7.4) counts as one of that session; a later Good_SubscriptionTransferred for it was ignored.
- client: a subscription could be forgotten without being recreated when the application activated another session (`ActivateSession`) while a Publish request was about to be sent. The Good_SubscriptionTransferred of the activated session was attributed to the session the client had before, so the subscription counted as taken by another client (OPC 10000-4 §5.14.7.1). The client now records the session each Publish, CreateSubscription and TransferSubscriptions request is sent in.
- server: a SecurityGroup that was removed and added again, with the same SecurityGroupId, while a push target had it connected left the HasPushedSecurityGroup reference of the push target twice (`TestSKSPushSync`).
- server: the time of RefreshStartEvent and RefreshEndEvent is that of the clock of the server (`WithAlarmClock`), as that of the other events. `Condition.DeleteBranch` notifies the variables of the Condition.
- server: `ChangeNotification` and the event functions may be called while `Start` runs (a PubSub configuration that is restored does); they raced with it.
- ua: the type of an ExtensionObject whose TypeId has the NamespaceUri of namespace 0 is that of namespace 0, whatever its NamespaceIndex ("the NamespaceIndex inside the NodeId shall be ignored", OPC 10000-6 §5.2.2.10); one with another index was opaque (`TestExtensionObjectTypeNamespaceURI`, a seed of `FuzzExtensionObjectDecode`).
- client, uafx: a Duration of a server out of the range of a `time.Duration` (`AlarmMetrics`, `ConditionEvent.ShelvingTime`, the CleanupTimeout of a UAFX ConnectionEndpoint) is the nearest one on every processor; on amd64 a long one became negative.
- pubsub: the last publish cycle of a WriterGroup that was removed could overlap with the first one of the group that was added again and goes on with its SequenceNumbers and MessageNonces: a number was sent twice or out of order, and receivers ignored a message (`TestSequenceLastCycle`).
- pubsub/jsonmsg: the structures of an array without their UaTypeId, as the VerboseEncoding writes them, could not be decoded.

- server: the targets of a browse path in other servers that have the same identifier, in different servers or namespaces, were one target.
- server: a nil ReferenceDescription among the references of a Node (`NewNode`) ended a Browse of it with a panic.
- server: a ReferenceType of another namespace with the identifier of a standard one (HasTypeDefinition, HasProperty, HasComponent …) was taken for it.
- server: `MapNamespace.Attribute` and the sample of a monitored item read `Data` without its lock, a data race with `SetValue` and Writes. `ChangeNotification` with `Mu` locked, as the `map_server` example calls it, notifies once `Mu` is unlocked.
- server: `Server.Node` of a nil NodeId panicked; it is nil.
- client: `NewAuditConditionEventFilter` selects ConditionEventId and Comment of every audit event: AuditConditionAcknowledgeEventType and AuditConditionConfirmEventType declare them themselves and are no subtypes of AuditConditionCommentEventType (OPC 10000-9 §5.10.4 to §5.10.7), so a server that applies the typeDefinitionId of a clause (OPC 10000-4 §7.22.3) answered null. `TestDotnetServer_AlarmAudit` expects them; it had taken their absence for a deviation of UA-.NETStandard.
- uafx/fxserver: the NodeIds in a stored DataSetMetaData with Namespaces are not mapped to the NamespaceArray of the server when an endpoint is restored; they are indexes of these Namespaces, which stay as they are (OPC 10000-14 §6.2.3.2.2).
- uafx/fxserver: the QualifiedNames of the records of the store are mapped to the NamespaceArray of the server, as the NodeIds are: the keys of the properties of PubSub components, and those in the values of stored Variables and LogRecords ("This index is the index of that namespace in the local Server's NamespaceArray", OPC 10000-3 §8.3). They kept their index, which is another namespace after a restart with another NamespaceArray. A record with a QualifiedName in a namespace the server does not have is treated as one with such a NodeId; an index the NamespaceArray of the record does not have stays.
- uafx: the JSON and XML encodings of the structures have the names of the NodeSets, `SecurityPolicyUri` and not `SecurityPolicyURI`, and the name of the DataType for the elements of an XML array (OPC 10000-6 §5.3.5, §5.4.6): `cmd/uafx` generates struct tags and `uafx/structs_gen.go`, and refuses a Structure with a field UaType, UaTypeId or EncodingMask ("not permitted in Structures").
- server: a Reference without its ReferenceTypeId or its target among the references of a Node (`NewNode`) ended the Browse that asked for a ReferenceType with a panic; a Browse leaves it out. A Read of a key of a `MapNamespace` whose value is of a Go type that has no built-in type panicked; it is `Bad_InternalError` (OPC 10000-4 Table 179).
- ua, server: an IndexRange selects the characters of a String, and the final index those of the Strings and ByteStrings of an array ("treated as two dimensional arrays where the final index specifies the substring range", OPC 10000-4 §7.27, Table 166), where both were `Bad_IndexRangeInvalid`; so was one of an array of ByteStrings. A Write replaces a part of a String; one of the parts of the elements of an array is `Bad_WriteNotSupported`.
- server: ModifySubscription changes the publishing interval of a subscription that waits for a Publish request at once, not after the next one; and a subscription that is transferred while it waits takes no Publish request of its old session any more.
- server, client: the response to an ActivateSession that is refused after it used the ephemeral key of the session brings the next key in its AdditionalHeader, as that of a successful one (the rules of OPC 10000-6 §6.8.2 do not depend on the result). The key was spent and no new one came, so that a password or token behind an ECC policy could not be replaced in the session until it was activated without a secret; the client takes the key, and a renewal of an issued token that was refused is tried again on the same connection. A key is good for one secret as before.
- uafx (a specification fix, OPC 10000-6 §5.2.8): an ApplicationId (`ApplicationID`) whose field is a null or empty IdByteString stays that ("A Union with any field present is not a NULL value even if the value of the field itself is NULL"): `IDByteString` is an empty slice. It was decoded as the null union and encoded again without its SwitchField.
- server: a keep-alive and a StatusChangeNotification could be sent to a Publish request whose HTTPS client had gone, and were lost; such a request is left out, as it is for a notification message.
- server: `SetHistorian` panicked with a nil Reference, or one without its target, among the References of the AggregateFunctions folder.
- server, HistoryUpdate of events: the DiagnosticInfos of the `operationResults` name the fields that are ignored (`Good_DataIgnored`) or of the wrong type (`Bad_InvalidArgument`), "The symbolicId contains the index of each ignored field separated with a space and the localizedText contains the symbolic names of the ignored fields" (OPC 10000-11 §6.9.4.2), as far as they fit into 32 and 256 characters (OPC 10000-4 §7.12). The other operations that fail have their description. With the bits of the ReturnDiagnostics mask only.
- uafx/fxserver: `Connections.RetryRestore` restores a quarantined ConnectionEndpoint that shares a PubSub component with another quarantined one: the paths and identifiers the other one reserves for the same component refused it (`Bad_ResourceUnavailable`), and the other one in the same way. They stay reserved for every other change.
- server: the DiagnosticInfos, the ServiceDiagnostics and the string table that a Handler of `RegisterHandler` sets, such as vendor-specific symbolicIds (OPC 10000-4 §7.12), stay; they were replaced by those of the StatusCodes, and a string that the table had twice moved the indices. Of the DiagnosticInfos that a history provider gives in a `HistoryUpdateResult`, which has no string table, the AdditionalInfo and the InnerStatusCode are sent, and only where the client asks for them.
- uafx/fxserver: `Connections.RetryRestore` whose write has an unknown outcome, in a store that was settled at that moment, left the record with the restored endpoints, where the next start restored it, and its `QuarantinedEndpoint.ID` changed; it goes back to the quarantine.
- server (OPC 10000-3 §5.2.9, "a readonly list of Permissions for each Role assigned to the current Session"; security): a copy of a DefaultUserRolePermissions Property that the program adds with `Node.AddObject` or `Node.AddVariable` is reduced to the roles of the session, as the Property itself is; it listed those of every role.
- server (OPC 10000-4 §5.12.2.2, "Fewer arguments than the total number of input arguments defined may be passed by the Client when optional input arguments are defined"): a Call without the last input arguments of a Method reaches the handler when the Method has as many HasOptionalInputArgumentDescription References (they "shall always follow any non-optional input arguments", OPC 10000-3 §5.7.3); it was `Bad_ArgumentsMissing`. A handler of such a Method, one of an imported NodeSet with these References included, checks the number of its arguments. No Method of the server has them.
- client (OPC 10000-5 §6.3.1, the NamespaceArray does not change "while any client has an open session"; the ConformanceUnit Session Client Renew NodeIds): the MonitoredItems of a Subscription that is recreated in a new session, after a restart of the server for example, are those of the same namespace URIs. They were created with the indexes of the earlier session, on the nodes of the namespaces that have these now, and the values were reported for the wrong nodes. The NodeId, the DataEncoding and the filter (TypeDefinitionIds, BrowsePaths, AttributeOperands, literals, AggregateType) are mapped, from the array they were created or modified with, also after a transfer to another session; the requests of the caller are not changed. An index past the cached array is read again before the item is created ("A Server may add entries"). `WatchValues` maps the nodes it reads. With `SkipNamespaceUpdate` the indexes stay.
- client (OPC 10000-4 §5.9.5.1, "Registered NodeIds are only guaranteed to be valid within the current Session"): a MonitoredItem on a NodeId that `RegisterNodes` returned is recreated with the NodeId that was registered.
- client: the error of a Subscription that cannot be recreated reaches its `Notifs` also when the server had created the Subscription, under its new id, and refused a MonitoredItem; it was dropped. One such error waits at a time. An `Unmonitor` while the recreation fails is not undone by it.
- client: `ModifyMonitoredItems` changed the request the caller had given to `Monitor`.
- server (OPC 10000-3 §5.6.2, the Value is Mandatory for a Variable; OPC 10000-4 Table 179, Bad_NoValue, "There is no value available. This status is also used if a Variable is created and no default value or no initial value is available"): the Value of a Variable without one (of a NodeSet without `<Value>`, such as DefaultUserRolePermissions, or of `NewNode` without a ValueFunc) is `Bad_NoValue`, for Read, MonitoredItems and `Node.Attribute`; it was `Bad_AttributeIdInvalid`. That of a VariableType, which is Optional (OPC 10000-3 §5.6.5), still is.
- client: an ActivateSessionResponse with a Bad ServiceResult (instead of a ServiceFault) made the session the client's and its ServerNonce the next one, although the call failed. It changes nothing now ("If no errors occur the Server replaces the user identity for the Session", OPC 10000-4 §5.7.3.1).
- pubsub: two `DiscoverAction` calls at once for one Responder with different SecurityGroups: the announcements are verified with the keys of each, not only of one of them, with which the other call could end with `Bad_Timeout`.
- server (OPC 10000-12 §7.8.2.6, "issuer Certificates cannot be added with this Method"; security): AddCertificate refuses a CA certificate with an ApplicationUri whose issuer has the same name and another key (`Bad_CertificateInvalid`), and UpdateCertificate checks the signature of such a certificate of the other certificate groups against the IssuerCertificates. Whether a certificate is self-signed is decided by its signature (OPC 10000-4 §6.1.3), no longer by its names alone.
- server (OPC 10000-6 §7.1.5): a change of the trust list while an OpenSecureChannel request is being refused no longer closes the connection before the Error message with the reason.

### Tests

- `TestClientHTTPSTrustListDuringReconnect` (root package): a trust list set between the checks of a new opc.https channel and its use.
- pubsub: `TestCyclicAnnouncements`, `TestCyclicAnnouncementContent`, `TestCyclicAnnouncementChanges`, `TestCyclicAnnouncementsDisabled`, `TestCyclicAnnouncementsShutdown`, `TestCyclicAnnouncementsSender`, `TestCyclicAnnouncementsNoChannel`, `TestCyclicAnnouncementsLimited`, `TestCyclicAnnouncementsLayout`, `TestCyclicAnnouncementClock`, `TestCyclicAnnouncementLongest` and `TestDiscoverConnectionsCyclic`, in the time of `testing/synctest`.
- pubsub: `TestIDsUniqueForPublisher`, `TestAddedIDsUniqueForPublisher`, `TestApplicationAnnouncementIntervalRemoved`, `TestDiscoveryFunctionsCallRuntime`, `TestDiscoveryFunctionsProbed` and `TestDiscoveryFunctionsClose`. Configurations of other tests that used an id twice for a PublisherId have their own ids.
- server: `TestPubSubConfigurationUniqueIDs`, `TestPubSubConfigurationReservedIDs` and `TestCheckReserved`.
- PublisherIds and ids of writers that are not valid: `TestPublisherIDDecisions` and `ExampleValidate` (`pubsub`); `TestPubSubFailFastStored` and `TestPubSubFailFastConfigured` (the file of the store has the same bytes), `TestPubSubFailFastMethods`, `TestPubSubFailFastReserved` and `TestPubSubFailFastGroupVersion` (`server`); `Example_recovery` (`server/pubsubstore`); `TestUniqueIDsEstablish` and `TestUniqueIDsQuarantine` (`uafx/fxserver`).
- client: `TestServerNonceLength`, `TestECCTokenWithoutSecurity`, `TestECCUserTokenPolicyWithoutSecurity`.
- interop: 18 capabilities for ConformanceUnits that were tested Go to Go only, in all five ledgers: `TestGoServer_Open62541Client_Units` and its counterparts for the other peer clients (ServerCapabilities, parallel Sessions, the SemanticsChanged bit, WriteFullArrayOnly, the Publish queue, RolePermissions), `TestOpen62541Server_Units`, `TestOpen62541Server_GetEndpoints` and their counterparts for the other peer servers (GetEndpoints, FindServers by URI, KeepAlive, structures, IndexRange of a MonitoredItem, several Subscriptions, GetMonitoredItems, ResendData, NodeId IdTypes), `TestOpen62541LDS_GoClientWatchesServers`, and `TestGoServer_GoClient_Units` in process.
- interop: `TestGoServer_AsyncuaClient_DefaultCertificate` and its counterparts for async-opcua, open62541, Eclipse Milo and UA-.NETStandard (`security.default-certificate`; the one for UA-.NETStandard replaces a case of `TestGoServer_DotnetClient_Units`): a go-opcua server started without certificate files creates a valid ApplicationInstanceCertificate (OPC 10000-6 §6.2.2 Table 50); the peer, whose trust list is that certificate alone, reads a value in a Session over Basic256Sha256 SignAndEncrypt, sees the same thumbprint (the ReceiverCertificateThumbprint of its OpenSecureChannel request) and reads again after a restart of the server, and refuses the server with another default certificate of the same name and ApplicationUri, or the test CA, as its trust list (OPC 10000-4 §6.1.3). `TestGoServer_NodeOpcuaClient_DefaultCertificate` needs the adapter of opcua-interop v0.21.0, which checks the server certificate against its trust list. `TestOPNRecorder` runs the helpers with a go-opcua client, without Docker.
- server, internal/appcert: `TestDefaultCertificateRestart`, `TestDefaultCertificateConcurrent`; `TestDefaultCertificateRefused` and `TestLoadRefused` have truncated, damaged and not yet valid certificates, truncated keys and the number of URIs, and assert that `server.New` leaves the files as they are.
- internal/profiles: the inventory cites rows of every interop ledger (`TestReadLedgers`), which gives 19 units a verified row, and the capabilities above 21 more.
- interop: 9 capabilities more, in all five ledgers, `verified` (EngineeringUnits and SamplingIntervalDiagnosticsArray with asyncua, whose adapter encodes the structures asyncua decoded, since opcua-interop v0.21.0): `TestGoServer_Open62541Client_Units` and its counterparts (the Views folder, the Locations Object, NamespaceMetadata, the hierarchy of custom types, EngineeringUnits, EstimatedReturnTime, SamplingIntervalDiagnosticsArray), `TestOpen62541Server_ClientDefaultCertificate` and its counterparts, and, with the codecs of open62541 and UA-.NETStandard, `TestPubSubCodec_GoPublishesPeriodicFixed_Open62541Decodes`, `TestPubSubCodec_Open62541EncodesPeriodicFixed_GoSubscribes` and their counterparts (OPC 10000-14 Annex A.2.1, without security).
- interop: the client assertions of `TestOpen62541Server_Units` also against the async-opcua, node-opcua and opcua-asyncio servers (FindServers by URI, KeepAlive, ServerStatus read and monitored, IndexRange of a MonitoredItem, GetMonitoredItems, ResendData) and, for the NodeId IdTypes, the async-opcua and UA-.NETStandard servers; the Publish queue with the async-opcua, opcua-asyncio and Eclipse Milo clients; ServerStatus read and monitored, GetMonitoredItems and ResendData with the Eclipse Milo server; `TestAsyncuaServer_WatchServers`. Their 31 ledger rows were `peer-capability-unknown` or `test-missing`. Deviations, each pinned by its test: the opcua-asyncio 2.1.0 server ignores the IndexRange of a MonitoredItem and has no GetMonitoredItems and ResendData, its client keeps one Publish request outstanding, and async-opcua 0.19.0 applies the IndexRange of a MonitoredItem twice. The four `adapter-command-missing` rows of UA-.NETStandard name the adapter change they need, which opcua-interop v0.22.0 has.
- interop, with the adapters of opcua-interop v0.22.0: `TestGoServer_DotnetClient_Transport_WSSJSON` and `TestGoServer_DotnetClient_Transport_HTTPSJSON` (the UA-.NETStandard client reads, writes, calls and subscribes over `opcua+uajson`, OPC 10000-6 §7.5.2, and over HTTPS with JSON, §7.4.5, there with the policies None and Basic256Sha256; a TLS proxy in front of the server shows that the requests were those of the JSON mapping, and the server that the Sessions were; deviation of UA-.NETStandard 2.0.2, pinned by the test: over HTTPS its client sends the CreateSession alone in JSON and the rest of the Session in binary, so that row is `unsupported`), `TestPubSubRuntime_KeepAlive_GoPublishes_DotnetSubscribes` and `TestPubSubRuntime_ReceiveTimeout_DotnetReader` (the State of the UA-.NETStandard DataSetReader, OPC 10000-14 §6.2.9.6, Error and back to Operational), and EngineeringUnits and SamplingIntervalDiagnosticsArray with asyncua. The tests that read structures with a peer client also compare the DataType and every field as the peer decoded them (`structured-values`; every peer but async-opcua). `TestTransportRecorder` runs the proxy with a go-opcua client, without Docker.
- interop: the `discovery.endpoints` rows of the Go client name `TestOpen62541Server_GetEndpoints` and its counterparts, which call GetEndpoints; the tests they named only connect. The GDS pull test asserts the Servers of QueryServers (OPC 10000-12 §6.5.11), which it only logged, for a record whose ServerCapability is DA: those with NA are not to be returned.
- server: `TestPubSubReachAccess`, `TestNodeManagement_TypeDefinition`, `TestHasNoPermissions`, `TestMinimumPermissions_NotWritable`, `TestMinimumPermissions_UserRolePermissions`, `TestAuditValues_Write`, `TestAuditValues_Panic`, `TestAuditValues_HistoryUpdate`, `TestAuditValues_EventHistory`; `TestNodeCopies_Access` has the Properties that depend on the session. The fixtures of the AddNodes tests with DefaultRolePermissions of namespace 0 also grant Browse of the type definitions.
- server: `TestCreateSession_ChannelCertificate`, `TestSameChannelSecurityAndIdentity`, `TestCreateSessionServerCertificate`, `TestSameCertificate`, `TestRecheckApplications`, `TestHTTPSCertificates`, `TestHTTPSModes`, `TestHTTPSModesConfig`, `TestSecurityOf`, `TestRequestSecurity`, `TestCheckSessionOfServices`, `TestHTTPSGuards`, `TestHTTPSGuards_SetSecurityKeys`. gds/gdsserver: `TestHTTPS`. internal/channelsec. opcua: `TestClientHTTPSCertificate`, `TestClientHTTPSSessionCertificate`, `TestCloseRefused`. conformance/transport: `TestTransportHTTPS_CertificateChecks`, `TestTransportHTTPS_SecurityMode`, `TestTransportHTTPS_UserTokens`, `TestTransportHTTPS_ClearSecret`, `TestApplicationIdentity_RoleEndpoints`, `TestUserNameTokenPolicy`, `TestUserNameTokenPolicy_PolicyID`, `TestApplicationIdentity_CreateSession`, `TestApplicationIdentity_Reactivation`, `TestApplicationIdentity_TrustedApplication`, `TestApplicationIdentity_AuthorizationChanges`.
- server: `TestNativePermissions_NamespaceZero` (what each well-known Role reads, browses, calls and receives of every node of namespace 0 with RolePermissions, against `DefaultNodePermissions`, under five controllers), `TestNativePermissions_Unconfigured`, `TestNativePermissions_RolePermissionsAttribute`, `TestNativePermissions_NodeManagement`, `TestNativePermissionsE2E` (over the wire) and `TestSetCallPrivilege`. The tests of administrative functions have sessions with the Roles, and those that asserted an access without them assert the refusal.
- server: `TestAuthorizersAndNativePermissions` (push management, role management, PubSub configuration, SKS administration and access: the authorizer of the application bypasses no RolePermissions, these bypass no authorizer, and a Role that both know works), `TestGetSecurityKeys_SecurityGroupPermissions`, `TestConfiguredRole`, `TestMinimumPermissions`, `TestMinimumPermissions_NamespaceZero`, `TestMinimumRestrictions`, `TestRemoveRole_ClosesNodes`, `ExampleWithRoleMapper`, `ExampleNode_SetAttribute_rolePermissions`, `ExampleServer_SetNamespaceDefaults`. gds/gdsserver: `TestNativePermissionsAndSelfAdmin`.
- server: `TestGrantedRoles`, `TestRoleSetCustomConfiguration`, `TestTrustedClient`, `TestActivateSession_Roles`. conformance/security: `TestSessionRoles`, `TestSessionRoles_SuppressedError`, `TestSessionRoles_RoleSetChange`, `TestSessionRoles_Reconnect`. conformance/transport: `TestTransportHTTPS_TrustedApplication`. Changed for the mandatory roles: `TestDefaultRoleMapper`, `TestRoleSetDisabled`, `TestRoleSetFacts`, `TestAccessControl_RolePermissionsPerUser`, `TestAccessControl_CustomController`.
- The GroupVersion: `TestGroupVersionNext`, `TestGroupLayout`, `TestGroupVersionRecords`, `TestGroupVersionOnTheWire`, `TestGroupVersionKept`, `TestGroupVersionOfRemovedGroup`, `TestGroupVersionExhausted`, `TestChangePublishes`, `TestChangeUndone`, `TestChangeLower`, `TestChangeHeld`, `TestChangeHeldEnds`, `TestGroupVersionDuringCycle`, `TestPublishLayoutEnds`, `TestRestoreGroupVersions`, `TestStoredGroupLayout`, `TestRestoreGroupVersionsLayout`, `TestGroupVersionReserve`, `TestGroupVersionFloor`, `TestCheckGroupVersions` and `TestGroupVersionConcurrent` (`pubsub`); `TestGroupVersionEverywhere`, `TestGroupVersionUpdate`, `TestGroupVersionRefused`, `TestGroupVersionExhaustedUpdate`, `TestGroupVersionNotPersisted`, `TestGroupVersionRestoredInParts`, `TestGroupVersionStoredAtStart`, `TestGroupVersionPropertyOfStore`, `TestHoldPubSubConfiguration`, `TestGroupVersionUnknownOutcome`, `TestGroupVersionCrash` (a server that ends while the outcome of a write is unknown), `TestGroupVersionUnsettled`, `TestGroupVersionConcurrentUpdates`, `TestGroupVersionOfStore`, `TestGroupVersionUndoFails`, `TestPubSubSettleClosed` and `TestGroupVersionOf` (`server`); `TestGroupVersionRestart`, `TestGroupVersionClose`, `TestGroupVersionForeignWriter`, `TestGroupVersionUnsettledStore`, `TestGroupVersionCallCrash` (a crash before and after the commit point of EstablishConnections), `TestGroupVersionCallFails`, `TestGroupVersionServerOwned`, `TestGroupVersionRetryRestore`, `TestGroupVersionQuarantinedAgain`, `TestGroupVersionRecords` and `TestRestoreVersionsOfRecords` (`uafx/fxserver`).
- conformance/pubsub: `TestPubSub_ConfigurationTopOptions`, `TestPubSub_KeyCredentials`, `TestPubSub_ManagedKeyCredentials`. interop: a NumericRange with other dimensions than the value is `Bad_IndexRangeNoData` (`TestGoServer_MatrixIndexRangeRead`, `TestGoServer_IndexRangeHardening`).
- server: `TestManagedKeyCredentials`, `TestManagedKeyCredentialsErrors`, `TestManagedCredentials_Arguments`, `TestManagedCredentials_Encrypted`, `TestManagedCredentials_Caller`, `TestManagedCredentials_Audit`, `TestManagedCredentials_Namespace0`, `TestServiceStatus`. pubsub: `TestKeyCredentialAttempt`.
- pubsub: `TestQueueAuth`, `TestQueueCredentialsConfig`, `TestLinkConfig`, `TestQueueCredentialsOnly`, `TestQueueCredentialsClose`, `TestQueueCredentialsActions`, `TestUnused`, `TestFailingConn`.
- gds: `TestKeyCredentials`, `TestKeyCredentials_Misbehaving`, `TestEncryptingKey_Encrypt`.
- server: `TestPubSubConfigurationKeyServices`. pubsub/sks: `TestEndpointDialer_KeyCredential`.
- pubsub: `TestKeyCredentials`. server: `TestKeyCredentials`, `TestKeyCredentials_RBAC`, `TestKeyCredentialErrors`.
- pubsub/security: `TestRolePermissions`, `TestCheckPermissionsAndProperties`, `TestUpdateConfiguration_Properties`. pubsub/sksstore: `TestNamespaces`; `FuzzRecords` has seeds with RolePermissions and properties. server: `TestPubSubConfigurationSKS_Permissions`.
- server: `TestPubSubTopOptions`, `TestPubSubTopOptionErrors`.
- server: `TestImportNodeSet_UserAccessLevel`, `TestImportNodeSet_UserWriteMask`, `TestImportNodeSet_Executable`, `TestImportNodeSet_ProtectedNodes`, and `TestImportNodeSet_AccessE2E` with anonymous, authenticated and authorized clients under both controllers; uafx/fxserver: `TestModelVariablesNotWritable` (the 306 Variables of the UAFX models with CurrentWrite, and the children AddNodes makes of them). The input Variables of the UAFX test model have no `UserAccessLevel` any more, so the ControlGroup tests cover them.
- uafx/fxserver: `TestAutomationComponentLog_Refused`, `TestConnectionManagerLogRefused` and `TestConnectionManagerLogRefused_NoSession`; `TestConnectionManagerLog` expects a record of a call with an argument of the wrong type. server: `TestObserveRefusedCalls`.
- server: `TestMapNamespace_WriteType`, and the matrices in `TestWrite_DataType` (a matrix of Variants of the subtypes is taken), `TestWrite_StructureDataType` and `TestWrite_NoSubDataTypes`. `TestMapNamespace_ValueAndDataTypeByGoType` expects the DataType UInt16 for a uint16.
- server: `TestHistoryUpdate_UserName`, `TestHistoryUpdate_UserHistoryProvider`.
- server: `TestDiagnostics_DiscardedMessages`, `TestDiagnostics_SubscriptionStates`, `TestDiagnostics_SubscriptionStatesLive`, `TestDiagnostics_QueueOverflows`; `TestEventAccess_ReceiveEvents` with the discarded message.
- client: `TestIssuedTokenRenewed`, `TestIssuedTokenRenewalRefused`, `TestIssuedTokenRenewalNotAnswered`, `TestIssuedTokenReconnect`, `TestIssuedTokenClose`, `TestIssuedTokenSourceFails`, `TestTokenRenewalClock` and `TestTokenRenewalStep` (on a fake clock), `TestTokenRenewalTimes`, `TestTokenSource`, `TestTokenSourceBlocks`, `TestAuthIssuedTokenSourceOption`; conformance/security: `TestIssuedToken_Renewed` (RSA and ECC).
- server: `TestWrite_OtherTypeSemanticChange`, `TestWrite_DataType`, `TestWrite_StructureDataType`, `TestWrite_ByteStringForByteArray`, `TestWrite_ValueRank`, `TestWrite_DataTypeOfValueWriter`, `TestWrite_NoDataType`.
- server: `TestFileAudit`, `TestFileAudit_refusedRead`, `TestAuditCallFault`; the file Methods in `TestAuditRefusedCalls_Push`, `TestAuditMethods`, `TestPushAudit_TrustList` and `TestServeTrustList_Audit`; uafx/fxserver: `TestConnectionManagerFileAudit`.
- server: `TestRetransmissionQueue` with `Size`, `Overflow`, `Rollover`, `Transfer`, `DeletedSubscription` and `RepublishAfterTransfer`; `TestHistoryRead_TimestampsToReturn` (raw, modified, at-time and annotation reads, in memory and on the wire), `TestHistoryRead_TimestampNotSupported`, `TestHistoryTimestamps_Processed`, `TestHistoryTimestamps_Results`; `TestHistorian_UpdateData_OutOfRange`, `TestHistorian_UpdateData_ServerTimestamp`, `TestHistorian_DeleteRaw_Modifications`, `TestHistorian_Modifications_Bounded`, `TestHistorian_DeleteAtTime_All`, `TestHistorian_ReadRaw_ModifiedExtraData`.
- server: `TestPublish_AcknowledgementsProcessedOnReceipt` and `TestKeepAlive_NoChannel`; HistoryRead: `TestHistorian_ReadRaw_Table1` (every row of OPC 10000-11 §4.6 Table 1), `TestHistorian_ReadRaw_Continuation`, `TestHistorian_ReadRaw_SameTimestamp`, `TestHistorian_ReadModified_Pages`, `TestHistorian_ReadAtTime`, `TestHistoryRead_ProcessedPages`, `TestHistoryRead_ProcessedPoint`, `TestHistoryRead_DataParameters` and `TestValuesAt` (`server/aggregate`).
- server: `TestConfigurationVersion` with `AfterStart`, `OfNodeSet` and `WithoutMetadata`, `TestRolePermissionsAttribute`, `TestWrite_NoSubDataTypes`, `TestSetNamespaceDefaults_MapNamespace`; the audit events of refused calls in `TestAuditRefusedCalls` with `Push`, `RoleSet` and `Alarms`, `TestAuditMethods` and `TestWithoutSecretProperties`.
- `TestRevocation_Client`, `TestRevocation_Server` (a trust list of the server and push management) and `TestRevocation_User` (`conformance/security`): one table of trust lists (a list present, missing, expired, not yet valid, of another issuer, badly signed, revoking the certificate or an issuer, self-signed certificates, issuers only, each suppression, and each with a known revocation) over the wire for every role, with the StatusCodes and audit events. `TestClientCertificateRenewal`, `TestSetClientTrustListSuppressed`, `TestPushWithoutRevocationList`, `TestPushUserTrustListSessions`, `TestReverseConnectRevocation`, `TestSetGroupTrustList`, `TestSetClientTrustList_VirtualChannelSessions`, `TestUserCertificateTrustChange`, `TestUserCertificateTrustChangeExpired` and `TestCreateSession_CertificateAudit` (`server`). The tests and the interop suite that trust a CA have its CRL.
- `TestPushSelfSignedLifetime` (`server`): lifetimes of 0, 1, 2, 365 and 65535 days for an RSA, an ECC and a TLS certificate, with the NotBefore and NotAfter of the DER certificate, and that a refused request leaves transactions, certificates, keys and the store alone; `TestSelfSignedValidity`: the whole UInt16 range.
- client: `TestRecoveryRefetchesEndpoints`: endpoints fetched after a security failure that were changed on the way do not keep the client from recovering. Interop: the peers acknowledge alarms as anonymous users, so the ClientUserId of the Condition is null (OPC 10000-5 §6.4.3).
- pubsub: `TestSequenceStart`, `TestJSONSeparateNetworkMessages` and `TestJSONWithoutMetaData`; pubsub/jsonmsg: the VerboseEncoding by ValueRank, DataType and field content mask, with and without RawData (`verbose_test.go`); server/pubsubstore: `TestNamespacesMissing` and `TestNamespaceIndexUnknown`; server: `TestPubSubStoreNamespaceIndex`. `chaos/pubsub` takes the change from Error to PreOperational, which OPC 10000-14 §6.2.1 Table 2 lists and a reader makes when its expired keys are renewed. `TestChaosAlarmBranches` counts the branches of a condition for its Retain (OPC 10000-9 §5.5.2), `TestBranchStreamCheck` tests that check.
- pubsub: `TestAnnouncementOfOtherSecurityGroup`: secured announcements of WriterGroups of several SecurityGroups.
- pubsub: `TestDiscoveryDomainOf`, `TestAnnouncedConnections`, `TestAnnounceConnections`, `TestApplicationAnnouncements`, `TestApplicationAnnouncementInterval`, `TestApplicationProbed`, `TestApplicationAnnouncementsDotNet`, `TestProbeCopies`, `TestAnnouncementChannels`, `TestSequenceOfDefaultPublisher`, `TestDefaultPublisherID`, `TestDiscoverApplicationConnections`, and `TestAnnouncementSafeguards`: no keys, SecurityKeyServices or properties in the announcements of the application, which are unsecured with secured WriterGroups too, and the SecurityMode and SecurityGroupId of each group as they are. server: `TestServerDefaultPublisherID`, `TestServerDefaultPublisherIDBound`, `TestAddedConnectionDefaultPublisherID`; `TestPubSubConfigurationReserveIDs` expects the default PublisherId, as the specification does. internal/publisherid: `TestFromInterfaces`.
- pubsub: `TestDeliveryGuaranteeInvalid`, `TestDeliveryGuaranteeNotApplied` and `TestDiscoveryGroupOnly`; the AMQP part of `TestParallelBrokers` is AtLeastOnce, as it did on the wire.
- PubSub configuration objects, ProcessingOffset, reader layouts, discovery, JSON field encodings and addresses: `TestActionUDPSenderAddress`, `TestConfigObjectsAbsent`, `TestConfigObjectsOfAnotherPlace`, `TestConfigObjectsRefused`, `TestConfigObjectsRefusedUpdate`, `TestConnectionCredentials`, `TestConnectionCredentialsState`, `TestDefaultDiscoveryAddress`, `TestDefaultDiscoveryFails`, `TestDefaultDiscoveryOnly`, `TestDefaultDiscoveryPublisher`, `TestDefaultDiscoverySubscribeFails`, `TestDefaultDiscoverySubscriber`, `TestDefaultDiscoveryUnicast`, `TestDiscoveryDelay`, `TestDiscoveryDelayGone`, `TestDiscoveryDelayRate`, `TestDiscoveryDenied`, `TestDiscoveryLimiterRetry`, `TestDiscoveryOpenStopped`, `TestProbeTimer`, `TestResponderAnnouncement`, `TestFieldEncodings`, `TestNewProcessing`, `TestProcessingDue`, `TestProcessingOffset`, `TestProcessingOffsetBound`, `TestProcessingOffsetMirror`, `TestProcessingOffsetOverrides`, `TestProcessingOffsetStop`, `TestProcessingOffsetTimer`, `TestProcessingOffsetsFinite`, `TestQueueCredentials`, `TestReaderLayout`, `TestReaderLayoutDenied`, `TestReaderLayoutOfOthers`, `TestReaderLayoutProbe`, `TestReaderLayoutProbeSeen`, `TestReaderLayoutSecured`, `TestUniqueUDPAddress`.
- RawData, reserved bits, PublisherIds, timing and layouts of UADP PubSub: `TestRawDataPadding`, `TestRawDataDefaults`, `TestCheckRawData`, `TestRawDataMisfits`, `TestRawDataGoSize`, `TestRawDataTooLarge`, `TestPicoSeconds`, `TestMessageError` and the fuzz target `FuzzRawData` (`pubsub/uadp`); `TestFieldStatus`, `TestHeaderStatus`, `TestRawDataNotValid`, `TestRawDataEvents`, `TestUnreadRawData`, `TestPublisherIDTypes`, `TestPublisherIDTypeOfResponder`, `TestPublisherIDTypeOfProbe`, `TestReservedBits`, `TestNewSchedule`, `TestScheduleSampling`, `TestScheduleNext`, `TestScheduleOffset`, `TestScheduleWait`, `TestScheduleClockSetBack`, `TestPublishingOffsets`, `TestPublishingOffsetChunks`, `TestPublishingOffsetStop`, `TestOffsetsInvalid`, `TestDataSetClassFilter`, `TestHeaderLayoutWriters`, `TestHeaderLayoutAddWriter`, `TestHeaderLayoutReaders`, `TestRecoversLogPanic`, `TestRecoversResolverPanic`, `TestRecoversTransportConfigPanic` and `TestRecoversApplicationPanic` (`pubsub`). Tests whose DataSets or layouts the specification does not allow were changed to ones it does: RawData strings and arrays have bounds, RawData writers send key frames, `TestStaticEvents` and `TestStaticLayoutErrors` are custom layouts, `TestOffset` checks the place in the interval.
- client: `TestRecovery_HTTPSUnreachableKeepsSession`: on opc.https an unreachable server does not cost the session its attempts to be activated again (OPC 10000-4 §6.7); `internal/unreachable`.
- server: `TestDeleteSubscriptions_EndsPublishRequests`, `TestDeleteSubscription_EndsPublishRequests`, `TestDeleteSessionSubscriptions_LeavesPublishRequests`, `TestPublish_LastSubscriptionLeaves`.
- pubsub: `TestMessageMapping`; `TestSequenceContinues`, `TestSequenceRecords` and `TestSequenceOfOthers`; `TestE2EActionUDPLocalhost` and `TestUnicastAddress`.
- `TestPubSubConfigurationVersion`, `TestPubSubConfigurationVersionSKS`, `TestPubSubConfigurationVersionSKSClosed`, `TestPubSubConfigurationVersionSKSCloses`, `TestSKSClosed`, `TestSKSCloseDuringMethod`, `TestPubSubConfigurationVersionStore`, `TestPubSubConfigurationVersionOwner`, `TestPubSubConfigurationVersionExhausted`, `TestPubSubConfigurationVersionRevert`, `TestPubSubConfigurationVersionDirect`, `TestPubSubConfigurationVersionDirectExhausted`, `TestPubSubConfigurationVersionMethods`, `TestPubSubNoteBroken`, `TestNextPubSubVersion`, `TestPubSubState`, `TestPubSubDigest`, `FuzzPubSubState` and `TestVersionTime` (`server`); the QualifiedNames and the DataSetMetaData in `TestNamespaces`, `TestRemap` and `FuzzRecords`, the ConfigurationVersion in `TestTopLevel` (`server/pubsubstore`).
- The distribution and the fixed layout of UADP NetworkMessages: `TestAscendingFillsUp`, `TestSeparateNetworkMessages`, `TestSeparateHeaders`, `TestUnencodableDataSetMessage`, `TestFixedLayoutWriters` (the fixed layout with UInt16 and UInt64 PublisherIds, unsecured, signed and encrypted, publisher to subscriber, with writers disabled), `TestStaticAndDynamic`, `TestStaticLayoutErrors`, `TestStaticEvents`, `TestStaticQueues`, `TestReaderNetworkMessageNumber`, `TestReaderDataSetOffset`, `TestReaderGroupVersion` and `TestReaderMinorVersion` (`pubsub`); `TestLayoutWithoutPayloadHeader`, `TestLayoutSecured`, `TestConfiguredSize`, `TestLayoutErrors` and `TestMessageSizeAndOverhead` (`pubsub/uadp`); `FuzzDecode` decodes with positions too. The case "two messages without payload header" of `TestEncodeErrors` was an error the specification does not have; it is encoded in `TestLayoutWithoutPayloadHeader`.
- The persistence of the PubSub configuration: `TestPubSubInitialPersistence`, `TestPubSubInitialPersistenceEmpty`, `TestPubSubStoreCorrupted`, `TestPubSubStoreRemovedGroup`, `TestGroupVersionReserve`, `TestPubSubConfigurationSKS_Commit` and `TestPubSubConfigurationSKS_RevertFails` (`server`); `TestCheckUpdate` and `TestSettleUpdate` (`pubsub/security`); `TestPubSubVersionRestart`, `TestPubSubVersionExhausted`, `TestPubSubStoreRestoreFails`, `TestPubSubStoreRollbackFails` and `TestPubSubStoreReenableFails` (`uafx/fxserver`).
- conformance/history: `TestHistory_PermissionRemovedBetweenPages`: a continuation point of raw values, modified values or events whose ReadHistory or ReceiveEvents permission was removed between two pages gives Bad_UserAccessDenied and no data, is released, and stays Bad_ContinuationPointInvalid when the permission is given back.
- server: `TestTLSResumptionServer`, `TestTLSResumptionClient` and `TestTLSResumptionDefault` (opc.https and opc.wss, TLS 1.2 and 1.3): a resumed TLS session does not avoid the validation of the certificates of the application, the user, the TLS client and the server; without a ClientSessionCache the client resumes none.
- server: `TestSample_KeepsParametersOfItsBegin`: ModifyMonitoredItems while a sample is being read gives the new client handle, filter and timestamps to the samples begun after it only.
- conformance/session: `TestClient_ServerPublishedOnAnotherPort` takes its fixed port with `testport.BindTCP`.
- `TestSecurity_ApplicationURI` (`conformance/security`) and `TestVerifyServerApplicationURI`: the ApplicationUri check of CreateSession in both directions.
- `TestWithDefaultCertificate*`, `internal/appcert` and, over the wire, `TestSecurity_ClientDefaultCertificate` (`conformance/security`): the default certificate of a client that is created, kept, refused and trusted by a server.
- Obsolete security policies: `TestAllowObsoleteSecurityPolicies`, `TestObsoleteUserTokenPolicy`, `TestSelectEndpointObsolete`, `TestObsoleteSecurityPolicyWarning`, `TestObsoleteSecurityPolicies` (`uasc`), `TestRegistration_ObsoletePolicies` (`server`) and, over the wire, `TestSecurity_ObsoletePolicies` (`conformance/security`).
- Strict TransportSettings: `TestTransportSettingsRefused`, `TestTransportSettingsAbsent`, `TestTransportSettingsSupported`, `TestTransportSettingsMalformed`, `TestTransportSettingsRefusedUpdate` (`pubsub`), `TestPubSubTransportSettingsRejected`, `TestPubSubTransportSettingsStartup` (`server`) and `TestTransportSettingsRejected`, `TestTransportSettingsRestoreV142` (`uafx/fxserver`, with a store written by v1.42.1) send the encoded bytes of every case at every level: to the runtime, the configuration Methods, CloseAndUpdate, a restart from the store and EstablishConnections; `internal/extobj` has the states of an ExtensionObject.
- `TestConnectionHealth` (`uafx/fxserver`) waits up to 20 s, as `waitStatus`, for the health to follow endpoints that become Operational: 5 s was not enough on a loaded race runner.
- `TestExtensionObject_WireRoundTrip` (`ua`): what Decode reads of an ExtensionObject, Encode writes back byte for byte, for no body, the null length, length zero, a body and an XML body of unknown types, known types and types without fields, with String and ExpandedNodeId TypeIds, alone and in a Variant, a Variant array in a DataValue, a structure and a nested ExtensionObject; `TestExtensionObject_EncodePrecedence`, `_JSONXMLRoundTrip`, `_XMLBodyOfOldForm` and `_TrailingBytes`; `FuzzExtensionObjectDecode` checks that one pass of decode and encode reaches a fixed point.
- `TestExtensionObjectRoundTrip_Server` (package `opcua`: Write, Read, Call and a data change against the go-opcua server), `TestCloneConfigOpaque` (`server`) and `TestOpaqueExtensionObject` (`server/pubsubstore`).
- chaos: the streams of `TestChaosMonkeyCorruption` and the other monkey tests are lenient from the moment they open, not after: a corrupted notification that arrived between the subscription and the call that made the stream lenient was checked strictly (a false REORDERED, seed 1795888894924583810 on Go 1.27).
- `TestMethodService_CallArgumentEncodings`, `TestBuiltinTypeOfNodeIDs` and `TestNullableBuiltin` (`server`): an Argument DataType of namespace 0 in its Two Byte, Four Byte and Numeric encodings, a subtype (Duration), and the empty Variant for scalars, arrays and nullable types (OPC 10000-6 §5.1.2 Table 1, §5.1.9, §5.2.2.9); the wrong-type Call tests of the SKS, PubSub, alarm and GDS Methods expect `Bad_InvalidArgument`.
- `TestMethod_ArgumentValidationAndDispatch` (`conformance/addrspace`): the Call results of OPC 10000-4 §5.12.2.2, Tables 61 and 62 (`Bad_InvalidArgument` with one inputArgumentResult per argument for a wrong type, no inputArgumentResults for the count and on success, no outputs with a Bad status); `TestStatusOf` (`uamethod`); the `WrongType` Call subtests of the asyncua, async-opcua, UA-.NETStandard, Milo, node-opcua and open62541 clients against the go-opcua server expect `Bad_InvalidArgument`.
- `TestInventory` (`internal/profiles`): every ConformanceUnit of the target Profiles has an entry, every test, ledger row and document anchor an entry names exists (a renamed test fails it, build tags ignored), and `docs/profiles.md` and `server/server_profiles_gen.go` are those the inventory gives; `TestPinnedTargets` holds the expansion of the pinned export (30 mandatory and 32 optional units for the server Profile, 48 and 55 for the client Profile); the parser, the evaluation (a Profile with an optional unit missing is claimed, one with a partial mandatory unit is not) and every error path on synthetic sets. `TestServerProfilesDefault` (`server`): the default ServerProfileArray is the generated list, and `WithServerProfiles()` replaces it with the empty array.
- `TestServerProfilesDefault`, `TestUnitConditions`, `TestConformanceUnitsDefault` and `TestWithConformanceUnits` (`server`): the claim and the ConformanceUnits at and below each minimum; `TestServerCapabilities_ConformanceUnits` (`conformance/addrspace`) over the wire. `TestImportedAddressSpaceGolden`: `nodeset_golden.txt` rewritten for the value of `i=24101`, the only node that differs; a change of the evidenced server units rewrites it. `TestPinnedTargets` holds the two PubSub Profiles. `TestFixedLayoutPublisher` and `TestFixedLayoutSubscriber` (`pubsub`): the bytes of the header layout for periodic data with fixed layout (OPC 10000-14 Tables A.1 to A.6) and its decoding, with UInt16 and UInt64 PublisherIds, unsigned, signed and encrypted; `TestCapacities` (`pubsub`): the limits of docs/pubsub.md; `TestDiscoveryConnectionDataTypes` (`pubsub/uadp`); `TestPubSub_SecurityKeyPushPublisher` (`conformance/pubsub`): keys pushed with SetSecurityKeys to a publisher, which sends nothing before. No interop ledger rows were added.
- `TestDataTypeDefinition_Namespace0` (`server`): BuildInfo, EUInformation, NodeClass, AccessLevelType, OptionSet, Union, UserIdentityToken and its subtypes, LogRecord (optional fields) and PublishedDataSetDataType (subtyped values) against their NodeSet definitions; every subtype of Structure and Enumeration has the Attribute; BaseDataType, Structure, Enumeration, Number, Int32, String, Duration, UtcTime and Image have none. `TestDataTypeDefinition_Read`: the same over the wire with the go-opcua client.
- `TestDataTypeDefinition_CompanionModels`: the GDS, DI and UAFX models imported at the namespace indexes of the server (the field DataTypes, supertypes and encodings in the server's namespaces), a union, a union with subtyped values, optional fields, and the Attribute on every DataType of the models.
- `TestDataTypeDefinition_Import`, `TestDataTypeDefinition_Invalid`, `TestDataTypeDefinition_SupertypeOfAnotherImport`, `TestDataTypeDefinition_Cycle` and `TestDataTypeDefinition_Guards`: a NodeSet imported at its own and at another namespace index, inherited fields over two levels, arrays with and without ArrayDimensions, a matrix, a field without DataType, an enumeration and its subtype, an OptionSet of a UInt32, abstract types and a type without encoding, a supertype of another import and of the program, and every Definition that cannot be mapped.
- `TestImportedAddressSpaceGolden`: `testdata/nodeset_golden.txt` is rewritten for the Attribute; the dumps of the address space differ from those of v1.42.0 by the added Attribute 23 of 250 nodes of namespace 0 and of 84 nodes of the GDS, DI and UAFX models, and by the Description of the 37 AggregateFunction Objects of namespace 0 and the 37 Organizes References of the AggregateFunctions folder of the ServerCapabilities to them (see the Aggregates above), and in nothing else. AnnotationCount among them changes the two namespace 0 summary lines only: `refs` goes from 26290 to 26292 for namespace 0 alone and from 29176 to 29178 with the GDS, DI and UAFX models (the Organizes Reference of the folder `i=2997` to AggregateFunction_AnnotationCount `i=2351` and its inverse), their digests change, and AnnotationCount gets its Description; the node count and every other line stay as they were.
- `TestAnnexExamples` (`server/aggregate`): every processed table of Annex A from its raw data set and configuration; `deviations_test.go` holds the 64 rows that follow a clause, with the clause, and the test fails on a deviation that matches no row.
- `TestIntervals`, `TestWindow`, `TestReverse` (the same values backwards and forwards, §5.4.2.2), `TestNoData`, `TestGaps`, `TestInvalidInputs`, `TestBounds`, `TestBoundsReverse`, `TestActualTimeReverse`, `TestCheck`, `TestConfig`, `TestNumberAndCast`, `TestCalculateIntervals`, `TestFunctions`, and the fuzz target `FuzzCalculate` (`server/aggregate`, 100 % statement coverage).
- `TestHistoryReadProcessed`, `TestProcessedRequest` and `TestHistoryAggregateFunctions` (`server`): one Aggregate per node, the list mismatch, timestamps, raw reads in pages, the provider's configuration and its override, errors, and the AggregateFunctions folder through `SetHistorian`.
- `TestHistory_ReadProcessed` and `TestHistory_CustomProvider` (`conformance/history`): seven Aggregates with their status bits, reverse reads, one interval, invalid arguments, the list mismatch and the AggregateFunctions folder over the wire; processed reads of a provider with raw reads only.
- `TestAggregateFilter_SameAsHistoryRead` (`server`): eleven Aggregates of each kind, over Good, Uncertain and Bad values in two calculations. Each value of a monitored item equals the value of a HistoryRead of the Historian over the same raw values, in Status, SourceTimestamp and Value, and its ServerTimestamp is the end of the interval. `TestAggregateFilter_Services`, `TestAggregateFilter_ProviderConfig`, `TestNewAggregateItem`, `TestReviseProcessingInterval`, `TestReviseAggregateStart`, `TestAggregateItemRecord`, `TestAggregateItemPrune`, `TestAggregateFilter_NotCalculated`, `TestAggregateFilter_SkipsUnreachableIntervals` and `TestAggregateFilter_SourceTimestamps` cover the revisions, every error, Modify to and from a DataChangeFilter, SetMonitoringMode, the configuration of the provider, arrays and the bounds.
- `TestAggregateFilter_Wire` and `TestAggregateFilter_Errors` (`conformance/subscription`): the AggregateFilterResult and Count values over the wire, with their timestamps and bits, until every write is counted; the ServerCapabilities AggregateFunctions folder; the operation results. `TestDataChange_FilterErrors` expects `Bad_TimestampsToReturnInvalid` for its AggregateFilter with TimestampsToReturn Neither.
- `uamethod`: round trips of every contract; wrong count, type, ValueRank
  and null for each argument; the helpers of every ValueRank of Part 3
  §5.6.2 and of structures; the call functions against a fake caller;
  `FuzzUnpack`.
- `server`: FileType conformance (`TestFileOpenModes`, `TestFileHandles`,
  `TestFileReadWritePosition`, `TestFileSessionEnd`, `TestFileOpenRace`,
  `TestFileBackendErrors`, `TestFileCloseAndTake`, `TestFileProperties`,
  `TestFileMethodHandlers`, `TestOSFile`), `TestAddFile`, and
  FileDirectoryType (`TestFileDirectory`, `TestFileDirectoryBackendErrors`,
  `TestMemoryDirectory`, `TestOSDirectory`).
- `filetransfer`: the client against a server (`TestFile`,
  `TestFileOfType`, `TestDirectory`) and `TestObjectFunc`.
- The end of a session (`server`): `TestFileSessionEndPaths` and
  `TestPushSessionEndCancelsTransaction` run each end (CloseSession,
  timeout, `Server.CloseSession`, reclaim, shutdown) and check the handles,
  the count, the lock of a writer and the push transaction right after it,
  without another Open, and that nothing written without CloseAndUpdate is
  applied; `TestFileSessionEndConcurrent` ends sessions concurrently with
  CloseAll, Close and Open of other sessions (`-race`).
  `TestFileHandleSurvivesChannel` (`filetransfer`): handles stay valid
  across a token renewal and a dropped connection the client recovers
  from, and the writer keeps its lock.
- `cmd/methods`: the committed output, the next families
  (`TestNextFamilies`: the UAFX AutomationComponentType and
  FunctionalEntityType, whose arguments are DataTypes of a third NodeSet,
  do not resolve without it; `TestUAFXFamilies`: they do with it), arrays of
  Byte, load errors and clauses (with an anchor and of the
  GDS NodeSet); `TestGDSFamilies` and `TestDataTypesAcrossNodeSets`: the
  DataTypes of the GDS NodeSet resolved with namespace 0.
- `uafx/fxmethod`: round trips, `TestUnpackErrors`, `TestNullArguments`,
  `TestContracts`, `TestCallAll`, `FuzzUnpack`; `uafx/fxserver`:
  `TestEstablishArgumentResults`, `TestControlArgumentResults` and
  `TestCMArgumentResults` (the inputArgumentResults over the wire),
  `TestContractsOfModel` (the contracts are the InputArguments and
  OutputArguments of the imported model), `TestControlArguments`; `uafx`:
  `TestRequestArgumentErrors`; `uafx/fxcm`: CloseConnections outputs that do
  not match the declaration prove nothing (`TestStoreAmbiguousE2E`);
  `uamethod`: `TestArgumentsFor`, `TestNullArguments`,
  `TestByteStringForBytes`.
- `di/dimethod`: round trips, `TestUnpackErrors`, `TestContracts`,
  `TestCallAll`, `FuzzUnpack`; `uamethod`: `TestLogContracts`,
  `TestCallLog`; `uafx/fxserver`: `TestLockArgumentResults` and
  `TestLogArgumentResults` (over the wire), `TestLockMethods`, the DI
  contracts in `TestContractsOfModel`; `server`:
  `TestUnpackNullArguments`.
- `gds/gdsmethod`: round trips, `TestUnpackErrors`, `TestContracts` (the
  NodeIds of `gdsid` and the clauses), `TestCallAll` and `FuzzUnpack`;
  `uamethod`: `TestNewMethod`, `TestPackUnpackArguments`, their error
  tests and `FuzzUnpackArguments`; `gds/gdsserver`: `TestHandlerArguments`
  (too few arguments, another built-in type and null Variants for every
  Directory Method) and `TestCall_InvalidArguments` (over
  the wire: the result and the inputArgumentResults of every Directory
  Method with arguments of the wrong type, of mixed valid and invalid
  arguments, and of ApplicationRecordDataType arguments that are null, of
  another Structure or do not decode; no store write and no request
  after them); `gds`: `TestPull_Outputs`; `server`:
  `TestCall_ArgumentsOfOtherNamespaces`, `TestArgumentBuiltinType`,
  `TestInvalidArguments`.
- `uamethod`: the TrustList, PubSubConfiguration and PubSubKeyService contracts in the round-trip, count, type, ValueRank and fuzz tests (a BaseDataType output takes any built-in type but no array), `TestTrustListAndPubSubContracts`, `TestCallTrustListAndPubSub`. `TestConfigFileInternals`, `TestSKS_AddRemoveSecurityGroup` (`server`): the argument checks of the migrated handlers (`Bad_ArgumentsMissing`, `Bad_TooManyArguments`, `Bad_InvalidArgument`, a null ConfigurationReference). `TestMisbehavingServer` (`gds`), `TestRemoteConfigFileOutputs` (`pubsub/remote`) and `TestParseResult` (`pubsub/sks`): outputs of another type or count, a CloseAndUpdate without ConfigurationObjects, an empty reference list sent as an empty array. CI and the release
  workflow run the tests of `cmd/` (policy CI-005); they excluded it.
- `uamethod`: the contracts of the PubSub configuration model in the round-trip, count, type, ValueRank and fuzz tests, `TestPubSubModelContracts`, `TestCallPubSubModel`. `TestPubSubMethodContracts`, `TestPubSubMethodAccessBeforeArguments`, `TestPubSubUnpackArguments`, `TestPubSubHandlersUnpack` (`server`): the inputArgumentResults, null arguments and NodeIds of the Methods, access checked before the arguments. `TestRemoteOutputs` (`pubsub/remote`): outputs of another type or count.
- No interop ledger rows: the FileType Methods are tested against go-opcua
  only; the interop suite reads TrustLists of the peers through the
  migrated `gds` client.
- `TestDynamicTypeDecoding_Read`, `_Off`, `_Namespaces`, `_Call`, `_History` and `_Subscription` (package `opcua`, against the go-opcua server with a NodeSet of its own): a Structure with nested, array, matrix, Union, optional-field, Enumeration, Variant and EUInformation (Go type) fields; arrays of ExtensionObjects; a field that allows subtypes holding a subtype resolved in a second round; simple DataTypes, an OptionSet of a UInt32 and a subtype of OptionSet; a malformed body and an unknown encoding that keep their RawBody; a registered Go type next to the dynamic ones; the option off; the namespace table reordered and a second server with the namespace at another index; a Method that receives and returns a dynamic structure; HistoryRead; a subscription.
- `TestDynamicTypes_Supertypes`, `_Unusable`, `_Faults`, `_ResolveLimits`, `_Busy`, `_NamespaceTable` and `_Collect` (a server that answers from tables): chains, cycles and missing supertypes, definitions the client cannot use, failed and short Reads and Browses, the limit of resolutions per value and of DataTypes per resolution.
- `TestDynamicTypes_Add`, `TestDynamicStructure_RoundTrip`, `_Defaults`, `_Part6Samples` (the encodings of OPC 10000-6 Table 32 and Table 33, byte for byte), `_SubtypedValues`, `TestDynamicTypes_DecodeErrors`, `_NestingDepth`, `_HostileLengths` (a 46340 × 46340 matrix and an array of MaxInt32 GUIDs in a few bytes allocate less than 1 MiB), `TestDynamicStructure_EncodeErrors`, `_EncodeArrayTooLarge` (an array of MaxInt32 + 1 Booleans is refused before it is encoded), `_TypeID`, `_JSONAndXML`, `TestUndecodedBody` and `TestDynamicTypes_CodecOf` (package `ua`).
- `FuzzDynamicTypes` (package `ua`): untrusted bodies of nine DataTypes; what decodes encodes and decodes again.
- `TestDynamicTypes_GoToGo` (`conformance`): a value made from the DataTypeDefinition, read with the option and decoded on request without it.

- `TestSessionKeepAliveKeepsIdleSessionOpen`, `TestSessionKeepAliveOnlyWhenIdle`, `TestSessionKeepAliveDeadConnection`, `TestSessionKeepAliveDeadConnectionNoReconnect`, `TestSessionKeepAliveSessionClosed`, `TestSessionKeepAliveServerAnswers`, `TestSessionKeepAliveWithoutSession` and `TestSessionKeepAliveCloseRace` (root package, against the in-process server): an idle client keeps its session past two session timeouts and one with the keep-alive off loses it, a client in use sends none, a connection that drops everything is noticed and recovered with the same session (and without AutoReconnect ends Disconnected), `Bad_SessionClosed` makes the client recover, another fault changes nothing, nothing is sent after `CloseSession`, and Close from several goroutines during keep-alives and requests (race detector, goroutine leak check). `TestKeepAliveStep`, `TestKeepAliveFailed`, `TestKeepAliveInterval`, `TestSessionKeepAliveOption`, `TestStartKeepAliveOff` and `TestStartKeepAliveStops`: the interval, the states in which nothing is sent, which failures reach the connection monitor (not those of a replaced session or secure channel, or during a recovery; a pending error is not blocked on), and the option.
- `TestSession_TimeoutEnforced` (`conformance/session`): the idle client turns the keep-alive off, as its session is to time out.
- `TestModelChangeEventsOverTheWire` (`server`): a go-opcua client with an event monitored item on the Server Object receives the GeneralModelChangeEvent of each of AddNodes, AddReferences, DeleteReferences and DeleteNodes and of `RemoveRef`, with the verbs per node, and reads the NodeVersion going from "0" to "5"; `TestSemanticChangeOverTheWire`: the SemanticChangeEvent of a Write of an EngineeringUnits Property with the SemanticChange bit and the SemanticsChanged bit on the data change Notification of its Variable; `TestModelChangeRestoreOverTheWire`: no event with `WithModelChangeEvents(false)`.
- `TestModelChangeGoAPI`, `TestModelChangeAttributes`, `TestModelChangeNodeManagementBatch`, `TestModelChangeAddNodesWithoutNodeVersion`, `TestModelChangeImportReportsNothing`, `TestModelChangeDisabled`, `TestSemanticChange`, `TestSemanticsChangedOverflow`, `TestNodeVersionHelpers` and `TestModelChangeConcurrent` (under `-race`): every Go API call and service, one event per request, nodes without NodeVersion not reported, DataType, ValueRank and ArrayDimensions changes, a NodeVersion that is not a number, an unchanged value, the SemanticsChanged bit through both queue discard policies and a queue of one, and a request that changes nothing, which reports nothing.
- `TestNamespaceDefaultsOverTheWire`: the NamespaceMetadata Object of a namespace of the program over the wire, a Read denied and allowed by the DefaultRolePermissions under the `RBACAccessController`, DefaultRolePermissions denied to an anonymous session, DefaultUserRolePermissions reduced to its roles, DefaultAccessRestrictions refusing a channel without security, and the defaults removed; `TestNamespaceMetadataBrowsable`: an anonymous session browses the NamespaceMetadata Object of every namespace, the diagnostics namespace included, and reads its Properties; `TestNodeMgmt_NodeVersion` (`conformance/addrspace`): the NodeVersion of a node AddNodes adds, changed by AddReferences; `TestModelDefaultsOverTheWire`: the defaults of a NodeSet Model applied, and replaced by `SetNamespaceDefaults` and RolePermissions of the node.
- `TestNamespaceMetadataCreated`, `TestNamespaceMetadataTakenNodeID`, `TestSetNamespaceDefaults`, `TestNamespaceDefaultRolePermissions`, `TestNamespaceDefaultAccessRestrictions`, `TestModelDefaultsFromImport`, `TestModelDefaultsFromImportReplaced`, `TestModelDefaultsEdgeCases` and `TestNamespaceDefaultsConcurrent` (under `-race`): the Objects of namespaces added before and after Start, a taken NodeId, an unknown URI, `HasNoPermissions`, a node with its own permissions, empty defaults, a role of a Model that is no NodeId and no well-known role, a NodeSet's own NamespaceMetadata Object without its mandatory Properties, an invalid PublicationDate, and `SetNamespaceDefaults` over a Model's.
- `TestImportedAddressSpaceGolden`: `testdata/nodeset_golden.txt` is unchanged by the NamespaceMetadata. The NodeSets it imports carry their own NamespaceMetadata Objects with every mandatory Property and no Model defaults, and its servers are not started, so the server adds no node.
- `TestAnnotationCount` and `TestHistoricalOnly` (`server/aggregate`, 100 % statement coverage): counts per interval, forward and reverse, Partial, Bad_NoData before and after the data (an Annotation there included), Bad annotations not counted, no annotations; `TestAnnexExamples` calculates the AnnotationCount tables of Annex A with one annotation per raw value but the leading Bad_NoData "First archive entry", as the expected counts of the file are, which does not match the ANNOTATION notes of its Historian1 data set.
- `TestEnableAnnotations`, `TestAnnotationsUpdate`, `TestAnnotationsUnsupported`, `TestAnnotationsProvider`, `TestHistorianAnnotations`, `TestAnnotationCountProcessed` and `TestAnnotationHelpers` (`server`): the Property, the node and the Property as the node of an update, every operation and its results, the filled userName and annotationTime, ReadAnnotationDataDetails in request order, the raw read of the Property in pages, IsReadModified, the ExtraData bit, access by the HistoryRead and HistoryWrite bits, a provider without Annotations and one whose results are short or fail, continuation points of the wrong kind, `EnableNode` resetting the Annotations, and AnnotationCount for the Historian and a provider with raw reads only.
- `TestAuditWrite`, `TestAuditWriteValueWriter`, `TestAuditWriteOldValue`, `TestAuditOff`, `TestAuditServiceFault`, `TestAuditNodeManagement`, `TestAuditHistoryUpdate`, `TestAuditHistoryEvents`, `TestHistoryResultOK` and `TestAuditOldValuesUnavailable` (`server`): the events and their fields for each service and HistoryUpdateDetails, failed operations, IndexRange, a ValueWriter, a ServiceFault, `WithChangeAuditing(false)` and auditing off, a provider whose old values cannot be read.
- `TestClientAnnotations` and `TestClientAnnotationsMalformed` (root package): the helpers against the server, and responses that are not Annotations, without HistoryData, with another HistoryData, without a result and a ServiceFault.
- `TestAnnotations_Property`, `TestAnnotations_UpdateAndRead`, `TestAnnotations_Services`, `TestAnnotations_Unsupported` and `TestAnnotations_AnnotationCount` (`conformance/history`), and `TestAudit_HistoryUpdate`: Annotations, AnnotationCount, the AggregateFilter refusing it, and the HistoryUpdate audit events over the wire with an event monitored item on the Server object; `TestAudit_Write`, `TestAudit_WriteOff` and `TestAudit_NodeManagement` (`conformance/addrspace`): the Write and NodeManagement audit events over the wire.
- No interop ledger rows for Annotations, AnnotationCount or the change audit events: no peer of the pinned opcua-interop release is tested for them.
- `TestRoleSet_AddRoleAndReevaluation`, `TestRoleSet_MethodErrors`, `TestRoleSet_Authorization`, `TestRoleSet_ApplicationsAndEndpoints`, `TestRoleSet_AuditEvents` and `TestRoleSet_Disabled` (`conformance/security`, over SignAndEncrypt with the `rolemgmt` client and the `RBACAccessController`): a role added, granted to the active session of another user without a new ActivateSession and to a new session, taken away and removed with its DefaultRolePermissions; the result codes of §4.2.2, §4.2.3 and §4.4.5 to §4.4.10; a user without SecurityAdmin and a Sign channel refused; Applications and Endpoints as include and exclude lists; the audit events; no RoleSet Methods without the option.
- `TestRoleSetDefaults`, `TestRoleSetIdentities`, `TestRoleSetCheckRule`, `TestRoleSetApplicationsAndEndpoints`, `TestRoleSetValidators`, `TestRoleSetSubjectCriteria`, `TestRoleSetJWTClaims`, `TestRoleSetFacts`, `TestRoleSetRuleMatches`, `TestRoleSetGrants`, `TestRoleSetGrantAndReevaluate`, `TestRoleSetAddRemoveRole`, `TestRoleSetAuthorize`, `TestRoleSetHandlers`, `TestRoleSetPropertyWriter` and `TestRoleSetDisabled` (`server`), `FuzzRoleSetSubjectCriteria` and `FuzzRoleSetJWTClaims` (the X509Subject criteria and the JWT claims a client sends).
- `rolemgmt`: the client against a server (`TestRoleSet`, `TestRoleErrors`, `TestRoleReadWriteRefused`), `TestConfigOf`; `uamethod`: the RoleSet and Role contracts in the round-trip, count and type tests, `TestRoleContracts`.
- No interop ledger rows for the RoleSet: no peer of the pinned opcua-interop release manages roles; it is tested against go-opcua only.

- `TestServerMethodsRegistered`, `TestServerMethodsOwnership`, `TestGetMonitoredItemsMethod`, `TestResendDataMethod`, `TestDrainRecordsLastSent`, `TestSetSubscriptionDurableMethod`, `TestDurableLifetimeArithmetic`, `TestRequestServerStateChangeMethod`, `TestSetServerState` and `TestEstimatedReturnTimeNode` (`server`): the handlers, their argument and ownership errors, the LifetimeCount of the revised hours (72000 for 2 hours at 100 ms) and its ModifySubscription bounds, the queue revisions, the authorization by role, the countdown of SecondsTillShutdown and the Property with the null DateTime.
- `TestServerMethods_GetMonitoredItems`, `_ResendData` (the last values sent, the queued value instead, nothing for items in Sampling mode and event items), `_SetSubscriptionDurable` (a queue of 500 against 100, a ModifySubscription lifetime of 500000, 150 queued values taken over by another session with TransferSubscriptions), `_DurableLimits` and `_Subscription` (`conformance/subscription`) over the wire.
- `TestSecurity_RequestServerStateChange` (`conformance/security`): an anonymous user is refused with `Bad_UserAccessDenied`, a channel without security with `Bad_SecurityModeInsufficient`, a ConfigureAdmin over Basic256Sha256 Sign is accepted, and ServerStatus, SecondsTillShutdown and EstimatedReturnTime follow the change and the change back to Running.
- `TestClientServerMethods` (root): the client calls of `*opcua.Client` and `*opcua.Subscription`. `TestContracts` and `TestCallAll` (`uamethod`) cover the ServerType contracts.
- `TestImportedAddressSpaceGolden`: `testdata/nodeset_golden.txt` is rewritten for the values of SecondsTillShutdown, ShutdownReason and EstimatedReturnTime; the dumps differ from those before in these three nodes of namespace 0 only.
- `TestServerCapabilitiesMandatory`, `TestServerCapabilitiesOptions`, `TestBindServerCapabilitiesWithoutNode`, `TestContinuationPointCapabilityUInt16` (`server`) and `TestServerCapabilities_Mandatory` (`conformance/addrspace`, through a client): every Mandatory ServerCapabilities Property with its DataType, the options copied, the UInt16 bound. `TestImportedAddressSpaceGolden`: the dumps differ from those before by the values of these seven Properties only (`i=2269`, `2271`, `2272`, `2735`, `2736`, `2737`, `3704`).
- `TestSessionKeepAliveKeepsIdleSessionOpen` (root) failed once in Race (Go 1.27): the idle client came back with a new session, which only a stall of more than the 2 s session timeout explains. The client did not reconnect, and it keeps the session alive every 200 ms. The timeout is now 4 s, and the test checks the same thing.
- `TestPubSubStoreRestart` (`server`): a restart after each entry point, AddConnection, AddWriterGroup, Disable and RemoveConnection over the wire, CloseAndUpdate (`remote.UpdateConfiguration`), `UpdatePubSubConfiguration` and `Revert`, `ChangePubSubConfiguration`, a change on the runtime with `PersistPubSubConfiguration`, and Disable of PublishSubscribe, each restored in a server whose application namespace has another index. `TestPubSubStoreFailedCommit`: a CloseAndUpdate whose write fails on each of its keys, not committed, lost and landed with an unknown outcome, is `Bad_InternalError` with the runtime and the store as before, at once or after `Settle`, and after a restart; an unknown outcome settled by the next change. `TestPubSubStoreConcurrent`: Methods, CloseAndUpdate and `ChangePubSubConfiguration` racing under `-race`, the store and a restart equal to the runtime. `TestPubSubStoreNotPersisted`, `TestPubSubStoreNotPersistedInvalid`, `TestNotPersisted`, `TestPubSubStoreHook`, `TestPubSubStoreOwner`, `TestPubSubStoreSecured`, `TestPubSubStoreRestoreErrors`, `TestPubSubStoreReconcileFails`, `TestPubSubStoreReplacesConfiguration`, `TestPubSubStoreWithoutStore`, and `TestPubSubHookRefusesRootDisable` for the fix above. `TestPubSub_ConfigurationStoreRestart` (`conformance/pubsub`): what a client configures with the Methods and CloseAndUpdate is there after the server is created again on the directory, the published variable in its namespace by URI, a NotPersisted connection not.
- `server/pubsubstore`: `TestRoundTrip`, `TestNamespaces`, `TestRemap`, `TestFailedCommit` (every key, each fault), `TestUnknownOutcome`, `TestOpenErrors`, `TestRecordErrors`, `TestEncodeError`, `TestConcurrent` and the fuzz target `FuzzRecords` (100 % statement coverage).
- `TestPubSubStoreCoexistence`, `TestPubSubStoreCoexistenceWithoutStore`, `TestPubSubStoreCoexistenceErrors`, `TestPubSubStoreCoexistenceReader` (`uafx/fxserver`): with both stores, the components of a persistent endpoint are in the UAFX records only, a server component and an unused component of a call in the server's store only, each restored once; a non-persistent endpoint's in neither.
- No interop ledger rows: persistence across a restart of the server is not observable by the peers of the pinned opcua-interop release.

- `TestRoundTrip`, `TestSingleMethods`, `TestGroupName`, `TestFailedCommit` (a backend that fails on the n-th key of an ApplyChanges, for every key and each of not committed, lost and landed with an unknown outcome: the records before it, at once or after `Settle`), `TestUnknownOutcome` (a fenced store, a failed Settle, a write back with an unknown outcome), `TestOpenErrors`, `TestConcurrent` (a load during a write, writers and readers under `-race`), `TestRecordErrors`, `TestEncodeError` and the fuzz target `FuzzRecords` (`server/pushstore`, 100 % statement coverage).
- `TestPushBatchStore`, `TestPushBatchStoreFailure`, `TestPushRestore` and `TestPushRestoreErrors` (`server`): one StoreChanges per ApplyChanges over several groups with a deletion, a group of the application and ResetToServerDefaults; a failure leaves the trust lists, certificates and LastUpdateTime as they were, discards the transaction and records an error per trust list and group; the restore replaces, adds and deletes certificates of every group, ignores groups and types the server does not have, and fails `New` on invalid records. `TestPushDeleteCertificate` and `TestPushStore` expect the discarded transaction.
- `TestGDSPush_FileStoreRestart`, `TestGDSPush_FileStoreFailedCommit` and `TestGDSPush_FileStoreConcurrent` (`conformance/certmgmt`, over the wire with package `gds`): CloseAndUpdate, AddCertificate, RemoveCertificate, UpdateCertificate after CreateSigningRequest and CreateSelfSignedCertificate, each with ApplyChanges, survive a restart (an issued client is admitted, the endpoints present the new certificate, the LastUpdateTime is kept) and ResetToServerDefaults empties the store; injected failures and unknown outcomes are `Bad_InternalError` with nothing applied and the store settled by the next ApplyChanges; a second session gets `Bad_TransactionPending`, and during a blocked store write the trust list in effect, its validation and a load of the store are those before it.
- `TestPushApplyChangesOpenForWriting`, `TestPushApplyChangesOtherSession`, `TestPushApplyChangesGoneSession` and `TestFileOpenForWriting` (`server`): `Bad_InvalidState` with a writer open and Good once it is closed, a reader that does not block, `Bad_SessionIdInvalid` from another session with the transaction left pending, `Bad_NothingToDo` without a transaction and for one whose session is gone. The push tests of `server`, `gds`, `conformance/certmgmt` and `chaos/certmgmt` that called ApplyChanges or CancelChanges without a transaction, or from another session, expect these codes.
- `TestRoleSet_StoreRestart` (`conformance/security`): roles AddRole added, their Identities, Applications and Endpoints, a RemoveRole and the configuration of Operator, each made by a Method or a Write over the wire, come back in a server started again on the directory with the namespaces at other indexes: the same NodeId identifiers, BrowseNames remapped by URI, the role granted to a new session. `TestRoleSet_StoreFailedCommit`: AddIdentity, AddRole and a Write whose write fails, not committed, lost and landed with an unknown outcome, are `Bad_InternalError` and change nothing; an unknown outcome settled by the next change; a restart with what was applied. `TestRoleSet_StoreConcurrent`: changes from two administrators racing, one write each, a restart equal to the RoleSet.
- `TestRoleSetStoreOption`, `TestRoleSetStoreWrites` (every change, refused and then written once, over the wire too), `TestRoleSetStoreNone`, `TestRoleSetStoreRestore`, `TestRoleSetStoreRestoreOnChange`, `TestRoleSetStoreLoadError`, `TestRoleSetStoreInvalid` (16 kinds of stored roles the RoleSet does not take) and `TestRoleSetStoreConcurrent` (`server`).
- `server/rolestore`: `TestRoundTrip`, `TestNamespaces`, `TestRecordsErrors`, `TestFailedCommit` (every key, each fault), `TestUnknownOutcome`, `TestOpenErrors`, `TestRecordErrors`, `TestEncodeError`, `TestConcurrent` and the fuzz target `FuzzRecords` (100 % statement coverage). No interop ledger rows: persistence across a restart is not observable by the peers of the pinned opcua-interop release, none of which manages roles.
- `TestSKSE2E`, `TestSKSLocalE2E`, `TestSKSRestartE2E`, `TestSKSFailures`, `TestSKSWithoutOption` and `TestRemoteSKS` (`uafx/fxcm`): a ConnectionManager, two `fxserver` AutomationComponents and a go-opcua SKS over Basic256Sha256 SignAndEncrypt with username identities: the SecurityGroup added, the SKS in the SecurityKeyServices, keys pulled and SignAndEncrypt UADP data flowing both ways, the group kept by a disable and removed with the Connections and with the set; a `LocalSKS`, a group two sets list, a group the SKS had before; a restart of a persistent AutomationComponent (keys pulled again, data after the restart gate) and of the Manager on its Store (the group removed by the new Manager, secured endpoints closed and created again); an SKS down or refusing, a SecurityKeyServer without the push model, RolePermissions, a SecurityGroupId other than the Name, a KeyLifetime of 0, an `sks/` record not written or not deleted, a removal that fails and is retried; without the option nothing changes. `TestRemoteSKSResults`, `TestLocalSKS`, `TestFillSecurityKeyServices`, `TestSKSLists` and `TestSKSRecords`: every result of the SKS Methods, the Table 40 element, corrupt and mismatched `sks/` records (failed, retained, blocking nothing).
- `TestSKSPushE2E`, `TestSKSPushRestartE2E`, `TestSKSPushShared`, `TestSKSPushFailures`, `TestRemoteSKSPush`, `TestRemoteSKSPushResults`, `TestLocalSKSPush`, `TestPushNeeds` and `TestPushRecords` (`uafx/fxcm`): a ConnectionManager, a go-opcua SKS and two `fxserver` AutomationComponents with certificates of their own as push targets: the keys pushed over SignAndEncrypt, SignAndEncrypt data both ways, the targets and the SecurityGroup removed with the Connections; a restart of the Manager on its Store, which keeps the endpoints in place and adds a target the SKS lost; a target two sets have, targets the SKS had before; every refused target, a failure of the SKS after the AutomationComponents with the rollback, records not written or not deleted, a restart without the push model; every result of the Methods, corrupt `push/` records.
- `TestRemoteSKSFolder`, `TestRemoteSKSPushFolder`, `TestRemoteSKSFolderResults` (`uafx/fxcm`): the folders of SecurityGroups and push targets of a remote SKS.
- `TestConnectionManagerLifecycle` and `TestMonitorReestablish` (`uafx/fxcm`) have the changes of the ConnectionState, in the ConnectionManagerLog and the Events; `TestLogMaxStorageDuration` and `TestLogOverflowEvent` (`uafx/fxserver`).
- Qos of a flow: `TestQosE2E`, `TestReflectQos`, `TestReflectQosNothing`, `TestReflectQosRefused` and `TestReflectQosRenamedSubscriber` (`uafx/fxcm`), `TestQosSel` and `TestReceiveQosSel` (`uafx/fxserver`); `TestConnectionManagerFlowIndex` has the SubscriberConfiguration as the target of ToInboundFlow.
- The Store of the logs (`uafx/fxserver`): `TestLogStoreRestart`, `TestLogStoreBounds`, `TestLogStoreFailures`, `TestLogStoreDown`, `TestLogStoreDropInFlight`, `TestLogStoreDropNotCommitted`, `TestLogStoreLimits`, `TestLogStoreFull`, `TestLogStoreConcurrent`, `TestLogStoreFileCrash`, `TestLogStoreCorrupt`, `TestLogStoreNamespaces`, `TestLogStoreOpen`, `TestLogStoreErrors`, `TestLogStoreFailureObservable`, and over the wire `TestAutomationComponentLogStore` and `TestConnectionManagerLogStore`; `FuzzDecodeLogRecord`.
- `TestLogsE2E` (`uafx/fxcm`): a ConnectionManager with its log and two AutomationComponents with theirs, over the wire: every record of an AutomationComponent has the span of the record of the call in the ConnectionManagerLog as its parent; the records of the transitions, of a Process call and of the error of a set whose server cannot be reached. `TestAutomationComponentLog`, `TestLogFromNodeSet`, `TestLogOptionsErrors`, `TestCleanupFailureLogged`, `TestConnectionManagerLog`, `TestConnectionManagerLogEvents`, `TestConnectionManagerLogErrors`, `TestLogAdd`, `TestGetRecordsPaging`, `TestGetRecordsMask`, `TestGetRecordsArgumentErrors` and `TestLogNodesErrors` (`uafx/fxserver`); `TestGetRecordsArguments`, `TestReadLog`, `TestGetRecordsErrors` and `TestComponentLog` (`uafx`); `TestWithSpanContext` and `TestApplySpanContext` (`opcua`), `TestSpanContextOf` (`server`).
- QoS validation. `internal/qos`: the normalization of a QosCategory, every rule of Table 118, §6.4.1.2.6, §6.4.1.3.6 and §6.4.1.6.3 by direction, the comparison of settings. `TestDatagramQos`, `TestDatagramQosRejectedUpdate`, `TestDatagramReaderQosRejectedUpdate`, `TestBrokerDeliveryGuarantee` (`pubsub`): the error paths, a refused `AddWriterGroup`, `AddReaderGroup`, `AddDataSetReader` and `AddConnection` with the DataSets flowing, the delivery guarantees of broker groups and writers unchanged. `TestPubSubQosRejected`, `TestPubSubQosStartup` (`server`): refused through AddConnection, AddWriterGroup, AddReaderGroup, AddDataSetReader, CloseAndUpdate, `UpdatePubSubConfiguration` and `ChangePubSubConfiguration`, with and without a store: components, reserved ids and store unchanged, DataSets flowing; `WithPubSub` and `WithPubSubStore` with a refused configuration, and the recovery. `TestPublisherQos`, `TestSupportedQosValues`, `TestPublisherQosRejected`, `TestSubscriberQos`, `TestSubscriberSupportedQosValues`, `TestSubscriberQosRejected`, `TestQosRestoreV142` (`uafx/fxserver`): each PublisherCapabilities and SubscriberCapabilities that applies, each kind of SupportedQos value, a refused EstablishConnections with and without a store, and the restore of a store that v1.42.1 wrote. No ledger row: no peer of opcua-interop implements UAFX or datagram QoS.
- `TestEndpointDialer`, `TestPullGroups`, `TestPuller`, `TestPullerClose`, `TestPullerRetryCancelled` and `TestPullerDefaults` (`pubsub/sks`); `TestNextFetch`, `TestKeySourcePeriod`, `TestNextRetry`, `TestPullRetryInterval` and `TestPullerRetryInterval` (`pubsub/sks`); `TestConnectionsSecurityKeys` (`uafx/fxserver`); the repeated AddSecurityGroup in `server`'s SKS test. No interop ledger rows: no peer of the pinned opcua-interop release implements UAFX.
- `TestStoredVariablesMethods`, `TestStoredVariablesWithoutStore`, `TestStoredVariablesRestart`, `TestStoredVariablesNotApplied`, `TestStoredVariablesValueWriter`, `TestStoredVariablesValues` (a null value, a value that does not encode), `TestStoredVariablesWithoutNode` (a Variable of a MapNamespace), `TestStoredVariablesListAccess`, `TestStoredVariablesFaults` (not committed, lost and applied with an unknown outcome, fenced, over the Limits, for SetStoredVariables and ClearStoredVariables), `TestStoredVariablesClosed`, `TestStoredVariablesInstanceMethods`, `TestStoredConfigurationData`, `TestStoredConfigurationDataFaults` and `TestStoredVariablesConcurrent` (the three Methods and EstablishConnections of persistent endpoints at once, then a restart), the crash points `stored.before-commit` and `stored.after-commit` of `TestCrash`, `TestDecodeStored` and the fuzz target `FuzzDecodeStored` (`uafx/fxserver`); `TestClientStoredVariables` and `TestClientListStoredVariables` (`uafx`).
- `TestHonourOperationLimits`, `TestHonourOperationLimits_Errors` and `TestHonourOperationLimits_LimitsNotReadable`: Read, Write, Browse and BrowseNext split by the limits of the server, with the number of requests counted, one Read of the limits per session, a failing or short chunk, limits refused or short, and a server without limits; `TestHonourOperationLimits_Services`, `TestHonourOperationLimits_Processed`, `TestHonourOperationLimits_MonitoredItems` and `TestHonourOperationLimits_Undo`: every other service, against a scripted server with a limit of its own per service; `TestHonourOperationLimits_Recreate`: a subscription and its triggering links recreated under MaxMonitoredItemsPerCall; `TestHonourOperationLimits_LimitsRefusedInParts`; `TestChunks`, `TestChunkHeader`, `TestJoinedResponse`, `TestShiftDiagnosticInfo` and `TestOperationLimitsWithoutSession` (internal).
- `TestRecovery_InterruptedAgain` (19 ways to lose the connection or the session once more during ActivateSession, Republish, TransferSubscriptions or the Read of the namespaces, through a proxy that drops or cuts at one message), `TestRecovery_InterruptedAgainSubscriptions`, `…Gap`, `TestRecovery_TransferNothingToDo`, `TestRecovery_SubscriptionGone`, `TestRecovery_AttemptsBounded`, `TestRecovery_AttemptsPerMessage`, `TestRecovery_ActivateAttemptsBounded`, `TestRecovery_ActivateAttemptsPerLoss`, `TestRecovery_ActivateRefused`, `TestActivationInterrupted`, `TestRecovery_Interrupted` and `TestMarkSubscriptionBroken`: no message and no subscription is lost, each message is delivered once, and recreation remains when the server refuses.
- `TestRegressionActivateSessionLost` (`chaos/secure`): the ActivateSession request, or its response, lost with the connection on every security policy; the session is kept where the policy allows it, and no subscription is recreated.
- `TestRepublishOnLiveSequenceGap` (a response dropped against a go-opcua server: the value delivered in order after one Republish and acknowledged) and `TestRepublishMissing_Outcomes` (a bad header, `Bad_MessageNotAvailable`, a wrong message, another error, a subscription deleted meanwhile).
- `TestPublishOrder_ReceivedFirstIsNoGap`, `TestPublishOrder_Wire`, `TestPublishOrder_FailedRepublishKeepsReceived`, `TestPublishOrder_HeldDuringRepublish`, `TestPublishOrder_OtherSubscriptionDuringRepublish`, `TestPublishOrder_RepublishFaults`, `TestPublishOrder_RepublishSessionFault`, `TestPublishOrder_GoneWithoutAutoReconnect`, `TestPublishOrder_CancelledDuringRepublish`, `TestPublishOrder_GapFoundDuringRepublish` and `TestPublishOrder_RecreationWaitsForRepublish`: the order of receipt of Publish responses, scripted and over the wire, and every outcome of a Republish in a live session; `TestPublish_NothingToSend` (`server`): no sequence number without a notification.
- `TestPublish_NoSubscriptionAfterTransferred` and `TestRecovery_TransferredBeforeNoSubscription`: a subscription taken by another session is not recreated when the goroutine of the Publish request answered with `Bad_NoSubscription` runs before that of the request answered with Good_SubscriptionTransferred; one that ended is.
- `TestClient_PublishRequestsOutstanding` (`conformance/subscription`): the CurrentPublishRequestsInQueue of the session in the SessionDiagnosticsArray of the server for 1, 3 and 12 Subscriptions and with `MaxPublishRequests`; `TestMonitorSubscriptions_Outstanding`, `TestPublish_TooManyPublishRequestsLowersLimit`, `TestPublishRequestTarget`, `TestMaxPublishRequestsOption`, `TestHandleNotification_OlderKeepAlive`, `TestSeqBefore`, `TestMissingSequenceNumbers`, `TestRestorePendingAcks` and `TestDeliverPublishResponse_DuringRecoveryHandlesAcks` (internal).
- `TestWatchServers`, `TestDiscovery_WatchServers` (`conformance/discovery`, with a Local Discovery Server), `TestWatchEndpoints` (the server behind the DiscoveryEndpoint replaced by one with another configuration), `TestWatchEndpointsUnchanged`, `TestWatchDiscoveryError` and the internal tests of the interval (`testing/synctest`), of a cancelled call and of the compared fields. `TestWatchValuesWithoutSubscriptions` (a server that refuses every service of the Subscription and MonitoredItem Service Sets: the only request of the two sets is one CreateSubscription), `TestWatchValuesWithoutSubscriptionsReconnect`, `TestWatchValuesWithoutMonitoredItems`, `TestWatchValuesSubscription`, `TestWatchValuesBreak`, `TestWatchValuesEnds`, `TestWatchValuesReadErrors`, `TestSameStatusValue` and `TestValueWatchNotified`. No interop ledger rows: these units are tested against go-opcua only.
- `TestCaseSensitiveNodeIDsAndBrowseNames` (OPC 10000-3 §8.2.3, §5.2.4), `TestNonePolicy_DerivedSignatureKeyLengthZero` (`uapolicy`, OPC 10000-6 §6.7.6), `TestServerWithoutTypeNodes` (every type Node of namespace 0 deleted, with and without `DynamicTypeDecoding`) and `TestClientTimestampsFromHostClock`.
- Adapted to the split requests: `TestInfoReadFails` (`filetransfer`) deletes MaxNodesPerRead so the Read stays whole, and `TestOperationLimits_EnforcedAndAdvertised` (`conformance/addrspace`) sends the oversized Read and Browse with `Client.Send` and checks that `Read` and `Browse` of the same size succeed; `TestOperationLimits_DefaultMonitoredItemsPerCall` (`conformance/addrspace`) and `TestHistoryEvents_TooManyNodes` (`conformance/history`) do the same for CreateMonitoredItems and a HistoryRead of events.
- No interop ledger rows: the client units are tested against go-opcua only.
- `TestVariableMandatoryAttributes` and `TestWrite_WriteFullArrayOnly` (`server`) check Variables. The first reads AccessLevel, UserAccessLevel, Historizing and AccessLevelEx of Variables that store them and of Variables that do not, with the bits AccessLevelEx keeps and the bits it drops. The second writes with and without an IndexRange, with and without WriteFullArrayOnly. The subtest "read access levels and historizing" of `TestMapNamespace_Attribute` does the same reads for a `MapNamespace`.
- `TestServerObjectProperties`, `TestServerServiceLevelSubRanges`, `TestBindServerObjectWithoutNode` and `TestBindModellingRulesWithoutNodes` (`server`) cover ServerArray, ServiceLevel in every ServerState and RedundancySupport.
- `TestServerCapabilitiesEnforcedLimits` and `TestServerCapabilitiesFolders` (`server`) cover the capability limits against the limits the server enforces, durable subscriptions included, and the ModellingRules and AggregateFunctions Folders.
- `TestDiscoveryService_GetEndpointsProfileURIs` (`server`) runs GetEndpoints with no filter, a matching filter and a filter that matches nothing, and checks the order of the Endpoints.
- `TestServe_ServiceFaultCarriesRequestHandle` (`server`) checks the requestHandle of the ServiceFault for an unsupported service, a missing session and a handler error. `TestChannelWriterCov_EncodingErrorAnsweredWithFault` asserts it for an encoding error too.
- `TestTakePublishRequest_TimeoutHint` and `TestPublish_TimedOutRequestNotUsed` (`server`, the latter over the wire) cover a timed-out Publish request: it is answered with Bad_Timeout and the next one is used. A timeoutHint of 0 or a fresh request is used.
- `TestTimestampsFromHostClock` (`server`) checks that CurrentTime, the ResponseHeader timestamps and the SourceTimestamp of a written value come from the host clock.
- `TestImportedAddressSpaceGolden`: `testdata/nodeset_golden.txt` has the 10 ModellingRules references of namespace 0.
- `TestSessionMultiple`, `…Serial`, `…SerialMethod`, `…Close`, `…SlowCallbacks` and `…Services`, `TestRequestOrder`, `TestSessionOrderKey`, `TestDispatchPanic`, `TestOutside`, `TestSample_Overtaken`, `TestReadLock`, `TestSample_SpacedByRead`, `TestSample_StampedWhenRead`, `TestSample_PanicLeavesNoRead` and `TestModuleMethodsAreSerial` (`server`) and `TestSessionMultiple_LongOperation` (`conformance/session`) cover the sessions in parallel: another session reads, writes, browses, subscribes and connects while each kind of application code is held up, the order within a session, the serial Methods, Close, and the services of several sessions on shared nodes under the race detector.
- `TestDefaultCertificate*` (`server`) and `TestSecurity_DefaultCertificate` (`conformance/security`): the certificate that is created, read again and refused, and a Basic256Sha256 SignAndEncrypt connection with it. `TestSemanticChangeFromDataSource`, `…Off` and `…OverTheWire` (`server`). `TestServerProfilesDefault` covers each condition of the ServerProfileArray. No interop ledger rows were added for these units.
- No interop ledger rows: no peer of the pinned opcua-interop release reads these Properties or Attributes, sends profileUris or lets a Publish request time out. The inventory evidences these ConformanceUnits with the Go tests.
- `TestSecurity_ClientTrustList`, `TestSecurity_ClientSetTrustList` and `TestSecurity_ClientUntrustedCertificate` (`conformance/security`): each StatusCode of a trust list over the wire, the suppressions, a list that revokes the server of a connected client and one that accepts it again, and every reason an untrusted certificate is refused in spite of the opt-in. `TestVerifyPeer` and `TestVerifyPeer_Curves` (`internal/trustlist`): outdated, partial and indirect revocation lists, a CA key change, and Ed25519, Ed448 and Brainpool certificates. `TestPull_EnrollAndApply` (`gds`) revokes a server at the GDS and pulls the list. `FuzzTrustListUpdate` (`server`) validates with the fuzzed list as the client does.
- `TestInvalidateKeys`, `TestForceKeyRotation`, `TestRekeyRandomFailure`, `TestAuthorize_Configuration`, `TestKeyPusher_Rekey` (`pubsub/security`); `TestSKS_SecurityGroupFolders`, `TestSKS_InvalidateAndRotate`, `TestSKS_ConfigurationDenied`, `TestSKS_SetSecurityKeysCaller`, `TestSKS_SetSecurityKeysRuntime`, `TestSKSGroupHandlers`, `TestSKSRemoveFolders` and `TestSKSGroupRestrictions` (`server`): the Security Key Service fixes of OPC 10000-14 over the wire and in the handlers. `TestKeyRingRotation`, `TestKeyRingSetKeysKnownToken`, `TestSKS_AddRemoveSecurityGroup`, `TestSKS_EnableErrors` and `TestPubSub_SecurityKeyService` expect the results of the clauses.
- Alarm Methods: `TestAlarmContracts`, `TestCallAlarms` and the contracts in the round-trip, count, type, ValueRank and fuzz tests (`uamethod`); `TestEvents` (`cmd/methods`); `TestAlarmMethodContracts`, `TestAlarmMethodNulls` and `TestAlarmMethodAudit` (`server`): argument errors with inputArgumentResults, and the audit events of each Method against the AlwaysGeneratesEvent references of the address space; `TestAlarms_ShelvingByConditionID` and `TestAlarms_ConditionRefreshEventIDs` (`conformance/alarms`).
- `TestKeyPusher_*` (`pubsub/security`, on a fake clock): the schedule over key changes, retries, a target that hangs next to one that answers, disconnect and Close in flight, the cleared keys; `TestKeyPusher` and `TestPushDialer` (`pubsub/sks`) over SignAndEncrypt with rotation; `TestSKSPush_*` (`server`): the Methods and nodes over the wire, the refusals over an unencrypted channel, for anonymous users and by the Authorizer, and `TestSKSPush_EndToEnd`, from AddPushTarget on the SKS to the keys on a second server that grants SecurityKeyServerPush to the application of the SKS. No interop ledger rows: no peer of the pinned opcua-interop release is tested with it.
- `TestOpenKeyService` and `TestKeyPusher_Store` (`pubsub/security`), `pubsub/sksstore` (round trip, the outcomes of a write, damaged records, `FuzzRecords`) and `TestSKS_Store` (`server`): an SKS that restarts, and every change refused by the store. `TestSKS_AddRemoveSecurityGroup` (`server`) has SupportedSecurityPolicyUris and the KeyLifetime and MaxFutureKeyCount out of range.
- `TestClientRenewalCertificate` (root package) and `TestClientCertificateRenewal` (`server`): with a clock of the test, a certificate that stays valid over several renewals, and one that ends the connection because the leaf, its issuer or the revocation list expired, or the trust list revokes it or lost its anchors. `TestClientRenewalSelfSigned`, `TestClientRenewalWithoutValidation`, `TestClientRenewalScheduled`, `TestClientSetTrustListAnchors`, `TestClientRecoversWithNewServerCertificate` (Part 4 §6.7), `TestClientRefetchServerCertificate`, `TestIsSecurityFailure`; `TestClientRenewalRacesSetTrustList` and `TestApplyChangesRacesRenewal` for trust lists replaced during renewals under the race detector. `TestClientCertificateRenewalValidator`, `TestClientCertificateRenewalTrustList`, `TestResetToServerDefaultsRechecksChannels`, `TestChannelBroker_RefusedChannelTakesNoRequests`, `TestChannelBroker_RecheckClosed`, `TestChannelWriter_Drain` (`server`), and `TestRenewal_ServerCertificate*`, `TestRenewal_ClientCertificateRefused`, `TestRenewal_ClosedMeanwhile`, `TestClientOpen_ResponseSignedWithAnotherCertificate`, `TestServerOPN_NewServerCertificate` (`uasc`). `TestGDSPush_TrustList` (`conformance/certmgmt`) expects an open channel of a removed CA to end.
- `TestPushChurn` (`chaos/certmgmt`) does not take `Bad_CertificateInvalid`, the answer to an OpenSecureChannel made for a replaced server certificate, for the rejection of a client certificate, and checks the rejected list instead.
- `TestSecureRenewal` (`chaos/secure`) compares the OpenSecureChannel requests and responses while the clients are connected: a client that closes its channel does not wait for a renewal under way, whose response was then missing. `TestTransportHTTPS_Reconnect` (`conformance/transport`) waits for the recovery from its first cut, which the second one could hit, and no longer takes the connection states of the first for those of the second.
- `TestServedMethodArguments` (`server`): every Method of the file, TrustList, RoleSet, ServerType, SKS, push and PubSub configuration families with wrong types and with null Variants for all arguments, and `TestRefusedArguments`: the inputArgumentResults of their refused values; the same for the Directory Methods in `TestHandlerArguments` and `TestCall_InvalidArguments` (`gds/gdsserver`, over the wire); `internal/methodargs`. Changed for the corrected results: `TestConfigFileInternals`, `TestPushCreateSelfSignedCertificate`, `TestPushPFX`, `TestPushFileHandles`, `TestPushUpdateCertificateErrors`, `TestServeTrustList_ReadOnly`, `TestSKS_AddRemoveSecurityGroup` (`server`), `TestCertificates_SigningRequestErrors` (`gds/gdsserver`), `TestGDSPush_PFXAndAlarms` (`conformance/certmgmt`).
- cmd/methods: `TestMembers` emits the mandatory children and Transitions of NodeSets and refuses types that have none; `TestRequestGoneWhileIssuing` (`gds/gdsserver`): the result of FinishRequest for a request that is gone when its certificate was issued; `TestShelvingAndLimitNames` (server) has the generated Transitions next to those of the `id` package.
- server: `TestIssuedUserOf`, `TestIssuedTokenMovesSession`; `TestSameUser` and `TestSameChannelSecurityAndIdentity` asserted that issued tokens of unknown owners are of the same user, and now that they are not.
- server: `TestContinuationPointsPerRequest`, `TestBrowse_NoContinuationPoints`, `TestHistoryCPRegistry_Limit`, `TestHistoryRead_ContinuationPoints` and `TestHistorianCov_ContinuationReadOnOrReleased`; the tests that asserted the expiry of continuation points, `Bad_NoContinuationPoints` for a session whose points are of earlier requests and unpaged BrowseNext and QueryNext assert OPC 10000-4 §7.9.
- server: `TestMonitoredItemAccess_*`, `TestRepublish_AccessRights`, `TestUnsentMessage_AccessRights`, `TestTransferSubscriptions_AccessRights`, `TestAuditEvents_AccessRights`, `TestSetNamespaceDefaults_MonitoredItems`; conformance/subscription: `TestMonitoredItem_AccessRights`. `TestCreateMonitoredItems_DeniedByAccessController` asserted that a denied item is not created, and now that it is and reports the status.
- SecurityGroups and push targets in CloseAndUpdate: `TestPubSubConfigurationSKS` and `TestPubSubConfigurationSKS_Errors`, `_Authorization`, `_Rollback`, `_Revert`, `TestPubSubConfigurationTopLevel` (`server`, over the wire), `TestPubSubConfigurationSKSInternal`, `TestPubSubConfigurationFileTouched`, `FuzzPubSubConfigUpdate` with SecurityGroups, push targets and their undo; `TestUpdateConfiguration*` (`pubsub/security`); `TestTopLevel` and `FuzzRecords` with the record `top` (`server/pubsubstore`); `TestPullerDefaultServices` (`pubsub/sks`).
- Issued tokens: the tests of `uapolicy/rsa_secret_test.go` with the fuzz target `FuzzDecryptRSASecret`, `TestEncryptedSecret_MalformedPayload`, `TestSecureChannelCrypto_SecretsOfTokens` (uasc), `TestRSASecretsOfIdentityTokens` and those of `server/identity_expiry_test.go`, `TestIssuedToken_RSAPolicies`, `TestIssuedToken_Expires` (conformance/security), `TestTransportHTTPS_IssuedToken` and `TestActivateSessionClearIssuedToken`. `TestIssuedTokenMovesSession` used JWTs that had expired, and now ones that have not.
- TransferSubscriptions: `TestSubscription_TransferAnonymous`, `TestSubscription_TransferInitialValues`, `TestRecovery_TransferRefused`. Changed because they asserted the deviations: `TestSameUser` (anonymous sessions without security), `TestSubscriptionService_TransferSubscriptions`, `TestTransferSubscriptions_PerSessionLimit` and `TestAudit_TransferSubscriptions` (own subscription), `TestRecovery_InterruptedAgain` (the second transfer is answered with `Bad_NothingToDo`). The other tests that transfer subscriptions without security do it as a user.
- server: `TestNothingToDo`; `TestAdversarial_ReadEmptyBatch` (conformance) asserted a Good response to a Read of nothing.
- server: `TestNodeNameSpace_Attribute` (Attributes of Variables without read access). `TestAttribute_ClassSpecificAttributes` and `TestNode_AttributeHelpers` (conformance) asserted that no Attribute of such a Variable can be read.
- server: `TestBrowseNext_Access`, `TestBrowseNext_SessionDiagnostics`, `TestQueryNext_Access`, `TestMonitoredItemAccess_Deadband`.
- `TestPushUpdateCertificateErrors`, `TestPushCreateSelfSignedCertificate`, `TestPushDeleteCertificate`, `TestPushCustomGroups` (`server`), `TestGDSPush_*` (`conformance/certmgmt`), the churn of `chaos/certmgmt` and `TestCertificates_Revocation` (`gds/gdsserver`): the trust list check of UpdateCertificate, the empty slot of CreateSelfSignedCertificate and the certificates of GetCertificates; `TestVerifyPeer_SuppressValidityPeriod` (`internal/trustlist`), also for chains of Ed448 and brainpool certificates, whose missing or expired issuers have the StatusCodes of the others. The interop tests create the self-signed certificate of the DefaultHttpsGroup and expect `Bad_InvalidState` for the occupied slot.
- `TestPushCertificateAlarms` (`server`): its certificate that expires first is an hour before the other, not in the same second at times; `TestPubSubMethodContracts` (`server`) compares with the components once they have started; the gate of `TestSessionMultipleSlowCallbacks` (`server`) is for Nodes that no publishing cycle checks.
- `TestVerifyCertificateChainsAt` (`uapolicy`): the leaf ends with its CA, not in a later second at times.
- PubSub key expiry: `TestKeyRingExpiry`, `TestKeyRingExpiryOfSkippedKeys`, `TestKeyRingWithoutLifetime` (`pubsub/security`), `TestPublisherKeysExpired`, `TestReaderKeysExpired`, `TestReaderKeysExpiredOnly`, `TestNonceTrackerKeepsExpiredToken`; Force key reset: `TestForceKeyReset`, `TestForceKeyResetAction` (`pubsub`), `TestKeySourceRequestKeys` (`pubsub/sks`).
- Null values, events and Conditions: `TestNilPointerCodec_Variant`, `TestExpandedNodeIDEncodeNamespaceURI` (a NodeID of every type) and the fuzz target `FuzzNullElements` (`ua`); `TestExpandedNodeIDNamespaceURI`, `TestNotifierHierarchy` (several paths, subtypes, loops), `TestConditionSourceReferences`, `TestServerObjectEventNotifier`, `TestCreateEventItemNodes`, `TestImportEventNotifier`, `TestAuditInternalActions`, `TestMethodAuditSourceName`, `TestConditionFieldRules`, `TestRetainWithBranches` and `TestReAlarmActiveTime` (`server`). `server/testdata/nodeset_golden.txt` was rewritten for the EventNotifier of the Server Object, the only Node that differs. `TestEvents_FanOutAcrossSessions` (`conformance/subscription`) sets the bit of its second notifier.
- server: `TestBrowsePermission_References`, `_Translate`, `_Query`, `_TransactionDiagnostics`; `TestLegacyPasswordPadding`, `TestPasswordsOfClients`, `TestSecureChannelCrypto_LongPassword` (`uasc`) and the long password of `TestClientCovSecureUserTokens`; `TestPushApplyChangesValidates`, `TestPushAudit_*`, `TestServeTrustList_Audit`, `TestUserCertificateAudit`. `TestDecryptUserPasswordLengthBoundaries` took a secret with other bytes after it for an empty password, which is invalid padding; the empty password has none, and the other is refused. `TestDiagnostics_Access` looks at the page of references. `TestSecurity_PasswordPadding` (`conformance/security`, end to end, with and without `AllowInvalidUserTokenPadding`). `TestAccessControl_RolePermissionsPerUser` and `TestRoleSet_Authorization` took the references to nodes without the Browse permission as returned; they look for what each user may browse.
- ua: `TestVariantOfVariant`, `TestJSONDefaultMembers`, `TestJSONNullExtensionObject`. The nesting tests nest arrays of Variants, the generators of the random round trips leave out what JSON does not keep, and the RawData Variant of `pubsub/uadp` arrives as the Variant it holds.
- server, events: `TestTriggering_EventItemInSampling`, `_ByEventItem`, `_ByDataItemInSampling`, `_ByAggregateItem`, `TestConditionRefresh_SamplingItem` and `TestMonitoredItem_TriggeringOfEvents` (`conformance/subscription`); `TestEventAccess_ReceiveEvents`, `_Restrictions`, `_Controllers`; `TestEventSeverity`, `TestImportNodeSetXML_View` and the reserved bits in `TestWrite_NonValueAttributeWithWriteMaskBit`. `TestAuditEvents_AccessRights` expects the other events in what was sent, `TestAudit_RBAC` (`gds/gdsserver`) has a marker event of a type without RolePermissions.
- client: `TestExpandedNodeID_Followed`, `TestExpandedNodeID_Absent`.
- server: `TestTranslate_*` (the targets of a browse path, their order, names, Nodes of other servers and bounds), `TestView_TranslateSeveralTargets` (`conformance/addrspace`) and `TestPathTarget` (client). `TestView_TranslateBrowsePath`, `TestView_TranslateBrowsePaths`, `TestNodeMgmt_AddedNodesAreFullyUsable`, `TestNodeMgmt_ReferencesAndDeletion`, `TestBrowsePermission_Query`, the TranslateBrowsePaths tests of `server` and the path tests of the client named nodes of the namespace of the application in namespace 0; they name them in theirs, and look for `Bad_NoMatch` in namespace 0. The interop Query runs of the node-opcua and async-opcua clients name the namespace in their paths.
- server: `TestAttributeAccess_*`: the permission of each Attribute in Read, Write, Query and a monitored item, an `AttributeAccessController` and a type that embeds an `RBACAccessController`.
- `TestTrustListMethods_CloseAndUpdate`, `_AddCertificate`, `_RemoveCertificate`, `_Transaction` and `_RequestTooLarge` (`server`): push management and `ServeTrustList`, with the audit events. Adapted to the Methods: the push tests of `server`, `gds`, `gds/gdsserver` and `conformance/certmgmt` that added issuer certificates with AddCertificate (written through the file now) or called AddCertificate and RemoveCertificate inside a transaction (applied first), the interop runs of the node-opcua and asyncua push clients likewise.
- `TestPushAudit_Methods`, `TestNodeManagementService_DeleteNodesRemoteSource` (`server`). Adapted: `TestPushTransactionDiagnostics` and `TestPushResetToServerDefaults` (`server`), `TestConfigurationMethods` (`gds`) for the statuses and the SHUTDOWN state, the churn of `chaos/certmgmt` for AddCertificate of issuer certificates.
- `TestBinaryDefaultMembers`, `TestDiagnosticInfoUpdateMaskIndex` (`ua`), `TestPushOpenStartsTransaction`, `TestIsCACertificate`, `TestPubSubAttributePermissions` (`server`), `TestVerboseOwnNamespaces`, `TestDecodeStructures` (`pubsub/jsonmsg`), `TestSequenceOfAnnouncements`, `TestReaderAddress`, `TestReaderAddressRetry`, `TestReaderAddressUDP` and `TestReaderAddressConfig` (`pubsub`).
- server, Views and node management: `TestView_*`, `TestBrowse_InvalidDescription`, `TestBrowse_SymmetricReferences`, `TestTranslate_MapNamespace`, `TestQuery_MapNamespacePath`, `TestMapNamespace_BrowseSelects`, `TestNodeNameSpace_ObjectsBrowseName`, `TestImportNodeSetXML_ReferenceTypeWithoutAlias`, `TestAddNodes_*`, `TestAddReferences_Remote`, `TestDeleteReferences_Remote`. Changed because they asserted the deviations: `TestQuery_FilterOperators` (`conformance/addrspace`), `TestFilter_CastEval` and `TestFilter_NullPropagation` (InView of no View), `TestMapNamespace_Browse` (an unknown key), the digests of the Objects nodes in `testdata/nodeset_golden.txt` and the browse path of `TestNodeFromPathInNamespace`.
- server, parameters and permissions: `TestMonitoringMode_Invalid`, `TestModifyMonitoredItems_TimestampsToReturnInvalid`, `TestRead_MaxAgeInvalid`, `TestHistoryRead_TimestampsToReturnInvalid`, `TestHistoryUpdate_PerformUpdateInvalid`, `TestEmitEvent_DataItems`, `TestUserAttributes_*`, `TestHistoryPermissions`, `TestHistoryReadEvents_ReceiveEvents`, `TestCall_NotExecutable`; `TestAcceptSecurityMode` and `TestServerOPN_Refused` (`uasc`). Changed because it asserted the deviation: `TestHistory_UpdateData` (`conformance/history`).
- server, filters, MonitoredItem services and AddNodes: `TestRelatedTo_*`, `TestMonitoredItemServices_OfTheSubscription`, `TestParseEventFilter`, `TestSetTriggering_NothingToDo`, `TestTranslate_SymmetricReferences`, `TestMapNamespace_Concurrent`, `TestMapNamespace_ChangeNotificationLocked`, `TestMapNamespace_AnnouncePanic`, `TestNamespaceObjects_NoDataType`, `TestAddNodes_*` and `TestDeleteNodes_Children` (`server`), `TestEvents_ModifyInvalidFilter` (`conformance/subscription`). Changed because they asserted the deviations: `TestFilter_RelatedTo`, `TestFilter_RelatedToHops`, `TestFilter_NullPropagation`, `TestBrowsePermission_Query`, `TestQuery_FilterOperators` (the operands of RelatedTo); `TestSetMonitoringMode_*`, `TestDeleteMonitoredItems_*`, `TestMonitoredItem_*`, `TestSubscription_DeleteStatuses`, `TestSession_CloseDeletesSubscriptionsAndItems`, `TestEvents_FilterValidation`, `TestEvents_ModifyFilter` (the Subscription of the items and the StatusCodes of event filters); `TestAttributeService_Read`, `TestAttributeService_Write`, `TestAttribute_WriteStatuses`, `TestExpandedNodeIDNamespaceURI` (unknown namespaces); `TestNodeManagement*`, `TestNodeMgmt_*`, `TestModelChange*`, `TestAudit_NodeManagement`, `TestParallelAddressSpaceMutation` (parent, TypeDefinition, children and the AddNode permission).
- client: `TestExpandedNodeID_Remote`, `TestExpandedNodeID_Query`.
- `TestOtherServers` (`gds`, `rolemgmt`, `filetransfer`, `pubsub/remote`, `uafx`, `uafx/fxcm`), `TestExpandedNodeID_PathsRemote` (client) and the targets in another server of `TestPathTarget`; `TestPicosecondsOfMinAndMax`, `TestReadTime_Before1601`, `TestRegisterEnumInfo` (`ua`), `TestEnumNames` (`uafx`); `TestValueNamespaces`, `TestMetaDataNamespaces` (`pubsub/jsonmsg`), `TestNamespaceArray` (`pubsub`), `TestPubSubNamespaceArray` (`server`); `TestMulticastOtherGroupIPv4`, `TestMulticastOtherGroupIPv6` and, on Linux, `TestMulticastAllOff`; `TestConditions` (`uafx/fxcm`) and `TestNumbered` (`cmd/methods`). `TestVerboseOwnNamespaces` and the tables of the JSON forms follow the fixes.
- server: `TestSubscriptionOfAnotherSession`, `TestImportNodeSetXML_VariableTypes`, `TestModelChangeAddNodesProperty`, `TestMapNamespace_Attribute_NumericIDs` and `TestNodeNameSpace_ObjectsBrowseName`. `conformance/session` and `conformance/subscription` expect `Bad_SubscriptionIdInvalid` for a Subscription of another Session, and the first asks with GetMonitoredItems whether it exists.
- server, Views: `TestViewEvents` and `TestViewEvents_*`.
- server, event filters and conversions: `TestSelectClauseStatus`, `TestValidateEventFilterClauses`, `TestValidateWhere`, `TestSelectField`, `TestEventFilterRefused`, `TestConversions`, `TestCastVariantValues`, `TestCommonOperands`, `TestVariantComparison`, `FuzzCastVariant`; `TestEvents_NullWhereClause` and `TestEvents_SelectClauseResults` (`conformance/subscription`). Changed because they asserted the deviations: `TestValidateEventFilter_*`, `TestEvalEventFilter_Operators`, `TestEventMonitorCov*`, `TestFilter_*`, `TestCastVariant`, `TestFloatOf`, `TestEvents_FilterValidation` and alarm tests that selected fields without a typeDefinitionId.
- `TestConnectionManagerSecurityKeyServer`, `TestConnectionManagerServerAddress`, `TestSKSValues` and `TestSKSOf` (`uafx/fxserver`): the nodes, DataTypes, values and access of the SKS configuration of a set, that no value of a property is readable, and that the Variables follow the set; the value and RestrictToList of a ServerAddress. `TestRows` (`internal/extobj`) and the ReceiveQos cases of `TestValidate` and `TestValidateAccepts` (`uafx/fxcm`).
- Adoption of secured endpoints (`uafx/fxcm`): `TestSKSRestartE2E` (kept in place by a restarted Manager, not when the SKS had lost the SecurityGroup), the SecurityKeyServices cases of `TestSameComm` and `TestAdoptionE2E` (equal, another one, another order, one more, one the configuration lacks, an AutomationComponent without the Property).
- Adoption and the properties of the DataSetWriter and DataSetReader (`uafx/fxcm`): the properties cases of `TestSameComm` and `TestAdoptionE2E`.
- Adoption and the GroupProperties, ConnectionProperties and LocaleIds of the AutomationComponent (`uafx/fxcm`): cases of `TestSameComm` and `TestAdoptionE2E`.
- `TestPrepareCommIndexes` (`uafx/fxcm`): the NamespaceIndexes of keys, values, MetaDataProperties and DataSetMetaData, and those that do not resolve.
- `TestSKSCoLocated` (`uafx/fxcm`): a set without Address, SecurityPolicyUri and ServerUri with `LocalSKS`, its restart and removal, and its refusal by `RemoteSKS`.
- `TestRemap` (`uafx/fxserver`) has QualifiedNames: keys, arrays in Variants, an index beyond the NamespaceArray, a missing namespace, those of a DataSetMetaData with Namespaces.
- Optional fields and unions in JSON and XML: `TestJSONOptionalFields`, `TestXMLOptionalFields`, `TestJSONUnion`, `TestXMLUnion` (the examples of OPC 10000-6 §5.3.6, §5.3.7, §5.4.7 and §5.4.8), `TestOptionalFieldsRoundTrip`, `TestOptionalFieldTypes`, the fuzz targets `FuzzDecodeJSONOptional` and `FuzzDecodeXMLOptional` (`ua`), `TestStructuresJSONXML` and `TestUnionJSON` (`uafx`). `TestEncodingsUnchanged` (`ua`, `uafx`) holds the JSON and XML encodings of all other structures by digest.
- internal/nsindex, pubsub/uadp: fuzz targets `FuzzReceived` and `FuzzNamespaces` for the NamespaceIndexes of received messages.
- cmd/uafx: `TestGenerated`, `TestStructInfo` and `TestReservedNames` hold the generator of the UAFX DataTypes.
- server: `TestBrowseMalformedReferences`, `TestMapNamespace_UnsupportedType`.
- ua: `TestSliceVariantRead_Substrings`; server: `TestAttributeService_IndexRangeStatus`; more ranges in `TestAttribute_IndexRangeRead` (`conformance/addrspace`). Changed because they asserted the deviations: the statuses in `TestParseNumericRanges_Malformed`, `TestSliceVariantRead*`, `TestMergeVariantWrite_Errors`, `TestAttribute_IndexRangeRead`, `TestAttribute_IndexRangeWrite`, `TestReadSample_Edges`, `TestWrite_IndexRangeIntoUncertainValue`, `TestAttributeService_*` and the `TestGoServer_*_IndexRange` interop tests, and the ranges with equal bounds in `TestAttributeService_Write_IndexRangeAndEncodingMask` and `TestWrite_StructureDataType`.
- ua: the conditions of `TestEventFilterBuilder`. server: the operands of different size and the Strings in `TestFilter_NullPropagation`. Changed because they asserted the deviations: these two, `TestVariantComparison`, `TestFilter_ValidateOperands`, `TestEventMonitorCov_ExtractNodeIDFromOperand`, and in `conformance/subscription` `TestEvents_WhereClauseOperators` and `TestEvents_OfType`.
- server: `TestNewFolderNode_TypeDefinition`; `TestAddRefRecordsBothEnds`, `TestAddRefInverseTypeDefinition`, `TestModelChangeGoAPI` and `TestNode_TypeDefinitionCacheFollowsReferences` follow, in `conformance/addrspace` `TestView_BrowseDirection`, `TestView_BrowseReferenceTypeAndSubtypes`, `TestNode_ReferenceHelpers` and `TestNode_Summary`.
- server: `EmitBaseEvent` and `EmitEvent` in `TestViewEvents_Notifier`.
- server: `TestSubscriptionState_FirstMessage`, `…LateKeepAlive`, `…LateModify`, `…LateTransfer` and `…Lifetime` (the state table on a fake clock), `TestSubscriptionLifetime_Services`; `TestDiagnostics_SubscriptionStatesLive` follows the state table.
- `TestSessionService_ECC_KeyOfRefusal` (`server`) and `TestECC_IssuedTokenRefused` (`conformance/security`): the ephemeral key of a refused ActivateSession, and the next secret with it.
- server: `TestHistorian_DeleteModified`; `TestHistorian_DeleteRawModified`, `TestHistorian_DeleteRaw_Modifications`, the audit test of HistoryUpdate and `TestHistory_Delete/DeleteModified` (`conformance/history`) follow.
- cmd/uafx: `TestEmitEnum`, `TestEmitTypes`, `TestEmitGoType`, `TestEmitScalar`, `TestEmitPresent`, `TestEmitCodec` and `TestEmitSchema` hold the emitters, `TestLinkErrors`, `TestResolve` and `TestLoadErrors` what the generator refuses; `TestUnionNullByteString` (`uafx`).
- server: `TestPublish_MoreNotificationsQueued`, `…NextRequest`, `…Disabled`, `…Transferred` and `…Resent`, `TestSubscription_Wake`.
- server: `TestTakePublishRequest_Abandoned`.
- server: `TestNewVariableNode_TypeDefinition`; conformance/addrspace: the type definitions of `TestNode_ReferenceHelpers`. `TestNode_BrowseHelpersUnknownNode`, `TestNodeCovChildrenAndReferencedNodes` and `TestNewFolderNode_TypeDefinition` asserted the Variable without a type definition, and `TestBrowse_TypeDefinition` adds its type definition as `AddRef` does.
- server: the modified deletes in `TestAuditHistoryUpdate`, which asserted no OldValues, and in `TestAuditOldValuesUnavailable`.
- server: `TestHistoryAggregateFunctionsMalformed`.
- server: the ranges in `TestPubSubCov_ReadPublished` and `TestPubSubCov_WriteTarget`, which asserted `Bad_IndexRangeInvalid`.
- server: the event updates in `TestAuditHistoryEvents`, the delete at times in `TestAuditHistoryUpdate`, `TestAuditOldEventsUnavailable`.
- `TestAddDiagnostics_Bits` and `TestDiagBuilder_Info` (`server`): no SymbolicId for a StatusCode, and no description longer than a localizedText may be. Changed as the clause asks: `TestAddDiagnostics_*`, `TestDiagnostics_ReturnDiagnostics` and `TestDiagnostics_NoSecretsInDiagnostics` (`conformance`), which expected the name of the StatusCode as SymbolicId.
- server: the diagnostics in `TestHistoryUpdateEvents`, `TestAddDiagnostics_HistoryUpdate`.
- server: WriteFullArrayOnly in `TestPubSubCov_WriteTarget`.
- server: `TestHistoryUpdateEvents_MandatoryFields` (Insert, Replace and Update, own, inherited and nested fields, the filter and the provider, the defaults of null values). Changed as the clauses ask: `TestHistoryUpdateEvents`, `TestHistoryEventsProviders`, `TestAuditHistoryEvents` and `TestHistoryEvents_Update` (`conformance/history`) give the Mandatory fields or store fewer, and `TestHistoryUpdateEvents` expected that a Replace removes the fields it does not give; the fixture of the interop suite stores the fields of its events.
- `TestAddDiagnostics_Handler` and `TestFieldDiagnostics_Provider` (`server`), `TestHistoryEvents_UpdateDiagnostics` (`conformance/history`, over the wire).
- server: `TestWriteRange_Parity`, the results of an IndexRange by the Write service and by a PubSub target variable, which have one check now, and the value after a refused one.
- uafx/fxserver: `TestRetryRestoreShared`, `…OtherProcess`, `…Fails` and `…Closed`: two quarantined endpoints that share a DataSetWriter, in both orders, with conflicts, with a failure at each write of the store, and after another restart.
- `TestDynamicTypeDecoding_JSON` (package `opcua`, over HTTPS and WebSockets) and `_JSONTypes`; `TestHTTPSJSONTypes` (`uasc`); `TestDynamicTypesJSON`, `…Forms`, `…Optional`, `…Decimal` and `…Limit` and the fuzz target `FuzzDynamicTypesJSON` (`ua`).
- The UaTypeId in JSON: `TestJSONTypeIDDynamic`, `…EncodedBody`, `…Registered`, `…EncodingOnly` and `…Unknown`, `TestDynamicDecodeDataTypeID`, and `TestXMLTypeID` for OPC 10000-6 §5.3.1.16 (`ua`); `TestJSONEncodings` (`uasc` and package `opcua`); `TestDynamicTypeDecoding_JSONTypeID` (package `opcua`: values over HTTPS, WebSockets and opc.tcp); `TestDataTypeEncodings` and `TestPubSubDataTypeEncodings` (`server`); `TestUaTypeID` (`pubsub/jsonmsg`) and `TestDataTypeEncodings` (`pubsub`).
- `TestIssuerCertificates` (`conformance/security`: the messages on the wire over opc.tcp, opc.wss and opc.https, with RSA, ECC and channel bound signatures, with the issuers on both, one and neither side) and `…_Endpoints`; `TestIssuerCertificates_Refused` (package `opcua`); `TestIssuerCertificatesOption`, `TestIssuerCertificates_Push` and `…_PushNotSent` (`server`); `TestSenderCertificate` (the limit, for key and certificate sizes), `…_None`, `…_TooLarge`, `TestChannelWithIssuers` and `TestServerOPN_HostileChain` (`uasc`); `TestCertificateChain` and `…_Bounds` (`uapolicy`); `TestParseIssuers` (`internal/appcert`).
- Optional ConformanceUnits that the library provided without a test (docs/profiles.md; no interop ledger row). Server, 14 evidenced before and 21 now: `TestModel_AddInReference`, `…DefaultInstanceBrowseName`, `…CustomTypes`, `…EngineeringUnits`, `…OptionSet`, `…Locations` and `…NamespaceMetadata` (`conformance/addrspace`), so that the default ServerCapabilities.ConformanceUnits list these seven as well. Client, 27 before and 35 now: `TestAttribute_StringIndexRange`, `TestAttribute_WriteQualityAndTimestamps`, `TestAttribute_ClientAccessLevelEx`, `TestMethod_OptionalArguments` and `TestModel_DictionaryEntries` (`conformance/addrspace`), `TestDataChange_StringIndexRange` (`conformance/subscription`). `TestModel_Interfaces` (the unit stays partial) and `TestOptionalInputArguments` (`server`).
- `TestReconnect_MovedNamespaces` (a server restarted with moved namespaces), `TestRenewNodeIDs` and `TestRenewNodeIDs_Transferred`, `…NamespaceGone`, `…ArrayReadFails`, `…Skipped`, `…SessionOfApplication`, `…AddedNamespace` and `…Registered`, `TestMapItem`, `TestWatchValuesRenewsNodeIDs` and `TestNotifyNotRecreated` (package `opcua`; the optional unit Session Client Renew NodeIds is evidenced, 36 of 55), `TestCopy` and `TestWithin` (`internal/nsindex`); `TestAttribute_NoValue` (`conformance/addrspace`).
- `TestServerShutdownDisconnects`, `…WithoutReconnect`, `…CloseWhileWaiting` and `…WithPendingError`, `TestServerStateOtherStates`, `…HandlerCloses`, `…ReadLost`, `…StillShutDownUnknown`, `…OfLeftSession` and `…StepStops`, `TestReconnectPause`, `TestEstimatedReturnTimeShutdown`, `…Limit` and `…ConnectionLost`, `TestEstimatedReturnWait` (package `opcua`): the client and the state of the server.
- `TestClientCancel` (opc.tcp, opc.https, opc.wss with UA JSON), `TestClientCancelNotConnected` and `TestRequestHandle` (package `opcua`).
- `TestImpersonate`, `TestImpersonateReconnect`, `TestImpersonateNotAnswered`, `TestImpersonateResponses`, `TestImpersonateRenewal`, `TestImpersonateSourceFails`, `TestImpersonateConcurrent`, `TestImpersonateDuringActivation`, `TestImpersonateSessionLeft`, `TestImpersonateEphemeralKey`, `TestImpersonateErrors`, `TestUserTokenPolicyFor`, `TestCreateSessionForFails` and `TestActivateSessionNotSent` (package `opcua`), `TestECC_Impersonate` (`conformance/security`).
- `TestSession_ServerShutdown` (`conformance/session`).
- `TestNetworkBrowser`, `TestNetworkBrowserEvents` and `TestNewNetworkBrowser` (package `opcua`), `TestListenNames`, `TestDiscoveryURL` and `FuzzDiscoveryURL` (`internal/mdns`).
- `TestDiscoverConnections`, `…DefaultAddress`, `…DotNet`, `…Pick`, `…Merge`, `…Flood`, `…TrafficReduction`, `…Repeats`, `…None`, `…Timeout`, `…Secured`, `…Others`, `…ActionMetaData` and `…Errors` (`pubsub`); PubSubConnection announcements among the seeds of `FuzzDecode` (`pubsub/uadp`).
- `TestDiscoverySecurityHeader` and `TestDiscoveryChunkSecurityHeader` (`pubsub/uadp`): the bytes of probes, announcements and chunks with and without security, in both layouts.
- `TestDefaultPublisherPublishes`, `…JSON`, `…OfSubscriber` and `…Actions`, `TestRestoreDefaultPublisher` and `TestWriterGroupTopic` (`pubsub`), `TestSubscriberConnectionPublishes` and `TestAddPublisherWithoutID` (`server`). The cases of `TestValidate` and `TestActionCallErrors` that refused a connection without a PublisherId are gone, as the specification has a default one; `TestValidate` has the zero and the empty PublisherId, and the fixture of `TestPubSubConfigurationVersionDirect` no PublisherId 0.

---

## v1.42.1

**Date:** 2026-11-28
**Previous release:** v1.42.0

Two fixes of the UAFX ConnectionManager (`uafx/fxcm`): `Recovery.Unreachable` could lose the error of a server that cannot be reached while a run of the set was in progress (design §6.4), and a CreationTime past the year 9999 did not compare equal to its own record after a restart (design §6.5).

### Fixed

- server: RegisterServer from a server whose certificate is sent as a chain was refused with Bad_ServerUriInvalid.
- `fxcm`: a background verification pass that skipped a set because a run held it (the run verifies that set as its first step) recorded the skip as a successful attempt and cleared the error the run had just recorded, so `Status(k).Recovery.Unreachable` was empty while the records stayed Unverified and the server was down, until the next background retry (up to `VerifyOptions.RetryMax`, 1 min by default). A pass that contacts no server now keeps the last error; an attempt of a run on its own set is recorded, and the error is forgotten once no set has an Unverified record on the server. This was the intermittent failure of `TestCrash` "establish with an intent written".
- `fxcm`: a Diagnostics CreationTime at or after 9999-12-31 23:59:59 UTC, which the binary encoding stores as the maximum Int64 (OPC 10000-6 §5.2.2.5), was compared as read against the clamped value its record loads after a restart, so the incarnation check left such an endpoint Unresolved instead of re-proving it. The CreationTime read from an endpoint and the one loaded from a record are now both held as they are after their encoding; the same mismatch made the record codec fail its round trip (found by `FuzzDecodeRecord` in CI).

### Tests

- `TestVerifySkipKeepsUnreachable` (`uafx/fxcm`): a failed attempt is reported, a pass that skips the held set and the run of another set keep the report, the run's attempt on its set is recorded, and the report goes when nothing on the server is Unverified.
- `TestCanonicalTime` (`uafx/fxcm`): CreationTimes in range, at and after the 9999 limit, before 1601 and null, and a record with a CreationTime after the limit, which loads canonical; the input `FuzzDecodeRecord` found is in its corpus.

---
## v1.42.0

**Date:** 2026-11-28
**Previous release:** v1.41.0

Correctness fixes of phase 0 of docs/roadmap.md, each against the clause of the specification it follows, and phase 1: pinned code generator inputs and one NodeSet2 reader.

The code generators read only pinned inputs: every file `schema/update-schema.sh` downloads comes from one commit of the OPC Foundation UA-Nodeset repository (`ed0b821f6a6f`, the head of `latest` on 2026-11-18; every vendored file is byte-identical to it), recorded with its SHA-256 and, for a NodeSet, its Models and RequiredModels in `schema/manifest.json`. The pinning changes no vendored input and no generated file. The module is about 7 MB smaller.

### Added

- server: `WithIssuedTokenPolicy(issuedTokenType, issuerEndpointURL)` sets the IssuedTokenType and IssuerEndpointUrl the IssuedToken UserTokenPolicy of every endpoint advertises (Part 4 §7.41: the IssuedTokenType is a URI, "This field may only be specified if TokenType is ISSUEDTOKEN"), and `IssuedTokenTypeJWT` is the URI of a JSON Web Token, `http://opcfoundation.org/UA/UserToken#JWT` (Part 6 §6.5.2.2, Table 54).

### Changed

- `schema/update-schema.sh [REF]` downloads every input at REF (a commit, branch or tag; default: the pinned commit, which must give no diff) through `internal/cmd/schemamanifest update` and rewrites `schema/manifest.json`; nothing is written unless every download succeeds.
- `make gen` first runs `schemamanifest verify`: the SHA-256 and Models of every input must match the manifest, and every RequiredModel must be satisfied by a vendored model with the same ModelUri, by the ModelVersion and PublicationDate comparison of OPC 10000-6 §F.2, Table F.1 (UAFX requires UA 1.05.06, DI requires UA 1.05.04 and GDS UA 1.05.07 of 2026-05-01; the vendored UA is 1.05.07 of 2026-07-30).
- `make check-gen` also fails on a new untracked generated file (`*_gen.go`, `*_gen_test.go`, `interop/COVERAGE.md`, `interop/GAPS.md`), not only on a changed one.
- The weekly `schema-check.yml` workflow compares the head of `latest` with the pinned inputs and reports the commits, the inputs whose content changed and the Version, ModelVersion, PublicationDate and RequiredModels of each changed model.
- `internal/nodeset.Parse` is the one NodeSet2 reader: of `server.ImportNodeSetXML`, of the namespace 0 the server builds itself and of the `cmd/uafx` generator. It reads every attribute of each node class with the defaults of UANodeSet.xsd, references, role permissions, DataType definitions and values (OPC 10000-6 Annex F), and has the queries the generators need (Related, Children, ModellingRule, TypeDefinition, SuperType, MethodArguments). It replaces `internal/schema/uaNodeSet.go`, xgen output edited by hand, and the XML types of `cmd/uafx`. The imported address space of namespace 0 and of the GDS, DI and UAFX models is unchanged (`TestImportedAddressSpaceGolden`, recorded with the old reader); the generated UAFX code is unchanged.

### Removed

- `schema/Opc.Ua.PredefinedNodes.xml` (7 MB, the .NET stack's form of the namespace 0 model): nothing in the module read it.
- `schema/UANodeSet.xsd`: nothing read it, it was not downloaded and it was an older revision (1.05.02) than upstream's (1.05.04). Go has no XML Schema validator; the NodeSets are checked by the manifest instead.

### Fixed

- server: the UserRolePermissions Attribute lists the RolePermissions of the roles granted to the session that reads it, with Read and with a monitored item (Part 3 §5.2.10: "the Permissions that apply to a Node for all Roles granted to current Session"). Before, it returned every entry of RolePermissions. A request without a session, or a session that the `RoleMapper` gave no role, has the Anonymous role, as for the `RBACAccessController`.
- server: Cancel answers each Publish request it cancels with a ServiceFault `Bad_RequestCancelledByClient` (Part 4 §5.7.5: "Successfully cancelled service requests shall respond with Bad_RequestCancelledByClient") and still returns their number in cancelCount. Before, the cancelled requests were dropped without a response and the client waited for its request timeout. The Publish requests with another handle stay queued in their order: no Publish request is queued while Cancel takes the queue apart.
- server: a Publish request that finds the queue of its session full is queued, and the oldest queued request is answered with `Bad_TooManyPublishRequests` and its own RequestHandle: "When a Server receives a new Publish request that exceeds its limit it shall de-queue the oldest Publish request and return a response with the result set to Bad_TooManyPublishRequests" (Part 4 §5.14.5.1). Before, the new request was refused and the oldest stayed queued. A subscription that puts a Publish request back does the same instead of dropping it when the queue filled meanwhile. A session queues max(100, MaxSubscriptionsPerSession + 1) Publish requests, as "a Server shall accept more queued Publish requests than created Subscriptions" (§5.14.5.1); before, it was 100 whatever `WithMaxSubscriptionsPerSession` allowed. The client was checked against the same clause: it has one Publish request outstanding and waits a second after `Bad_TooManyPublishRequests` before it sends the next, so it does not spin.
- client: a subscription recreated after a reconnect (or after the server dropped it) keeps the publishing mode last set with `Subscription.SetPublishingMode` or `Client.SetPublishingMode`: CreateSubscription is sent with that publishingEnabled (Part 4 §5.14.2.2) instead of TRUE, so a disabled subscription no longer comes back publishing. Its triggering links are created again: `SetTriggering` records the links the server confirms (linksToRemove before linksToAdd, §5.13.5.2), `Unmonitor` drops the links of the items it deletes (§5.13.6.1, §5.13.1.6), and the recreation sends one SetTriggering per triggering item with the new server ids of the items. Before, the links were lost and an item to report in sampling mode never reported again. Removes the entry from LIMITATIONS.md and docs/interop-gaps.md.
- server: `ImportNodeSetXML` maps the namespace indexes of a NodeSet to those of the server. "The NamespaceIndexes used in NodeId, ExpandedNodeIds and QualifiedNames identify an element in this list. The first index is always 1 (0 is always the OPC UA namespace)" (Part 6 §F.2, NamespaceUris). A URI the server already has keeps its namespace instead of being added again, the others become new namespaces, and the document's NodeIds, aliases, reference targets, BrowseNames and QualifiedName values are rewritten to the server's indexes with the remapper `uafx/fxserver` already used. Before, every URI was added as a new namespace and the nodes landed in whatever namespace had the document's index on the server. A document whose indexes already are those of the server, or that has no NamespaceUris, is imported exactly as before.
- server: `ImportNodeSetXML` reads a BrowseName without a namespace prefix as a name in namespace 0: "The form without a prefix (the first row in Table 7) shall only be used for QualifiedNames in the OPC UA Namespace" (Part 6 §5.1.12). The official companion models rely on it, the InputArguments Property of a DI Method (`ns=1;i=6167`, `BrowseName="InputArguments"`) is `0:InputArguments`, as are the `Default Binary` and `Default XML` encodings of their DataTypes (Part 6 §F.15). Before, the importer put such a name in the namespace of its node, so a client browsing a companion Method for `0:InputArguments` did not find it. A prefix that names no namespace of the document, or of the server for a document without NamespaceUris, or that is not a UInt16, fails the import instead of being read as part of the name. `gdsserver` passes the GDS NodeSet to the importer as it is instead of rewriting it itself, and `internal/nodeset` and the importer read BrowseNames with the one parser.
- server: the raw delete of the built-in `Historian` (`DeleteRawModified`, HistoryUpdate with DeleteRawModifiedDetails) excludes the end time, as a raw read does: "values up to but not including the endTime are deleted", and with startTime = endTime "the value at the startTime is deleted" (Part 11 §6.9.5.1). A range without a sample is `Bad_NoData` (§6.9.5.2). Before, the sample at the end time was deleted too, although a raw read of the same range does not return it, and an empty range was `Good`. Removes the entry from LIMITATIONS.md and docs/interop-gaps.md.
- server: HistoryUpdate refuses a DeleteRawModifiedDetails, raw or modified, without a defined startTime or endTime, or with startTime after endTime: "Both startTime and endTime shall be defined. The startTime shall be less than the endTime" (Part 11 §6.9.5.1). The operation gets `Bad_HistoryOperationInvalid` ("The history details parameter is not valid", Part 4 §7.38.2 Table 179, one of the HistoryUpdate operation results of §5.11.5.4 Table 58) and nothing is deleted; the other operations of the request are carried out. Part 11 names no code for this, so the code is the choice of this implementation. A time at or before 1601-01-01, the zero `time.Time` the decoders return for the encoded 0, is not defined: "the earliest and latest times that can be represented on a given platform are invalid date/time values" (Part 6 §5.2.2.5). The check runs in HistoryUpdate before any `RawHistoryDeleter` is called, and in `Historian.DeleteRawModified`. Before, the built-in historian read a zero time as an open side of the range and a reversed range as a reverse delete, and other backends got whatever the client sent. Reads keep their open and reverse ranges.
- server: SetTriggering removes the links of linksToRemove before it adds those of linksToAdd: "The list of linksToRemove is processed before the linksToAdd" (Part 4 §5.13.5.2, Table 72). Before, it added first, so a request that removed and added the same link left the item without it. The removeResults and addResults keep the size and order of their own lists in the request.
- server: the IssuedToken UserTokenPolicy advertised an empty IssuedTokenType, from which a client cannot tell which token the server takes; with `WithIssuedTokenPolicy` it names the token type and the issuer. Without the option both fields stay empty, as before, since the library does not know which tokens the `IssuedTokenValidator` accepts; the other token policies never carry them.

### Behaviour changes

- server: with the Publish queue of a session full, the oldest queued Publish request gets `Bad_TooManyPublishRequests` instead of the new one; a client that sends more Publish requests than the server queues sees the error on its oldest request. A server configured with `WithMaxSubscriptionsPerSession` above 99 queues one Publish request more per session than that. There is no option to restore the refusal of the new request.
- client: when the server refuses a triggering link the recreation sends, or the request fails, the subscription is recreated without that link and the recovery event has the outcome `SubscriptionRecoveryPartial` instead of `SubscriptionRecoveryRecreated`; its Detail names the links, which stay recorded and are sent again with the next recreation. A recreation of a subscription with links sends one SetTriggering request per triggering item more.
- server: `ImportNodeSetXML` of a document whose NamespaceUris names a namespace the server already has no longer adds a second namespace with the same URI; importing a model twice keeps one namespace. A document whose table differs from the server's has its nodes in the namespaces of their URIs, not at the document's indexes. To import with the document's indexes as server indexes, remove its NamespaceUris.
- server: `ImportNodeSetXML` puts a BrowseName without a prefix on a node of another namespace in namespace 0, where it was in the namespace of the node. A model that meant the namespace of its node has to say so with the prefix, `BrowseName="2:Name"`, as Part 6 §5.1.12 requires. A BrowseName prefix outside the namespace table fails the import.
- server: a raw history delete of the built-in `Historian` keeps the sample at the end time; to delete it as before, pass an end time just after it. A delete that finds no sample returns `Bad_NoData` instead of `Good`. A delete with startTime after endTime, or without a start or end time, deletes nothing and returns `Bad_HistoryOperationInvalid`, from every history backend, where the built-in historian deleted the closed range between the two times or left the range open on the side without a time. To delete everything up to or from a time, pass a start time just after 1601-01-01 or an end time far in the future; to delete a reversed range, swap the times.

### Tests

- `TestRead_UserRolePermissions`, `TestForSessionRoles_Edges` and `TestReadSample_UserRolePermissions` (`server`): sessions with one, two, an unlisted and no role, a node without RolePermissions, malformed entries and a monitored item.
- `TestCancel_AnswersCancelledPublishRequest` (`server`, over the wire): the client's cancelled Publish returns `Bad_RequestCancelledByClient` and Cancel returns cancelCount 1. `TestCancel_KeepsOtherPublishRequests`: several requests with the handle, the order of the others, a request without a header and Cancel without a session.
- `TestQueuePublishRequest_EvictsOldest` and `TestPublish_FullQueueAnswersOldest` (`server`, the second over the wire): one request more than the queue holds answers the oldest with `Bad_TooManyPublishRequests` and its RequestHandle, the new one is queued, the order is kept and another session is not touched (the wire test fails without the fix). `TestPublishQueue_Concurrent` (with `-race`): queuing, taking, Cancel and the release of a closing session at the same time answer every request exactly once. `TestPublishQueueSize`: the queue of a session holds more requests than its subscriptions.
- `TestRecreateSubscription_KeepsPublishingMode` and `TestRecreateSubscription_RestoresTriggeringLinks` (over the wire against the go-opcua server): a disabled subscription stays disabled after the recreation and is enabled again through `Client.SetPublishingMode`; an item to report in sampling mode is reported with its triggering item after the recreation (the test fails without the fix). `TestRestoreTriggering_ServerRefuses`, `TestRestoreTriggering_SendFails`, `TestRememberTriggering`, `TestRecreatedEvent` and `TestSetPublishingMode_NotConnected`: refused links and triggering items, failed requests, removal order, deleted items and the partial recovery event.
- `TestImportNodeSetXML_RemapsNamespaces`, `TestImportNodeSetXML_RemapsReorderedNamespaces`, `TestImportNodeSetXML_MatchingNamespaces`, `TestImportNodeSetXML_RemapErrors` and `TestNamespaceIndex_Full` (`server`): a namespace the server has at another index, two namespaces in the other order with a reference between them, a second import, a matching document, a document without NamespaceUris, an index outside the table and a full namespace table. `TestImportNodeSetXML_UnprefixedBrowseNameIsNamespace0` (`server`): a companion model with InputArguments and OutputArguments Properties, Default Binary and Default XML encodings and the prefixes 1: and 2:, with and without rewritten indexes. `TestImportNodeSetXML_BrowseNamePrefixErrors`: a prefix outside the NamespaceUris, a namespace the server does not have and a prefix that is not a UInt16, for every kind of node. `TestParseQualifiedName` (`internal/nodeset`).
- `TestHistorian_DeleteRawModifiedRange` (`server`): end time excluded, startTime = endTime with and without a sample, reverse and open ranges, a range ending at the first sample and an empty range, each checked against what ReadRaw returns for the range. `TestHistory_Delete` (`conformance/history`) checks the same over the wire; its expectations followed the closed range and are now those of Part 11. Reversed, open and missing ranges are `Bad_HistoryOperationInvalid` and delete nothing, in `TestHistorian_DeleteRawModifiedRange`, `TestHistory_Delete/RawRangeInvalid` (with a valid operation in the same request), `TestHistoryUpdate_DeleteRawModifiedRangeChecked` (a custom backend that is not called) and `TestCheckDeleteRawRange` (the null DateTime of each encoding).
- `TestSetTriggering_RemoveBeforeAdd` (`server`): removing and adding the same link, removing a missing link and adding it, replacing one link or one of two, adding only, removing only, and the order of the results (fails without the fix). `TestSetTriggering_RemoveAndAddKeepsLink` (over the wire): the item to report is reported with its triggering item after such a request.
- `TestWithIssuedTokenPolicy` (`server`): the configured IssuedTokenType and IssuerEndpointUrl on every IssuedToken policy and on no other, and empty fields by default.
- `TestVendoredInputs`, `TestCompareModels`, `TestRequiredModels`, `TestUpdateAndVerify`, `TestUpdateFails`, `TestDiff` (`internal/cmd/schemamanifest`). `TestGeneratedFileList` (`internal/cmd/gen`) checks the list of generated files against the `*_gen.go` and `*_gen_test.go` files of the module.
- `TestImportedAddressSpaceGolden` (`server`): per namespace the number of nodes and references and a SHA-256 over every node of namespace 0 and of the GDS, DI and UAFX models. The tests of `internal/nodeset` walk the vendored NodeSets and fail on an attribute or element the reader drops; `FuzzParse` covers Parse and its queries.

---
## v1.41.0

**Date:** 2026-11-27
**Previous release:** v1.40.0

`uafx.Inspect` reports the persistence of an AutomationComponent and its ConnectionEndpoints (OPC 10000-81 §6.2.6, §6.6.2), so that a client can see what v1.40.0 servers announce: SupportsPersistence and the other ComponentCapabilities, the CleanupTimeout of an endpoint as the server holds it, and the CreationTime and ModificationTime of its Diagnostics, which a restored endpoint keeps across a restart. None of the pinned references of opcua-interop implements UAFX, so this is tested against go-opcua only. Two new findings can appear in a Report; see Behaviour changes.

### Added

- `uafx.AutomationComponent.Capabilities` (`*uafx.ComponentCapabilities`): SupportsPersistence, MaxConnections, MaxConnectionsPerCall, MaxFunctionalEntities, MinConnections and CommandBundleRequired of the ComponentCapabilities (Part 81 §6.2.6 Table 26), each nil when the component does not have the member or it cannot be read; nil when the component has no ComponentCapabilities. `ComponentCapabilities.Persistence` reports SupportsPersistence TRUE.
- `uafx.ConnectionEndpoint.CleanupTimeoutMs`: the CleanupTimeout as the server holds it, in milliseconds, nil when it cannot be read. `CleanupTimeout` stays 0 for a negative value, which means the endpoint is never cleaned up and which a persistent endpoint requires (§6.6.2), so the two could not be told apart before.
- `uafx.ConnectionEndpoint.CreationTime` and `ModificationTime`, from the Diagnostics of the endpoint (§6.6.2 Table 74), zero when it has none.
- The example `uafx/inspect` prints whether each AutomationComponent supports persistence, "never" for a negative CleanupTimeout and the CreationTime and ModificationTime of an endpoint.

### Behaviour changes

- `Inspect` adds a Finding (clause 6.6.2) for a persistent ConnectionEndpoint whose CleanupTimeout is not negative, 0 and NaN included ("For a persistent ConnectionEndpoint, the CleanupTimeout shall be set to a negative number"), and a Finding (clause 6.2.6) for a persistent ConnectionEndpoint on an AutomationComponent that does not announce SupportsPersistence TRUE (Table 26: absent or FALSE means it does not support persistent endpoints). A server that shows such endpoints now has these Findings; a go-opcua AutomationComponent has neither.
- `Inspect` reads the ComponentCapabilities of each AutomationComponent and the Diagnostics of each ConnectionEndpoint: one Browse and one Read more for each, within the existing Limits.

### Tests

- `TestInspectCapabilities` (`uafx`): every ComponentCapabilities member, a negative CleanupTimeout with the Diagnostics times, the findings for a CleanupTimeout of 0 and NaN and for SupportsPersistence FALSE. `TestInspectFaultsCapabilities` fails each call of such an inspection in turn. `TestInspectPersistence` (`uafx/fxserver`): a go-opcua AutomationComponent with a store announces SupportsPersistence TRUE, its persistent endpoint a negative CleanupTimeout and its Diagnostics, with the same CreationTime after a restart and no persistence finding; without a store SupportsPersistence is absent.

---
## v1.40.0

**Date:** 2026-11-27
**Previous release:** v1.39.1

Persistent UAFX ConnectionEndpoints on the AutomationComponent (OPC 10000-81 §5.5.5, §6.6.2; stage C3.1 of docs/design/uafx-persistent-connections.md). With a store, an AutomationComponent supports IsPersistent TRUE: EstablishConnections stores the endpoint, its control and the PubSub components it references before it enables communication, CloseConnections writes a disable or removal before it acts, and EnableConnections restores the endpoints after a restart at their NodeIds, with their control and communication, or quarantines the records it cannot restore. Package `uafx/fxstore` is the storage contract with a memory and a file backend. The server gets a hook that keeps such records in line with every other change of the PubSub configuration, and the PubSub runtime a gate that keeps a restored secured group off keys that may predate the restart. With a store, the ConnectionManager keeps its sets, the records of its endpoints and the journal of its runs (stage C3.2), and recovers after a restart (stage C3.3): it re-proves its records against the AutomationComponents, completes the work it owes through Process and Reconcile, and keeps proven endpoints in place instead of closing and creating them again, so that the ConnectionManager and the AutomationComponents restart independently without an unsafe removal or a needless interruption. None of the pinned references of opcua-interop implements UAFX, so this is tested against go-opcua only. Without a store the AutomationComponent behaves as before; the ConnectionManager changes in three ways listed under Behaviour changes, which follow Part 81 §6.2.4.3.9.2 and §6.6.2.

### Added

- Package `uafx/fxstore`: `Store`, a key-value map with an atomic `Apply` whose error tells three outcomes: committed, definitely not committed (`ErrNotCommitted`, `AsNotCommitted`) and unknown (`OutcomeOf`, `Outcome`). `MemoryStore` (no restart survives it) and `FileStore` (`OpenFile`, `Limits`: one locked directory, every Apply a fsynced rewrite and rename; `Durability` is `DurabilityPowerLoss` on Unix and `DurabilityProcessCrash` on Windows, where a directory cannot be fsynced; network file systems are not supported). `Domain` (`OpenDomain`, `DomainOptions`, `DomainStatus`, `UnresolvedWrite`): one namespace of keys with an owner, a schema and a revision; a write with an unknown outcome fences it until a confirming Apply settles it, and the confirmation keeps the identity of the ambiguous batch (`ErrFenced`, `ErrForeignOwner`, `ErrSchema`); the evidence of at most 64 confirmations with an unknown outcome is kept, after which the domain stays fenced until it is opened again. Package `uafx/fxstore/storetest`: `Run`, the contract tests for any backend, and `Faulty`, a fault injector (design §3).
- `fxserver.ConnectionOptions.Store`, `StoreTimeout` and `StrictNotPersisted`. With a Store, SupportsPersistence is TRUE in the ComponentCapabilities of each AutomationComponent (§6.2.6 Table 26), set after the restore; a store that cannot be opened, has another owner or a newer schema fails EnableConnections. An establish with IsPersistent TRUE needs a negative CleanupTimeout (§6.6.2; anything else is `Bad_InvalidArgument`, library interpretation C3-D4) and passes the persisted check of §6.2.4.3.9.2 (no 0:NotPersisted TRUE on its reader or writer or their parents, Part 14 §6.2.2; else `Bad_InvalidState`); with StrictNotPersisted a non-persistent endpoint's reader or writer needs 0:NotPersisted TRUE. A write that did not commit fails the call with `Bad_ResourceUnavailable` in the first persistent ConnectionEndpointResult and `Bad_NothingToDo` in the others, an unknown outcome with `Bad_InternalError` (library interpretation C3-D13); the call rolls back either way (Table 21). CloseConnections writes Enabled FALSE or RemovePending before it acts, so no restart undoes a durable disable or removal (design §4.4); an endpoint whose runtime removal failed stays RemovePending: commands naming it are `Bad_InvalidState` (library interpretation), a close with Remove FALSE leaves its record RemovePending, and the next removal or start completes it. A reader or writer endpoints share is disabled once none of them demands it (enabled by EnableCommunicationCmd and not disabled since), and removed with the last endpoint that references it, also when the endpoint whose call created it goes first (§6.2.5.2); whether a call created it is stored with the component, which the endpoints share, so the hand-over survives a restart.
- The restore (design §4.6): RemovePending records are completed, every other record is restored whole or not at all, its components adopted when equal, added when missing; NodeIds are stored with the NamespaceArray of their record and mapped at load, also inside the PubSub structures. `Connections.Quarantined` (`QuarantinedEndpoint`, `ErrQuarantine`), `RetryRestore` and `Discard`: a record that fails is kept and reserves its Name, NodeIds and PubSub ids; a record with a NodeId in a namespace the server does not have is quarantined as retryable (`QuarantinedEndpoint.MissingNamespaces`), reserves its NodeIds by namespace URI and is restored once the namespace is there; the quarantine follows the store after a move or Discard with an unknown outcome; one whose identity does not read fences establishes of its AutomationComponent and the PubSub id allocation of the server, and a key outside the record layout fences every AutomationComponent (design §4.7). `Connections.Persistence` (`PersistenceStatus`) reports the store, the restored endpoints and the quarantine.
- `fxcm.Options.Store` and `StoreTimeout` (design §6, stage C3.2): the Manager keeps its sets, their Versions, the records of its endpoints, the journal of its runs and the intents of its calls in the namespace `cm` of the store, owned by its ApplicationURI. `Add`, `Replace`, `Remove`, `Update` and a commit are durable before they are visible; a write that did not commit fails with `Bad_ResourceUnavailable`, one with an unknown outcome with `Bad_InternalError` (library interpretation C3-D13) and fences the store, also for runs already in flight, until it is settled in the background. A run writes its run record before its first call and an intent before each call; a call whose intent was not written is not sent (FxErrorRuntimeError, library interpretation), and a completion that was not written leaves its endpoints Unresolved and its evidence in the store. After a restart every endpoint record is `Unverified` (new `Ownership`, decision C3-D9) until it is verified: reported, never closed, adopted or changed, decided by the verification or by `Settle`; the journal of runs that did not end is `Status.Recovery` (`Recovery`, `OwedWork`, `OwedKind`). `Manager.StoreStatus` (`StoreStatus`) reports the store and the records that do not decode, which keep their keys. A store of another ApplicationURI or a newer schema fails `New`. Endpoint records carry the evidence of design §6.5 (server ApplicationUri and certificate thumbprint, NamespaceArray, NodeIds qualified by namespace URI, ConnectionManagerApplicationUri, Diagnostics CreationTime, the fingerprint of what was sent, the generation and fingerprint of the run's configuration); `fxcm.ServerIdentity` and `fxcm.IdentifiedSession` let a `Session` report the identity. A write with an unknown outcome fences the Manager until memory has followed the store (`StoreStatus.Reconciling`); its generations are never reused. Replace, Remove and a complete Update journal their whole set change, with reserved generations, before their first close (`OwedWork.Changes`, `PlannedChange`; the keys an owed change adds are held, `StoreStatus.Orphaned`). Owed work blocks Replace, Remove and Update of its set (`Bad_InvalidState`), and every operation of a set it fences, whose CommitEdit is refused too (`Recovery.Fenced`); the Names of an unended intent are held. A Replace or Remove whose closes failed after one had an effect keeps its whole transaction as owed work. A commit with an unknown outcome keeps its edit until settled and, when it landed, ends it exactly once. The identity evidence says whether it is authenticated (the secure-channel peer, `ServerIdentity.Authenticated`), reported or unavailable; `ClientDialer` reads it from the active channel of its client for every record and intent (new `opcua.Client.PeerCertificate` and `opcua.PeerCertificate`: the certificate of the active channel as the client validated it), so Options that change the endpoint's security and reconnects are followed. A definite failure of one operation is no proof the call did nothing else: the Names without a record are browsed again and the intent stays unless all are proven; only calls of reservations and verifications owe nothing. Ambiguous call results (decision C3-D13: Bad_InternalError and the other statuses of docs/uafx.md, results that do not decode or do not answer the call) keep their intent and leave their Names Unresolved. Records are validated against their keys, the counters and each other; an invalid one blocks its set (`Recovery.Blocked`) or every set (`StoreStatus.BlockedAll`), invalid counters make the store read-only (`StoreStatus.ReadOnly`).
- `uafx/fxcm` recovery (design §6.4–§6.6, stage C3.3). `Options.Verify` (`VerifyOptions`: `Timeout`, `Parallelism`, `RetryInitial`, `RetryMax`, `Manual`; `DefaultVerifyTimeout`, `DefaultVerifyRetryInitial`, `DefaultVerifyRetryMax`): after `New` the Unverified records are verified in the background per server address, with a deadline, bounded concurrency and a backoff; `Close` cancels it; every run verifies the records of its set as its first step. A server that cannot be reached is reported in `Recovery.Unreachable`; `EventVerified` reports each verdict and each failed attempt. The re-proof (design §6.5) checks the server identity like for like, the endpoint of the record's Name at its NodeId (mapped by namespace URI), the ConnectionManagerApplicationUri, the CreationTime (or ExclusiveApplicationURI without one) and the endpoint parameter (Mode, Variables, IsPersistent, CleanupTimeout, RelatedEndpoint; stored with the record): proven records are KnownOwned or TakenPreconfigured again, absent or foreign ones are dropped and never closed, the rest is Unresolved; a record made over a secured channel without an authenticated identity is never re-proved by its ApplicationUri. The Names of an unended establish intent are re-proved as a lost response against the server identity, the preconfigured NodeId and the parameter the intent recorded, never resent; an intent of CloseConnections or EnableCommunicationCmd records its targets, their prior class and Remove, and is proven by the postcondition of its operation (Remove TRUE: gone, or released for a TakenPreconfigured endpoint; Remove FALSE: every DataSetReader and DataSetWriter Disabled; enable: every one not Disabled; Part 14 §9.1.10; a mix or a State that cannot be read proves neither), never by ownership: otherwise the endpoint is Unresolved, the intent stays and neither a run, a rollback nor Reconcile resends it; such an intent completes only when every target it records has its outcome proven, whatever the class of its record, or has no node left. Before a close-first, an adoption, a close or an enable of a recorded endpoint, its CreationTime and ConnectionManagerApplicationUri are read again: another incarnation is Unresolved (unreadable: Unverified) and never closed, adopted, enabled or rolled back. An intent ends once its Names are decided, also by `Settle`. Owed work is done by the first step of the next `Process` or `Reconcile` of its set: the verification, the owed rollback (Remove TRUE of every closable endpoint, §6.7.3.2) and the end of finished run records; an owed set change is completed by `Reconcile` only, with its reserved generations (`Process` is `Bad_InvalidState`); the recovery gates the run: when the owed rollback or the end of an owed run fails, the action is not executed and the run fails with FxErrorRuntimeError and `Bad_InvalidState`; a server with a call of an earlier run of the set whose outcome is unknown is blocked for the run, nothing is sent there. The fence is narrowed: an owed call fences the sets sharing its server until it is resolved, other owed work the sets sharing a server only while a record on it is Unverified, the participants of an owed set change until it is made; the fence is checked again before each state-changing intent is written, atomically with its write, and the retained intents of active runs fence too; ServerAddresses whose records show one ApplicationUri are fenced as one, and the background verification holds the FunctionalEntity locks of the runs. Adoption (design §6.6, decision C3-D6): an establish run keeps in place the endpoints it finds when every endpoint of the run has a KnownOwned record of the configuration's generation and fingerprint, the recorded CreationTime, and the actual configuration it would create (parameter, DataSetReader and DataSetWriter, ControlGroups, and the PubSub properties of its writer, reader, groups (UADP MessageSettings and MaxNetworkMessageSize included) and connections, PublishedDataSet, DataSetMetaData and TargetVariables, with the ids the Manager allocated; a configuration with settings it cannot compare is not adopted), all or nothing (else C2 close-first; when step 0 failed a Connection, they are left as they are); then EnableCommunicationCmd for ActionEstablishConnectionsEnabled, CloseConnections Remove FALSE for ActionEstablishConnectionsDisabled, the configured enablement for ActionEstablishConnections; `RunResult.Adopted` lists them, and RollbackOnError TRUE closes them on an abort (CR-4). A run, or a close or enable step, whose pooled session to a server was dialed by an earlier run and fails its first read reads once more on a new session, before anything is sent. Library interpretations in docs/uafx.md#persistence-of-the-connectionmanager.
- `uafx/fxcm`: the Manager fills 0:NotPersisted of the DataSetReader or DataSetWriter of an endpoint from IsPersistent where the set leaves it out, and FALSE on the parents of a persistent endpoint's, so that the persisted check of §6.2.4.3.9.2 holds (design §6.7, decision C3-D2); a contradicting value or a reader or writer shared by a persistent and a non-persistent endpoint fails with ConnectionConfigurationSetInvalid and `Bad_ConfigurationError`. Validation refuses IsPersistent TRUE with a CleanupTimeout that is not negative (§6.6.2, §6.12; library interpretation C3-D4).
- ConnectionEndpoint Diagnostics with CreationTime and ModificationTime (§6.6.2 Table 74), kept across a restore.
- server: `PubSubConfigurationHook`, `PubSubChange` and `Server.SetPubSubConfigurationHook`: a hook that sees every change of the PubSub configuration (CloseAndUpdate and the other Methods of Part 14 §9.1.3, `UpdatePubSubConfiguration`, `PubSubConfigurationUpdate.Revert`, `ChangePubSubConfiguration`) in its transaction, can refuse it (the change is undone and fails with the hook's StatusCode, or `Bad_InternalError`), and holds WriterGroupIds and DataSetWriterIds that ReserveIds and CloseAndUpdate do not hand out. A refused change is undone by name: what it removed or changed comes back under a new ComponentID and node; `fxserver` moves its References and its bookkeeping to them in the same transaction, and a refused CloseConnections fails and can be repeated. `fxserver` uses it to write the records of persistent components, to refuse 0:NotPersisted TRUE on them (`Bad_InvalidState`), to refuse a quarantined WriterGroupId or DataSetWriterId on a new or a modified component, and to mark components another mechanism removed (Part 14 §9.1.2, design §4.5); a change of `fxserver`'s own that only removes or disables components (after its durable intent) is not refused when its record does not commit, the record is owed; the same change by another mechanism is refused.
- server: `Server.ChangePubSubConfigurationThen` is `ChangePubSubConfiguration` with a function it calls in the same transaction once the change is complete, after the hook and after the restore of a refused change.
- server: `PubSubConfigurationUpdate.Moved`, `PubSubChange.Moved` and `PubSubConfigurationUpdate.RevertMoves`: the components an update (CloseAndUpdate, `UpdatePubSubConfiguration`) or its revert replaced in place under the same Name, with their old and new ComponentID and node, computed in the PubSub transaction; a component added under the path of an element the same update removed (ElementRemove) is a new one and not listed.
- server: `PubSubConfigurationRestorer` and `PubSubComponentMove`: a hook that is a restorer is told, in the transaction, which components a refused change of any mechanism brought back under a new ComponentID and node; `fxserver` moves the References and bookkeeping of its endpoints to them.
- server: `Server.BuildPubSubModel` builds the PubSub information model before Start, so that the Objects of components have NodeIds a companion specification can reference; Start does not build it again.
- pubsub: `PubSub.GateSecurityGroup` and `PubSub.SecurityGroupGate`, the restart gate of a SecurityGroup (design §4.10, Part 14 §7.2.3, §7.2.4.4.3): a gated group secures and accepts messages only under a key it saw as a future key before it became current, for every key: a current key it did not see coming taints it and closes the gate until a key seen coming after that becomes current, and `SetKeySource` forgets the future keys of the old source and starts a new generation of the gate (an observation of the old source still running records nothing, a KeySource handed out before gives no keys); `CurrentKeys` returns the key the gate observed. Keys are told apart by a fingerprint of their material, not by SecurityTokenId, and new material alone is not proof; a static or unavailable key source never opens the gate; the gate outlives a new KeySource and a recreated group. It is not protection against a key source rolled back to keys used before the restart that the process never saw current (library interpretation). `fxserver` sets it for every restored secured group.

### Behaviour changes

These apply to every `uafx/fxcm` Manager, with or without `Options.Store`:

- An establish run now sends 0:NotPersisted on the DataSetReader and DataSetWriter of each endpoint whose set leaves it out: TRUE for a non-persistent endpoint, FALSE for a persistent one, and FALSE on the group and PubSubConnection above a persistent endpoint's, so that the persisted check of SetCommunicationConfigurationCmd (Part 81 §6.2.4.3.9.2) holds on AutomationComponents that enforce it.
- A set whose explicit 0:NotPersisted contradicts IsPersistent, or that shares a DataSetReader or DataSetWriter between a persistent and a non-persistent endpoint, now fails those endpoints with ConnectionConfigurationSetInvalid and `Bad_ConfigurationError` instead of sending them.
- Validation now refuses IsPersistent TRUE with a CleanupTimeout that is not negative (§6.6.2: "For a persistent ConnectionEndpoint, the CleanupTimeout shall be set to a negative number"; library interpretation C3-D4); such sets were accepted before and failed on the AutomationComponent.

For `uafx/fxserver` AutomationComponents with `ConnectionOptions.Store` (new in this release, changed after its review):

- EstablishConnections on an AutomationComponent fenced by an unresolved store write or by a quarantined record whose identities do not read returns the Method status `Bad_InvalidState` (Part 81 Table 9), not `Bad_ResourceUnavailable`.
- After `Connections.Close`, EstablishConnections and CloseConnections return `Bad_InvalidState` (for CloseConnections a library interpretation: Table 23 lists only Uncertain), and `RetryRestore` and `Discard` return an `ErrQuarantine` error; nothing writes the Store after Close returns. A call running when Close starts finishes first.
- When the commit point of an EstablishConnections call without CreateConnectionEndpointCmd fails, the status is in EnableCommunicationResult (Table 17), or in CommunicationLinksResult (Table 16) for a SetCommunicationConfigurationCmd with links and without enable, instead of ConnectionEndpointResult (other calls keep ConnectionEndpointResult; the `Bad_InvalidState` of a RemovePending endpoint follows the same rule); a `uafx/fxcm` Manager then reports EnableCommunicationError for an enable-only call.
- A required store write the store can never commit (`fxstore.ErrLimit`, `fxstore.ErrInvalidKey`) no longer fences the store: it is logged at Error and counted in the new `PersistenceStatus.Diverged`, and the records do not follow that runtime change until a later write or a restart replaces them.

### Tests

- Crash tests: the server runs as a subprocess on a FileStore and is killed at seven points of establish, close and disable, then restarted: the endpoint comes back as committed, with its control and communication, and no durable disable or removal is undone (`TestCrash`).
- Every store outcome at the commit point and at close (not committed, unknown, fenced, owed writes settled with backoff), validation (C3-D4, PC-1, PC-2), the hook (Methods, updates, Revert, refusals, held ids), quarantine of a corrupt body, a corrupt identity, a component conflict and an unknown key, Discard and RetryRestore, a secured restore with a static key and after a rotation, the key gate cases of design §4.10, the record codecs and the namespace walker over the NodeIds of a PubSub configuration. Fuzz targets: `FuzzDecodeEndpoint`, `FuzzDecodeComponent` (`uafx/fxserver`), `FuzzDecodeState`, `FuzzDecodeMeta` (`uafx/fxstore`).
- ConnectionManager crash tests: the Manager runs as a subprocess on a FileStore and is killed at seven points of Add, establish, rollback and Replace, then started on the same store: the set as committed, the owed work reported, no record trusted and no call made (`uafx/fxcm` `TestCrash`). Every outcome of a set change, an intent, a run record and a completion not written, a run in flight fenced by another operation's ambiguous write (`TestStoreFenceInFlightE2E`), Unverified records and Settle across a restart, NotPersisted against strict AutomationComponents. Fuzz target `FuzzDecodeRecord` (`uafx/fxcm`). C3.2 review fixes: the stored evidence after the public API with a Version committed while the run ran (`TestStoreEvidenceE2E`), concurrent completions with one not committed (`TestStoreCompletionConcurrentE2E`), Add, CommitEdit, Replace and Remove with landed and lost unknown outcomes and no generation reused (`TestStoreFenceFollowE2E`), an owed call re-proved live and after a restart, never resent (`TestStoreOwedEnforcedE2E`), a rollback-required phase not written and a rollback close that fails (`TestStoreRollbackObligationE2E`), the transaction of a complete Update switched and lost (`TestStoreUpdateTransactionE2E`), ambiguous and definite method, operation and malformed results of establish and close (`TestStoreAmbiguousE2E`), real persistent AutomationComponents whose store has an unknown or a not-committed outcome (`TestStorePersistentACE2E`), the semantic validation of every record kind (`TestRecordsSemantic`), keys independent of namespace indexes (`TestEndpointKeyNamespaces`), and two more crash points (an intent of a creating call, an Update between its closes and its switch). Second review: a commit whose acknowledgement was lost followed by a repeated CommitUpdates, and the edit kept while settling (`TestStoreCommitPending`); the identity sources (`TestIdentitySources`); a definite per-operation failure that hid a created endpoint (`TestStorePartialOutcomeE2E`); session-scoped calls (`TestSessionScoped`); every unresolved outcome keeps its intent. Final review: sets sharing an AutomationComponent and existing sets of a pending Update fenced live and after a restart (`TestStoreCrossSetFenceE2E`, `TestStoreUpdateParticipantFenceE2E`), a Replace and a Remove with one close succeeded and one definitely failed, and one with no close succeeded (`TestStorePartialSetChangeE2E`), the identity of the active channel across Options and reconnects (`TestIdentityOfChannel`, `TestClientPeerCertificate`), a reentrant Observer of a landed commit (`TestStoreFollowObserverReentrant`) and the one-step Replace (`TestReplaceSetOneStep`).
- C3.3: the verification after a restart with the AutomationComponents up (proven, the endpoints kept in place: no CloseConnections, the same NodeIds; `TestStoreRestartE2E`), unreachable with a backoff and reported, then proven (`TestVerifyUnreachableE2E`), cancelled by Close (`TestVerifyCloseE2E`), absent and foreign records dropped and nothing closed (`TestVerifyAbsentE2E`, `TestVerifyForeignE2E`); adoption enabled, disabled and as configured, a changed parameter Unresolved, the fallback to close-first, RollbackOnError closing the adopted endpoints (`TestAdoptionE2E`); owed rollbacks completed by Process after a phase not written and after a close that failed (`TestStoreRollbackObligationE2E`), an owed Replace and an owed Update with an Add completed by Reconcile (`TestStoreFenceFollowE2E`, `TestStoreUpdateTransactionE2E`), an owed intent completed by Settle (`TestStoreOwedEnforcedE2E`), the fence narrowing (`TestFencedOf`), the comparisons of the re-proof (`TestSameServer`, `TestSameParam`), the CM projection of a restarted Manager (`fxserver` `TestConnectionManagerRestart`). Five more crash points: the verification before and after its write, the adoption before the enablement, the owed rollback before its closes and the owed set change before its switch (`uafx/fxcm` `TestCrash`). `FuzzDecodeRecord` seeds an endpoint record with its parameter.
- C3.3 review: lost EnableCommunicationCmd done and not done, live and across a restart, and lost Remove FALSE done and not done (`TestLostEnableE2E`, `TestLostDisableE2E`: proven by the postcondition, else Unresolved and never resent); a lost establish re-proved, on another server and with a changed configuration (`TestLostEstablishReproofE2E`); a rollback close that failed waits for `Settle`, no implicit resend (`TestStoreRollbackObligationE2E`); a writer, a writer group, a reader changed and a writer replaced under the same Name not adopted (`TestAdoptionE2E`); an AutomationComponent restarted under a live Manager from its own store, the endpoints proven and kept with their NodeIds and no CloseConnections, and with an empty store (`TestACRestartE2E`); the Manager and an AutomationComponent restarted with its namespaces moved, the records following the NamespaceArray and the node now at an endpoint's old NodeId untouched (`TestNamespaceReorderE2E`); secured records without authenticated evidence (`TestSameServer`), the enable and close intent checks (`TestRecordChecks`), aliases in the fence (`TestFencedOfAliases`), every PubSub property adoption compares, absent optional Properties included, and every setting it declines (`TestSameComm`). Second review: a bidirectional endpoint with its reader disabled and its writer enabled after a lost Remove FALSE stays Unresolved (`TestLostDisableE2E/partly_done`, `TestCommOf`); an AutomationComponent restarted with another incarnation at the NodeId, Name and CM URI of a recorded endpoint, neither closed by an establish with RollbackOnError TRUE nor by a remove (`TestReplacedIncarnationE2E`); a disable and an enable whose completion was not written, the records still KnownOwned, decided by the outcome live and after a restart, not resent (`TestOutcomeCompletionLostE2E`); a lost release (Remove TRUE) of a taken preconfigured endpoint, done and not done (`TestLostReleaseE2E`); the atomic fence (`TestFencedBy`); a reader group and a writer group's message settings changed, not adopted (`TestAdoptionE2E`). CI: the race run of the `server` job and the `coverage-merged` job run with `-timeout=10m`, as `uafx/fxcm` took 238 s and `uafx/fxserver` 186 s of the earlier 5 minutes under the race detector on a 2-CPU runner; no deadline of a test changed.
- Pre-release review: the fuzz targets of the store records (`FuzzDecodeEndpoint`, `FuzzDecodeComponent`, `FuzzDecodeState`) frame their input with its CRC-32C so mutations reach the decoders; `FuzzDecodeRecord` checks the semantic validation and that a record re-encodes to the same value, and the new `FuzzLoadState` fuzzes a stored state with one record replaced; a crash child that misses its point fails at once instead of after the one-minute kill. `TestClosedRefusesMethods`, `TestCommitFailureResult`, `TestRequireRefusedForGood` (a store at its Limits), `TestEnableResultMapping`, `TestWithNamespace`.
- `storetest`: its checks against backends that each break one rule of the contract (a correct backend passes all, each flaw fails one).
- Review fixes: the key gate with a key that predates the restart offered after the gate opened, a missed rotation, a replaced KeySource and future keys of before a lost continuity; CloseConnections whose transactions a hook refuses at each point of a disable and a removal; a record with a missing namespace kept across a restart and restored by RetryRestore and at a start that has it; quarantine moves and Discards with committed and not committed unknown outcomes; a modify onto a reserved WriterGroupId or DataSetWriterId; a shared writer disabled and removed in both orders, persistent, mixed and after a restart; Enable and Disable with the Status Methods across a restart; the bound on confirmations. Second review: enable and disable of a RemovePending endpoint and a restart; the ownership of a shared writer after the owner was removed or not restored and a restart; a KeySource replaced while the gate observes the old one (a blocking source) and a rotation between the observation and the lookup; a change of another mechanism right after a refused close; a removal by another mechanism whose record does not commit, with the endpoint's References following the restored writer; the moves a restorer is told; a monitor read that races a run. Shared components across calls: separate EstablishConnections calls sharing a writer through ElementModify, the References of both endpoints, both removal orders, persistent and mixed endpoints with a restart between the removals, the demand of the first endpoint when the later call enables nothing, a rollback after the update, and no adoption of a component another mechanism removed and added again under the same Name (`TestSharedAcrossCalls`, `TestSharedAcrossCallsDemand`, `TestSharedNotAdoptedByName`, `TestPubSubUpdateMoved`).

### Fixed

- `uafx/fxserver`: an endpoint that a later EstablishConnections linked to an existing DataSetReader or DataSetWriter (with the ElementModify a reference to an existing element needs) shares it, but the runtime replaces a modified component under the same Name: the endpoints of the earlier calls kept References to the removed node, lost the component's provenance and pending removals, and the replaced writer stayed disabled while they demanded it. The endpoints now follow the moves the server reports for the update and for its revert at a rollback, by ComponentID, and a replaced reader or writer an endpoint demands is enabled again (library interpretation). A native CloseAndUpdate is followed by the hook of a persistent AutomationComponent. Found in the C3.1 review.
- `pubsub`: the test of a secured WriterGroup counted the DataSets a subscriber received while it could still be handling the last secured message; it now waits for the subscribers to have handled every message (no timeout or count relaxed).

- `uafx/fxcm`: the monitor copied an endpoint record after it released the lock of its set while a run changed the record's ClosePending (a data race the race detector reported in CI). It copies under the lock now, after checking the record is still the set's, and drops an observation when a run started (also one that ended again) or the set went while it read the Status.

- `uafx/fxserver`: a PubSub change the configuration hook refuses, after a CloseAndUpdate or an EstablishConnections replaced components in place, left persistent endpoints with References to removed components (Status no longer Operational), and CloseConnections with Remove TRUE then returned Good but left the writer enabled and publishing. The endpoints follow the moves only of an accepted change and are moved to the restored components on a refusal (`TestRefusedModifyKeepsLinks`).
- `uafx/fxserver`: a replaced shared DataSetReader or DataSetWriter that another endpoint demands is enabled again only after the commit point of the EstablishConnections call, so nothing is sent under the configuration of a call whose records do not commit (design §4.3; `TestSharedReenableAfterCommit`).
- `uafx/fxserver`: the ModificationTime of a ConnectionEndpoint (Part 81 §6.6.2 Table 74) changes only once its record commits, is restored with the record when a call is rolled back after its commit, and now also follows the modifications of non-persistent endpoints (links, enable, disable) and the use of a preconfigured endpoint (`TestModificationTime`, `TestModificationTimeUncommitted`).
- `uafx/fxserver`: when EnableConnections fails after the restore (SupportsPersistence cannot be set), the restored endpoints are removed, and a restored preconfigured endpoint is put back as it was, instead of left without an owner; their records stay for the next start (`TestRestoreUndoneOnStartFailure`).
- `uafx/fxserver`: SupportsPersistence has the TypeDefinition 0:BaseDataVariableType (Part 81 §6.2.6 Table 26), not PropertyType.
- `uafx/fxserver`: the persisted check of SetCommunicationConfigurationCmd (§6.2.4.3.9.2) failed open when a configuration could not be read; it now fails with `Bad_InvalidState` (`TestCheckPersistedReadError`).
- `uafx/fxserver`: the NodeId of a ByteString identifier stored with a record was mapped from its base64 text, not its bytes.
- `uafx/fxcm`: after a store write with an unknown outcome was settled, memory kept its own endpoint records: a completion write that landed left its endpoints Unresolved, the next Process failed and wrote them back as Unresolved, and the set stayed in Error, also across restarts. The Manager now rebuilds its records from the committed state (design §3.3): a record whose stored value differs takes it, Unverified, and one only memory has is dropped unless an unended intent holds it (`TestSettleRebuildsMemory`).
- `uafx/fxcm`: the background verification starts again after a settle and covers the servers of the unended intents of runs that ended (design §6.4), so `Recovery.Pending` and the owed calls clear without a Process (`TestSettleStartsVerification`).
- `uafx/fxcm`: `Close` waited up to StoreTimeout for a settle attempt blocked on the store; the attempt is now cancelled and the store stays fenced until the next `New` (`TestCloseDuringSettle`). A failed journal write no longer takes the lock of the owed work while holding a run's lock, against the documented order.
- `uafx/fxstore`: `Domain.Require` owed writes that can never commit (an empty or `meta` key, new `ErrInvalidKey`, or a batch over the Limits, `ErrLimit`), so Settle retried them for ever and the domain stayed fenced until it was opened again. Require now returns them with that error and does not fence; a required write found not to fit only when Settle writes it is dropped and reported by that Settle (`TestDomainRequirePermanent`, `TestDomainSettleDropsPermanent`). Require copies its batch, and `Store.Apply` documents that it borrows the batch for the call (`TestDomainRequireCopiesBatch`).
- `uafx/fxstore`: `Domain.State`, `Status` and `Schema` waited for a store Load or Apply in progress; they now return the state before it without waiting (design §3.5; `TestDomainReadsDuringSlowWrite`).
- `ua`: a DateTime at or after 9999-12-31 23:59:59 UTC encoded as the exact tick count, and one past the range of an int64 tick count (the decoded MaxInt64) as the null DateTime, so the latest DateTime came back as null; the binary encoding now writes MaxInt64 for all of them (Part 6 §5.2.2.5). Found by `FuzzDecodeRecord`, whose input is kept in its corpus.
- Citations: CloseAndUpdate is Part 14 §9.1.3.7.6 and the coordination of configuration mechanisms §9.1.2 (they were cited as §9.1.3.7.4, which is PubSubConfigurationValueDataType in 1.05.06); ElementModify is §9.1.3.7.2 Table 239.

### Not implemented

- Not persisted: ConfigurationData of a persistent endpoint, a known deviation of §6.2.4.3.7, which requires SetStoredVariables (§6.4.6.3) for it, and the VariableStorage Methods (§6.4.6), the server's PubSub configuration beyond the components persistent endpoints reference (Part 14 §9.1.2 is not met), Enable or Disable of a component with the Methods of its Status Object (after a restart its enablement follows its endpoints). A restarted ConnectionManager does not adopt an endpoint whose record was lost (Unresolved) and adopts all endpoints of a run or none. StrictNotPersisted is off by default, a documented deviation; 0:NotPersisted on PublishSubscribe is not checked. The gate holds the whole SecurityGroup of a restored secured group. See LIMITATIONS.md and docs/uafx.md#persistence.

---

## v1.39.1

**Date:** 2026-11-25
**Previous release:** v1.39.0

Four fixes to the ConnectionManager server of `uafx/fxserver`, found while driving it from opcuactl: a client that read the state of a set right after ProcessConnectionConfigurationSets could see the state before the run, a late event of an edit that had ended could end the edit of the next owner of the Lock, CloseAndUpdate refused its Operations in the encoding Table F.39 gives, and a set that never took a transition showed LastTransition `Transition(0)`. No API changes; no changes need attention when upgrading.

### Fixed

- `uafx/fxserver`: ProcessConnectionConfigurationSets returned before the nodes of a set showed the run it started: they followed the Manager in a goroutine, so a client that read CurrentState right after a Good result could read Ready, the state before the run, and take a run that had not started for one that had ended. The Method now applies the events of the run to the nodes before it returns, so a client then reads Processing or a later state of that run (a run that ends fast may be Ready or Error already), never the state before it (§6.7.5, §6.9.2); EditConnectionConfigurationSets does the same for the Lock and Edit of the set. The events of the Manager are applied in the order they came also when a Method, `ConnectionManager.Flush` and the server's own loop apply them at once: before, two of them could apply two batches of events in the other order. A Method applies the events queued before it only, not the ones that keep coming while it does.
- `uafx/fxserver`: the end of an edit whose Lock went (ExitLock, BreakLock, expiry, the end of the session; §6.7.4, OPC 10000-100 §7.2) reached the nodes as an event that names no edit. When another session took the Lock with StartEditing before that event was applied, it ended the new edit in the nodes: Edit FALSE, the Lock back with the ConnectionManager, and the writes and CommitUpdates of the new owner refused while the Manager still held its edit. The nodes now end an edit only when the Manager has none.
- `uafx/fxserver`: CloseAndUpdate of ConnectionManagerConfiguration answered `Bad_TypeMismatch` to Operations sent as an array of Byte, the DataType Table F.39 gives it (an array of ConnectionConfigurationSetOperation, an OptionSet of Byte), and took only a ByteString. It now takes both (OPC 10000-4 §5.12.2.4).
- `uafx/fxserver`: LastTransition of a set that never took a transition read `Transition(0)`; it is now an empty LocalizedText, as its Id is the null NodeId.
- Tests: twenty runs, each with its state read right after the Method returned (it was Ready in some before the fix); twenty runs that end before the Method returns; twenty StartEditing and DiscardUpdates with the Lock read right after; the late event of a lost edit (ExitLock, expiry) replayed after the StartEditing of another session, and twenty handovers of the Lock between two sessions (both ended the new edit before the fix); Methods on one set while eight other sets run and drain without pause; LastTransition before the first run; and CloseAndUpdate with Operations as an array of Byte.

---

## v1.39.0

**Date:** 2026-11-25
**Previous release:** v1.38.0

The UAFX ConnectionManager as a Go library (OPC 10000-81 §6.7 to §6.16, §13, Annex F): package `uafx/fxcm` validates ConnectionConfigurationSets, reads and writes their files, holds the state machine, the edit, and the ownership and diagnostics rules a ConnectionManager works by, and its `Manager` establishes, enables, disables and removes the Connections of the sets on AutomationComponents, over unicast and multicast flows. `fxserver.EnableConnectionManager` serves a `Manager` as the ConnectionManager of a server: its sets as nodes, EditConnectionConfigurationSets, ProcessConnectionConfigurationSets, their events and the configuration file of F.3; `uafx` calls the Methods. A go-opcua AutomationComponent now finds the readers and writers of an endpoint inside groups and PubSubConnections it named itself (see Fixed), and CloseAndUpdate of the PubSub configuration no longer loses a change another client makes while it runs. None of the pinned references of opcua-interop implements UAFX, so this is tested against go-opcua only. No changes need attention when upgrading.

### Added

- Package `uafx/fxcm`, the configuration model of a ConnectionManager. `NewConfig` validates a `uafx.ConnectionConfigurationSetConf` and returns an immutable `Config` with Version 1 (§6.8.2); an invalid set is a `*ConfigError` with one `Finding` per defect, its path and its clause (`ErrConfig`, `ua.StatusBadConfigurationError`, FxError ConnectionConfigurationSetInvalid). It checks the indexes between the arrays (F.1.2.1), the namespace indexes against the Namespaces of each ServerAddress (F.1.2.2), the members a Connection, an endpoint, a flow, an AutomationComponent, a ServerAddress and a SecurityKeyServer need (§6.8.2, §6.10 to §6.15, §9.2, §9.3), the names of the Connections and of the endpoints in a FunctionalEntity (§6.8.2, §6.12), and unicast and multicast flows (§6.13.3); SelectionLists with RestrictToList TRUE, unique BrowseNames and one publisher per flow are library interpretations, named in the findings. See docs/uafx.md#connectionmanager-configuration.
- `fxcm.DecodeFile` and `fxcm.EncodeFile`: the ConnectionConfigurationSet file of F.2, a UABinaryFileDataType; a defect is `ua.StatusBadTypeMismatch` (Table F.40), `DecodeFile` reads and `EncodeFile` writes at most 16 MiB (`ua.StatusBadEncodingLimitsExceeded`), and, as a compatibility tolerance, a file written with the namespace indexes of a NamespaceArray or without the OPC UA namespace is read too; hand-written files are the fixtures.
- `fxcm.EditSlot`: StartEditing, CommitUpdates and DiscardUpdates of §6.7.4 on a working copy, with the Lock of a `LockOwner`; Version is incremented on every commit, and a lost Lock is DiscardUpdates. `fxcm.State`, `fxcm.Transition`, `fxcm.Start` and `fxcm.Finish`: the ConnectionConfigurationSetStateMachine of §6.9.2 with its NodeIds and event types.
- The ownership rules of a ConnectionManager as pure functions: `fxcm.Ownership` (KnownOwned, TakenPreconfigured, Unresolved, Foreign; only the first two may be closed), `Classify` and `Scan` for an endpoint found under a Name (a preconfigured endpoint another ConnectionManager uses since is Unresolved, never closed), `ResolveLostResponse` for an endpoint after a lost response (KnownOwned only with the ConnectionManagerApplicationUri of this ConnectionManager, the Name absent before, the FunctionalEntity serialized and an exclusive ApplicationUri asserted), and `RetryAllowed` (only transient failures and no Unresolved endpoint). `fxcm.Diagnose` and `fxcm.ConnectionStateOf`: the ConnectionDiagnostics of §10.19 (the StatusCode of a failure as reported) and the ConnectionState of §10.20.
- `fxcm.Manager` (`fxcm.New`): holds sets (`Add`, `Replace`, `Remove`, `Update` as CloseAndUpdate of F.3.3, the edit of §6.7.4) and processes them (`Process` with an action of FxProcessEnum, §6.7.5; `Reconcile`), one `Run` per set that runs in the background (`Run.Wait`, `RunResult`, `Status`, `Counters` of §6.7.2). An establish run dials each server through a `Dialer` (`ClientDialer`: GetEndpoints, `opcua.SelectEndpoint`, the ServerUri checked, §9.2, §13.2), resolves the identifiers of the set (NodeIds by the Namespaces of their ServerAddress, RelativePaths, the placeholders of the TranslationTable, §6.16.3, §13.3; cached per server with its NamespaceArray and NamespacePublicationDates), finds what is under the endpoints' Names, reserves the communication ids, gives the subscribers of each flow the ids of its publisher (E.2.2), and calls EstablishConnections, in parallel over the AutomationComponents and split at their MaxConnectionsPerCall (§6.2.6); with RollbackOnError a failure closes what the set may close. Enable, Disable and Remove runs call EstablishConnections with EnableCommunicationCmd and CloseConnections. Every call carries the AuditEntryId of its run (§6.7.3.2). The ConnectionsDiagnostics follow every run (§10.19).
- Ownership safeguards (design §5.3, §5.4): a run closes only the endpoints it made or took preconfigured. After a lost response an endpoint is ours only with `Options.ExclusiveApplicationURI`, else Unresolved: never closed, keeping a remove in Error until `Manager.Settle` (`SettleOwned`, `SettleForeign`) decides it. Two Managers with the same ApplicationUri do not close each other's endpoints.
- `Options.Retry` (`RetryPolicy`): a set in Error is processed again with jittered exponential backoff when `RetryAllowed` says so. `Options.Monitor` (`MonitorOptions`): the Status of the established endpoints is read every Interval and gives the ConnectionState (§10.20), and with `Reestablish` a vanished endpoint starts the last establish again. `Options.Observer` (`Event`, `ObserverFunc`) and `Options.Logger` report transitions, calls, endpoints, settles, retries and monitor findings.
- Library interpretations, in docs/uafx.md#running-a-connectionmanager: a PubSub configuration is not generated from the flows; a PublishedDataSet of the same Name is reused only when its PublishedData (SubstituteValues and MetaDataProperties included), its DataSetMetaData Fields (every member but the Description; a null DataSetFieldId is the publisher's) and its DataSetClassId equal the set's, and is then shared, never changed or removed (otherwise SetCommunicationConfigurationError and `Bad_BrowseNameDuplicated`); when a PubSubConnection matched one with another PublisherId the subscribers (DataSetReaders with a null PublisherId or their publisher's) are adapted with one more EstablishConnections call (SetCommunicationConfigurationCmd, ElementModify of the DataSetReaders, §6.16.3); an AutomationComponent with CommandBundleRequired, which cannot take that call (§6.2.6), is configured after its publishers with their PublisherIds, and only bundled ACs subscribing to each other in a cycle fail on a mismatch (those waiting on a cycle go after it); `Bad_NodeIdUnknown` from CloseConnections counts as closed; readers and writers no endpoint links stay on the AutomationComponent after a close.
- `fxserver.EnableConnectionManager` (`ConnectionManager`, `ConnectionManagerOptions`, `ErrConnectionManager`): a `Manager` as FxRoot.ConnectionManager of a server with the CM model (§6.7, §12.3). Its sets are ConnectionConfigurationSetType Objects with the members of §6.8.2 and the References of Table 90, in Folders, following the Manager (`SetNode`, `Flush`); the fields a client may configure are SelectionList Variables (OPC 10000-5 §7.18, §6.8.1, F.1.2.3), NodeIdentifiers shown as PortableNodeIdentifiers with the NamespaceUris of their ServerAddress (F.1.2.2), MessageSecurityModes as Int32; Version, Edit, RollbackOnError, ConnectionsDiagnostics, the state machine (§6.9.2) and a ProcessingResult per Connection (library interpretation). EditConnectionConfigurationSets (§6.7.4, Tables 80 to 82, `Editable`) gives the Lock of a set (OPC 10000-100 §7; locked to the ConnectionManager, LockingUser `CM`, outside edit) to the calling session, with RenewLock, ExitLock, BreakLock, expiry after MaxInactiveLockTime and release at the end of the session; writes outside the owner's edit are `Bad_Locked`. CommitUpdates reflects the changed flow Variables onto the PubSubConfigurations of the AutomationComponents (§6.13.1, §6.16.3; the mapping is a library interpretation, CS-19, in docs/uafx.md#editing); a working copy that is invalid or conflicts is `Bad_InvalidState` and stays in edit (library interpretation). ProcessConnectionConfigurationSets (§6.7.5, Tables 84 to 86) starts the runs and returns; the ProcessingStarted, ProcessingSucceeded and ProcessingFailed events (§8.6 to §8.9) and the state of the set tell the outcome. AggregatedCurrentState, the Diagnostics counters and Capabilities (§6.7.2, §6.7.6); with auditing, AuditUpdateMethodResultEventType for every call and AuditUpdateConnectionConfigurationSetEventType for every write (§8.5). With `File`, ConnectionManagerConfiguration (F.3): Open for Read or Write+EraseExisting, handles that end with their session (OPC 10000-20 §4.2.1), CloseAndUpdate with one operation per set that asks the authorizer again (F.3.3), ChangesApplied (Table F.39), results and the set Objects; with RequireCompleteUpdate a batch is applied whole or not at all, and one that would close the Connections of more than one set is `Bad_InvalidState` (library interpretation); the atomicity covers the sets of the Manager, not endpoints a failed close already closed on an AutomationComponent; `Manager.Close` waits for a complete update, also an add-only one, and one it overtakes before anything was closed applies nothing (`Bad_Shutdown`). A claim holds a set without processing it: only the remove run that closes its Connections (or the commit of a batch, for a set without Connections) takes the transitions and emits the processing events, so a refused batch emits none; an empty `Manager.Update` applies nothing with or without requireComplete. The removals, disables and enables of `uafx/fxserver` run in the PubSub transaction of the server (`Server.ChangePubSubConfiguration`). The Lock deadline is checked on every write, RenewLock and edit call; LastTransition follows the transition the set took (`fxcm.Status.Transition`); calls refused before they reach a set are audited too; the names in the String NodeIds are escaped; the References of a set follow a Replace that changes a flow index. Edit, Process, writes, file writes and BreakLock need the Role ConfigureAdmin (Part 3 §4.9.2, `fxserver.ConfigureAdmin`) unless `Authorizer` (`CMAuthorizer`, `CMRequest`, `CMOperation`) decides. See docs/uafx.md#serving-a-connectionmanager.
- `uafx.EditConnectionConfigurationSets`, `uafx.ProcessConnectionConfigurationSets` and `uafx.ConnectionManagerNode`: call the Methods of the ConnectionManager of a server; they return the status of the call and one result per set.
- `fxcm.Manager.AddObserver` and `Manager.Options`; the Events `EventSetAdded`, `EventSetReplaced`, `EventSetRemoved`, `EventEditStarted`, `EventCommitted` and `EventEditEnded`, and `Event.Version` and `Event.Action`.
- server: `PubSubConfigurationUpdate.Created` reports whether an update created a PubSubConnection, group or PublishedDataSet in the runtime, from the ids the runtime returned as the update applied the configuration.
- `fxcm.Manager`: a Replace, Remove or Update claims its sets until it is done, so that no run, retry or edit starts on them meanwhile (`Bad_InvalidState`); a claim takes no transition: the remove run does.
- server: `Server.ChangePubSubConfiguration` runs Go code that changes the PubSub runtime in the transaction of CloseAndUpdate, `UpdatePubSubConfiguration`, `Revert` and the PubSub Methods (see Fixed).
- An example, `examples/uafx/cm`: a ConnectionManager server whose sets a client writes through the file or `-set` loads.
- Tests: every validation rule with the valid set it changes, the file in both namespace layouts and its errors, the edit, the state machine, the ownership and retry rules, the diagnostics, and the fuzz target `FuzzDecodeFile`. The Manager end to end against `fxserver` AutomationComponents with UDP PubSub: establish, enable, disable, remove and establish again with data flowing; BrowsePaths and placeholders, asset and FunctionalEntity verification, MaxConnectionsPerCall and CommandBundleRequired; preconfigured endpoints; the rollback; a PublishedDataSet name collision with other content and the comparison of every item and field member; a DataSetReader that names its publisher's PublisherId adapted; a SecurityKeyServer refused; the PublisherId adaptation, with CommandBundleRequired after the publisher, its nested results and a failing call; Close waiting for a Remove; every use of every service failed in turn and every call's response lost, leaving nothing behind; two Managers with the same ApplicationUri; the monitor; the retry policy; the ClientDialer. The ConnectionManager server: nodes and References, SelectionList writes, the PortableNodeIdentifier view, the Lock, commit with reflection and its conflicts, Process and its events, the audit events, the file, the authorizer, and a SignAndEncrypt server with an authorized user, a viewer and a right revoked between Open and CloseAndUpdate. Five establish and remove cycles on an `fxserver` AutomationComponent leave its PubSub runtime as it was. Headline (design §7.1): two AutomationComponents and a ConnectionManager, each its own server, driven only through the Methods, the SelectionList Variables and the file, over SignAndEncrypt sessions with a ConnectionAdmin user: add, establish, disable, enable, edit the PublishingInterval and see it on the AutomationComponent, remove. Multicast with four servers: one publisher, two subscribers on a UDP multicast group, one DataSetWriter serving both; it needs an interface that carries multicast, skips without one, and fails instead with `GO_OPCUA_MULTICAST_REQUIRE=1`, which the CI `server` job sets; run on macOS on en0 and lo0.

### Fixed

- server: CloseAndUpdate and `Server.UpdatePubSubConfiguration` read the PubSub configuration and then applied the update as the difference to it, while the PubSub Methods that change the configuration (AddConnection, AddWriterGroup, RemoveGroup, Enable, Disable and the others of Part 14 §9.1.3) did not wait for them: a connection another client added in between was removed again, one it removed came back. They now run in one transaction, so such a change is applied after the update and kept (§9.1.3.7.6: elements the update does not reference are left alone). Go code joins the transaction with the new `Server.ChangePubSubConfiguration`; calls on `Server.PubSub()` itself stay outside it. ReserveIds and `Server.ReservePubSubIDs` run in it as well: they read the configuration while an update had assigned ids it had not applied yet, and could reserve one of them (§9.1.3.7.5: the ids are neither used nor reserved). Concurrent calls of `PubSubConfigurationUpdate.Revert` raced on its state, and all but the first could return `ErrPubSubChanged`: the first restores the configuration and the others now do nothing.
- `uafx/fxserver`: CloseConnections with Remove left the groups, PubSubConnections and PublishedDataSets an EstablishConnections call created, so each establish of a set added another WriterGroup and repeated cycles left empty ones behind. They now go once nothing uses them: a group without readers and writers, then a PubSubConnection without groups, a PublishedDataSet no DataSetWriter publishes (Part 81 §6.2.5.2, "all related communication model Objects if not referenced from other ConnectionEndpoints"). A group another writer or reader still uses stays, with its connection, but the departing writer's PublishedDataSet goes when no other writer publishes it. A component is the call's when the call adds it with ElementAdd and the call's update created it (`PubSubConfigurationUpdate.Created`); preconfigured, matched and concurrently added components stay. A removal that fails is the endpoint's result, and the endpoint stays until a later close removes what is left.
- `uafx/fxserver`: an endpoint lost the ownership of a DataSetReader or DataSetWriter that a later EstablishConnections call replaced with ElementModify (the runtime gives it a new NodeId), so CloseConnections with Remove left it behind (§6.2.5.2).
- `uafx/fxserver`: EstablishConnections did not find the DataSetReader or DataSetWriter of an endpoint whose PubSubConnection, group or element the call added with a null Name, which the server names (Part 81 §6.16.3): the link failed with `Bad_NotFound` and the call was aborted. The links now use the Names the call assigned, as returned in its ConfigurationValues.

---

## v1.38.0

**Date:** 2026-11-24
**Previous release:** v1.37.0

The DataTypes of OPC UA FX (UAFX, OPC 10000-81 version 1.00.04) are generated from the NodeSets of the OPC Foundation, with their binary encoding: all 18 enumerations and OptionSets and 56 structures of the Data, AC and CM namespaces, of which v1.37.0 had the arguments of EstablishConnections, written by hand. The generated code encodes the arguments of v1.37.0 to the same bytes and is checked against the Binary Schemas of the NodeSets and byte fixtures written from Part 6. Two decoders of package `ua` refuse or normalize input they accepted inconsistently (see Fixed). A go-opcua server also serves the ControlGroups of UAFX (Part 81 §6.5): their Methods, the LockingServices of their Locks (OPC 10000-100 §7), and EstablishControlCmd and ReassignControlCmd of EstablishConnections, which were `Bad_NotSupported`; by default only sessions with the Role ConnectionAdmin establish, release and reassign control and break Locks. None of the pinned references of opcua-interop implements UAFX, so this is tested against go-opcua only. No changes need attention when upgrading.

### Added

- ControlGroups in `uafx/fxserver` (Part 81 §6.5): `EnableConnections` serves EstablishControl, ReleaseControl and ReassignControl of every ControlGroup in the ControlGroups folders of the FunctionalEntities, and InitLock, RenewLock, ExitLock and BreakLock of the Locks of their ListToBlock and ListToRestrict (OPC 10000-100 §7.5 to §7.8), with Locked, LockingClient, LockingUser, RemainingLockTime and IsControlled. While a Lock is held, writes and calls of the items of ListToBlock fail for everyone, those of ListToRestrict for everyone but the owner, with `Bad_Locked`. A Lock goes after the MaxInactiveLockTime of its folder or of the server (`ConnectionOptions.MaxInactiveLockTime`, written to the ServerCapabilities, one minute by default) and when the session that took it ends. EstablishControlCmd controls the ControlGroups of an element for the caller (`Bad_Locked` when another owner holds them), SetConfigurationDataCmd writes as the ConnectionEndpoint, and ReassignControlCmd gives them to the endpoint, which holds them with the LockingUser `UAFX` and a Controls Reference while its Status is not Error, until CloseConnections with Remove releases them (§6.2.4.3.6 to §6.2.4.3.8, §6.2.5.2). An aborted call releases what its EstablishControlCmd took (Table 21). An Object in a list covers its hierarchy (HierarchicalReferences) and the Methods called on it. An item that stands for more than 4096 nodes makes `EnableConnections` fail rather than protect a part of it. EstablishControl, ReleaseControl, ReassignControl, their commands, BreakLock, CloseConnections with Remove of an endpoint that controls ControlGroups and SetConfigurationDataCmd writing through an endpoint's Lock need the well-known Role ConnectionAdmin (Part 81 §5.9, recommended by §6.5.3 to §6.5.5; `Namespaces.ConnectionAdmin` for a `server.RoleMapper`), else `Bad_UserAccessDenied`; `ConnectionOptions.ControlAuthorizer` (`ControlRequest`, `ControlOperation`) replaces that policy. InitLock and EstablishControl return -1 while a write or call runs that the Lock would prevent (OPC 10000-100 §7.2), such as a Write a `ValueWriter` still holds. A ControlGroup a client controls has no Controls Reference: §6.5.2 wants it from the Object of the client connection, which the server does not have. See docs/uafx.md#controlgroups.
- server: `Guard`, `SessionEndGuard` and `Server.AddGuard`: checks the server makes after the `AccessController` for every Variable value a client writes and every Method it calls, for state such as locks; `OperationGuard`, told when a write or call it allowed is over (after the `ValueWriter` of a Write that is answered later), so that it knows which operations are active; `Session.ClientApplicationURI`.
- The enumerations, OptionSets and structures of the UAFX Data, AC and CM namespaces in package `uafx`, generated by `cmd/uafx` from the NodeSets in `uafx/internal/model` (`make gen`): the structures of the ConnectionManager (`ConnectionConfigurationSetConf`, `ConnectionConfigurationConf`, `CommunicationFlowConfigurationConf`, `ServerAddressConf`, `NodeIDTranslationConf` and the others of the CM namespace), of the AC namespace (`ApplicationIdentifier`, `ApplicationID`, `ConnectionDiagnostics`, `PortableNodeIdentifier` and others) and the enumerations `ConnectionState`, `FxError`, `CommHealth`, `LastActivityMask`, `FxTimeUnits`, `ClampKind`, `SocketKind`, `FxEdit`, `FxProcess`, `ConnectionConfigurationSetOperation`. Optional fields are nil when absent (Part 6 §5.2.7), and a present optional array keeps its presence when it is null on the wire: it decodes as an empty slice (§5.1.11: null and empty arrays are semantically the same); a union sets at most one field (§5.2.8); an abstract structure (`ConnectionEndpointParameter`, `CommunicationConfiguration`, `CommunicationConfigurationResult`, `CommunicationLinkConfiguration`, `CommunicationModelConfiguration`, `CommunicationFlowConfigurationConf`, `ReserveCommunicationIDs`, `ReserveCommunicationIDsResult`) is an interface of its concrete structures.
- `uafx.EncodeStructure(v, ns)` and `uafx.DecodeStructure(eo, ns)` with `uafx.NamespaceIndexes`: encode and decode any UAFX structure in an ExtensionObject with the namespace indexes of a server (`ErrCodec`). The decoder takes hostile input: array lengths are checked against the bytes that are left, undefined EncodingMask bits, SwitchFields and nested structures of another DataType than the field's are errors before anything is decoded, and the body must be consumed.
- `PubSubReserveCommunicationIDs1` and `PubSubReserveCommunicationIDsResult1`, the version 1 structures of ReserveCommunicationIdsCmd, which the decoder of EstablishConnections already accepted.
- Tests: `TestSchemaMatchesBinarySchema` (every DataType, field order, EncodingMask bits, SwitchValues, ExtensionObject fields, enumeration names and values, OptionSet bits and widths against `schema/opc.ua.fx.*.nodeset2.bsd`, vendored by `schema/update-schema.sh`), `TestStructureFixtures` (hand-computed bytes of unions, optional fields and subtypes at two sets of namespace indexes), `TestOptionalNullArray` (a present null optional array keeps its EncodingMask bit), `TestGoldenReleaseB` (the bytes of the EstablishConnections arguments of v1.37.0), a round trip of every structure with optional fields absent, present and empty, and filled, the decoder errors, and the fuzz target `FuzzDecodeStructure`. ControlGroups end to end with two clients and through EstablishConnections, CloseConnections and the rollback in `uafx/fxserver`: the Locks on the clock of the test, an Object in ListToRestrict, clients without ConnectionAdmin, a ControlAuthorizer that denies, a client without ConnectionAdmin closing and writing through an endpoint that controls a group, the node limit of a list item, a lock request during a Write a ValueWriter holds, and a session that ends between EstablishControlCmd and ReassignControlCmd; the Guards in `server`.

### Changed

- The argument structures of EstablishConnections and their codecs (`EncodeEstablishConnectionsRequest` and the others) are generated; their names, fields and encoding are those of v1.37.0. An optional array of them that is present with the length -1 now decodes as an empty slice instead of nil, so encoding it again keeps the field.
- EstablishConnections with EstablishControlCmd or ReassignControlCmd on a ControlGroup the FunctionalEntity has no longer aborts with `Bad_NotSupported`; a ControlGroup without its Locks is `Bad_InvalidState`.
- `make gen` runs with Go 1.26 and 1.27: `stringer` of golang.org/x/tools v0.43.0 failed under Go 1.27. golang.org/x/tools is v0.53.0, and with it golang.org/x/sys v0.50.0, golang.org/x/mod v0.43.0 and golang.org/x/sync v0.25.0.

### Fixed

- `ua.Variant`: a scalar with the ArrayDimensions bit of its encoding mask set decoded without dimensions but kept the bit, so `Encode` wrote a dimension count that was not in the input and the following fields of a structure moved by four bytes. ArrayDimensions belong to arrays (Part 6 §5.2.2.16); the bit is now dropped for a scalar. Found by `FuzzDecodeStructure`.
- `ua.ExtensionObject`: an encoding byte other than 0x00, 0x01 and 0x02 (Part 6 §5.2.2.15) was read as a binary body and encoded again as an object without one; it is now `StatusBadDecodingError`. Found by `FuzzDecodeStructure`.

---

## v1.37.0

**Date:** 2026-11-23
**Previous release:** v1.36.0

A second part of OPC UA FX (UAFX, OPC 10000-81 version 1.00.04): non-persistent connections with PubSub. A go-opcua server serves EstablishConnections and CloseConnections on its AutomationComponents (§6.2.4, §6.2.5), with the Status, health and CleanupTimeout of the ConnectionEndpoints, and a client calls them. ControlGroups, persistent connections and the ConnectionManager are not implemented. None of the pinned references of opcua-interop implements UAFX, so this is tested against go-opcua only. No changes need attention when upgrading.

### Added

- `uafx/fxserver.EnableConnections(srv, ns, opts)`: serves EstablishConnections and CloseConnections on every AutomationComponent below FxRoot, with the PubSub runtime of the server (`server.WithPubSub`). EstablishConnections runs its commands in the order of §6.2.4.3.1: VerifyAssetCmd (with `ConnectionOptions.AssetVerifier`, else `Bad_NotSupported`), VerifyFunctionalEntityCmd (Table 45: values read with the caller's rights, Strings without leading and trailing whitespace, an ApplicationIdentifier by its UniqueIdentifier, other structures by their TypeID and binary body), ReserveCommunicationIdsCmd, CreateConnectionEndpointCmd (a new PubSubConnectionEndpoint, or the preconfigured one of that name when it is not in use), SetConfigurationDataCmd, SetCommunicationConfigurationCmd (the PubSub configuration as CloseAndUpdate applies it, with checks that the DataSetReader and DataSetWriter of each endpoint exist and carry its Variables) and EnableCommunicationCmd. A failed command aborts the call with Uncertain and `Bad_NothingToDo` for the commands that did not run (§6.2.4.3.11), and the call's changes are undone as Table 21 asks; ConfigurationData written and ids reserved stay. CloseConnections disables the unshared readers and writers of the endpoints and, with Remove, removes those the connection's calls created and the endpoints that are not preconfigured (§6.2.5); a PubSub operation that fails makes the result of its endpoint Bad and the call Uncertain, and the endpoint stays until a later close succeeds. The commands run with the session of the caller: the AccessController, the AccessRestrictions, the PubSubAuthorizer and the access levels apply as for that session's own calls and writes. `ConnectionOptions` sets `MaxConnections`, `MaxConnectionsPerCall`, `CommandBundleRequired`, `UDPPort`, `Interval` and `Logger`.
- The Status of the PubSubConnectionEndpoints follows their DataSetReaders and DataSetWriters (§6.6.3), and the CommHealth of the ConnectionEndpoints folders, bits 0 to 15 of the OperationalHealth of the FunctionalEntities and the AggregatedOperationalHealth of the AutomationComponents follow (§6.4.8, §10.9, §10.34, §9.1.2); `Connections.RefreshHealth` after an application changes bits 16 to 31. The CleanupTimeout starts when an endpoint leaves Operational and closes it with Remove when it expires (§6.6.2), with an AuditConnectionCleanupEventType event (Status false and a retry when the close fails); the expiry is decided between calls, so an endpoint a CloseConnections closed meanwhile stays; each call reports an AuditUpdateMethodResultEventType event when the server audits. `Connections.Status`, `Connections.Endpoints` and `Connections.Close`.
- ControlGroups: a call with EstablishControlCmd or ReassignControlCmd and no element with ControlGroups is `Bad_InvalidArgument` (Table 8); an empty ControlGroups list is a no-op; a ControlGroup the FunctionalEntity does not have is `Bad_NodeIdUnknown`, one it has `Bad_NotSupported`, and either aborts the call. A persistent ConnectionEndpoint is `Bad_NotSupported`.
- `uafx.EstablishConnections(ctx, client, ac, req)` and `uafx.CloseConnections(ctx, client, ac, endpoints, remove)`: call the Methods of an AutomationComponent; `ErrCall`. The argument structures of EstablishConnections (`EstablishConnectionsRequest`, `EstablishConnectionsResult`, `ConnectionEndpointConfiguration`, `PubSubConnectionEndpointParameter`, `PubSubCommunicationConfiguration` and the others of §10) with `FxCommandMask` and the verification enumerations, and their codecs `EncodeEstablishConnectionsRequest`, `DecodeEstablishConnectionsRequest`, `EncodeEstablishConnectionsResult`, `DecodeEstablishConnectionsResult` (`ErrCodec`), which take the namespace index of the UAFX Data namespace on the server.
- server: `Server.ReservePubSubIDs` and `Server.UpdatePubSubConfiguration` (with `PubSubConfigurationUpdate.Revert` and `ErrPubSubChanged`) let a Method of a companion specification reserve ids and apply a PubSub configuration as ReserveIds and CloseAndUpdate do (Part 14 §9.1.3.7), with the checks those Methods make for the session of the call. `Server.WriteValue` and `Server.ReadValue` write and read a Value with the checks of the Write and Read services for the session of the Method call. `MethodCaller.ClientApplicationURI`. `Node.AddReference` adds a reference of a ReferenceType of any namespace.
- `examples/uafx/server` serves the connection Methods; its endpoint is preconfigured with input, output and configuration Variables.
- Tests: end-to-end connections with UDP PubSub in `uafx/fxserver` (data flowing, a failure at every command and the state after the abort, preconfigured and shared readers and writers, CleanupTimeout, access control, audit events; failures injected into CloseConnections and the cleanup, a CloseConnections and a call run exactly between a found expiry and its close), `chaos/uafx` (parallel calls and calls under connection faults), fuzz targets `FuzzDecodeEstablishConnections` and `FuzzScanners`.

### Changed

- `fxserver.AddModel` and `fxserver.ImportNodeSet` map namespace indexes with hand-written scanners instead of regular expressions, with the same result (checked against the expressions by a fuzz target): an import of the UAFX and DI models takes about a third less time and allocates a quarter less, and under the race detector half the time and under a fortieth of the memory.

---

## v1.36.0

**Date:** 2026-11-23
**Previous release:** v1.35.0

A first part of OPC UA FX (UAFX, OPC 10000-81 version 1.00.04): the information model. A client reads the UAFX model of a server, its AutomationComponents with their Assets, FunctionalEntities, ConnectionEndpoints and health, and the ConnectionManager, and sees where the address space deviates from Part 81; a server serves the model. The Methods of Part 81 that establish, verify and close connections are not implemented, and none of the pinned references of opcua-interop implements UAFX, so it is tested against go-opcua only. No changes need attention when upgrading.

### Added

- `uafx.Inspect(ctx, client, limits)`: the UAFX namespaces of a server with their NamespaceMetadata versions, its ServerCapabilities, FxRoot (§12.2), the AutomationComponents FxRoot organizes (§6.2.2: ConformanceName, AggregatedHealth, Descriptors) with their Assets (§6.3.2, the nameplate), FunctionalEntities and SubFunctionalEntities (§6.4.2) and ConnectionEndpoints (§6.6.2: Status, IsPersistent, CleanupTimeout), and the ConnectionManager (§12.3). Subtypes of the UAFX types are recognised by the HasSubtype chain of the server; a supertype the server cannot tell is an `ErrInspect`, never a node left out. Members are matched by BrowseName in the namespace of the standard that defines them (§14.2), so a vendor child of the same name is not taken for a standard member. AggregatedHealthDataType and FxVersion are decoded with the namespace index the server has for AC. `Report.HasFXNamespaces()` tells whether the server has the namespaces §14.2 requires (DI, Data, and AC or CM), `Report.IsFXServer()` whether it also has FxRoot (§12.2); neither is a conformance statement. `Report.Findings` lists deviations from Part 81 the address space shows: a missing namespace, DI included (§14.2), a missing FxRoot, more than one ConnectionManager, missing mandatory members of AutomationComponents, ConnectionEndpoints and the ConnectionManager, undecodable health and version values. `Limits` (`MaxComponents`, `MaxChildren`, `MaxDepth`, `MaxNodes`) bounds what a large or hostile server makes it read; a node shown twice or in a cycle is reported once, every Browse page counts against the limits, continuation points are always released (with a bounded context of their own when the caller's is done), and no Read asks for more nodes than the server's MaxNodesPerRead.
- `uafx/fxserver.AddModel(srv, models...)`: imports the UAFX Data, AC and CM models (`ModelAC`, `ModelCM`) with the DI model of OPC 10000-100 into a server. Namespace 1 is the namespace of the local server (§14.2): its URI is the server's ApplicationUri (Part 5 §6.3.1). On a server without one, `AddModel` adds it; a server without an ApplicationUri, or whose namespace 1 has another URI, is `ErrModel`. A DI namespace the server has is used if it holds the DI nodes the model refers to, with their NodeClass; otherwise `ErrModel`. `fxserver.ImportNodeSet(srv, doc)` imports a NodeSet that builds on the model, such as the instances of an AutomationComponent, with the namespace indexes of the server (Part 6 §F.2); it rewrites only the places where Annex F puts a NodeId or a QualifiedName (in values: NodeId and ExpandedNodeId values, ExtensionObject TypeIds and the NodeId fields of the standard structures Argument, StructureField, StructureDefinition and RolePermissionType) and copies descriptions, strings, comments, Extensions and the bodies of other structures as they are. The Methods of the model answer `Bad_MethodInvalid`.
- `server.(*Server).ApplicationURI()`: the ApplicationUri of the server, from the `ApplicationURI` option or its certificate.
- NodeId packages generated from the NodeSets of the OPC Foundation: `uafx/fxdataid`, `uafx/fxacid`, `uafx/fxcmid` and `di/diid`, each with its `NamespaceURI`.
- `examples/uafx/server` (a server with one AutomationComponent) and `examples/uafx/inspect` (prints the report, `-json`).
- Tests: `conformance/uafx` (every RSA and ECC policy, username identity, multi-chunk responses, concurrent clients, OperationLimits), `chaos/uafx` (connection faults, value and model changes, server close), fuzz targets `FuzzInspectHostileServer`, `FuzzDecodeStructures` and `FuzzRemap`.
- [docs/uafx.md](docs/uafx.md).

---

## v1.35.0

**Date:** 2026-11-20
**Previous release:** v1.34.0

SecureChannels in the SecurityMode Sign with the ECC policies without authenticated encryption derive their keys as Part 6 §6.8.1 asks and as open62541 does since v1.5.10, and the interop suite is pinned to opcua-interop v0.20.0 (open62541 v1.5.10, node-opcua 2.187.32). Changes that need attention when upgrading: such a channel to a peer that derives the keys the old way, open62541 v1.5.9 or earlier or go-opcua v1.34.0 or earlier, fails (see Breaking).

### Breaking

- **`Sign` mode key derivation of `ECC_nistP256`, `ECC_nistP384`, `ECC_brainpoolP256r1` and `ECC_brainpoolP384r1`** (client and server). Part 6 §6.8.1 Step 1: "When not using AuthenticatedEncryption with Sign only, the EncryptionKeyLength and InitializationVectorLength are set to 0" in the calculation of L, which is part of the HKDF salt and the length of the derived key material. The signing keys of a Sign-only channel are now derived with L = the signing key length; they were derived with L covering the signing key, the encrypting key and the IV, as open62541 v1.5.9 and earlier do. open62541 v1.5.10 follows the specification (open62541 commit 1e4eff47c8), and its client and server no longer open such a channel with go-opcua v1.34.0. A peer that derives the keys the old way cannot use a Sign channel with this version: its first symmetric message fails the signature check. `opcua.ECCSignLegacyKeyLength()` and `server.ECCSignLegacyKeyLength()` restore the old derivation. `SignAndEncrypt`, the RSA policies and the policies with authenticated encryption (`ECC_nistP256_AesGcm`, `ECC_nistP256_ChaChaPoly`, `ECC_curve25519`, `ECC_curve448`) are not affected.

### Added

- `opcua.ECCSignLegacyKeyLength()`, `server.ECCSignLegacyKeyLength()` and `uasc.Config.ECCSignLegacyKeyLength`: derive the keys of Sign-only channels of the four policies above as open62541 v1.5.9 and earlier. On the server it applies to the channels it accepts and to its registration with a discovery server.
- `uapolicy.KeyExchange.SetSecurityMode(mode)`: the MessageSecurityMode of the channel the keys are for. With `MessageSecurityModeSign` the four policies above derive the signing keys alone. Without a call the keys are derived as before, so direct users of `uapolicy` see no change.

### Changed

- Interop: opcua-interop v0.20.0 (open62541 v1.5.10, node-opcua 2.187.32). open62541 v1.5.10 serves RegisterServer and RegisterServer2 only on a channel with a client certificate whose application URI is the registered serverUri (advisory open62541-SA-2026-0051). `TestOpen62541LDS_GoServerRegisters` registers the go-opcua server with its certificate, over the most secure endpoint the certificate fits, which `WithDiscoveryRegistration` picks without `RegisterInsecure`. The `Sign` rows of `ECC_nistP256` and `ECC_nistP384` against open62541 pass in both directions, directly and over reverse connect.

---

## v1.34.0

**Date:** 2026-11-19
**Previous release:** v1.33.0

Server applications can take clients' writes of a Variable's Value themselves (a device write with read-back, off the request dispatcher), close a session on the application's behalf and validate client certificates with their own validator. SetTriggering keeps its links and reports the triggered items, and a Write to a Variable the client may not write is refused for its access level whatever the DataValue carries. Contributed by MatthewReed303 (#34, #35, #36). Changes that need attention when upgrading: the status codes of SetTriggering and of a Write to a non-writable Variable follow Part 4 now (see Fixed); there is no option to restore the old codes, which were wrong.

### Added

- server: `Node.SetValueWriter(ValueWriter)` hands clients' Writes of a Variable's Value to the application (`ValueWrite`: the session, the node, the DataValue as the client wrote it, an IndexRange merged). The writer's status is the operation's result and the server does not store the value; a written StatusCode or timestamps, which the server refuses for a stored value, are the writer's to take or refuse. AccessLevel, UserAccessLevel, AccessRestrictions and the `AccessController` apply first. Writers run off the request dispatcher: a slow writer (a device write with read-back) holds up only its own Write request, which keeps its in-flight slot until it is answered; one session's writes reach the writers in order; `ctx` ends at `Close` (which waits for them) or when the TimeoutHint elapses; a panic fails the operation with `Bad_InternalError`.
- server: `Server.CloseSession(sessionID)` ends a session on the application's behalf (a user disabled or given another role): subscriptions deleted, queued Publish requests answered with `Bad_SessionClosed`, continuation points released, the `SessionObserver` told `SessionClosedByServer`; the client's next request fails with `Bad_SessionIdInvalid`.
- server: `WithClientCertificateValidator(ClientCertificateValidator)` sets the application's own validator of client application certificates (a trust list changed while the server runs, a rejected list kept for an administrator). It replaces the validator of `WithClientCertificateTrustList` and is refused with `WithPushManagement`.

### Fixed

- server: SetTriggering (Part 4 §5.12.1.6, §5.12.5) keeps the links it is given: when a triggering item's notifications are published, the samples its linked items in Sampling mode queued are published with them (a linked item in Reporting mode reports by itself, a Disabled one has nothing). Links are added before they are removed; a linked item must be one of the triggering item's subscription; deleting either item deletes the link. A request with nothing to add or remove answers `Bad_NothingToDo`, and one whose triggering item is not in the subscription it names `Bad_MonitoredItemIdInvalid`. The links used to be validated and not kept, so a triggered item in Sampling mode was never reported.
- server: a Write of the Value of a Variable whose AccessLevel has no CurrentWrite is `Bad_NotWritable`, and of one whose UserAccessLevel has none `Bad_UserAccessDenied` (Part 3 §5.6.2, Part 4 §5.10.4), also when the client sends a StatusCode or timestamps with the value; it was `Bad_WriteNotSupported`, which tells the client to write the value alone. asyncua sends a Good StatusCode with every write. AccessRestrictions are checked before the DataValue's content too.

---

## v1.33.0

**Date:** 2026-11-15
**Previous release:** v1.32.1

The client verifies the endpoint list it selected its endpoint from with the ServerEndpoints of CreateSession (Part 4 §5.6.2), the server answers GetEndpoints and CreateSession with the same endpoints for the same URL, the batch helpers take a response only with one result per operation, and the PubSub JSON mapping bounds a String PublisherId as UADP does. Changes that need attention when upgrading: a client whose endpoint came from `GetEndpoints` refuses a server whose CreateSession endpoints differ from that answer (see Breaking).

### Breaking

- **A client compares the `GetEndpoints` answer it selected its endpoint from with the ServerEndpoints of the CreateSession response** (Part 4 §5.6.2), when the endpoint given to `SecurityFromEndpoint` is one of the endpoints `opcua.GetEndpoints` or `Client.GetEndpoints` returned. The lists differ when an endpoint of one has no endpoint in the other with the same security policy, mode and level, transport profile, user token policies, application URI (when both name it) and certificate (as bytes, when both carry one); their order and the endpoint URLs are not compared. On a difference, Connect closes the session before ActivateSession and fails with an error matching `ua.StatusBadSecurityChecksFailed`. A server that returns other endpoints in CreateSession than in GetEndpoints is refused, and so is, on a reconnect, a server whose endpoints changed since the client discovered them. `opcua.InsecureSkipDiscoveredEndpointsCheck()` restores the behaviour of v1.32.1.

### Added

- `opcua.DiscoveredEndpoints(endpoints)`: the endpoint list the client selected its endpoint from, compared with the ServerEndpoints of every CreateSession as above. It takes precedence over the `GetEndpoints` answer and serves endpoints that are copies or come from elsewhere. After a server certificate change the client compares with the endpoints it fetches again.
- `opcua.InsecureSkipDiscoveredEndpointsCheck()`: turns the comparison of the list off, wherever the list comes from. The comparison of the endpoint given to `SecurityFromEndpoint` stays.
- `jsonmsg.MaxCorrelationData` (4096): the longest CorrelationData, String PublisherId and String RequestorId the JSON decoder accepts. The UADP decoder uses the same bound.

### Fixed

- client: `ReadMulti`, `ReadValues`, `WriteValues` and `Node.Attributes` (and so `Node.Summary`) take a response only when it holds one result per operation of the request, in every chunk of a `ReadMulti`; a response with another number of results fails with an error matching `ua.StatusBadUnknownResponse`.
- server: GetEndpoints (Part 4 §5.4.4) and CreateSession (§5.6.2) select the endpoints of the URL the client named in the same way: the scheme and the host compared without regard to letter case, one trailing slash ignored, the path compared as it is; when no endpoint has that URL, both return all endpoints. A client that names a server with opc.wss or opc.https endpoints next to opc.tcp with another letter case for the host or with a trailing slash gets the same endpoints from both services, and so connects with the comparison above.
- pubsub JSON: a String PublisherId (of a NetworkMessage, a DataSetMessage, a metadata, status or action message) or a String RequestorId of more than 4096 bytes is a decode error, as in UADP.

---

## v1.32.1

**Date:** 2026-11-14
**Previous release:** v1.32.0

Bounds on the work and memory of decoding: Variant arrays, AMQP 1.0 messages, PubSub metadata, chunk reassembly and PKCS #12 files; limits on GDS query patterns and SecurityGroup key counts; and 32-bit builds that handle lengths, enumeration names and NodeSet2 integer attributes as 64-bit builds do. No API changes.

### Fixed

- UA Binary: a Variant array is never longer than the bytes that follow its length (every element takes at least one byte); a longer one is refused before it is allocated. The decoding of an array and of its ArrayDimensions stops at the first element that does not decode.
- UA Binary: the length of a String, ByteString or ExtensionObject body is compared with the remaining input as an unsigned number, so 32-bit builds take the same lengths as 64-bit builds. `ua.Buffer.ReadN` with a negative count fails with `io.ErrUnexpectedEOF`, as with more bytes than are left.
- server: the length at the start of a legacy encrypted user password is compared with the decrypted bytes as an unsigned number (`Bad_IdentityTokenInvalid` when they cannot hold it), and a MaxNotificationsPerPublish above the largest `int` of a 32-bit build is taken as that largest value, as on 64-bit builds.
- ua: the String method of an enumeration with an unsigned type gives `Type(n)` for every value that has no name on 32-bit builds too. `make gen` keeps this when it regenerates the methods.
- server: the NodeSet2 import reads the integer attributes ValueRank and the `Value` of a DataType field as 64-bit numbers, so 32-bit and 64-bit builds accept and refuse the same files.
- pubsub AMQP: the element counts of the nested lists, maps and arrays of an AMQP 1.0 message share one budget, the bytes of the message, so decoding allocates in proportion to the message size.
- GDS: the 4096-byte limit of a QueryApplications or QueryServers pattern is checked before the pattern is compiled, and consecutive `%` compile as one.
- pubsub JSON: a reader looks the field names of a DataSetMessage up in an index of its DataSetMetaData, built once for each DataSetMetaData, and the JSON decoder builds one index per DataSetMetaData of a NetworkMessage. A DataSetMetaData from the network (`ua-metadata`, or a UADP discovery announcement) with more than 65535 fields is a decode error.
- pubsub JSON: an unsigned integer of 2^64 or more in exponent or fraction notation is refused, as it is in plain notation.
- pubsub security: `KeyService.AddSecurityGroup` refuses a `MaxPastKeyCount` + `MaxFutureKeyCount` above 65534 with `Bad_InvalidArgument` before it generates keys, so the keys of a SecurityGroup fit the Keys array of one GetSecurityKeys result.
- pubsub UADP: the structure type cache of RawData fields keeps only the NodeIds that have a registered Go type.
- pubsub UADP: the decoder refuses a String PublisherId and a CorrelationData of more than 4096 bytes, and a `Reassembler` charges the first chunk of a message with its String PublisherId, String RequestorId and CorrelationData, which the message keeps while chunks are missing.
- uapolicy: `ParsePFX` charges a key derivation its iterations times the blocks of hash output it derives against the work limit, and refuses a PBMAC1 key length above the block size of its HMAC.

### Tests

- conformance/addrspace: `TestView_MapNamespace` serves `math.MaxInt` as its Go `int` value, where it served a constant that did not fit the `int` of a 32-bit build, so the package builds and its tests run on 32-bit builds.

### Notes

- v1.32.0 added `DomainNames []string` to `gdsserver.PendingRequest`, so values of the type can no longer be compared with `==` (the API check against v1.31.0 reports it). Code that compared them compares the fields it needs. Nothing in the code changes.

---

## v1.32.0

**Date:** 2026-11-13
**Previous release:** v1.31.0

Stricter server defaults and more limits, checks of session and certificate state, and the MessageNonce sequence of secured PubSub. Changes that need attention when upgrading: the server limits the operations per request to 32 by default, serves Node Management and Query only when enabled, serves a session only on its own SecureChannel, and a client checks the CreateSession ServerEndpoints against the endpoint it chose. This release also contains the fixes prepared as v1.31.1, which was not released.

### Added

- server: `WithOperationLimits(OperationalLimits)`. The server enforces the OperationLimits it publishes (Part 5 §6.3.11): a request with more operations than its limit fails with `Bad_TooManyOperations` (Part 4 §7.38). The default is 32 for every limit; a field set to 0 has no limit.
- server: `EnableNodeManagement()` to serve AddNodes, AddReferences, DeleteNodes and DeleteReferences, and the `NodeManagementAccessController` interface to authorize each operation; `RBACAccessController` implements it. Without the option they return `Bad_ServiceUnsupported`.
- server: `WithQuery(bool)` to serve QueryFirst and QueryNext. When enabled, Query applies the Browse, Read and AccessRestrictions checks of the nodes it returns.
- server: `WithMaxMonitoredItems` (default 100000), `WithMaxMonitoredItemsPerSubscription` (10000) and `WithMaxMonitoredItemsPerSession` (20000); CreateMonitoredItems beyond them fails with `Bad_TooManyMonitoredItems`.
- server: `WithMaxBrowseContinuationPoints` (default 10) and `WithMaxQueryContinuationPoints` (default 5) per session.
- `ua.MaxBinaryNestingDepth` (100): the nesting depth of UA Binary values.
- `uapolicy.VerifyCertificateChains`: the verified chains of a certificate.
- `gdsserver.PendingRequest.DomainNames`: the host names a pending certificate request will be issued for.
- pubsub: `WithNonceSequencePerToken`, `Counters.NonceSequenceDiscards` and `uadp.EncodeOptions.NextNonceSequenceForToken`.

### Changed

- server: Node Management and Query are off by default (see Added). Servers that offer them call `EnableNodeManagement()` or `WithQuery(true)`. With Node Management on and no `NodeManagementAccessController`, clients cannot change namespace 0.
- server: a request carrying the AuthenticationToken of a session on another SecureChannel fails with `Bad_SecureChannelIdInvalid` (Part 4 §5.7.3), CloseSession included. The first ActivateSession has to come over the channel of CreateSession; a later one moves the session to a new channel when that channel has the same security policy, mode and client certificate and the user is the same (`Bad_IdentityChangeNotSupported` otherwise, §5.7.3.1). A client that reconnects keeps its session as before. On opc.https and UA JSON over opc.wss a session is tied to its security policy.
- server: an X.509 user token policy on an endpoint with security None names a SecurityPolicy (Part 4 §7.40.5): the enabled RSA policy with the highest SecurityLevel, else the highest ECC one. When only None is enabled, no X.509 user token is offered. An X.509 token whose policy is None is rejected with `Bad_IdentityTokenRejected`.
- server: an LDS registration over a channel without a client certificate (opc.https, UA JSON over opc.wss) needs `LDSAllowInsecureRegistration`, also with `LDSSkipServerURICheck`.
- server: HistoryRead and HistoryUpdate of data are authorized per node, as Read and Write are: the AccessController, AccessRestrictions and the HistoryRead/HistoryWrite bits of AccessLevel. CreateMonitoredItems on a data item applies the checks of Read.
- server: NodeSet2 variables without AccessLevel are CurrentRead, the schema default, and the Server object's own variables are CurrentRead; before, clients could write them.
- server: `Node.SetAttribute` no longer refuses a Value on AccessLevel, so server code can update read-only values. Client writes and `NodeNameSpace.SetAttribute` are checked as before.
- server: the PubSub configuration methods check their TargetVariables and PublishedVariables against the calling session, target attributes other than Value obey WriteMask and DataType, and under `RBACAccessController` the methods need ConfigureAdmin. Password and secret ConnectionProperties read as null in the address space.
- server: Republish and the acknowledgements of a Publish name subscriptions of the calling session only; others fail with `Bad_SubscriptionIdInvalid`.
- server: Browse and Query continuation points belong to their session, are limited per session (`Bad_NoContinuationPoints`), expire after 10 minutes without use and are released with the session.
- server: event monitored items with QueueSize 0 get a queue of 1000 (was 1), at most 10000. A full queue discards an event as its DiscardOldest says and marks the place with an EventQueueOverflowEventType event (Part 4 §5.12.1.5). Events count against MaxNotificationsPerPublish. `EmitEvent` and `EmitBaseEvent` never block; their wait argument has no effect.
- server: a ContentFilter or EventFilter with more than 256 elements is refused.
- client: CreateSession compares the ServerEndpoints of the response with the endpoint given to `SecurityFromEndpoint` (Part 4 §5.6.2): application URI, security policy and mode, SecurityLevel, transport profile and user token policies. A mismatch fails the connection with `Bad_SecurityChecksFailed` and closes the session. An EndpointDescription built by hand has to match the server's.
- UA Binary values nested deeper than 100 Variant, DataValue, DiagnosticInfo and ExtensionObject levels fail to decode and encode with `Bad_EncodingLimitsExceeded`, as in the JSON and XML codecs.
- uasc: a SecureChannel holds the chunks of at most 16 incomplete messages, and at most twice the largest message it accepts; beyond that the connection is closed with `Bad_TcpMessageTooLarge`.
- uacp: a connection accepted by `uacp.Listener` that does not send OpenSecureChannel within 10 s of the HEL/ACK is closed.
- GDS: the host names of a certificate are fixed when the request is made, from the request or the DiscoveryUrls of the application at that time. DiscoveryUrls with wildcard hosts are refused with `Bad_InvalidArgument`. Requests stored by an earlier version keep the DomainNames they stored.
- Push management: the revocation of issuers is checked along the verified certificate chains.
- Certificate chains with Ed448 signatures: the search for a path verifies at most 100 signatures and looks at at most 10000 candidates; duplicate intermediates are ignored.
- pubsub: secured UADP messages (PubSub-Aes128-CTR, PubSub-Aes256-CTR) whose MessageNonce sequence number is not newer than the last one of their sender and SecurityTokenId are ignored (Part 14 §7.2.3, Table 156): DataSetMessages, chunks, and Action requests and responses. They count as `NonceSequenceDiscards`. A publisher restarted on the same token is taken again after twice the MessageReceiveTimeout, or with `WithNonceSequencePerToken` at the next token.
- pubsub: senders start the MessageNonce sequence at 1 for every SecurityTokenId (Table 156); before it never started over.
- pubsub: a DataSetMessage sequence number a quarter of the number space or more ahead is ignored (`SequenceDiscards`) instead of resynchronising; `SequenceResyncs` counts resynchronisations after a sender's record expired. Reader sequence records expire after twice (was once) the MessageReceiveTimeout.
- pubsub: reassembly discards a message whose chunks conflict, or whose GroupHeader numbers differ between chunks, and keys chunks by SecurityTokenId.

### Fixed

- server: an OpenSecureChannel refused for an untrusted client certificate is reported to the `SessionObserver` and audited before the client receives the Error message. Before, the client could see the refusal first.
- A decrypted chunk whose padding size exceeds its length fails with `Bad_SecurityChecksFailed` instead of panicking. A panic on the client's receive goroutine ends the channel, and its pending requests fail with `Bad_InternalError`, instead of ending the process.
- server: the session limit of v1.31.0 (`WithMaxSessions`, 100 by default) filled up with sessions their clients had left behind. A client that loses its connection cannot close its session, which then stays until its session timeout (up to 30 minutes), so on an unreliable network the server soon refused every new client with `Bad_TooManySessions`. A full server now closes the session whose secure channel has been gone longest to make room, as `SessionClosedByServer` for the `SessionObserver` and an audit event of a terminated session. A session on an open channel is never closed for it, so a client that can create sessions cannot push others out. opc.https and UA JSON over opc.wss have no connection that closes, so there an abandoned session cannot be told from an idle one: a full server closes the one unused longest once it has been unused for 30 s, after the sessions of closed channels. A client that keeps such a session sends Publish requests, or reads to keep a session without subscriptions alive, more often than that. A client that comes back to a closed session gets `Bad_SessionIdInvalid` and creates a new one.
- client: a client that gave up on its session after a fault created a new one without closing the old one, which the server kept until its timeout. It now closes it first (best effort, keeping the subscriptions for the transfer to the new session, Part 4 §5.6.4). A server that refuses the new session with `Bad_TooManySessions` is asked again after a wait that starts at `ReconnectInterval` and doubles up to 30 s, instead of every `ReconnectInterval`.
- server: closing a session took time quadratic in the number of sessions with diagnostics, because removing a reference compared NodeIds through their strings, and the type and summary nodes reference every session's diagnostics. With many clients coming and going, the one goroutine that handles all requests fell behind and the requests of other clients waited. `ua.NodeID.Equal` now compares the fields without allocating and gives the same answer as before. The alarm chaos test, whose clients connect again every round, ran 260 to 300 s on v1.30.0 and runs about 50 s now (race detector, 30 s of faults).
- The client's MQTT transport kept a long reconnect backoff after it had connected again. The backoff only started over after a connection that lasted `MaxReconnectDelay` (30 s, which the PubSub transport does not change), so under repeated faults it grew to its maximum, and one DISCONNECT from the broker (Server busy, Keep Alive timeout, ...) or a broker outage of a fraction of a second then kept the client away for 24 to 36 s. A PubSub subscriber with a persistent session missed its data for that long while the broker queued it. The backoff of failed connection attempts now starts over once the client is connected, as it did before v1.9.1. The wait after a DISCONNECT has a backoff of its own: it grows while the connections last shorter than it and starts over after one that lasted longer, so two clients with one client identifier still back off instead of taking the session from each other in a tight loop (the reason for the v1.9.1 change), and so does a client a broker disconnects right after every CONNACK.

---

## v1.31.0

**Date:** 2026-11-03
**Previous release:** v1.30.0

Findings of a static analysis review: defects, limits that were only kept by a check elsewhere and are now checked where the value is converted, and server limits that were missing. Three changes need attention when upgrading: the server limits sessions and subscriptions, clients can write attributes other than Value only where the node's WriteMask allows it, and both sides keep to the message size and chunk count the peer announced.

### Added

- server: `WithMaxSessions` (default 100), `WithMaxSubscriptions` (default 1024, all sessions) and `WithMaxSubscriptionsPerSession` (default 64), the defaults of open62541. They are published as ServerCapabilities `MaxSessions`, `MaxSubscriptions` and `MaxSubscriptionsPerSession` (Part 5 §6.3.2). Before, the number of sessions and subscriptions was unbounded, and a client that never activated its sessions could fill memory.
- `uacp.Conn.PeerMaxMessageSize` and `PeerMaxChunkCount`: the limits the peer announced for what it receives.
- `message.PublisherID.Validate`: checks the type and that a numeric PublisherId fits it. `uadp.Encode` and the PubSub configuration use it; `PublisherID.Variant` still truncates, so call `Validate` first.

### Changed

- server: CreateSession fails with `Bad_TooManySessions` (Part 4 §5.6.2) once the server keeps `WithMaxSessions` sessions, activated or not; a closed or timed-out session frees its place. CreateSubscription fails with `Bad_TooManySubscriptions` (§5.13.2) at the server-wide or the per-session limit. TransferSubscriptions answers `Bad_TooManySubscriptions` for a subscription that would take the session past its limit and leaves it where it was.
- server: the Write service enforces the WriteMask of a node for every attribute other than Value (Part 3 §5.2.7, §8.60). Without its bit, a write is `Bad_NotWritable`; a UserWriteMask on the node narrows it further (`Bad_UserAccessDenied`, §5.2.8). Nodes built with the Go API have no WriteMask, so clients can write only their Value, as in UA-.NETStandard and open62541. Before, a client could overwrite NodeClass, BrowseName, EventNotifier, DataType and the others with any value. To open DisplayName, Description and the others, set `ua.AttributeIDWriteMask` (UInt32) on the node; a custom `NameSpace` returns it from `Attribute`. NodeSet2 imports keep their WriteMask, and AddNodes now keeps the WriteMask and UserWriteMask the client sends. NodeId and NodeClass are never writable; UserRolePermissions is `Bad_NotWritable`, and an unknown AttributeId is `Bad_AttributeIdInvalid`.
- uasc: the client sends no request above the MaxMessageSize or MaxChunkCount of the server's Acknowledge (Part 6 §7.1.2.4) and fails it with `ErrMessageTooLarge` and `Bad_RequestTooLarge`. The server aborts a response above the limits of the client's Hello (§7.1.2.3) with an abort chunk carrying `Bad_ResponseTooLarge`, so the client gets that status at once and the channel stays open. Before, the server sent the response and the client discarded it with `ErrTooManyChunks` or `ErrMessageTooLarge`.
- The client's `MaxMessageSize` and `MaxChunkCount` options cap what it accepts even if the server announces more. Left at 0, the client takes the server's limits, or 512 chunks and 2 MiB when the server has none, as before; a server that announces MaxUint32 no longer raises them. With default settings nothing changes on the wire.
- server: `NodeNameSpace.SetAttribute` applies AccessLevel only to the Value attribute (Part 3 §5.6.2). Before, a read-only Value also made the node's other attributes read-only.
- `server.DataValueFromValue` and the server's own values encode a Go `int` outside the Int32 range as an Int64. Before, it was truncated to an Int32.
- `server.Server.AddNamespace` refuses a namespace beyond the 65536 that a UInt16 NamespaceIndex can address (Part 3 §8.2.2): it logs an error and returns -1. A NodeSet2 import that would pass that limit fails before it adds a namespace.
- The PubSub configuration refuses a PublishedDataSet with more than 65535 fields (Part 14 §7.2.4.5: FieldCount and the field index are UInt16). Before, the key frame failed to encode, but the delta frames after it went out with wrapped field indexes. `jsonmsg.DecodeOptions.MaxFields` is capped at 65535 for the same reason.
- `uadp.Encode` refuses a chunk with no ChunkData or ChunkData beyond TotalSize, as the decoder does, and a PublisherId wider than its type.
- `opc.https` responses carry `X-Content-Type-Options: nosniff`.

### Fixed

- server: a write of an attribute other than Value with a value of the wrong DataType (a String for EventNotifier, an Int32 for NodeClass) is refused with `Bad_TypeMismatch` instead of being stored. A write of the Value of a `MapNamespace` key with no value returns `Bad_TypeMismatch` instead of dereferencing a nil Variant.
- The client's AMQP transport read a broker's incoming window or link credit of 2^31 or more, MaxUint32 for "unlimited" among them, as negative and stopped sending (AMQP 1.0 §2.5.6, §2.6.7: they are counts, not serial numbers). PubSub publishing over such a broker stalled.
- The client's MQTT transport wrote a client identifier, user name, password or will payload over 65535 bytes with a wrapped two-byte length (MQTT §1.5.4, §1.5.6), and the broker read its tail as the following fields. `Dial` and the encoder now refuse it.
- `Client.NodeFromQualifiedPath` accepted a namespace index above 65535 ("70000:Name"), which its documentation excludes, and addressed namespace 4464. It now refuses it.
- server: a DataType whose numeric id ends in the byte of a built-in number (DiagnosticsLevel i=19723, ContinuationPoint i=521, ...) counted as numeric, so an absolute or percent deadband on such a Variable was accepted instead of `Bad_FilterNotAllowed` (Part 4 §7.22.2).
- server: an event filter's BitwiseAnd and BitwiseOr with a UInt64 operand returned an Int64, so results of 2^63 and above compared as negative (Part 4 §7.4.3: the result has the size of the larger operand). They now return a UInt64.
- server: a NodeSet2 file with an AccessLevel or UserAccessLevel above 255 or a ValueRank outside Int32 had the value truncated; an AccessLevel of 259 became CurrentRead|CurrentWrite. Such values are now skipped with a warning. An EventNotifier stored as an Int32 or UInt32 outside 0..255 reads as 0.
- uasc: a server or `uacp.Listener` configured with MaxChunkCount or MaxMessageSize 0, which Part 6 §7.1.2 defines as no limit, refused every message of more than one chunk, or every message. Zero now means no limit.
- uasc: after a message was refused for too many chunks or bytes, its remaining chunks were collected again and merged with its final chunk into a message of their own. They are now dropped up to the final chunk.
- uasc: a message of many chunks is refused with `ErrMessageTooLarge` as soon as its chunks pass MaxMessageSize, not after all of them are collected. Message sizes are compared without truncation, a chunk that cannot fit the UInt32 MessageSize is refused on send, and uacp compares the send size before converting it.
- ua: a multi-dimensional array whose element count passes Int32, an ExtensionObject body over 2 GiB, and an unsigned enumeration or option set value above MaxInt64 in JSON and XML were encoded with wrapped or negative lengths or values. The first two now fail with an encoding error; the third is written and read as an unsigned number.
- `Node.NodeClass` refuses a NodeClass outside UInt32 from a server instead of truncating it. Session `Lifetime` and the request TimeoutHint are clamped to the UInt32 milliseconds they are sent in.
- PubSub: received RawData with a zero dimension in a multi-dimensional array or a dimension above Int32 is refused in the UADP decoder. The MQTT transport compares a MaximumPacketSize property above 2^31 correctly on 32-bit platforms.
- Examples: `examples/crypto` wrote the generated private key world-readable (0644), now 0600; three example servers wrote their certificate and key with mode 0, so they could not read them back. The PubSub and translate examples refuse a PublisherId or namespace flag outside UInt16 instead of truncating it.

---

## v1.30.0

**Date:** 2026-11-02
**Previous release:** v1.29.5

### Added

- `server.WithSessionObserver` and `server.SessionObserver`: the application is told about client connections (`OnConnectionOpened`, `OnConnectionClosed` with the duration) and sessions (`OnSessionActivated`, `OnSessionClosed` with the reason `SessionClosedByClient`, `SessionTimedOut` or `SessionClosedByServer`) where they happen, with the session name, the client's ApplicationDescription, the endpoint, the client's address, the security and the user (`SessionInfo`). Before, a server could only find out about its clients by polling the session diagnostics or parsing its log. `server.BaseSessionObserver` implements the interface with no-op methods for embedding.
- `SessionObserver.OnRejected` and `server.Rejection`: the observer is also told about the requests the server refused: an OpenSecureChannel (an untrusted client certificate), a CreateSession, an ActivateSession (a wrong password, a token type no endpoint offers), with the status, the client's address, the security, the client certificate and, for the sessions, the session name and the identity the client tried.
- Security audit events (Part 4 §6.5.5, §6.5.6; Part 5 §6.4): with `WithAuditing(true)` the server reports AuditOpenSecureChannelEventType (opened channels and every failed OpenSecureChannel), AuditChannelEventType (CloseSecureChannel), AuditCreateSessionEventType and AuditActivateSessionEventType (every call, refused ones too), AuditSessionEventType (`Session/CloseSession`, `Session/Timeout`, `Session/Terminated`) and the AuditCertificateEventType subtypes of a refused certificate, which the failed AuditOpenSecureChannelEventType names in CertificateErrorEventId. The user identity token of AuditActivateSessionEventType carries no password or issued token data. Before, only the condition methods, the GDS and `ReportAuditEvent` raised audit events.
- `uasc.Config.OpenSecureChannelHook`: a server channel reports every OpenSecureChannel request it handled and the status it answered with.

### Changed

- `Session.Identity()` (and `MethodCaller.Identity`) no longer carry the password of a UserNameIdentityToken: the session does not keep it. The doc comment said the password was still encrypted; it was the clear text. The `RoleMapper` still gets the token with the password.

### Fixed

- server: a rejected ActivateSession changed the user identity of the session to the one it rejected (Part 4 §5.6.3 leaves the session as it was). A client of an activated session that sent ActivateSession with another user's name and a wrong password got `Bad_UserAccessDenied`, but the session then reported that user in `Session.Identity()`, which an `AccessController` may decide on, and counted as that user's session for TransferSubscriptions. The roles were not affected. The session now takes an identity only once it has been accepted.
- server: ActivateSession accepted every user token type, also those no endpoint offers (Part 4 §5.6.3: the EndpointDescription says which UserIdentityTokens the server accepts). A server that offers only user names let in anonymous clients, and one that offers user names only on secured endpoints accepted a clear text password over a None channel. A token type is now accepted only if an endpoint of the client's channel (same security policy and mode; opc.https and opcua+uajson for their virtual channels) offers it, else `Bad_IdentityTokenRejected`. A null or empty token counts as anonymous, as Part 4 says; before, it kept the identity of the previous activation. A token that is no user identity token is `Bad_IdentityTokenInvalid`.

---

## v1.29.5

**Date:** 2026-11-02
**Previous release:** v1.29.4

### Fixed

- HistoryUpdate DeleteEventDetails answers an EventId without an event with `Bad_NoEntryExists` (Part 11 §6.2.2), as UA-.NETStandard does, not `Bad_NoData`. When no event matches any of the EventIds, the node status is `Bad_NoData` (§6.9.7.2). A client that tests for `Bad_NoData` per operation has to test for `Bad_NoEntryExists`.
- With a client certificate trust list, CreateSession on a channel with SecurityPolicy None refused a client that sent a certificate the list does not trust (`Bad_SecurityChecksFailed`). The server now ignores that certificate, as Part 4 §5.7.2.2 says; `Session.ClientCertificate` is nil on such a session. The node-opcua client sends its certificate there.
- The UserName token policies of opc.https endpoints, and of opc.wss None endpoints, name the security policy that encrypts the password (Part 6 §7.4.1): a secured opc.https endpoint its own, a None endpoint the strongest enabled RSA policy whose certificate it carries (Part 4 §7.41). The password no longer goes in clear text inside TLS when such a policy is enabled, and the UA-.NETStandard client, which refused to send it (`Bad_SecurityChecksFailed`), can log in. Without an enabled RSA policy, and on opc.tcp, nothing changes.
- A value a client writes gets the time the server received it as its SourceTimestamp (Part 4 §7.11.3), and the PubSub publisher stamps the ServerTimestamp of a value it samples, as a Read does (§7.11.4). Before, a written value had neither: a Read with TimestampsToReturn Source returned no timestamp, and a PubSub DataSetMessage left out the timestamps its DataSetFieldContentMask selects. With the trigger StatusValueTimestamp and no deadband, a write of the same value is now a data change: its SourceTimestamp changes.

---

## v1.29.4

**Date:** 2026-11-02
**Previous release:** v1.29.3

### Fixed

- A server no longer refuses a Hello whose EndpointUrl names another port than the one it listens on with `BadTcpEndpointUrlInvalid`. A server behind a published port or a proxy could not be reached (`docker run -p 5000:4840`). The scheme, host and path are still compared.
- A Read or Write that the AccessLevel of a node rules out now answers `BadNotReadable` or `BadNotWritable` (Part 4). `BadUserAccessDenied` remains for what only the UserAccessLevel or the access controller rules out. A client that tests for `BadUserAccessDenied` on such a node has to test for the new status.

### Added

- `server.Node.AccessStatus`, the status of a read or write of the node.

---

## v1.29.3

**Date:** 2026-11-01
**Previous release:** v1.29.2

### Security

- A TLS client certificate removed from the DefaultHttpsGroup trust list could still connect to `opc.https` and `opc.wss` endpoints by resuming a TLS session saved while it was trusted, with `HTTPSClientCertificates` set to verify or require. The trust list is now checked on every connection. Affects v1.18.0 to v1.29.2. See advisory GHSA-5mpv-gmwr-mmh5.

### Changed

- With `HTTPSClientCertificates` set to verify or require, the check runs in `tls.Config.VerifyConnection`. A `VerifyConnection` in the given TLS configuration still runs, after the trust list.

---

## v1.29.2

**Date:** 2026-10-31
**Previous release:** v1.29.1

### Changed

- Tests, CI and documents only. `make coverage-gate` is now `make coverage-pkg-check`, and `make examples` writes to `bin/`.

---

## v1.29.1

**Date:** 2026-10-31
**Previous release:** v1.29.0

### Changed

- Compiled binaries are removed from the repository and its history. Library code is unchanged from v1.29.0. Tags from before this release were rewritten, so GitHub now serves different module contents for 13 of them, and `GOPRIVATE` builds that pin one of those versions fail their `go.sum` check; move to this release.

---

## v1.29.0

**Date:** 2026-10-30
**Previous release:** v1.28.0

### Summary

Secure defaults. A client and a server run without message security only when asked to by name, and a client trusts only the certificates it is given. **This release breaks callers that relied on the old defaults.** Go libraries in this organisation stay on v0 or v1, so it ships as a minor version (otfabric/engineering ADR-0010).

### Breaking

- **`NewClient` refuses a client without message security** over opc.tcp (`errors.ErrInsecureNotAllowed`), however policy None was reached: no options, `SecurityPolicy("None")`, or a None endpoint given to `SecurityFromEndpoint`. Add `opcua.InsecureNoSecurity()` to opt in.
- **A server that presents no certificate is refused** under Sign and SignAndEncrypt (`errors.ErrNoCertificate`), also on reverse connect. It was accepted.
- **Server certificates are validated against `TrustedCertificates` only.** The system CA pool is no longer used (Part 4 §6.1.3). A client using message security needs `TrustedCertificates`, or `InsecureSkipVerify` for development.

- **`Server.Start` refuses to offer no message security** (`errors.ErrInsecureNotAllowed`): a server with no security configured, or with `EnableSecurity("None", …)`, needs `server.InsecureNoSecurity()`. A secure-only server still answers the discovery services.

### Unchanged

Policy None stays supported. `GetEndpoints`, `FindServers`, `FindServersOnNetwork` and `DiscoverServers` need no opt-in, and neither do `opc.https` and `opc.wss`, which TLS secures.

### Added

- `opcua.InsecureNoSecurity()`, `server.InsecureNoSecurity()`, `errors.ErrInsecureNotAllowed`.

---

## v1.28.0

**Date:** 2026-10-26
**Previous release:** v1.27.0

### Summary

References are removed as they are added, on both ends, and the NodeSet importer and the node management services keep both ends, ReferenceTypes of every namespace and Part 4 §5.7 to the letter.

### Fixed

- **server: `Node.RemoveRef` removes both ends of a reference (behaviour change).** v1.26.1 made `AddRef` record a reference on both ends, but `RemoveRef` removed the end it was called on only, so the target kept an inverse reference to a node that no longer had the forward one. It now removes both, whichever end it is called on, and reports whether either end held it; a reference of a node to itself loses both directions. The other end is found through the server of the node's namespace: a node that was not added to a namespace, or a target on another server (ServerIndex != 0), loses the called end only. Code that removed the inverse by hand keeps working (the second call reports false). The matching now compares the ReferenceType NodeId with its namespace, and the ServerIndex of the target.
- **server: the NodeSet importer records references like `AddRef`.** A reference already in the address space (from an earlier import of the same or another nodeset, or from `AddRef`) is no longer added a second time. A symmetric ReferenceType (Part 3 §5.3.3.2) now has its other end too: the target of a symmetric reference declared on one node did not see it in any browse direction; one declared forward on both nodes is one reference. A ReferenceType of a namespace other than 0 keeps its namespace: `ns=2;i=5001` was stored as `i=5001`.
- **server: AddReferences (Part 4 §5.7.3)** keeps the namespace of the ReferenceType (it was truncated to namespace 0 as in the importer), answers `Bad_ReferenceTypeIdInvalid` for a ReferenceTypeId that is not a ReferenceType node and `Bad_DuplicateReferenceNotAllowed` for a reference that exists, also when the request names it from its other end (it answered Good and added nothing).
- **server: DeleteNodes honours `DeleteTargetReferences` (Part 4 §5.7.4)**: the references of which the deleted node is the target are removed from their source nodes too; without it they stay, as before. DeleteReferences removes the target's end only with `DeleteBidirectional`, as before.

---

## v1.27.0

**Date:** 2026-10-26
**Previous release:** v1.26.1

### Summary

`PubSub.Ready` waits until the transports of a started PubSub runtime are open and subscribed, so that an application knows when a message sent to it is received.

### Added

- **pubsub: `PubSub.Ready(ctx)`.** `Start` opens the transports of the connections in the background, so a reader could miss a message sent right after `Start` returned: a one-shot publish, a chunked message, a discovery probe or answer (as `opcuactl` tests on Linux showed, 1 in about 30 runs). `Ready` waits until every running connection has opened its transport and made its first subscriptions (its readers, its discovery listener, its Action requests and responses). A subscription that failed is retried in the background and shows in the connection's Status; an unreachable broker keeps `Ready` waiting until its context ends. It returns `ErrClosed` on a closed runtime and the new `ErrNotRunning` on one that is not started or stops while waiting.

### Fixed

- **interop: a one-shot adapter client that stalls without output is retried once**, as the stdin adapter commands already were; the run error is reported with the output (test harness only).

---

## v1.26.1

**Date:** 2026-10-26
**Previous release:** v1.26.0

### Summary

Fixes found by the opcuactl test coverage pass: the client browse helpers report a Bad browse status instead of an empty result, and two address space fixes in the server.

### Fixed

- **client: the browse helpers return a Bad BrowseResult StatusCode as the error (behaviour change).** `Node.References`, `Node.Children`, `Node.ReferencedNodes`, `Node.BrowseAll`, `Client.BrowseAll`, `Node.TypeDefinition`, `Node.Walk` / `WalkLimit` / `WalkLimitDedup`, `Node.BrowseWithDepth` and `Client.MethodArguments` ignored the StatusCode of the Browse and BrowseNext results, so browsing an unknown node returned an empty list and a nil error. A Bad result status (Part 4 §5.8.2.2, §5.8.3.2: `Bad_NodeIdUnknown`, `Bad_ViewIdUnknown`, `Bad_ReferenceTypeIdInvalid`, `Bad_BrowseDirectionInvalid`, `Bad_ContinuationPointInvalid`, ...) is now the error, a `ua.StatusCode` as the other helpers return it: **callers that browsed an unknown node and got `(nil, nil)` now get `ua.StatusBadNodeIDUnknown`**, `TypeDefinition` of an unknown node included (a known node without a type definition is still `(nil, nil)`). Good and Uncertain results return their references as before. The recursive helpers yield references to nodes of other servers (ServerIndex != 0) without descending into them. The GDS client still falls back to the standard method NodeId when the object cannot be browsed.
- **server: the HistoricalEventFilter Property gets a proper NodeId.** `Server.EnableEventHistory` built its NodeId from the whole NodeId of the notifier, so the Property of `ns=1;s=Demo` was `ns=1;s=ns=1;s=Demo/HistoricalEventFilter`. It is now `<id>.HistoricalEventFilter` in the namespace of the notifier, as the argument Properties of `SetMethodArguments`: `ns=1;s=Demo.HistoricalEventFilter`, `ns=2;s=i=7001.HistoricalEventFilter` for a numeric notifier (Part 11 §5.4.2). Clients that found the Property by browsing (BrowseName `HistoricalEventFilter`) are unaffected; a hard-coded old NodeId must be updated.
- **server: `Node.AddRef` records both ends of a reference (behaviour change).** `parent.AddRef(child, rt, true)` stored the reference on `parent` only, so a node linked with one `AddRef` — as the documentation and examples show, e.g. an Object under the Objects folder with Organizes — had no inverse reference: Browse with BrowseDirection Inverse or Both did not return its parent (Part 3 §7.1, Part 4 §5.8.2). The AddNodes and AddReferences services had the same gap. `AddRef` now also gives `o` the opposite direction to `n`; adding a reference both ends hold already (also from the other end, as code that added the inverse by hand does) does not duplicate it. Browsing a node Inverse or Both, and the inverse of type nodes (HasTypeDefinition), may now return references it did not before. `NodeNameSpace.DeleteNode` removes the inverse ends of the deleted node's forward references from their targets; `RemoveRef` still removes one end. The NodeSet importer is unchanged (it derives the directions itself). `Node.DataType` no longer panics on a DataType attribute set as a `*ua.NodeID`.
- **server: Browse of a node in an unknown namespace is `Bad_NodeIdUnknown`** (Part 4 §5.8.2.2), not the bare `Bad` status.

---

## v1.26.0

**Date:** 2026-10-25
**Previous release:** v1.25.0

### Summary

Historical events in the server (Part 11 §5.4, §6.5.2, §6.9.4, §6.9.7): a notifier made a HistoricalEventNode with `Server.EnableEventHistory` keeps the events reported on it in the history provider, the default `*Historian` included, and serves HistoryRead `ReadEventDetails` and HistoryUpdate `UpdateEventDetails` / `DeleteEventDetails`. The client's `HistoryReadEvent`, `HistoryUpdateEvents` and `HistoryDeleteEvents` work against it unchanged. New client helpers page through event history (`ReadEventHistory`, `ReadEventHistoryAll`) and release continuation points (`HistoryReleaseContinuationPoints`); the value helpers `ReadHistory` / `ReadHistoryAll` now page and release the same way.

### Added

- **Event history.** An Object or View whose EventNotifier has the HistoryRead bit (Part 3 §5.4, Part 11 §5.4.4) is a HistoricalEventNode: the events reported on it go to the `EventHistoryProvider` of the server — `EmitBaseEvent`, conditions and audit events, also those reported on the Server object and on the other notifiers of an event, as its event items receive them.
  - `Server.EnableEventHistory(notifier, EventHistoryOptions{Writable, Filter})` sets SubscribeToEvents | HistoryRead (| HistoryWrite) and the HistoricalEventFilter Property (Part 11 §5.4.2): its WhereClause selects the events stored, its SelectClauses the fields. Without a filter whole events are stored.
  - `*Historian.EnableEvents(notifier, maxEvents)` keeps up to `maxEvents` events per notifier (default 1000), ordered by Time; a full history drops its oldest event. `RecordEvent` with `NewHistoricalEvent` seeds it.
- **HistoryRead `ReadEventDetails`** (and `ReadEventDetails2` without ReadModified): the time range and its direction (Part 11 §6.5.2.2), `NumValuesPerNode` counting the events the WhereClause passes, the SelectClauses as the fields (`Bad_NoData` for a field the history does not store, null for one the event does not have), `Good_NoData`, session-bound continuation points that resume after the last event returned, so pages stay consistent while events are added or deleted. Fewer than two of NumValuesPerNode / StartTime / EndTime is the service result `Bad_HistoryOperationInvalid`, a filter without SelectClauses `Bad_EventFilterInvalid`. Audit events go to the sessions an `EventAccessController` allows.
- **HistoryUpdate `UpdateEventDetails`** (insert, replace, update; events matched by EventId) **and `DeleteEventDetails`**, with a result per event: `Good_EntryInserted`, `Good_EntryReplaced`, `Bad_EntryExists`, `Bad_NoEntryExists`, `Good_DataIgnored`, `Bad_TypeDefinitionInvalid`, `Bad_SourceNodeIdInvalid`, `Bad_OutOfRange`; `Bad_NoData` for an unknown EventId to delete; `Bad_NotWritable` without the HistoryWrite bit.
- **HistoryServerCapabilities** report what the provider of `SetHistorian` implements: AccessHistoryEventsCapability, Insert/Replace/Update/DeleteEventCapability, and the data capabilities, which were all false before.
- `MaxNodesPerHistoryReadEvents` and `MaxNodesPerHistoryUpdateEvents` are enforced (`Bad_TooManyOperations`).
- **`Node.SetMethodArguments(in, out []*ua.Argument)`** gives a Method node its InputArguments and OutputArguments Properties (Part 3 §5.7: PropertyType, DataType Argument, ValueRank 1, HasProperty) in the namespace of the method, which callers built by hand with `NewNode`. `Client.MethodArguments` reads them and the Call service checks the input arguments against them. The method_server example uses it.
- **client: event history helpers.** `Client.ReadEventHistory(ctx, nodeID, start, end, filter, maxEvents)` returns the field lists of the events of a HistoricalEventNode, following continuation points up to `maxEvents` (0: the whole range); `Client.ReadEventHistoryAll(ctx, nodeID, start, end, filter, pageSize)` is its `iter.Seq2`, with `pageSize` as the NumValuesPerNode of each call. A start after the end reads newest first (Part 11 §6.5.2); `Good_NoData` is an empty result, a Bad status of the node the error (a `ua.StatusCode`). A continuation point the server still holds when a read is truncated, the consumer stops early or `ctx` is done is released (the iteration then ends with `ctx.Err()`).
- **client: `Client.HistoryReleaseContinuationPoints(ctx, details, nodes...)`** releases the continuation points of HistoryRead calls the caller does not continue (`releaseContinuationPoints`, Part 4 §5.10.3) and returns the status of each node, `Bad_ContinuationPointInvalid` for one that is unknown, used, released or of another session. Callers no longer build the `HistoryReadRequest` by hand.
- **ua: `EventFilterBuilder.SelectPaths` and `FieldPath` take `ns:Name` segments**, e.g. `2:Temperature` or `AckedState/2:Note`, as BrowseNames of that namespace, as QualifiedNames are written elsewhere; plain segments stay namespace 0 (`0:Name` for a namespace 0 name that itself starts with digits and a colon).
- API: `server.EventHistoryProvider`, `EventHistoryUpdater`, `EventHistoryDeleter`, `HistoricalEvent`, `NewHistoricalEvent`, `EventHistoryOptions`, `Server.EnableEventHistory`, `Historian.EnableEvents` / `EventsEnabled` / `RecordEvent` / `ReadEvents` / `UpdateEvents` / `DeleteEvents`.

### Changed

- **server: the normal close of a secure channel is logged at Info, not Warn.** A client's CloseSecureChannel, the peer closing its connection and the server shutting down are the expected end of a channel, logged at the level its opening is ("secure channel closed", "context done, closing secure channel"). Protocol, decode and send errors stay Warn / Error.
- **server: `NewVariableNode` gives the DataType of its value and a BrowseName in its own namespace.** The DataType attribute was the VariableNode ObjectType (i=267, read back as the type of the current value) and the BrowseName was in namespace 0. The DataType is now that of the initial value (Part 3 §5.6.2): the built-in type of its Variant (`float64` → Double, `int` → Int32, `[]string` → String), the DataType of a namespace 0 structure, Structure for other structures, BaseDataType for nil; the new ValueRank attribute is Scalar (-1), the number of array dimensions (with ArrayDimensions 0) or Any (-2) for nil. A `ValueFunc` keeps a DataType derived from the value on each read, with ValueRank Any. `NewFolderNode` also puts the BrowseName in the namespace of the node, and AddNodes keeps the namespace of the requested BrowseName. Attributes set with `SetAttribute` override these as before; code that compared a BrowseName of such a node with namespace 0, or formatted it with `Variant.String()` (now `2:Name`), needs the namespace.

### Fixed

- **client: `ReadHistory` and `ReadHistoryAll` handle paging and `Good_NoData` as documented.** `ReadHistory` returned only the first page of a server that pages (its documentation promises up to `maxValues` values, all of them for 0) and left the continuation point open on the server; it now follows continuation points and releases the one of a truncated read. `ReadHistoryAll` left the continuation point open when the loop broke early; it now releases it, also when `ctx` is done between pages. Both returned `Good_NoData` (an empty range on some servers) and a Good result without history as errors; they are now an empty result. Only a Bad status of the node is an error.

- **server: `SetHistorian` while the server runs is race free.** The provider was read by the History services without synchronisation.
- **server: a condition keeps the history bits of its source.** `AddCondition` set the EventNotifier of the source to SubscribeToEvents, dropping HistoryRead and HistoryWrite.
- **server: releasing a history continuation point checks it.** HistoryRead with ReleaseContinuationPoints answered `Good` for any continuation point and released one of another session. A point that is unknown, already used or released, expired, or of another session is now `Bad_ContinuationPointInvalid` (Part 4 §5.10.3) and is left alone.
- **server: `EndPoint` brackets IPv6 literals.** `EndPoint("::1", 4840)` advertised `opc.tcp://::1:4840`, which is not a valid URL (RFC 3986 §3.2.2) for other stacks; with port 0 the bound port was written as `opc.tcp://[::1:0]:<port>`, and a zoned address (`fe80::1%eth0`) did not parse at all. `EndPoint`, `WebSocketEndPoint` and `HTTPSEndPoint` now write `opc.tcp://[::1]:4840`, accept a host given with brackets and escape a zone as `%25` (`fe80::1%eth0` → `[fe80::1%25eth0]`, RFC 6874); the server binds to that zone.

### Tests

- Unit tests of the store (ranges, direction, paging, paging while the history changes, bounds, continuation point expiry, concurrency) and of the services (details checks, per-node results, filters, audit events, capabilities), conformance tests end to end with the go-opcua client, a chaos test paging through the history while events are reported and deleted, reads are abandoned or released, sessions closed and connections dropped, and fuzz tests of the event details and of the store.
- The client event history helpers against a scripted server (paging, truncation, early stop, cancellation before and during a read, malformed results) and end to end against the go-opcua historian, which records the continuation points it hands out and the ones released, so early stop, cancellation and truncation are verified on the server side (a released point no longer continues a read); forward and reverse reads, `Good_NoData`, Bad node statuses, and `SelectPaths` with an `ns:Name` field.

### Interop

- **Pinned opcua-interop v0.17.0** ([release run](https://github.com/otfabric/opcua-interop/actions/runs/40237547159)): every adapter has the client operations `history-read-events` and `history-update-events`, the UA-.NETStandard server the event history fixture `s=History.Events` with HistoryUpdate and `s=History.ResetEvents`, the asyncua server the fixture read only (CLIENT_CONTRACT §17). The full interop suite passes against the new digests.
- **Event history matrix.** The go-opcua interop server serves the same fixture (`EnableEventHistory`, `*Historian`, the five seed events). All six peer clients (open62541, Milo, UA-.NETStandard, node-opcua, asyncua, async-opcua) read it forward and in reverse, page it with continuation points (release and reuse of a consumed point are `Bad_ContinuationPointInvalid`), filter by OfType and Severity, and insert, replace, update and delete events with the expected operation results (`Bad_NoData` for an unknown EventId to delete, Part 11 §6.9.7.2). The go-opcua client reads, pages, filters, updates and deletes the UA-.NETStandard 2.0.1 fixture with `ReadEventHistory`, `ReadEventHistoryAll`, `HistoryReleaseContinuationPoints`, `HistoryUpdateEvents` and `HistoryDeleteEvents`, and reads the asyncua 2.1.0 fixture with its deviations asserted (inclusive range ends, `Good` for an empty range, stateless continuation points, OfType without subtypes); asyncua's refusal of HistoryUpdate (`Bad_UserAccessDenied`) is pinned.
- New capabilities `history.read.events.continuation`, `history.read.events.filter` and `history.delete.events` in every ledger; `history.read.events` and `history.update.events` leave `deferred`: verified in the directions above, `unsupported` towards the open62541, Milo and async-opcua servers (no event history server) and the node-opcua server (variables only). No go-opcua defect was found.

---

## v1.25.0

**Date:** 2026-10-25
**Previous release:** v1.24.0

### Summary

The UA JSON mappings of HTTPS and WebSockets, client and server: https-uajson (Part 6 §7.4.5) and wss-uajson (Part 6 §7.5.2). `server.EnableUAJSON` serves them on the opc.https and opc.wss listeners; the client uses them with `opcua.TransportProfile`, which `SecurityFromEndpoint` sets from a JSON endpoint.

### Added

- **https-uajson.** Each request is an HTTPS POST of a JSON message (Part 6 §5.4.9, the UaTypeId followed by the fields, compact form) with `Content-Type: application/json` (Part 6 §7.4.2 Table 80). The server also takes `application/opcua+uajson`, which UA-.NETStandard sends, answers with the request's content type, and inflates gzip bodies (the size limit applies after inflating). The security policies are those of https-uabinary, named in the `OPCUA-SecurityPolicy` header.
- **wss-uajson.** A WebSocket with the sub-protocol `opcua+uajson` carries one JSON message per WebSocket message (text frames), without HEL/ACK or secure conversation. A message over the limit closes with 1009, invalid UTF-8 with 1007. Only None / None: a WebSocket cannot name a policy.
  - The server serves up to 64 requests of a connection at the same time and answers them as they complete; the RequestHandle correlates them.
  - The client keeps a pool of WebSockets with one request in flight each, so it also works with servers that answer one request per socket at a time (UA-.NETStandard), and checks the RequestHandle of each response.
- **Endpoints.** The JSON endpoints are advertised next to the binary ones, at the same URLs, with the TransportProfileUris `ua.TransportProfileHTTPSJSON` and `ua.TransportProfileWSSJSON`. `SelectEndpointForTransport` selects them; `SelectEndpoint` prefers UA Binary.
- NodeIds of other namespaces than 0 are written with their namespace URI (Part 6 §5.4.2.10). Requests in the verbose and the 1.04 forms are decoded too.
- API: `opcua.TransportProfile`, `opcua.HTTPSJSONContentType` (with `uasc.Config.HTTPSJSONContentType`), `server.EnableUAJSON`, `ua.IsJSONTransportProfile`, `ua.TransportProfileScheme`, `uasc.NewHTTPSJSONChannel`, `uasc.NewWebSocketJSONChannel`, `uasc.EncodeServiceMessageJSON` / `DecodeServiceMessageJSON`, `uacp.MessageConn`, `Dialer.DialWebSocketJSON`, `Listener.ServeWebSocketJSON`.

### Tests

- End-to-end over both JSON transports (GetEndpoints, sessions, read, write, browse, call, subscriptions), conformance tests of the endpoints, policies, user names, content types and sub-protocols, chaos tests (many clients through faulty proxies, hostile WebSocket messages and HTTP bodies) and fuzz tests of the WebSocket message reader, the JSON service messages and the server's JSON bodies.

### Interop

- **UA-.NETStandard 2.0.1 server over wss-uajson and https-uajson** (`TestDotnetServer_Transport_WSSJSON`, `TestDotnetServer_Transport_HTTPSJSON`), on the JSON endpoints it advertises at the security mode None. UA-.NETStandard takes JSON over HTTPS only as `application/opcua+uajson`, which the client sends with `opcua.HTTPSJSONContentType(uasc.HTTPSJSONContentTypeLegacy)` ([client guide](docs/client-guide.md#ua-json-https-uajson-wss-uajson)). No other peer stack implements either mapping.
- New capabilities `transport.wss-uajson` and `transport.https-uajson` in every ledger: verified go-opcua client → UA-.NETStandard server; the UA-.NETStandard adapter client selects UA Binary endpoints only (unverified, `adapter-command-missing`); open62541 1.5.9, Milo 1.1.8, node-opcua 2.187, asyncua 2.1.0 and async-opcua 0.19.0 implement neither mapping (unsupported).
- **Pinned opcua-interop v0.16.0** ([release run](https://github.com/otfabric/opcua-interop/actions/runs/40222483139)): the asyncua client passes the leaf of a server certificate chain and browses with the null ViewDescription, the dotnet and dotnet-gds servers take `--no-certificate-chain`, and the async-opcua trust list check takes the leaf of a chain. No ledger row changes.

---

## v1.24.0

**Date:** 2026-10-25
**Previous release:** v1.23.1

### Summary

opcua-interop v0.15.0 is pinned: every peer client adapter has push management and GDS pull, so the interop ledgers go from 212 unverified rows to 6. Session signatures follow Part 4 §6.1.8 for certificate chains, `Server.Session` returns the exported handle, and QueryFirst checks its type definitions.

### Changed

- **server: `Server.Session(hdr)` returns the exported `*server.Session`.** It returned the unexported `*session`, which no caller outside the package could use. `Session(nil)` is nil instead of a panic.

### Fixed

- **Session signatures cover the leaf of a certificate chain** (Part 4 §6.1.8, legacy signature method). A peer may send its certificate followed by its issuers (UA-.NETStandard does by default).
  - The client signed ClientSignature and the X.509 user token signature over the whole chain, and the server signed ServerSignature over the client's whole chain. Both now sign over the leaf, which every stack accepts.
  - The server verifies ClientSignature and UserTokenSignature over the leaf first, then over the chain as sent, the order §6.1.8 gives.
  - The channel-bound method of the ECC AEAD policies already used the leaf.
- **server: an X509IdentityToken may carry a certificate chain.** ActivateSession refused it with Bad_IdentityTokenInvalid; the alarm audit events and the session diagnostics showed "X509" instead of the subject. `uapolicy.LeafCertificate` returns the leaf of a chain.
- **server: QueryFirst reports a type definition that is no type node.** A NodeTypeDescription whose TypeDefinitionNode is unknown or not an ObjectType or VariableType gets Bad_TypeDefinitionInvalid in its ParsingResult (Part 4 §5.9.3); only the null NodeId did. Found by the async-opcua query client.
- **pubsub: `DiscoverAction` returns with its response counted.** DiscoveryResponsesReceived was counted after the ActionMetaData was handed to the waiter, so counters read right after `DiscoverAction` could miss it.

### Tests

- **The root package tests run in parallel** (`t.Parallel()` in 235 tests), which takes the package well under the CI limit. The tests that swap package-level hooks stay serial.
- Chain tests on both sides with a CA-issued certificate: the signatures cover the leaf, both forms verify, a wrong nonce, data or key is refused.
- **Interop harness:** the codec runs of the peers are named containers, stopped on timeout and retried once when they produced no output.

### Interop

- **Pinned opcua-interop v0.15.0** ([release run](https://github.com/otfabric/opcua-interop/actions/runs/40217588999)): the seven adapters by their new digests, dotnet-gds on UA-.NETStandard 2.0.1 (Opc.Ua.Gds.Server / .Gds.Client).
- **Push management and GDS pull from every peer client.** `client push` with the Part 12 1.05 flags (certificate groups, CreateSelfSignedCertificate, DeleteCertificate, the HTTPS and UserToken groups, PFX, TransactionDiagnostics) and `client gds-pull` against the go server, from open62541, Milo, asyncua, async-opcua and UA-.NETStandard (`TestCertMgmtPushExt_<Peer>Client_GoServer`, `TestGDSPull_<Peer>Client_GoServer`). node-opcua's push client gets the same flags and `client query`.
- **UA-.NETStandard server:** the Part 9 1.05 alarm methods, dialog, branches, alarm groups and audible sound (`TestDotnetServer_Alarms105`), condition audit events with `--auditing` (`TestDotnetServer_AlarmAudit`), CreateSelfSignedCertificate on an empty certificate slot. UA-.NETStandard 2.0.1 has no handler for TimedShelve2 and Respond2.
- **UA-.NETStandard GDS 2.0.1:** the ECC CA's CRL is well formed and CheckRevocationStatus reads it (`Bad_CertificateRevoked`); the test no longer reads a malformed CRL.
- **Push management through each peer's generic `client call`,** condition audit events from node-opcua, UA-.NETStandard PubSub keep-alive and receive timeout, multicast in both directions with UA-.NETStandard (multicast loopback since v0.15.0).
- **Ledgers:** 97 rows settled from the peer sources and 76 promoted with v0.15.0. Unverified: `coverage.json` 0, async-opcua 0, asyncua 0, UA-.NETStandard 2 (PubSub reader state), node-opcua 4 (no GDS pull client).
- [docs/interop-gaps.md](docs/interop-gaps.md): the UA-.NETStandard 2.0.1 GDS, a pushed trust list with the 1.5.378 ECC CRL.

---

## v1.23.1

**Date:** 2026-10-25
**Previous release:** v1.23.0

### Summary

Fixes found by the 25-run hardening batch of v1.23.0: subscription recovery after a reconnect, a data race between two activations of one session, and the error of a PFX whose decryption password is wrong.

### Fixed

- **client: a reconnect that creates a new session no longer recreates the subscriptions it has just transferred.** After the transfer, the Publish request still waiting in the old session is answered with Bad_NoSubscription. The client took that for its current session and marked the subscriptions broken; they were recreated with new ids and lost their notification history. Bad_NoSubscription for a session the client has left is now ignored, like the other errors of such a session.
- **client: no false retransmission gap.** The recovery reported an unrecoverable gap (or a partial recovery) when the server's available sequence numbers were all below the next one the client expects: those are messages the client has received but not yet acknowledged. A gap is now reported only when the server holds later messages but not the next one (serial number comparison, so wrap-around is handled).
- **client: the activations of a session take turns.** The reconnect logic and the application could activate the same session at the same time and both read and wrote its server nonce and ephemeral key (a data race). Each activation uses the nonce the previous one brought.
- **server: Good_SubscriptionTransferred is queued before the subscription leaves the session** (Part 4 §5.13.7). A Publish request of the old session that came in during TransferSubscriptions could get Bad_NoSubscription instead.
- **server: an HTTPS request whose client has already gone away is not served.** The request reached the service handlers when the select between handing it over and the ended context picked the hand-over.
- **uapolicy: decrypted PFX contents that do not parse are `ErrPFXPassword`** ("wrong PFX password or corrupt PFX"), also with a verified MAC. A wrong decryption password gives valid padding about 1 in 256 times; the MAC covers the ciphertext, and a PFX may use another password for encryption than for its MAC (`openssl pkcs12 -twopass`). It used to report a malformed key.

### Tests

- Regression tests for each fix:
  - `TestActivateSessionConcurrent`
  - `TestPublish_NoSubscriptionOfLeftSession`
  - `TestRetransmissionGap`
  - `TestTransferSubscriptions_PublishDuringTheTransfer`
  - the twopass case of `TestParsePFX_Structures`, now deterministic
- **Test servers bind port 0 themselves:** a port chosen first could be taken by a parallel test before the server bound it.
- **`TestRecovery_ServerRestart`:** the restarted server gets its fixture before it starts, so the fixture keeps its namespace index; the diagnostics namespace is created with the first session.
- **`TestReverseConnect_AutoReconnectAfterServerRestart`:** the reverse-connect servers get their fixture before they start (`conformkit.NewServerPrepared`), for the same reason.
- **AMQP test broker streams a delivery within the session window** (AMQP 1.0 §2.5.6). It sent a delivery only when all its frames fitted in the client's incoming window, so a message larger than the window stalled until a test timed out. `TestSessionWindowReopens` now uses a 64-frame window (an internal `SessionWindow` option of the AMQP client and the broker) and runs in milliseconds instead of transferring 17 MB.
- **`TestServerRestartOnSamePort`:** the fixed port comes from `testport` (outside the ephemeral range, free on IPv4 and IPv6), and the server and client use 127.0.0.1: "localhost" may resolve to ::1 first, where a parallel package can listen on the same port.
- **Failure diagnostics:** the recovery tests report the recorded states and events when they fail.

### Interop

- opcua-interop v0.14.0 (unchanged).

---

## v1.23.0

**Date:** 2026-10-25
**Previous release:** v1.22.0

### Summary

Custom access controllers can be written outside package `server`, and the documentation is brought up to date with the stack.

### Changed

- **server: `AccessController` and `EventAccessController` take an exported `*server.Session`.**
  - They took the unexported `*session`, so no package outside `server` could implement them, although the guides described them as pluggable.
  - `server.Session` is a read-only handle of the session: `ID`, `Identity`, `Roles` and `ClientCertificate`. It does not expose the AuthenticationToken or the nonces.
  - A nil `*Session` is a request without a session.
  - An implementation outside the package needs only the new parameter type; `DefaultAccessController` and `RBACAccessController` are unchanged otherwise.

### Documentation

- **API.md:** a table of contents for every section; signatures checked against the code (methods that do not exist removed); PubSub Actions and AMQP; the remaining server options; `ReportAuditEvent`; `Session`.
- **README:** interop evidence counts recomputed from the ledgers; `make interop` runs the six pinned peers; GDS and PubSub examples; the conformance packages.
- **INTEROP.md:** the seven adapters of opcua-interop v0.14.0, an Alarms & Conditions section, push management evidence, current ledger totals.
- **docs:**
  - architecture, client and server guides, security, and interop gaps follow the transports, ECC, GDS and diagnostics;
  - the HTTPS endpoints exclude only the policies with SecureChannelEnhancements.
- **OBSERVABILITY, CONTRIBUTING, ERRORS:** server diagnostics, audit events, adding an interop capability, and the errors of the server and the GDS.

### Tests

- `conformance/addrspace`: a controller of another package that sees the SessionId, identity and roles of the request.
- `server`: unit tests of the handle.

### Interop

- opcua-interop v0.14.0 (unchanged).

---

## v1.22.0

**Date:** 2026-10-25
**Previous release:** v1.21.0

### Summary

The rest of the GDS pull model (Part 12 v1.05 §6, §7.9): signing requests of every key type, PFX keys, the HTTPS and user token certificate groups, the audit events of the Directory, the RolePermissions of the GDS NodeSet and a persistent store. The pull model is verified against the Global Discovery Server and the GDS client of UA-.NETStandard 1.5.378.182.

### Added

- **gdsserver: signing requests of every key type.** StartSigningRequest takes RSA, NIST P-256 / P-384, Brainpool P-256r1 / P-384r1, Ed25519 and Ed448 requests (uapolicy parses and checks them). The Brainpool types have Brainpool CAs, and their CRLs are signed with them.
- **gdsserver: PFX private keys.** StartNewKeyPairRequest delivers the key as PEM or PFX (PKCS #12 with the certificate and its issuer, `uapolicy.EncodePFX`). `gds.EnrollRequest` and `gds.DecodePrivateKey` handle PFX.
- **gdsserver: the HTTPS and user token certificate groups.** The DefaultHttpsGroup issues HttpsCertificateType certificates (RSA, P-256 and P-384 CAs); the DefaultUserTokenGroup serves a trust list of its own. GetCertificateGroups, GetCertificates, GetTrustList and GetCertificateStatus answer per group.
- **gdsserver: audit events.** The Directory methods report the audit events of the GDS NodeSet through the server's auditing, without passwords and private keys.
- **gdsserver: RolePermissions.** The RolePermissions of the GDS NodeSet are honoured besides the checks of the handlers.
- **gdsserver: `NewFileStore`** keeps the GDS state in a directory (atomic writes, 0600 files).
- **server: `ReportAuditEvent`** reports the audit event of an application method to the Server object and the given notifiers, filtered by the EventAccessController like the server's own audit events.

### Fixed

- **server: Call with the MethodId of the InstanceDeclaration.** A Method of the ObjectType of an Object (or of a supertype), called on the Object, is the Method of the Object with that BrowseName (Part 4 §5.11.2.2). It answered Bad_MethodInvalid; UA-.NETStandard's GDS client reads a TrustList that way.
- **server: the NodeSet importer keeps RolePermissions that name the role by NodeId** (`i=15704`, `ns=1;i=1661`). It kept only those that named a well-known role.

### Tests

- Conformance (`conformance/certmgmt`: the three certificate groups, a request lifecycle, the HTTPS group, Brainpool, PFX, a FileStore and the audit events over the wire), chaos (`chaos/gdspull`) and unit tests.
- Interop: the eight `gds.pull.*` rows of UA-.NETStandard are verified in both directions against the new opcua-interop adapter dotnet-gds (`TestDotnetGDSPull_GoClient_DotnetServer`, `TestDotnetGDSPull_DotnetClient_GoServer`). The Interop workflow pulls its image.

### Interop

- Pinned opcua-interop v0.14.0: the six adapters by their new digests, plus the dotnet-gds adapter (`sha256:7c2fc3d6…`, UA-.NETStandard 1.5.378.182 GDS).

---

## v1.21.0

**Date:** 2026-10-25
**Previous release:** v1.20.0

### Summary

The rest of push certificate management (Part 12 v1.05 §7): DeleteCertificate and certificate groups defined by the application. PFX files in BER encoding are accepted.

### Added

- **server: DeleteCertificate** (Part 12 v1.05 §7.10) on the ServerConfiguration. It is part of the transaction and needs SecurityAdmin over SignAndEncrypt.
  - At ApplyChanges, these deletions are refused with Bad_InvalidState and recorded in the TransactionDiagnostics:
    - the certificate the endpoints use;
    - the HTTPS certificate, while there are opc.https or opc.wss endpoints.
  - Deleting and then creating or updating a certificate in the same transaction replaces it.
  - `CertificateDeleteStore` persists deletions. ResetToServerDefaults removes certificates the server did not start with.
- **server: certificate groups of the application** (`PushManagement.CertificateGroups`).
  - Each group has its own TrustList, CertificateTypes and certificates.
  - The groups take part in the transactions, GetCertificates, CreateSigningRequest, UpdateCertificate, CreateSelfSignedCertificate, DeleteCertificate, ResetToServerDefaults and the certificate alarms.
  - New: `Server.CertificateGroupID`, `GroupCertificate` and `VerifyGroupCertificate`.
- **gds:** `Client.DeleteCertificate` and `Client.CertificateGroups`.
- **uapolicy: `ParsePFX` reads PKCS #12 files in BER encoding** (indefinite lengths, constructed OCTET STRINGs), as Java keytool writes them. RC4 and the public-key integrity and privacy modes are refused on purpose.

### Tests

- Unit, e2e, conformance and chaos tests (the certificate-management churn adds deletions and application groups).
- The server and root packages are above 90% coverage with their own tests: discovery registration and SelectEndpoint are now covered there.
- Interop: DeleteCertificate verified against UA-.NETStandard; open62541 and node-opcua do not serve it.
- **The conformance suite is split into packages:** addrspace, alarms, certmgmt, discovery, history, pubsub, security, session, subscription and transport, next to the root package and eccext. CI gives every package 120 s under the race detector, and the single package had reached 114 s. The packages share their helpers through `internal/testutil/conformkit`.

### Interop

- opcua-interop v0.13.0 (unchanged).

---

## v1.20.0

**Date:** 2026-10-25
**Previous release:** v1.19.0

### Summary

The last parts of Alarms & Conditions (Part 9 v1.05): OnDelay / OffDelay, re-alarming, AudibleSound, FirstInGroup and AlarmMetrics, with an injectable clock for the alarm timers.

### Added

- **server: OnDelay / OffDelay.** An activation, or a return to normal, is reported only once it has lasted the delay. A shorter excursion is never reported, and an activation during OffDelay cancels the return to normal. `ConditionState.PendingActive` and `PendingInactive` show a running delay.
- **server: ReAlarmTime / ReAlarmRepeatCount.** An alarm that stays active is annunciated again and counted. It then needs a new acknowledgement, its silence ends, it latches, and it gets a branch when `Branching` is on.
- **server: AudibleEnabled and AudibleSound** (AudioVariableType) with `ConditionConfig.AudibleSound` and `ConditionUpdate.AudibleEnabled`.
- **server: FirstInGroupFlag and the FirstInGroup object** with `ConditionConfig.FirstInGroup`.
- **server: AlarmMetricsType** (`Server.AddAlarmMetrics`, `AlarmMetrics`, `RemoveAlarmMetrics`), for the whole server or one alarm group:
  - alarm count and start time;
  - maximum active time, maximum unacknowledged time and maximum re-alarm count;
  - current, maximum and average alarm rates;
  - a Reset method, audited.
- **server: `WithAlarmClock`.** An injectable clock (`server.Clock`) for the shelving, delay and re-alarm timers.
- **client:**
  - `ReadAlarmMetrics` and `ResetAlarmMetrics`.
  - `ConditionEvent` reports AudibleEnabled, ReAlarmRepeatCount and FirstInGroupFlag. Event lists without these fields still parse.

### Changed

- **server: an alarm annunciated again while it is still unacknowledged or unconfirmed keeps the transition time of its AckedState and ConfirmedState.** The unacknowledged time is therefore counted from the first annunciation. When the occurrence moves to a branch, the new occurrence starts fresh.

### Tests

- Unit, e2e and conformance tests on a manual clock, without sleeps. The chaos test drives concurrent activations, clock advances, acknowledgements, silencing and metrics resets while connections drop.
- Interop: the open62541, Eclipse Milo, UA-.NETStandard, node-opcua, asyncua and async-opcua clients against the Go server. New ledger capabilities: `alarms.alarm-timing`, `alarms.audible-sound`, `alarms.first-in-group` and `alarms.alarm-metrics`.

### Interop

- opcua-interop v0.13.0 (unchanged).

---

## v1.19.0

**Date:** 2026-10-25
**Previous release:** v1.18.0

### Summary

The pull model of certificate management (Part 12 v1.05 §6 and §7.9): a Global Discovery Server that keeps an application directory and issues certificates, and a client that enrolls with it.

### Added

- **gds/gdsserver: a Global Discovery Server.** `Attach(srv, Config)` adds the `Directory` object (CertificateDirectoryType) in the GDS namespace.
  - Directory: FindApplications, RegisterApplication, UpdateApplication, UnregisterApplication (which revokes the application's certificates), GetApplication, QueryApplications and QueryServers.
  - Certificate requests: StartSigningRequest, StartNewKeyPairRequest and FinishRequest. A request waits for `GDS.ApproveRequest` unless `AutoApprove` is set; `MaxRequests` and `RequestLifetime` apply.
  - Revocation and trust: RevokeCertificate, GetCertificateGroups, GetCertificates, GetTrustList, GetCertificateStatus and CheckRevocationStatus.
  - A CA per key type (RSA, NIST P-256 and P-384, Curve25519, Curve448), generated or given. It issues certificates and CRLs, and re-signs the CRL on every revocation and before its NextUpdate.
  - The DefaultApplicationGroup TrustList holds the CA certificates and their CRLs.
  - Access:
    - Directory queries are open.
    - Registration needs DiscoveryAdmin.
    - Certificate requests, revocation and the trust list need CertificateAuthorityAdmin over SignAndEncrypt, or the application itself.
    - Writing the TrustList needs SecurityAdmin.
  - Storage is a pluggable `Store` (`NewMemoryStore`). A GDS attached again to the same Store continues where it stopped, and `GDS.Close` refuses later calls with Bad_Shutdown.
- **gds: `PullClient`** with every Directory and CertificateDirectory method, plus `WaitForCertificate`, `ReadTrustList` and `NewCertificateRequest`.
  - `Enroll` finds or registers the application, requests a certificate, waits for it and reads the trust list.
  - `Enrollment.ClientOptions` and `ServerOptions` configure an `opcua.Client` or a `server.Server` with the result.
- **gds/gdsid:** NodeIds of the GDS information model (Part 12 v1.05.07).
- **server:** `ServeTrustList` serves a TrustList object on any node. Also new: `Node.SetValueFunc` and `MethodCaller.ClientCertificate`.
- **ua:** `ExtensionObject.RawBody` keeps the binary body of an ExtensionObject whose type is not registered.
- **examples/gds-pull:** a GDS that enrolls a server and a client, which then connect.

### Not implemented

- In the GDS: CSRs with Brainpool or Ed448 keys (StartNewKeyPairRequest serves these types), PFX private keys, the DefaultHttpsGroup and DefaultUserTokenGroup of the directory, GDS audit events, the RolePermissions of the GDS NodeSet, and a file-based Store.

### Tests

- Unit, e2e and conformance tests, and chaos tests (a GDS restarted in the middle of a request, churn of registrations, requests and revocations).
- Interop: new ledger capabilities `gds.pull.*`. They are unverified: the peer stacks of opcua-interop have no GDS, and the UA-.NETStandard GDS packages have no release for the adapter's version.

### Interop

- opcua-interop v0.13.0 (unchanged).

---

## v1.18.0

**Date:** 2026-10-25
**Previous release:** v1.17.0

### Summary

The rest of push certificate management (Part 12 v1.05 §7): the HTTPS and UserToken certificate groups, GetCertificates, CreateSelfSignedCertificate, ResetToServerDefaults, TransactionDiagnostics, certificate alarms and PFX private keys. Also signing requests and CRLs for Brainpool and Ed448 keys.

### Added

- **server: DefaultHttpsGroup and DefaultUserTokenGroup** under `WithPushManagement`, each with its own TrustList and CertificateTypes and part of the same transaction.
  - The HTTPS group's certificate is the TLS certificate of opc.https and opc.wss, swapped at ApplyChanges.
  - `HTTPSClientCertificates` (Ignore, VerifyIfGiven, Require) checks TLS client certificates against the HTTPS trust list.
  - The UserToken trust list checks X.509 user tokens before any `WithX509UserValidator`; rejected tokens go to GetRejectedList.
  - New API: `Server.GroupTrustList`, `Server.HTTPSCertificate`, `CertificateGroupStore`.
- **server: GetCertificates, CreateSelfSignedCertificate and ResetToServerDefaults** (Part 12 v1.05 §7.10).
  - A self-signed certificate carries the ApplicationUri and takes effect at ApplyChanges.
  - The reset restores the starting trust lists and certificates. It returns Bad_TransactionPending while another session has a transaction.
- **server: TransactionDiagnostics:** start and end time, result, affected trust lists and groups, and errors. Only SecurityAdmin may read them.
- **server: CertificateExpired and TrustListOutOfDate alarms** of the certificate groups. They are configured with `PushManagement.Alarms` (expiration limit, check interval) and `TrustListUpdateFrequency`.
- **server: UpdateCertificate takes PFX (PKCS #12) private keys.** The password comes from `PushManagement.PFXPassword`; a wrong one is refused with Bad_SecurityChecksFailed.
- **server: CreateSigningRequest for Brainpool, Ed25519 and Ed448 keys.**
- **gds:** `GetCertificates`, `CreateSelfSignedCertificate`, `ResetToServerDefaults`, `TransactionDiagnostics`, `WithTrustList`, and the NodeIds of the HTTPS and UserToken groups and trust lists.
- **uapolicy:** for Brainpool and Ed448 keys:
  - certificate requests: `CreateCertificateRequest`, `ParseCertificateRequest`, `CheckCertificateRequestSignature`;
  - CRLs: `CreateRevocationList`, `ParseRevocationList`, `CheckRevocationListSignature`.

  New PFX encoding and decoding: `ParsePFX` and `EncodePFX` (PBES2 and the PKCS #12 PBEs, HMAC or PBMAC1 integrity).

### Fixed

- **server: trust lists accept CRLs issued by Brainpool and Ed448 CAs.** They used to be rejected because Go's x509 cannot verify their signatures.

### Not implemented

- DeleteCertificate, application-defined certificate groups, and the GDS pull model (Part 12 §6).
- PFX files with BER indefinite lengths.

### Tests

- Unit, e2e, conformance and chaos tests. The chaos churn adds resets, self-signed HTTPS certificates, writes to the HTTPS and UserToken trust lists, and alarm evaluation.
- Interop with the Go client against the peer servers:
  - UA-.NETStandard: GetCertificates, TransactionDiagnostics, the HTTPS and UserToken groups, PFX and the alarms.
  - open62541 and node-opcua: the UserToken trust list.
- New ledger capabilities `certmgmt.push.*`.

### Interop

- opcua-interop v0.13.0 (unchanged).

---

## v1.17.0

**Date:** 2026-10-25
**Previous release:** v1.16.0

### Summary

The rest of Alarms & Conditions (Part 9 v1.05): the OutOfService, Silence and Latched states with their methods, Suppress / Unsuppress, Reset, every `*2` method variant, dialogs, condition branches, alarm groups and condition audit events.

### Added

- **server: alarm states and methods.**
  - `ConditionConfig.Serviceable` adds OutOfServiceState with RemoveFromService / PlaceInService.
  - `ConditionConfig.Silenceable` adds SilenceState with Silence; it is cleared when the alarm becomes active again.
  - `ConditionConfig.Latching` adds LatchedState with Reset. Resetting an active alarm returns Bad_InvalidState.
  - A `Suppressible` alarm gets Suppress / Unsuppress. SuppressedOrShelved is true when the alarm is suppressed, shelved or out of service.
  - Every `*2` variant that takes a Comment is served: Suppress2, Unsuppress2, RemoveFromService2, PlaceInService2, Reset2, TimedShelve2, OneShotShelve2 and Unshelve2.
  - A call for the state the alarm is already in returns Good and sends no event. A method the condition is not configured for returns Bad_MethodInvalid.
  - New hooks: `OnSuppress`, `OnService`, `OnSilence` and `OnReset`.
- **server: DialogConditionType.** `ConditionConfig.Dialog` (DialogConfig), Respond and Respond2, `ShowDialog`, `CloseDialog` and `OnRespond`. Calls are refused with Bad_DialogNotActive or Bad_DialogResponseInvalid.
- **server: condition branches.**
  - With `ConditionConfig.Branching`, an alarm that becomes active again while its previous occurrence is unacknowledged or unconfirmed gets a branch. Branches can also be managed directly: `Condition.CreateBranch`, `Branches`, `Branch`, `DeleteBranch`, and `BranchIDFromContext`.
  - Acknowledge and Confirm accept a branch's EventId. A branch that needs no more action sends a last event with Retain false and is deleted.
  - ConditionRefresh delivers retained branches after their condition.
  - A condition has at most 256 branches (`ErrTooManyBranches`).
- **server: alarm groups.**
  - AlarmGroupType and AlarmSuppressionGroupType (`Server.AddAlarmGroup`, `AlarmGroup.SetSuppressing` / `Evaluate`).
  - `ConditionConfig.SuppressionGroups` and GetGroupMemberships on every alarm.
- **server: condition audit events.** AuditConditionEventType and its Enable, Comment, Respond, Acknowledge, Confirm, Shelving, Suppression, Silence, Reset and OutOfService subtypes, also for refused calls.
  - They are off by default and turned on with `WithAuditing` / `SetAuditing`. Server/Auditing follows the setting.
  - The new `EventAccessController` decides who receives them. `RBACAccessController` implements it with the ReceiveEvents permission.
- **client:**
  - New methods: `Suppress(2)`, `Unsuppress(2)`, `RemoveFromService(2)`, `PlaceInService(2)`, `Silence`, `Reset(2)`, `TimedShelve2`, `OneShotShelve2`, `Unshelve2`, `Respond(2)` and `GetGroupMemberships`.
  - New audit helpers: `NewAuditConditionEventFilter`, `ParseAuditConditionEvent`, and `WithAuditEntryID` (sets ClientAuditEntryId).
  - `NewConditionEventFilter` also selects SuppressedState, OutOfServiceState, SilenceState, LatchedState, DialogState, Prompt and LastResponse. These fields are nil when a server does not report them; event lists in the old layout still parse.
  - New: `ConditionEvent.IsBranch`.

### Fixed

- **server: a session's last activity could move backwards.** A request that read the clock before another one but recorded the time after it took the activity back, so a session in use could time out. The activity time now only moves forward.

### Not implemented

- Part 9 v1.05: AudibleSound, OnDelay / OffDelay, ReAlarmTime, FirstInGroup, AlarmMetrics.

### Tests

- Unit, e2e, conformance and chaos tests (concurrent branch creation, acknowledgement and refresh).
- Interop: the open62541, Eclipse Milo, UA-.NETStandard, node-opcua, asyncua and async-opcua clients against the Go server. New ledger capabilities: `alarms.alarm-state-methods`, `alarms.dialog`, `alarms.branches`, `alarms.alarm-groups` and `alarms.audit-events`.

### Interop

- opcua-interop v0.13.0 (unchanged).

---

## v1.16.0

**Date:** 2026-10-25
**Previous release:** v1.15.0

### Summary

Certificate management by the Part 12 push model (§7), on the server and in a new `gds` client package.

### Added

- **server: `WithPushManagement`.** ServerConfiguration (i=12637) with the DefaultApplicationGroup TrustList (Open, OpenWithMasks, Read, Write, Close, CloseAndUpdate, AddCertificate, RemoveCertificate, LastUpdateTime, UpdateFrequency), CertificateTypes, UpdateCertificate, CreateSigningRequest (RSA and ECC), GetRejectedList, and ApplyChanges / CancelChanges: changes are a transaction of the calling session that ApplyChanges applies. New channels and sessions are validated against the trust list (issuers, CRLs, size limits); after ApplyChanges new channels use the new application instance certificate and open ones keep theirs. Only SecurityAdmin over SignAndEncrypt may call the methods. An optional `CertificateStore` persists the trust list and the certificate.
- **`gds` package:** a push client for the trust list, signing requests, certificate updates, the rejected list and ApplyChanges / CancelChanges.

### Fixed

- **server: the session a subscription is transferred from gets a StatusChangeNotification with Good_SubscriptionTransferred** (Part 4 §5.13.7), with its queued Publish request or its next one; its other queued Publish requests are answered with Bad_NoSubscription when it has no subscription left. It used to get a keep-alive.
- **client: a subscription that another session took over is forgotten** when Good_SubscriptionTransferred arrives from the session the client had put it in; the client used to see Bad_NoSubscription next and recreate it, so the subscription existed twice. The notification from a session the client moved the subscription out of itself (its reconnect, or the application) changes nothing, also when that session is used again later.
- **server: a subscription that is transferred back to a session before that session's next Publish request is not announced to it as transferred.**
- **RELEASE.md v1.13.0** said that `opc.https` supports the non-ECC policies: it supports SecurityPolicy None and every policy without SecureChannelEnhancements, including ECC_nistP256, ECC_nistP384, ECC_curve25519, ECC_curve448 and the two Brainpool policies (`uasc.HTTPSPolicySupported`).

### Not implemented

- The pull model (a GDS that issues certificates), GetCertificates, CreateSelfSignedCertificate, ResetToServerDefaults, the HTTPS and UserToken certificate groups, certificate expiration alarms, TransactionDiagnostics, PFX private keys, signing requests for Brainpool and Ed448 keys, CRLs of Brainpool or Ed448 CAs.

### Tests

- Unit, fuzz, e2e, conformance and chaos tests (invariants of concurrent trust list and certificate changes).
- Interop: the Go client against the open62541, UA-.NETStandard and node-opcua servers, and the node-opcua push client against the Go server (opcua-interop v0.13.0); ledger capabilities `certmgmt.push.*`.

### Interop

- Pinned opcua-interop v0.13.0.

---

## v1.15.0

**Date:** 2026-10-25
**Previous release:** v1.14.0

### Summary

Live server diagnostics (Part 5 §6.3.3): ServerDiagnosticsSummary, the diagnostics arrays and a SessionDiagnosticsObject per session, and DiagnosticInfo in responses when a request asks for it.

### Added

- **server: `Server.ServerDiagnostics` is live.** ServerDiagnosticsSummary counts current and cumulated sessions and subscriptions, rejected and security-rejected sessions and requests, session timeouts and publishing intervals; SamplingIntervalDiagnosticsArray, SubscriptionDiagnosticsArray, SessionDiagnosticsArray and SessionSecurityDiagnosticsArray are filled; every session gets a SessionDiagnosticsObject (namespace `urn:otfabric:go-opcua:diagnostics`) with its SessionDiagnostics (per-service request counters), SessionSecurityDiagnostics, SubscriptionDiagnosticsArray and CurrentRoleIds.
- **server: EnabledFlag** is writable by SecurityAdmin and ConfigureAdmin; enabling resets the counters. `WithServerDiagnostics(false)` starts with diagnostics off; `Server.ServerDiagnosticsSummary`, `ServerDiagnosticsEnabled` and `SetServerDiagnosticsEnabled`. A session's object is readable by the session itself, SecurityAdmin and ConfigureAdmin; SessionSecurityDiagnosticsArray by SecurityAdmin over SignAndEncrypt.
- **server: DiagnosticInfo** for the requests that set `ReturnDiagnostics`: service diagnostics on a fault and per-operation diagnostics, with the string table.
- **client:** the `ReturnDiagnostics` option, `*ServiceError` (the status code with its resolved diagnostic), and typed reads `ServerDiagnosticsSummary`, `ServerDiagnosticsEnabled`, `SetServerDiagnosticsEnabled`, `SessionDiagnostics`, `SessionSecurityDiagnostics`, the `...Of` variants, `SubscriptionDiagnostics` and `SamplingIntervalDiagnostics`; `Subscription.Stats` now returns the server's values. **ua:** `Diagnostic`, `DiagnosticInfo.Resolve`, `ResponseHeader.ServiceDiagnostic` and `Diagnostic`.

### Fixed

- **server: a data race between `AddNamespace` and `Server.Node`.** Node now reads an immutable view of the namespaces that AddNamespace publishes.

### Tests

- Unit, e2e and conformance tests (summary, rejected sessions, session objects, subscriptions, EnabledFlag, disabled diagnostics, ReturnDiagnostics, no secrets in diagnostics).
- Chaos: sessions and subscriptions churn while an observer reads the summary (cumulated counters monotonic, counts exact at quiescence), and while EnabledFlag flips (no deadlock, no leaked session objects).
- Interop: `diagnostics.server-summary` verified with the open62541 and node-opcua servers and with all six peer clients against the Go server; `diagnostics.return-diagnostics` verified with the UA-.NETStandard server; ledger capabilities `diagnostics.*`.

---

## v1.14.0

**Date:** 2026-10-25
**Previous release:** v1.13.0

### Summary

Alarms & Conditions (Part 9) on the server, with client helpers to receive, refresh and act on conditions.

### Added

- **server: conditions.** `Server.AddCondition` creates ConditionType, AcknowledgeableConditionType, AlarmConditionType, LimitAlarm (exclusive and non-exclusive) and OffNormalAlarmType instances with their standard components. `Condition` has the state machines (Enabled, Acked, Confirmed, Active, Suppressed, Shelving, limit states), `Update` and the `Set…` helpers, `EvaluateLimits`, `Report`, and `RemoveCondition`.
- **server: the Part 9 methods** Enable, Disable, AddComment, Acknowledge, Confirm, TimedShelve, OneShotShelve, Unshelve, ConditionRefresh and ConditionRefresh2, through the Call service and the `AccessController`, with the Part 9 status codes; `MaxTimeShelved` and automatic unshelving; the hooks `OnAcknowledge`, `OnConfirm`, `OnAddComment`, `OnEnable` and `OnShelve`, which can refuse a call. `AlarmsConditionsSupported()` is now true.
- **server: event fields resolve by BrowsePath** (`AckedState/Id`), and a select clause with an empty BrowsePath and AttributeId NodeId returns the ConditionId.
- **client:** `NewConditionEventFilter`, `ConditionEventFields`, `ParseConditionEvent` (with `IsRefreshStart` / `IsRefreshEnd`), `Acknowledge`, `Confirm`, `AddComment`, `EnableCondition`, `DisableCondition`, `TimedShelve`, `OneShotShelve`, `Unshelve`, `ConditionRefresh` and `ConditionRefresh2`. **ua:** `EventFilterBuilder.SelectPaths` and `SelectConditionID`, and `FieldPath`.

### Not implemented

- Condition branches (BranchId is null), audit events, dialogs (DialogConditionType), the Latched / Silence / OutOfService states, the AlarmConditionType Suppress / Unsuppress / Silence / Reset / RemoveFromService / PlaceInService methods and the `*2` method variants.

### Tests

- Unit, e2e and conformance tests; a fuzz test of the condition state machine; chaos: sessions acknowledge, confirm, comment, disable / enable and refresh concurrently while the server flips states, removes and re-adds a condition and a proxy drops connections, with the events checked for consistency.
- Interop: the Go client against the UA-.NETStandard, node-opcua and open62541 alarm fixtures, and every adapter client against the Go server (opcua-interop v0.12.0); ledger capabilities `alarms.*`.

### Interop

- Pinned opcua-interop v0.12.0.

---

## v1.13.0

**Date:** 2026-10-25
**Previous release:** v1.12.0

### Summary

The HTTPS (`opc.https`, Part 6 §7.4) and WebSocket (`opc.wss`, Part 6 §7.5) transports for client and server, and fixes to SecureChannel token renewal on a busy server.

### Added

- **HTTPS transport (`opc.https://`, https-uabinary), client and server.** UA Binary messages in HTTP/1.1 POST bodies over TLS 1.2 or later, with the `OPCUA-SecurityPolicy` header and Publish as a long poll. SecurityPolicy None and the non-ECC policies (`uasc.HTTPSPolicySupported`); the ECC policies need SecureChannelEnhancements, which HTTPS has no secure conversation to carry.
- **WebSocket transport (`opc.wss://`, wss-uasc-uabinary, sub-protocol `opcua+uacp`), client and server**, on a small RFC 6455 implementation of its own (`internal/websocket`) with one chunk per binary frame.
- **Client:** options `TLSConfig` and `HTTPClient`, and `SelectEndpointForTransport`. **Server:** the HTTPS and WebSocket listener options, `Server.HTTPSAddr` and `Server.WebSocketAddr`. **ua:** the transport profile URIs.

### Fixed

- **server: a token renewal that a client sent in time no longer waits unread behind that channel's requests** while the server handles others. All channels' requests go to one handler, and a channel stopped reading while one of its requests waited for it, so a renewal could sit in the socket until the token had expired and the server closed the channel. The requests of a channel now wait in a queue of their own, bounded by the in-flight slots as before.
- **uasc: a server no longer closes a channel whose token expires while it processes a renewal it has received in full.** The channel goes on with the new token, or is closed if the renewal fails; part of a multi-chunk OpenSecureChannel does not count.
- **uasc: the client renews at 75 % of the token lifetime counted from when it sent the OpenSecureChannel request**, not from when it had processed the response (Part 4 §5.5.2.1).
- **server: a notification message whose Publish response cannot be sent is resent with the session's next Publish request.** A Publish request read just before its connection dropped could be answered after the drop, and the client, back on a new channel, learned of the lost message only from the sequence number of a later one, possibly a keep-alive many intervals away.
- **uasc: an `opc.https` request that is cancelled, times out or has its channel closed reports that**, also when the server's answer to the cancelled request arrives first; it used to fail decoding the empty answer with "unexpected EOF".

### Tests

- Unit, e2e and conformance tests for both transports; fuzz tests for WebSocket framing, the handshake and HTTPS request bodies.
- Chaos: many clients over opc.wss and opc.https through fault proxies (drops, stalls, latency, fragmentation, refusals), malformed WebSocket frames, slowloris and garbage HTTPS bodies.
- Interop against UA-.NETStandard over opc.wss and opc.https in both directions (opcua-interop v0.11.0); ledger capabilities `transport.wss` and `transport.https` for every peer.
- Deterministic regression tests for the renewal fixes, the Publish resend and the late HTTPS answer; the PubSub key-rotation and publisher-restart chaos tests tell late messages from lost ones.

### Interop

- Pinned opcua-interop v0.11.0.

---

## v1.12.0

**Date:** 2026-10-25
**Previous release:** v1.11.0

### Summary

The ECC security policies ECC_brainpoolP256r1, ECC_brainpoolP384r1 and ECC_curve448 work on client and server, in Sign and SignAndEncrypt, with certificates on those curves that crypto/x509 cannot handle.

### Added

- **Security policies `ECC_brainpoolP256r1`, `ECC_brainpoolP384r1` and `ECC_curve448` (Part 7, Part 6 §6.8).** Client and server, Sign and SignAndEncrypt, including EccEncryptedSecret user tokens, X.509 user certificates on these curves and endpoint selection. Verified against open62541 1.5.9 in both directions.
- **uapolicy: certificates with Brainpool and Ed448 keys.** `ParseCertificate`, `ParseCertificates`, `CreateCertificate`, `VerifyCertificate`, `MarshalPrivateKey` and the type `Ed448`. `ParsePrivateKey` reads Brainpool (PKCS #8, SEC 1) and Ed448 (PKCS #8) keys. Ed448-signed chains are verified against the trusted certificates only. The client, server, reverse connect, LDS and X.509 user tokens use these.
- **ua:** `SecurityPolicyURIECCBrainpoolP256r1`, `SecurityPolicyURIECCBrainpoolP384r1`, `SecurityPolicyURIECCCurve448` and their short names.

### Security

- Brainpool uses `github.com/ProtonMail/go-crypto/brainpool` through Go's generic elliptic code, which is **not constant time**. The Brainpool policies rank below the NIST ones. Prefer the NIST or AEAD policies, or keep the application key in an HSM through `crypto.Signer` (see docs/security.md).
- Ed448 and X448 come from `github.com/cloudflare/circl`; X448 refuses low-order points.
- ECC_curve448 derives keys as open62541 does (HKDF-SHA256, a 32-byte signing key, no SecureChannelEnhancements).

### Fixed

- **server: a Local Discovery Server with the multicast extension announces a registered server as soon as the mDNS instance name it was waiting for becomes free** — when the responder that announced it says goodbye or its records expire, or when another registration holding the name unregisters or expires. Before, the server stayed unannounced and missing from FindServersOnNetwork until a registration changed something; on a real link this also followed a registration that lapsed while the discovery server heard an echo of its own announcement.

### Tests

- **Unit, known-answer and fuzz:** RFC 7027, 7748 and 8032 vectors, key-derivation outputs, OpenSSL-generated certificates and keys (uapolicy/testdata/openssl), and fuzz tests for the certificate parser, the private-key parser and the shared-secret step.
- **e2e and conformance:** every policy and mode, multi-chunk messages, Calls, subscriptions, renewals, EccEncryptedSecret passwords and issued tokens, X.509 users per curve, trust lists and key mismatches.
- **Chaos:** the three policies join chaos/secure (bit flips, replays, incomplete chunks, parallel channels).
- **Interop:** 18 new capabilities verified against open62541 in both directions. `security.ecc.unimplemented-policy` is retired.
- **CI:** the chaos suites run in their own job. The tests of the Brainpool policies scale their token lifetimes and key-exchange counts to the cost of math/big curves under the race detector, a renewal under traffic in the conformance tests has 2 s instead of 1 s before its token expires, and the discovery chaos test waits for a registration that expired on a slow runner to come back.

### Dependencies

- Added `github.com/cloudflare/circl` v1.6.5 and `github.com/ProtonMail/go-crypto` v1.5.2.

---

## v1.11.0

**Date:** 2026-10-25
**Previous release:** v1.10.0

### Summary

PubSub Actions are complete: requests and responses larger than a NetworkMessage go in chunks, PublishedActionMethod targets call Methods of the server, Responders announce their ActionMetaData and Requestors discover it, and a client adds a PublishedAction to a server through the new PubSubConfiguration file object with ReserveIds and CloseAndUpdate (Part 14 §9.1.3.7).

### Added

- **pubsub: chunked Action messages (Part 14 §7.2.4.4.4).** A UADP request larger than `ActionTarget.MaxNetworkMessageSize` (default the limit of the transport) and a response larger than the MaxNetworkMessageSize of the Responder's writer group go as chunks, each with the ActionHeader. The receiver reassembles them within the limits of `WithChunkReassembly` and keeps the chunks of different Requestors and requests apart. JSON Action messages cannot be chunked, so a larger JSON request fails.
- **pubsub: PublishedActionMethod targets call Methods (§6.2.3.10.4).**
  - `PublishedActionMethods(name, request, response, targets, methods)` and `ActionMethodOf(object, method)` build the data set, and `Validate` checks one Method per target.
  - `WithActionMethodCaller` routes the calls. In a server (`server.WithPubSub`) it calls the server's own Methods with the Requestor's inputs.
  - A handler set with `SetActionHandler` takes precedence. Without a handler or a caller, a target answers Bad_NotImplemented.
- **pubsub: Action discovery (ActionMetaData and ActionResponder).**
  - A Responder announces the ActionMetaData of its Action writers (UADP announcement 7, JSON `ua-action-metadata`) when their group becomes Operational. The announcement holds the targets, the request and response DataSetMetaData and the Methods.
  - On a broker it is retained on the writer's MetaDataQueueName (`ActionMetaDataTopic`), together with the connection's ActionResponder (announcement 6, `ua-action-responder`, `ActionResponderTopic`).
  - On a datagram transport it goes to the discovery channel every DiscoveryAnnounceRate. The Responder also answers DataSetMetaData and PubSubConnections probes.
  - `DiscoverAction(ctx, target)` returns the `ActionMetaData`; `md.Apply(target)` completes a target for `CallAction`. The request and response DataSetMetaData share Name and ConfigurationVersion (Table 177). `ActionTarget.MetaDataAddress` is new.
- **server: the PubSubConfiguration file (§9.1.3.7).** `PublishSubscribe.PubSubConfiguration` holds the configuration as a UABinaryFileDataType with a PubSubConfiguration2DataType Body.
  - Open accepts Read, Read + Write and Write + EraseExisting. Readers share the file, a writer has it to itself, and handles belong to their session. Read, Write, GetPosition, SetPosition and Close work as for any FileType, and Size, OpenCount and LastModifiedTime are live.
  - **ReserveIds** hands out WriterGroupIds and DataSetWriterIds from 0x8000–0xFFFF that are unused and not reserved by another session, at most 1024 per session. It also returns the default PublisherId.
  - **CloseAndUpdate** applies the ElementAdd, ElementMatch, ElementModify and ElementRemove operations on PublishedDataSets, connections, writer and reader groups, writers and readers. Removals run first, then parents before children.
  - Missing names and ids are assigned. Each element gets a result: Bad_BrowseNameDuplicated, Bad_NoMatch, Bad_NotFound, Bad_InvalidArgument, Bad_NotSupported, or Bad_ConfigurationError for an element without which the result would not be valid.
  - RequireCompleteUpdate is honoured. The update returns ConfigurationValues and ConfigurationObjects, and the runtime restarts only the components that changed.
  - Not supported: SubscribedDataSets, SecurityGroups and PubSubKeyPushTargets references. The file's DefaultSecurityKeyServices, ConfigurationProperties and ConfigurationVersion are ignored.
- **pubsub/remote: the file from a client.** `ReadConfiguration`, `ReserveIDs`, `UpdateConfiguration` and `Ref`.

### Tests

- **Unit, e2e and fuzz:**
  - chunked requests and responses over UDP and MQTT;
  - Method targets with handler precedence;
  - discovery over datagram and broker, plus the UADP and JSON discovery codecs (fuzz seeds included);
  - the FileType modes, sharing, positions and session handles;
  - ReserveIds, and every CloseAndUpdate operation and result;
  - `FuzzPubSubConfigUpdate`: any file with any references leaves a valid configuration.
- **Chaos:**
  - `TestChaosActionChunks`: chunked calls, unsecured and SignAndEncrypt, over a network that loses, duplicates, reorders, delays and corrupts chunks, while forged chunks come in.
  - `TestChaosActionDiscovery`: discovery under forged ActionMetaData.
  - `TestChaosPubSubConfigurationFile`: sessions read, reserve and update the file concurrently with random and malformed references, abandon handles and drop. Contention gets Bad_NotWritable / Bad_NotReadable, the runtime only ever takes valid configurations, and the handles of closed sessions are freed.
- **Conformance:**
  - server Responders with chunks (`TestPubSub_ActionChunksServerResponder`) and with Method targets (`TestPubSub_ActionMethodServerResponder`);
  - discovery through a broker (`TestPubSub_ActionDiscoveryServerBroker`);
  - a PublishedActionMethod with its connection, group and writer added through ReserveIds and CloseAndUpdate, then called (`TestPubSub_ActionConfigurationFile`).
- **Interop:** `TestPubSubMQTT_Actions` runs go-opcua to go-opcua through Eclipse Mosquitto over UADP (chunked) and JSON. A client configures the Responder on a go-opcua server through the PubSubConfiguration file, and a standalone Requestor discovers the Action from the retained ActionMetaData and calls it. No other stack implements PubSub Actions (ledger capability `pubsub.actions`).
- Two counter checks no longer race: the Responder counts its chunks after its Send returns.

---

## v1.10.0

**Date:** 2026-10-25
**Previous release:** v1.9.1

### Summary

PubSub sends and receives gzip compressed JSON NetworkMessages over MQTT 5.0, the content type `application/json+gzip` of Part 14 §7.3.4.9.1.

### Added

- **pubsub: gzip compressed JSON over MQTT 5.0.** `SetJSONCompression(conn, "gzip")` sets the go-opcua connection property `JsonCompression` (Part 14 defines no property for it; it is not sent to the broker): the connection's JSON data, metadata and Action messages go out gzip compressed (RFC 1952) with the Content Type `application/json+gzip`. `Validate` accepts the property only on MQTT connections with the JSON mapping (values `gzip` and `none`). A connection that runs MQTT 3.1.1 cannot say that a message is compressed and sends it uncompressed, logging a warning once.
- **pubsub: subscribers decompress gzip compressed JSON.** By the content type on MQTT 5.0, and by the gzip header on 3.1.1, where the broker forwards no content type (a UADP NetworkMessage cannot start like a gzip stream). A subscriber decompresses at most 16 MiB of a message (`DefaultJSONDecompressionLimit`, set with `WithJSONDecompressionLimit`); a larger message (a decompression bomb), a truncated or corrupt stream and compressed garbage are decode errors. Before, a subscriber rejected every compressed message.

### Tests

- **Unit and e2e:** compressed data and metadata on the wire with MQTT 5.0 and 3.1.1 subscribers, the uncompressed fallback on 3.1.1, the decompression limit at its boundary and against a 64 MiB bomb, broken streams, validation, and PubSub Actions with and without compression.
- **Chaos:** `TestChaosGzipJSON` runs a compressing publisher to an MQTT 5.0 and an MQTT 3.1.1 subscriber while an attacker floods their queues with decompression bombs, truncated and corrupt gzip streams, compressed garbage and mismatched content types, and the broker restarts and drops connections: no corrupt, duplicate or stale data set is delivered and every forgery is counted as a decode error. `TestChaosMQTT5Broker` gains a compressed JSON QoS 2 case.
- **Conformance:** `TestPubSub_BrokerTransportsServerToServer` configures a compressing connection through the server's AddConnection method; the server-to-server subscriber and the standalone runtime decompress it, and the broker sees `application/json+gzip` and no `JsonCompression` user property.
- **Interop:** `TestPubSubMQTT5_GzipJSON` runs go-opcua to go-opcua through Eclipse Mosquitto with subscribers on MQTT 5.0 and 3.1.1, which learn the DataSetMetaData from compressed metadata messages. No other stack compresses PubSub messages (ledger capability `pubsub.mqtt5.gzip`).

---

## v1.9.1

**Date:** 2026-10-24
**Previous release:** v1.9.0

### Summary

Fixes in the library for the key timing of SKS KeySources, URIs with a `;` in NodeId strings, MQTT clients that take a session from each other, a data race in the server's secure channel, a server that closed channels with a client's CloseSecureChannel request, PubSub writer groups that published before their connection listened, and a client test hook race, and a sweep of the test suites for scheduling-dependent tests: every test that passed or failed depending on timing (on a loaded CI runner, under the race detector, or on Linux) now waits for the event it asserts on. The suites were run in rounds of 25 parallel CI runs until a round came back clean, then 50 more: the release commit passed 75 of 75.

### Fixed

- **pubsub/sks: a KeySource changes keys when the SKS does.** `TimeToNextKey` counts from the SKS's response, but the ring started counting only after the session dialed for the fetch was closed, so every ring changed keys later than the SKS by the time that close took. A publisher whose ring lagged secured messages with a key that a subscriber which fetched just after the key change did not hold. The time since the response is now taken off. A fetch still returns no past keys: where a publisher and a subscriber start together, create the subscriber's KeySource first (documented on `KeySource`).
- **ua: URIs in NodeId, ExpandedNodeId and QualifiedName strings are escaped.** The compact JSON and XML forms wrote a namespace or server URI as is into `nsu=<uri>;` and `svu=<uri>;`, and a URI with a `;` ended early when read back: the value came back as a String NodeId of the whole text and did not survive a second encode. A `;` is now written as `%3B` and a `%` as `%25` (Part 6 §5.1.12), and read back by the codec and by `ua.ParseExpandedNodeID`; other percent-encodings are read as written.
- **mqtt: a client waits its backoff before reconnecting after a broker DISCONNECT.** It reconnected at once, so after another connection took its session over it took the session straight back, the other connection could lose it before its CONNACK, and two clients with one client identifier took the session from each other in a tight loop. The backoff now only starts over after a connection that lasted `MaxReconnectDelay`; a connection lost otherwise is still retried at once.
- **uasc: no data race on the request id of a server channel.** The OpenSecureChannel handler set the channel's request id without the lock that `Close` takes to draw one, so a server shutting down while a client (re)opened a channel raced on it.
- **uasc: a server closes a channel with an Error message, not a CloseSecureChannel request.** CloseSecureChannel is a client request (Part 6 §7.1.4); a server that closed its channels (on `Server.Close`, for one) sent one to each client anyway. It now sends an Error message with `Bad_SecureChannelClosed` (§7.1.5, Table 79) and closes the connection, so a client learns why its pending requests failed. The write of the old request carried the server channel's `RequestTimeout`, zero by default, as its write deadline, so it was never sent and clients only saw the connection close; the Error message gets 5 s. A go-opcua client reconnects after either, as before. Clients still send CloseSecureChannel.
- **pubsub: a writer group sends its first message once the subscriptions of its connection are in place.** The writer groups of a connection started publishing while its reader groups and discovery listener were still binding, so a group that publishes once (or rarely) could send its first NetworkMessage before the same runtime listened for it, and that message was lost. Writer groups now wait for the connection's first subscription pass, whether it succeeded or failed.
- **pubsub: a reader keeps the sequence numbers of its writers when it learns new DataSetMetaData.** It dropped them with the fields of earlier frames, so a late or duplicated copy of a message delivered before a discovery announcement or metadata message was delivered again, out of order.
- **client: the publish request test hook is atomic.** A publish loop that outlived `Client.Close` could read the hook while the next test replaced it (a data race under `-race`).

### Tests

- **Interop:** UDP and TCP ports are bound before a peer is told them and replaced when taken (testport checks the IPv6 wildcard and skips the configured ephemeral range); a container whose host port Docker finds taken starts again on other ports; each dotnet discovery probe gets its own go-opcua publisher and ports (Linux kept routing answers to a removed container) and is repeated as Part 14 §7.2.4.6.12.2 expects of a subscriber; adapter client runs are bounded by their own `--timeout-ms`; a data race on a container log buffer; event pulses, subscription recovery, queue isolation and mDNS waits no longer depend on timing.
- **Unit, chaos and conformance:** 21 timing assumptions replaced by waits on the asserted event, among them counters read once while the runtime updates them after the send (`TestChunkedUDP`, discovery), goroutine stack snapshots right after `Close`, key and token lifetimes shorter than an RSA handshake under `-race`, a UDP burst larger than Linux's default receive buffer, and fixed port 4840 in the uacp tests. The AMQP chaos test's silent broker outlasts the client idle time-out, and the test AMQP broker decides whether to withhold a disposition before it routes the message (a consumer could have it before the withholding was read) and drops the links of a connection it ends at once, requeueing their unsettled messages (it kept dealing messages to the dead link of a client that had reconnected, and the subscriber discarded them as older when they came back). The PubSub chaos checker allows for a data set handed to the handler late by the receive goroutine of a connection that was restarted, and `testport` no longer runs out of ports in long `-count` runs. The PubSub unit tests wait until the runtime called the DataSetHandler, not only until it counted the message, and the interop suite gives an adapter's `print-capabilities` 90 s and three attempts (the first container of an image on a busy runner took longer than 30 s) The test MQTT broker sends a resumed session's CONNACK and its queued QoS 1 messages before any publication routed to the session while it reconnected (MQTT §4.6; a subscriber discarded the backlog as older, `TestResumedSessionKeepsOrder`); the LDS interop test allows for the 1 s mDNS goodbye grace of an unregistered server; the rotating key group of the PubSub security conformance test keeps its past keys verifiable; the test MQTT broker sends the retained messages for a new subscription in the critical section that adds it (a retained message published right after a SUBACK reached the subscriber twice, `TestRetainedOnceToNewSubscription`), the keep-alive conformance test tells a stalled runner (measured) from a reader that times out despite keep-alives, the chaos proxy's DropAll also ends a connection it is still setting up (one accepted just before survived it, and a server meant to be cut off stayed connected), the unregistration bound of the discovery chaos test leaves room for a loaded runner, and the reverse-connect chaos storm counts as a fault that alters bytes (a blackhole lifted within the storm cuts the stream inside a message, which the receiver rejects as failed security checks).
- The interop suite runs against opcua-interop **v0.10.1**.
- `server.test`, a compiled test binary committed by mistake, is removed and `*.test` ignored.

---

## v1.9.0

**Date:** 2026-10-24
**Previous release:** v1.8.1

### Summary

PubSub (Part 14) completes its transport and message model: the Ethernet and AMQP 1.0 transports, MQTT 5.0, chunked NetworkMessages, UADP discovery, PubSub Actions and diagnostics objects in the information model.

### Added

- **pubsub, server: PubSub diagnostics objects (Part 14 §9.1.11).** `PublishSubscribe.Diagnostics` (PubSubDiagnosticsRootType, i=17409) and a Diagnostics object on every connection, writer group, reader group, DataSetWriter and DataSetReader (PubSubDiagnosticsConnectionType / WriterGroupType / ReaderGroupType / DataSetWriterType / DataSetReaderType), added and removed with the component: DiagnosticsLevel, TotalInformation, TotalError, SubError, the Reset method (through the PubSub authorizer), the state counters by cause (StateError, StateOperationalByMethod / ByParent / FromError, StatePausedByParent, StateDisabledByMethod), SentNetworkMessages, FailedTransmissions, EncryptionErrors, ReceivedNetworkMessages, ReceivedInvalidNetworkMessages, DecryptionErrors and FailedDataSetMessages, each with Active, Classification, DiagnosticsLevel and TimeFirstChange, and the LiveValues (Configured / Operational DataSetWriters and DataSetReaders, ResolvedAddress, MessageSequenceNumber, StatusCode, MajorVersion, MinorVersion, SecurityTokenID, TimeToNextTokenID). Counters and LiveValues above the DiagnosticsLevel of their object do not count and read `Bad_OutOfService`; the optional TimeFirstChange properties of the root object, which the standard nodeset leaves out, are added with their standard NodeIds.
- **pubsub: Ethernet transport (`opc.eth://`, profile pubsub-eth-uadp).** UADP NetworkMessages directly in Ethernet II frames with EtherType 0xB62C (Part 14 §7.3.3), optionally with an IEEE 802.1Q tag: `opc.eth://<MAC>[:<VID>[.<PCP>]]`. The interface (NetworkInterface) is required; the new builder `pubsub.EthernetConnection(name, url, iface, publisherID)` sets it. A multicast MAC joins the group. A NetworkMessage is at most 1500 bytes or the smaller MTU of the interface, larger ones fail with `transport.ErrMessageTooLarge`. Linux uses `AF_PACKET` raw sockets (CAP_NET_RAW or root), macOS and FreeBSD BPF devices (root or access to `/dev/bpf*`; joining a multicast group needs root on macOS); other systems get `eth.ErrNotSupported`. JSON is not defined over Ethernet and `Validate` rejects it; the server lists the profile in `SupportedTransportProfiles` where it works. go-opcua does no time-scheduled (TSN) sending.
- **pubsub: MQTT 5.0 (Part 14 §7.3.4).** `SetMQTTVersion(conn, MQTTVersion311 | MQTTVersion5 | MQTTVersionBestAvailable)` sets `0:MqttVersion` (Table 201); 3.1.1 stays the default and is unchanged on the wire, BestAvailable falls back to 3.1.1 when the broker refuses 5.0. `SetConnectionProperty` maps the Table 202 `connection-*` properties onto the CONNECT (session expiry, Receive Maximum, Maximum Packet Size, …) and sends the others as user properties; `Validate` checks them. Over MQTT 5.0 messages carry the content type of their mapping (`application/opcua+uadp`, `application/json`; §7.3.4.9) and the `UAMessageType` user property (§7.3.4.8); subscribers pick the decoder by content type and recognise metadata by UAMessageType. `transport.Message` exposes `ContentType` and `UserProperties`.
- **internal/mqtt: MQTT 5.0 client.** Properties on every packet, reason codes as errors with the broker's reason string, session expiry, Receive Maximum and Maximum Packet Size both ways, Maximum QoS, Retain and Wildcard availability, Server Keep Alive, server DISCONNECT, subscription options, and QoS 2 publishing with retransmission on both versions. Topic aliases, enhanced authentication and AUTH packets are not implemented (Topic Alias Maximum is 0).
- **pubsub/uadp, pubsub: chunked NetworkMessages (Part 14 §7.2.4.4.4).** A publisher sends a DataSetMessage larger than the MaxNetworkMessageSize of its group as chunks, each with its own GroupHeader SequenceNumber and NetworkMessageNumber and, in a secured group, its own nonce and signature. Subscribers check the security of every chunk and reassemble them per connection in bounded memory (per message, per publisher and overall, with a timeout), rejecting chunks outside their message, of another total size, duplicates and overlaps; `WithChunkReassembly` sets the limits. Codec: `uadp.EncodeChunks`, `uadp.Reassembler`, `uadp.PeekType`, `DecodeReassembled`. The layout is the one of the OPC Foundation .NET stack 2.x; open62541 1.5.9 neither sends nor accepts chunks. New counters ChunksSent, ChunksReceived, ChunkedMessagesReceived, ChunksDiscarded.
- **pubsub/uadp, pubsub: UADP discovery (Part 14 §7.2.4.6).** All probes (publisher information with every InformationType, FindApplications) and announcements (PublisherEndpoints, DataSetMetaData, DataSetWriter configuration, PubSubConnection, ApplicationInformation), in the specification layout or the .NET 2.x layout, which Decode recognises. With `WithDiscovery(DiscoveryOptions{…})` datagram publishers listen for probes on a multicast connection address and on the DiscoveryAddress, answer them rate-limited (one announcement per 500 ms, a token bucket per connection) and announce their DataSetMetaData at the DiscoveryAnnounceRate; readers without DataSetMetaData, or with a MajorVersion mismatch, probe for it after a random delay with backoff. Announcements with a bad StatusCode are ignored. New counters DiscoveryRequestsSent / Received / Ignored, DiscoveryResponsesSent / Received.
- **pubsub: AMQP 1.0 transport (Part 14 §7.3.4, Annex B.3).** Profiles `pubsub-amqp-uadp` and `pubsub-amqp-json` (`transport.ProfileAMQPUADP`, `transport.ProfileAMQPJSON`), URL schemes `amqp://` and `amqps://`, builder `pubsub.AMQPConnection`. A message carries the NetworkMessage in one data section with a UUID `message-id`, the subject `ua-data` or `ua-metadata` and the content type of the mapping (Table B.1); the Table B.2 writer group and writer properties (`message-to`, `message-correlation-id`, …) set the message properties, other properties are application properties. BestEffort and AtMostOnce are sent pre-settled, AtLeastOnce unsettled and waiting for the broker's acceptance; ExactlyOnce is downgraded to AtLeastOnce. The subject is the UAMessageType of the message (`ua-data`, `ua-metadata`, `ua-action-request`, …); received messages report their content-type, and their subject as the UAMessageType, so the subscriber picks the decoder like with MQTT 5.0. Queue names are AMQP addresses (RabbitMQ 4: `/queues/<q>`, `/exchanges/<x>/<key>`; ActiveMQ Artemis: plain addresses); AMQP has no retained messages, so metadata belongs on a queue. The server lists both profiles in SupportedTransportProfiles. Not implemented: AMQP over WebSockets, promoted fields (Table B.3).
- **internal/amqp: a dependency-free AMQP 1.0 client.** SASL ANONYMOUS, PLAIN and EXTERNAL, TLS, max-frame-size negotiation, idle time-outs with heartbeats, session and link flow control, multi-frame messages, settled and unsettled deliveries, and reconnect with backoff that attaches the links again and resends unsettled messages. Everything decoded from the network is bounded (frame size, nesting depth, counts and lengths before allocation).
- `transport.PublishOptions` has `ContentType`, `MessageType`, `MessageExpiry`, `UserProperties` (MQTT 5.0) and `Properties` (AMQP); the publisher fills them, each transport uses what it can carry.
- **pubsub: PubSub Actions (Part 14 §6.2.11.2).** A DataSetWriter of a PublishedAction (`pubsub.PublishedActions`) is a Responder whose Action targets run Go handlers (`WithActionHandler`, `SetActionHandler`, `ActionInvocationFrom`); `(*PubSub).CallAction` is the Requestor, with RequestId and CorrelationData correlation, Idle acknowledgement, timeouts (`ErrActionTimeout`) and resends for datagram transports (`ActionTarget.ResendInterval`). Actions follow the ActionState semantics of Tables 83/84 (a request runs once, duplicates get the current state, Done is repeated until Idle or the TimeoutHint), are bounded by `ActionOptions` (rate, burst, concurrent exchanges, MaxTimeout), and run over UDP, MQTT 3.1.1 / 5.0 and AMQP with the UADP mapping (secured with the group's SecurityMode) and JSON. Undecodable, misaddressed or insufficiently secured requests get no response; a datagram ResponseAddress must be the request's source host or a multicast group, so a responder cannot be used to reflect traffic. Codec: UADP ActionRequest / ActionResponse NetworkMessages (ActionHeader, DataSetMessage types 5 and 6, `uadp.PeekAction`) and JSON `ua-action-request` / `ua-action-response`, with bounded decoding. New counters ActionRequestsSent / Received / Rejected, ActionResponsesSent / Received, ActionTimeouts; configuration validation of Table 85 (PublishingInterval 0 for action-only groups, the request QueueName on brokers); helpers `ActionRequestTopic` / `ActionResponseTopic`. The server shows PublishedActions as PublishedDataSetType objects (the 1.05 nodeset has no PublishedActionType). Not implemented: binding action targets to server Methods (PublishedActionMethod), ActionMetaData / ActionResponder discovery announcements, chunked action messages.
- **pubsub: `Diagnostics`, `ResetDiagnostics`, `SetDiagnosticsLevel`, `WithDiagnosticsLevel`.** The runtime keeps the Part 14 counters per component next to the cumulative `Counters` of `Status`, which a Reset does not touch; `DiagnosticsCountersOf` lists the counters of a component kind with their classification and level.

### Tests

- `TestBrokerThatDoesNotReadIsDropped` (internal/amqp) models the broker that does not read with a client connection whose writes block, instead of a real peer that floods without reading: on Linux the full receive queue of such a peer can stall the TCP connection in both directions before the client has queued enough answers to notice, and the test hung (failed CI). The stall-based tests of the server channel writer, the MQTT client and broker and the chaos suite were checked on Linux for the same pattern and pass repeatedly.
- Runtime review: regression tests (`pubsub/runtime_regress_test.go`) for Action routing to readers (JSON and chunked), the reader stream bound, chunk expiry and chunk properties, reader security groups, Action exchange expiry and its tombstones, exchanges ending with their writer, CallAction while the send blocks, Responder readiness, unknown-writer counting, the discovery context race and nil ExtensionObject bodies; the Action tests pass at `-race -count=20 -cpu=1,4,8`. The docs say that handlers and event callbacks must not call Close or wait for CallAction.
- Interop pin update: the suite runs against opcua-interop **v0.10.0** (release run https://github.com/otfabric/opcua-interop/actions/runs/40100248770), whose UA-.NETStandard adapter has PubSub. New `interop/dotnet_pubsub_peer_test.go`: UADP and JSON codecs, UDP with the Variant, DataValue and RawData field encodings, Sign and SignAndEncrypt (Aes128 / Aes256-CTR), MQTT 3.1.1 and 5.0 with UADP and JSON, the runtime with TargetVariables, chunked NetworkMessages and UADP discovery (.NET layout), verified in both directions; new ledger capabilities `pubsub.uadp.chunk` and `pubsub.uadp.discovery`. The PubSub peer tests are parameterised by the peer adapter.
- End-to-end server to server (conformance): variables published over MQTT 5.0 and AMQP 1.0 with UADP, JSON and SignAndEncrypt, configured by an OPC UA client through the PubSub methods of the server, written to target variables of another server, with the wire checked for content types, UAMessageTypes, subjects, QoS 2 and connection properties (`TestPubSub_BrokerTransportsServerToServer`); chunked UADP over UDP (`TestPubSub_ChunkedUDPServerToServer`); a reader that learns its DataSetMetaData from a server publisher through discovery (`TestPubSub_DiscoveryServerPublisher`); the diagnostics objects read, reset and leveled through a client (`TestPubSub_DiagnosticsThroughClient`); invalid transport settings refused by AddConnection and BestAvailable falling back to 3.1.1 (`TestPubSub_RemoteConnectionValidation`); the Ethernet transport end to end over an in-memory link, lossy and with discovery (`TestE2EEthernetMemory*`).
- Chaos: MQTT 5.0 persistent sessions and AMQP 1.0 links while the broker restarts, disconnects with reason codes, detaches links, withholds dispositions and stops heartbeats, with exactly-once delivery checked; chunks and discovery over an in-memory network that drops, duplicates, reorders, truncates and corrupts, with forged chunk and probe floods; diagnostics Reset, SetDiagnosticsLevel and client reads while components come and go; five publishers and five subscribers on shared AMQP and MQTT 5.0 brokers while runtimes start and close. New fuzz targets `FuzzRuntimeReceive`, `FuzzDiscoveryRoundTrip`, `FuzzValidateConnection` and the Ethernet `FuzzParseURL`.
- `TestChaosAMQPBroker` (chaos/pubsub): the silent-broker fault lasts 2.5 s, longer than the 2 s after which a client that announces a one-second `connection-idle-time-out` gives up (it announces half its time-out), and no longer counts as a renewed connection; a run ending in withheld dispositions followed by silence left the publisher waiting for its outcomes.
- `TestBrokerClosesConnection` (internal/amqp) no longer panics when its handler stores errors of two types, and `TestRequest_SendFailures` (uasc) holds the server's answer until the duplicate request ID has been sent.
- Actions: codec round-trip, malformed-input and fuzz tests (`FuzzDecodeAction`, JSON `FuzzDecode` seeds); Responder / Requestor protocol, limit, security and lifecycle tests; end-to-end Actions over UDP (plain and SignAndEncrypt), MQTT 3.1.1 and 5.0, and AMQP 1.0. `TestV5SessionTakeover` is split from `TestV5ServerDisconnect`, whose first client took the session back while the second one dialled.
- Transport review: new fuzz targets for the AMQP connection and session state machine (`FuzzClientFrames`), MQTT 3.1.1 / 5.0 client packet handling (`FuzzClientPackets`) and the BPF record parser of the Ethernet transport (`FuzzBPFRecords`); regression tests for Close from a handler, packet-identifier exhaustion, a stalled MQTT broker, an AMQP broker that floods without reading, oversized QoS 1/2 messages and acknowledgements of unsent publications; `TestMQTT5EndToEnd` waits for the metadata announcement instead of reading it once.
- Interop through real brokers: MQTT 5.0 against open62541 1.5.9 through Mosquitto 2.0.22 in both directions (UADP and JSON; go-opcua publishes with QoS 2 and an MQTT 5.0 listener checks the content type and UAMessageType; open62541 on 3.1.1), ledger capability `pubsub.mqtt5`; AMQP 1.0 go-opcua to go-opcua through RabbitMQ 4.1.4 and ActiveMQ Artemis 2.42.0 (UADP unsecured and SignAndEncrypt, JSON, metadata learned from a queue), ledger capability `pubsub.amqp` (open62541 has no AMQP).
- AMQP: `internal/testutil/amqpbroker`, an in-process AMQP 1.0 broker with queues, topic fan-out, credit, settlement and fault injection (dropped connections, detached links, refused opens and addresses, withheld dispositions, restart); malformed-input and fuzz tests of the frame and value decoders; end-to-end runtime tests with UADP and JSON, metadata from a queue, Sign and SignAndEncrypt and a broker restart.
- Chunks and discovery: codec round trips, fuzzing of the chunk and discovery decoders, reassembly limits and every rejection, runtime tests for secured chunked messages and for probe, announcement and rate limiting. `TestPubSub_MessageSecurity` tells a message lost at a key change (an encode error of the publisher or a decode error of the subscriber) from a UDP datagram the host dropped under load; `transport.TestRegistry` can run more than once in a process.
- MQTT 5.0: the test broker speaks 5.0 and QoS 2, honours the client's limits and subscription options and can refuse or disconnect with a reason; client, transport and runtime tests cover both versions, BestAvailable fallback, content types and properties. `TestSecuredGroup` no longer reads a subscriber's counter before that subscriber has received a message.
- Ethernet transport: unit tests for the address grammar, frame building and parsing (fuzzed), receive filtering and the OS layers against replaceable system calls; real-socket tests on the loopback interface and a veth pair, including a publisher / subscriber runtime test with UADP and SignAndEncrypt, which skip without raw access. The new CI job `pubsub-eth` runs them as root and fails instead of skipping (`GO_OPCUA_ETH_REQUIRE`).
- Interop: UADP over Ethernet against open62541 1.5.9 in both directions, unsecured and SignAndEncrypt (PubSub-Aes256-CTR), new ledger capability `pubsub.uadp.eth` (C→O, O→S). The adapter runs on a Docker bridge network with a named bridge interface, on which go-opcua sends and receives raw frames; the new Interop job `ethernet` runs the tests as root on Linux, and they skip elsewhere.

### Dependency

- `golang.org/x/sys` is a direct dependency (raw sockets and BPF of the Ethernet transport).

### Fixed

- **pubsub/transport/eth: a frame reflected by the network is not delivered twice (Linux).** A publisher and a subscriber on one host each got every frame twice where the network sends a frame back to its sender (Docker's networks, a bridge in hairpin mode): once through the outgoing tap and once as received from the interface's own MAC address. On Linux, where the tap marks the frames the host sends, a received frame from the interface's own address is dropped. Found with `opcuactl pubsub publish` / `subscribe` in one container; `TestReceiveReflectedFrame`. The in-memory test segment marks the host's own frames outgoing as the OS does.
- **pubsub: one datagram could crash a subscriber.** An Action message that the quick type check missed (a JSON MessageType late in the message or escaped, an MQTT topic of another type, a reassembled chunk) reached the readers as an ActionRequest / ActionResponse DataSetMessage and panicked while the runtime's lock was held. Every decoded Action message now goes to the Action handling, and readers ignore Action DataSetMessages.
- **pubsub: a reader keeps at most 1024 publisher streams** (least recently used evicted); forged PublisherIds grew its memory without bound.
- **pubsub: incomplete chunked messages expire after the reassembly timeout** even when no further chunk arrives, counted as ChunksDiscarded; chunks carry the ContentType, MessageType and properties of unchunked messages.
- **pubsub: a reader's SecurityGroupId no longer lowers the security of its group** when the reader's own SecurityMode is Invalid or None.
- **pubsub Actions: a handler past its deadline is cancelled and answered Done with Bad_Timeout**; it counts toward MaxConcurrent until it returns, and late duplicates of an ended exchange are answered for 5 s (at most 256 exchanges) instead of running the handler again. Stopping or removing a writer ends its exchanges.
- **pubsub Actions: CallAction returns at its timeout while the transport send blocks** (MQTT QoS 1 during an outage); a Responder's writer group is Operational only once its broker request queue is subscribed; UADP requests for an unknown DataSetWriter count as ActionRequestsRejected, as documented.
- **pubsub: a data race between discovery sends and Start**, and a panic of `New` on an ExtensionObject with a nil structure pointer.
- **client: switching sessions no longer sets off a reconnect.** `ActivateSession` closes the session it replaces while that session is still the client's; a Publish of it answered with `Bad_SessionIdInvalid` or `Bad_SessionClosed` in that moment was taken as the loss of the client's session, and the client went Disconnected and Reconnecting. The session being replaced now counts as left from the moment it is closed. Found by an intermittent `TestClientCovActivateSessionRecreatesSubscriptions` failure in CI; `TestLeftSession_SessionBeingReplaced`.
- **pubsub/jsonmsg: a DataValue field whose Value has no UaType is decoded.** Opc.Ua.PubSub's JsonEncoder leaves the UaType out when the DataSetMetaData implies it (`{"Temp":{"Value":21.5,"SourceTimestamp":…}}`); jsonmsg failed such a field with `cannot decode JSON number as Variant`. The Value is now typed by the field's DataSetMetaData like a RawData field, or by its JSON form without metadata. Found by the UA-.NETStandard interop tests.
- **pubsub: a connection URL must fit its TransportProfileUri.** A URL of a built-in transport with another profile (an `amqp://` URL with the MQTT profile, `opc.udp://` with AMQP, …) was accepted by `Validate`, `AddConnection` and the AddConnection method of the server, and ran the transport of the URL under the profile of the configuration; it is now refused with `Bad_ConfigurationError`. Schemes of transports the application registers take any profile. Found by the end-to-end conformance tests.
- **ua: a nil structure in an array is written as the zero structure in XML.** It was an empty element, which decodes to the zero structure, so the XML of such a value was not a fixed point of decode and encode. Found by the codec chaos test.
- **pubsub: a message that crosses a MessageReceiveTimeout is no longer delivered twice.** The timeout made a reader forget the sequence numbers of its writers (so that a restarted publisher is not discarded), and a late or duplicated copy of the last message arriving just after it was delivered again (found by the chaos network test). The timeout now marks the sequence numbers expired: the last message again, or one up to 16 behind it, is discarded; a publisher that restarted further behind is resynchronised to. The merged delta-frame fields are still dropped.
- **pubsub/transport, internal/amqp, internal/mqtt: Close from a message handler no longer deadlocks.** Closing an AMQP, MQTT, Ethernet or UDP connection from inside its own handler waited for the handler, that is for itself; Close from another goroutine still waits for a running handler, and no handler starts after Close.
- **internal/mqtt: no hang when the packet identifiers run out.** A broker that never acknowledges QoS 1/2 publications made the client loop forever under its lock once all 65535 identifiers were in use, freezing Publish, Subscribe and Close. At most 64511 publications are now in flight; beyond that Publish returns `ErrNoPacketID`.
- **internal/mqtt: Close returns within about a second when the broker has stopped reading**, instead of waiting for a blocked write up to the keep-alive or the broker's Server Keep Alive (up to 18 hours).
- **internal/mqtt: QoS 1/2 messages dropped for exceeding the maximum packet size are acknowledged (MQTT 3.1.1)**, so the broker no longer stops delivering once its in-flight window is full or redelivers them on every reconnect.
- **internal/amqp: a broker that keeps sending without reading the client's answers is disconnected** instead of making the client queue flow and disposition frames without limit.
- **internal/mqtt: an acknowledgement for a publication that was never sent no longer completes it as delivered**, and the decoder refuses a CONNECT without a protocol name (found by fuzzing).
- **pubsub: a reader without DataSetMetaData no longer fails JSON messages that arrive before the metadata.** A reader configured without metadata holds an empty one, and the JSON decoder checked the field names of the message against it (`field "…" is not in the DataSetMetaData`), counting a decode error for every message until the announcement arrived. Such a reader now has no metadata to decode against, and the message decodes by its field names. Over MQTT the retained announcement usually came first; over AMQP, where nothing is retained, data and metadata travel on separate links.
- **pubsub: ExactlyOnce is QoS 2 over MQTT.** A `RequestedDeliveryGuarantee` of ExactlyOnce published with QoS 1; it is QoS 2 now (§7.3.4.5), with both MQTT versions.
- **server: Browse reports the type definition of a target, not its DataType.** The `TypeDefinition` of a ReferenceDescription to a Variable was the Variable's DataType (e.g. `i=6` for an Int32 variable); it is the target of the Variable's HasTypeDefinition reference, and the null NodeId for node classes other than Object and Variable (Part 4 §7.30). `MapNamespace` returned the variable itself as its type definition and its Objects folder reference had a NodeId of its own namespace as reference type; they are BaseDataVariableType, FolderType and Organizes now.

---

## v1.8.1

**Date:** 2026-10-24
**Previous release:** v1.8.0

### Summary

Interop pin update (the suite runs against opcua-interop **v0.9.0**), four new interop peers in CI next to open62541 and Milo (async-opcua, UA-.NETStandard, node-opcua, opcua-asyncio), a fix that keeps a session alive while its request waits, a fix for the first sequence number of server channels, three interoperability fixes found by UA-.NETStandard, two found by opcua-asyncio (security token renewal, Republish recovery), and the client now sends the caller's ReturnDiagnostics and AuditEntryId.

### Fixed

- **server: the first sequence number of a channel is below 1024.** The channel broker seeded new channels with 1..1023 and the first chunk carries seed+1, so about one channel in 1023 started at 1024. With the RSA security policies the first sequence number must be below 1024 (Part 6 §6.7.2.4); clients that check it (async-opcua) closed the channel with `Bad_SequenceNumberInvalid`. Found by the async-opcua interop peer.
- **uapolicy: RSA-OAEP-SHA256 plaintext block size.** Aes256_Sha256_RsaPss computed the plaintext block size of asymmetric encryption with the padding of SHA-512 (`2·64+2` instead of `2·32+2` bytes), so asymmetric messages were split into blocks 64 bytes smaller than the peer expected; UA-.NETStandard failed to verify their signatures. The client and server of this library agreed with each other, which hid it. Found by the UA-.NETStandard interop peer.
- **server: CreateSession endpoints for another host name.** CreateSession returned no `ServerEndpoints` when the client connected with a host name that no endpoint URL matches (a container name, an IP address); it now returns all endpoints of the server. UA-.NETStandard clients abort the session without a matching endpoint.
- **server: client certificate chains.** `WithClientCertificateTrustList` read only the first certificate of a client certificate chain; the leaf is verified and the rest of the chain is used as intermediates (Part 6 lets a client send its certificate chain).
- **client: the RequestHeader of the caller is kept.** The secure channel built a new RequestHeader for every request and kept only its AdditionalHeader, and `Read` and `Browse` cloned the request without its header, so a `ReturnDiagnostics` mask or an `AuditEntryId` the caller set never reached the server: no server returned DiagnosticInfos to a go-opcua client. Both are sent now (the authentication token, timestamp, request handle and timeout hint stay the channel's). Found by the server diagnostics interop tests.
- **uasc: a replaced security token is not renewed again.** When `Renew` replaced a token before its scheduled renewal fired, the timer still renewed the superseded token: the OpenSecureChannel request took that token's next sequence number, one already used on the channel (Part 6 §6.7.2.4). open62541 and Milo tolerate this; opcua-asyncio closes the channel and the request times out. The renewal of a token that is no longer active is skipped, since its successor schedules one of its own. Found by the opcua-asyncio interop peer.
- **client: a Republish answered without the requested message ends the republish loop.** The recovery loop took any NotificationMessage of a Good Republish response as the retransmission. opcua-asyncio answers a sequence number it does not hold with Good and an empty message (sequence number 0), so the client rewound the subscription's sequence numbers and asked again until recovery failed. A response that does not carry the requested sequence number is treated like `Bad_MessageNotAvailable`. Found by the opcua-asyncio interop peer.
- **server: a request keeps its session alive when it arrives.** Requests of all channels are handled one at a time, and the session timeout was restarted only when the handler got to a request, so a session whose requests waited behind slow ones (a busy server, a long method call) could be closed with `Bad_SessionIdInvalid` although its client was active. Part 4 §5.6.2 counts from the last request the server received: each channel now restarts the timeout when a request arrives. Session activity is also measured on the monotonic clock, so a step of the wall clock neither expires a session nor keeps one alive. Found by an intermittent `TestSession_TimeoutEnforced` failure under the race detector; `TestSessionTouchedWhenRequestArrives` fails without the fix. A request for a session whose timeout has already elapsed no longer revives it before the periodic reaper removes it: the session lookup and the arrival of the request leave an expired session expired, and the request gets `Bad_SessionIdInvalid` (`TestExpiredSessionNotRevived`).

### Tests

- Interop images pinned to the opcua-interop v0.9.0 multi-arch digests of all six adapters (open62541 `9c5757d5…4a811f88`, Milo `68f450b0…e34579e1`, async-opcua `6a936193…de2d405d7`, dotnet `57b41e14…2099bc6d`, node-opcua `98be675f…cecede37`, asyncua `725d9d1f…85ac471c`; release run https://github.com/otfabric/opcua-interop/actions/runs/40071233368). Since v0.8.2 the open62541 adapter re-enables PubSub components that went to Error when an MQTT send failed before the broker accepted the connection, and no longer aborts with a double free when the broker refuses connections (the intermittent `mqtt-json` failure).
- All six peers run in every interop CI run, in ten shards; `interop/coverage.json`, the peer ledgers and the coverage render name v0.9.0.
- **Interop: no test passes without checking its claim.** async-opcua and node-opcua accept a Write that carries a SourceTimestamp (Good), as Milo does: their `write.encoding-mask` rows are `unsupported` now, not `verified`. The UA-.NETStandard Write test asserts its BadWriteNotSupported instead of only logging the result, the untrusted-certificate tests fail when the Go client refuses the certificate itself (the server's trust check would go untested), and the open62541 TransferSubscriptions test requires Good instead of accepting a service error.
- **Interop:** a new peer, the FreeOpcUa async-opcua 0.19.0 Rust stack (opcua-interop v0.9.0 `async-opcua` adapter, `ASYNC_OPCUA_IMAGE`), in both directions with its own ledger `interop/testdata/ledger-async-opcua.json`, checked by `TestAsyncOpcuaLedgerValid` (see INTEROP.md). What async-opcua lacks (ECC, LDS and mDNS, PubSub, the 1.05 JSON / Part 6 XML encodings) is `unsupported` in the ledger and skipped by the tests; the stack deviations it showed (a type-mismatched Write is accepted, Browse of an unknown node is `Good`, no event queue overflow event) are skips with the reason.
- **Interop:** a new peer, the OPC Foundation UA-.NETStandard 2.0.1 C# stack (opcua-interop v0.9.0 `dotnet` adapter, `DOTNET_IMAGE`), in both directions, with the go-opcua LDS (registration, `TestMulticast_GoAndPeers`) and the JSON / XML codec, with its own ledger `interop/testdata/ledger-dotnet.json`, checked by `TestDotnetLedgerValid` (see INTEROP.md). What the dotnet adapter does not offer (reverse connect, ECC, LDS and mDNS server, PubSub) is `unsupported` in the ledger. The shared history helpers treat the end time of a raw read as exclusive.
- **Interop:** a new peer, node-opcua 2.187.12 (TypeScript / Node.js; opcua-interop v0.9.0 `node-opcua` adapter, `NODE_OPCUA_IMAGE`), in both directions with its own ledger `interop/testdata/ledger-node-opcua.json`, checked by `TestNodeOpcuaLedgerValid` (see INTEROP.md). What node-opcua lacks (ECC, AddNodes / DeleteNodes, Query and HistoryUpdate on the server, an LDS in the adapter, PubSub, the codec operation) is `unsupported` in the ledger and skipped or pinned by the tests; the stack deviations it showed (an IndexRange on a scalar is answered `Good`, the event queue is revised to at least 100 so its overflow cannot be provoked) are skips with the reason. The node-opcua LDS registration test uses a secured go-opcua LDS, the only kind node-opcua registers with.
- **Interop:** a new peer, FreeOpcUa opcua-asyncio (PyPI `asyncua` 2.1.0, Python; opcua-interop v0.9.0 `asyncua` adapter, `ASYNCUA_IMAGE`), in both directions with its own ledger `interop/testdata/ledger-asyncua.json`, checked by `TestAsyncuaLedgerValid` (see INTEROP.md), including the C→P services (chunking, SetTriggering, TransferSubscriptions identity, references, diagnostics). What asyncua lacks (ECC, reverse connect, mDNS and FindServersOnNetwork, node management for the adapter's User role, server diagnostics, PubSub, the codec operation) is `unsupported` in the ledger and skipped or pinned by the tests. The stack deviations it showed are skips with the reason (`asyncuaDeviation`) and `unsupported` rows: TimestampsToReturn and IndexRange are ignored, Write to an unknown node is `Bad_UserAccessDenied`, Browse has no continuation points, ModifySubscription / ModifyMonitoredItems / MonitoringMode Sampling are not applied, the deadband compares with the previous sample, no event queue overflow event, Republish of an unknown message is `Good`, TransferSubscriptions checks no identity, and an unregistration leaves the server listed. `assertPeerDataChangeFilter` skips only the deadband or sampling-interval case of a peer listed in `peerDataChangeDeviation`, so its trigger case is still asserted.
- **Interop: client services against every peer server** (`interop/c2p_services_peer_test.go`, 10 new capabilities). They cover: multi-chunk messages of about 200 KB over Basic256Sha256 and Aes256_Sha256_RsaPss SignAndEncrypt, sized from the negotiated limits, with the chunk counts asserted; SetTriggering and RemoveLinks with the linked item in Sampling; the TransferSubscriptions identity rules; AddReferences / DeleteReferences; ServerDiagnosticsSummary and SessionDiagnosticsArray; and a Read with ReturnDiagnostics, whose DiagnosticInfos are decoded. A JSON Verbose codec round trip runs with Milo and UA-.NETStandard in both directions. What a peer lacks is `unsupported` in the ledgers, never faked: Add/DeleteReferences on Milo, async-opcua and node-opcua; server diagnostics on Milo, async-opcua and UA-.NETStandard; operation DiagnosticInfos everywhere except UA-.NETStandard; and the Verbose form on open62541.
- `chaos/pubsub` `TestParallelStartClose`: the order check no longer spans a reader restart that fell between the runtime processing a data set and calling the handler (the handler runs after the runtime releases its lock); a restart is bounded by the Timestamp of the earlier data set instead of the handler call.
- The asyncua `monitoreditem.percent-deadband` server case skips as a stack deviation (asyncua 2.1.0 accepts a percent deadband without applying it) instead of failing on the missing adapter feature when the capabilities are required.
- The channel writer tests start with every in-flight slot free: the writer returns the slot of the setup round trip after the write, which can be after the client got the response (`TestChannelWriterCov_SendAfterClose` found a slot still taken).
- `TestPubSub_KeepAliveAndReceiveTimeout` counts the receive timeout of the stopped publisher from the moment it stops; a keep-alive delayed past the 300 ms timeout on a loaded machine (an extra Error → Operational cycle in the reader's states) no longer fails it. The comparison of the keep-alives sent and received waits for the publisher's counter, which is updated after the send returns.
- `TestCloseSemantics` (UDP transport) checks that no receive loop is left after Close instead of comparing goroutine counts, which other goroutines of the test binary change.
- `TestOpen62541LDS_GoServerRegisters` waits for the registration event as well as the FindServers listing; the LDS can list the server before the RegisterServer2 response reaches the registrant.

### Docs

- **README:** the comparison covers all six interop peers (open62541, Eclipse Milo, async-opcua, UA-.NETStandard, node-opcua, asyncua) in one feature table, followed by the interop evidence per peer ledger.
- **New [docs/interop-gaps.md](docs/interop-gaps.md):** what go-opcua does not implement and what to use instead, go-opcua behaviour you may notice, the deviations of each peer stack the interop suite found, and the go-opcua defects interop found, with the version that fixed them.
- `docs/encodings.md` lists the live codec peers per encoding, `docs/pubsub.md` what the other stacks have, and `docs/server-guide.md` what the server does not implement.

---

## v1.8.0

**Date:** 2026-10-24
**Previous release:** v1.7.1

### Summary

Security and robustness release: the server no longer accepts username or issued identity tokens that nobody validated, the secure channel keeps its sequence numbers contiguous when a send fails, and several panics on malformed server responses are now errors. Test coverage of the client, node, secure channel, server and transport code is raised to 93–100% per file.

### Behaviour changes

- **server: username tokens need a validator.** A server with `EnableAuthMode(ua.UserTokenTypeUserName)` and no `WithUsernameValidator` accepted every user name and password. It now rejects them with `Bad_UserAccessDenied`, as it does X.509 user tokens without an `X509UserValidator`. Part 4 leaves the decision to accept a user identity to the server, so this stays within the specification. **Servers that offer username login must register a validator.** The example servers and the integration test server now do; `examples/server_test` takes `-user` and `-password` and offers username login only when both are set.
- **server: warning for auth modes without a validator.** `server.New` logs a warning for every enabled UserName, Certificate or IssuedToken mode that has no validator, since every token of that type will be rejected.
- **server: issued tokens need a validator.** A server with `EnableAuthMode(ua.UserTokenTypeIssuedToken)` accepted every IssuedIdentityToken without checking it. The new `WithIssuedTokenValidator` registers a validator that receives the token as the issuer created it (decrypted where the security policy encrypts it); without one, issued tokens are rejected with `Bad_IdentityTokenRejected`, as X.509 user tokens are without an `X509UserValidator`. **Servers that use issued tokens must register a validator.**
- **uapolicy: AES rejects bad key and IV sizes.** `AES.Encrypt` zero-padded a short key while `Decrypt` did not, and an IV that is not one block long panicked in `cipher.NewCBC*`. Both now return `ErrInvalidSecurityConfig`.

### Fixed

- **uasc:** a request that failed to encode or sign, or was cancelled before a chunk was written, left its response handler behind and used up the sequence numbers of the chunks it never wrote; the peer of a secured channel refuses every chunk after such a gap. The handler is removed and the numbers of unwritten chunks are given back. A chunk whose write failed keeps its number, since part of it may have reached the peer, and an AEAD policy cannot open a chunk that reuses a number. `SendMsgWithContext` did not take the send lock, so concurrent sends could interleave sequence numbers; it does now.
- **client: no reconnect on a fault of a session the client has left.** A request still under way in the session the client had before (typically a Publish when the application activated another session, which closes the previous one) is answered with `Bad_SessionIdInvalid`. The connection monitor took that for the session in use and reconnected. The secure channel now reports such a fault as a `uasc.RequestFault` carrying the request's authentication token, and the monitor ignores faults of a session it no longer uses.
- **client: no second recreation of a subscription on a stale `Bad_NoSubscription`.** A Publish request that reached the server in the moment a subscription was being recreated (deleted, then created again) found the session without subscriptions; the monitor then marked the new subscription broken and recreated it once more, changing its id under the caller. Only the publish loop handles `Bad_NoSubscription` now, and only if no subscription was registered since the request was sent. `Bad_NoSubscription` is no longer a reconnect trigger of the secure channel (only Publish requests get it).
- **server: a channel that cannot send is closed.** The response writer took `ErrSecureChannelClosed` (no active security token) for a response that could not be encoded: it tried a ServiceFault, which failed the same way, and kept the channel instead of closing it. It is treated as a broken connection now. Seen as an intermittent CI hang of `TestChannelWriterCov_FaultOnDeadConnection`; `TestChannelWriterCov_NoActiveToken` reproduces it deterministically.
- **client:** `Node.BrowseName`, `DisplayName`, `AccessLevel` and `UserAccessLevel` panicked on an attribute value of an unexpected type, and `Browse`/`BrowseNext` on a response without exactly one result; they return an error.

### Tests

- Fault and end-to-end tests over real channels and servers: secure channel (every policy, truncated and malformed chunks, sequence gaps, bad signatures, unknown tokens, abort chunks, chunk limits, renewals), client and node APIs, server channel writer, event monitor, historian and PubSub, uacp connections and reverse connect, mDNS sockets (through replaceable OS calls, so no host multicast is needed) and the AES/HMAC/RSA-PSS primitives.
- Regression tests for both client races (`TestStaleSessionFaultIgnored` reproduces the reconnect seen in CI without the fix), and the monitor trigger tests now send `Bad_NoSubscription` on a Publish request, where servers send it.
- `chaos/pubsub` `TestParallelStartClose` no longer reports a data set the kernel delivered late to a reader that had just been restarted: a restarted reader starts over, so the order is only checked between two restarts.
- Own-package coverage per file: `client.go` 61% → 93%, `node.go` 58% → 99.6%, `uasc/secure_channel.go` 51% → 97%, `uasc/secure_channel_renew.go` 69% → 100%, `server/channel_writer.go` 47% → 94%, `server/event_monitor.go` 73% → 100%, `server/historian.go` 79% → 100%, `server/pubsub.go` 84% → 99%, `uacp/conn.go` 84% → 94%, `uacp/reverse.go` 94% → 96%, `internal/mdns/conn_udp.go` 40% → 100%, `uapolicy/crypto_aes.go`, `crypto_hmac.go`, `crypto_rsapss.go` → 100%.

---

## v1.7.1

**Date:** 2026-10-24
**Previous release:** v1.7.0

### Fixed

- **pubsub/sks:** `KeySource` refetched the keys one key change too late: after the change that left it with no future key instead of the one that leaves it with one, as documented. A fetch that took longer than one key lifetime (an SKS under load, a new SignAndEncrypt session per fetch) let the ring run out of keys, and a subscriber rejected the messages of a publisher that had fetched first. A fetch now has two key lifetimes to complete when the SKS hands out two or more future keys.
- **pubsub/sks:** a received message whose token is just ahead of the keys a `KeySource` holds (the peer fetched first) now triggers a fetch, at most once per `MinRetry`.

### Tests

- Fake-clock test of the refresh schedule for 0–5 future keys, a test against an SKS that takes a whole key lifetime to answer, and a test of the token-triggered fetch; each fails on the old schedule.

---

## v1.7.0

**Date:** 2026-10-24
**Previous release:** v1.6.0

### Summary

Feature release adding OPC UA PubSub (Part 14): publishers and subscribers over UDP and MQTT with the UADP and JSON message mappings, UADP message security with the PubSub-Aes128-CTR / PubSub-Aes256-CTR policies, the Security Key Service, the PublishSubscribe information model with its configuration methods in the server, and client helpers to configure any Part 14 server. PubSub is interoperability-tested against open62541 v1.5.9 through [opcua-interop v0.8.1](https://github.com/otfabric/opcua-interop/releases/tag/v0.8.1); Eclipse Milo 1.1.8 has no PubSub implementation. The library stays pure Go without new module dependencies (the MQTT 3.1.1 client is built in).

### Added — PubSub

- **Runtime** (package `pubsub`): `pubsub.New(*ua.PubSubConfigurationDataType, ...)` runs PubSubConnections, WriterGroups, DataSetWriters, ReaderGroups, DataSetReaders and PublishedDataSets from the standard configuration model; components can be added, removed, enabled and disabled at run time and follow the Part 14 state machine (Disabled, Paused, PreOperational, Operational, Error). Publishers: publishing interval and offset, key frames and delta frames (KeyFrameCount), keep-alive, DataSetOrdering, splitting of oversize groups, MQTT topics and retained metadata, PublishedDataItems through a `DataSource`, PublishedEvents through an `EventSource`. Subscribers: filtering by PublisherId / WriterGroupId / DataSetWriterId, sequence number checks, delta frame merging, MessageReceiveTimeout, MajorVersion checks, a `DataSetHandler`, TargetVariables (with OverrideValueHandling) and SubscribedDataSetMirror through a `TargetWriter`. Builders (`UDPConnection`, `MQTTConnection`, `WriterGroup`, `JSONWriterGroup`, `PublishedDataItems`, `DataSetReader`, `Secure`, ...) and `Validate`.
- **Message mappings:** `pubsub/uadp` (all NetworkMessage and DataSetMessage header options, Variant / DataValue / RawData field encodings, key and delta frames, keep-alive, events, DataSetMetaData announcements, message security) and `pubsub/jsonmsg` (`ua-data` with every content mask, `ua-metadata`, `ua-status`). Model in `pubsub/message`; both decoders are fuzzed.
- **Transports:** `pubsub/transport/udp` (`opc.udp://`, unicast and multicast, IPv4 and IPv6) and `pubsub/transport/mqtt` (`mqtt://`, `mqtts://`, MQTT 3.1.1 with QoS 0/1, retain, reconnect and resubscribe) on a dependency-free MQTT client.
- **Security:** `pubsub/security` with the PubSub-Aes128-CTR and PubSub-Aes256-CTR policies (byte-compatible with open62541), `KeyRing` with key rotation, and `KeyService` (SecurityGroups, GetSecurityKeys semantics, authorization: keys only over SignAndEncrypt channels and not to anonymous users by default); `pubsub/sks` with GetSecurityKeys / SetSecurityKeys calls and a key source that pulls keys from a remote SKS and refreshes them before they rotate.
- **Server:** `server.WithPubSub` runs PubSub inside the server with its address space as data source, event source and target; the PublishSubscribe information model (connections, groups, writers, readers, published data sets, status) with AddConnection, RemoveConnection, AddPublishedDataItems, AddPublishedDataItemsTemplate, RemovePublishedDataSet, AddWriterGroup, AddReaderGroup, RemoveGroup, AddDataSetWriter, RemoveDataSetWriter, AddDataSetReader, RemoveDataSetReader, Enable and Disable; `server.WithPubSubAuthorizer`; `Server.EnableSecurityKeyService` (GetSecurityKeys, Add/Remove/GetSecurityGroup) and `Server.EnableSecurityKeyPush` (SetSecurityKeys).
- **Client:** `pubsub/remote` wraps the PubSub configuration methods of any Part 14 server (tested against go-opcua and open62541).
- **Method handlers** receive the calling session and channel (`server.MethodCallerFromContext`), so they can authorize by identity and security mode.
- Examples in `examples/pubsub` (publisher, subscriber, server) and the guide [docs/pubsub.md](docs/pubsub.md).

### Behaviour changes

- **`monitor`:** `ModifyMonitorItems` returns `ErrMonitoredItemNotFound` for a node that is not monitored (it was ignored); a failed `RemoveMonitorItems` keeps the items known (they are still monitored on the server).
- **Reverse connect:** `Dialer.AcceptReverse` reports a server refused at any time since the wait began, also before a failed handshake; new `ReverseListener.Rejected`, `ReverseListener.AcceptSince` and `Dialer.AcceptReverseSince`.
- **Generated files** carry the standard marker `// Code generated ... DO NOT EDIT.` (was `DO NOT EDIT!`), so Go tooling recognises them.

### Fixed

- **Events:** a Publish request could be answered while events emitted before it were still waiting in the subscription's queue, splitting a burst over two notification messages.
- **Reverse connect:** a server refused between opening the client's listener and starting to wait was not reported; the wait ended with only "context canceled".
- **MQTT client:** a QoS 1 / QoS 2 message was handed to the application before its acknowledgement was written, so closing right after receiving it could make the broker deliver it again.
- **`monitor`:** `AddMonitorItems` left the client handles of a failed call behind; `RemoveMonitorItems` forgot its items before the call (see Behaviour changes).
- **XML:** an `XmlElement` whose top-level element had `xmlns=""` directly followed by an attribute was decoded to an element that no XML parser reads (found by fuzzing).
- **PubSub runtime** (found by the chaos and conformance suites): a secured reader accepted unsecured JSON messages and messages verified with another SecurityGroup's keys; UADP fields were placed by one reader's metadata for all readers; the strictest reader's security mode applied to all readers of a writer; a delta-frame field index could size the received DataSet (amplification); a restarted publisher was discarded until its sequence numbers caught up; equal connection names took over each other's MQTT session; a change carried by an unsent delta frame was lost until the next key frame; `Start` right after a cancelled context left the runtime stopped; a refused MQTT re-subscription was not retried.
- **PubSub runtime:** a panic in an application callback (`DataSetHandler`, `DataSource`, `TargetWriter`, event handler) or while decoding crashed the program, with `server.WithPubSub` the whole server; it is now recovered, logged and counted (`Counters.Panics`).
- **PubSub information model:** with concurrent configuration changes a component could end up without a node (its parent's event was handled after its own).
- **ExtensionObject registration:** several generated structures whose Go name differs from the OPC UA name (`UADP*/JSON*MessageDataType`, `NetworkAddressURLDataType`, `ReadValueID`, ...) were never registered; they encoded with TypeId i=0 and decoded to nil.
- **Method argument checks** accept subtypes of the declared built-in type (IntegerId, Duration, ...) and empty arrays; such calls failed with `BadTypeMismatch`.
- **Server:** `Node.DisplayName` raced with Browse when nodes were added while the server runs.

### Tests

- Every library package has at least 90% statement coverage on its own, generated code excluded (`make coverage-gate`, CI job `coverage-gate`; 94% in all).
- A goroutine leak check runs after the tests of every library package; `FuzzServerRawConnection` fuzzes a running server over TCP; chaos suite `chaos/pubsub` (network faults, security attacks, key-rotation storms, SKS outages, broker restarts, configuration churn, 70 parallel writer groups, transport fuzzing).
- The interop suite runs as six parallel CI jobs (`make interop-shard`).

### Interoperability

- Peers: open62541 v1.5.9 and Eclipse Milo 1.1.8 via opcua-interop **v0.8.1** (open62541 with PubSub, MQTT, PubSub encryption and SKS; a `--pubsub-config` server flag; NetworkMessage codec operations; an Eclipse Mosquitto broker).
- PubSub against open62541, in both directions: UADP and JSON codecs byte-exact, live data over UDP and MQTT, Sign / SignAndEncrypt with both policies, SKS pull and push, the runtime as publisher and subscriber, and the information-model methods — 52 verified ledger rows, [`interop/COVERAGE.md`](interop/COVERAGE.md) (393 verified rows in all). Milo 1.1.8 has no PubSub.
- UDP multicast is verified on Linux, with the adapter in the host's network namespace (it does not cross Docker Desktop's VM). Not interop-verified: keep-alive from open62541 (it sends none).

### Known limitations

- No Ethernet (`opc.eth://`) or AMQP transport, no chunked NetworkMessages, no UADP discovery requests; DataSetMetaData announcements over UDP are not sent (metadata is published on broker transports).
- Not implemented in the information model: Diagnostics objects, AddVariables / RemoveVariables, AddPublishedEvents, AddDataSetFolder, ReserveIds, the PubSub configuration file methods, CreateTargetVariables / CreateDataSetMirror; the optional SKS methods InvalidateKeys and ForceKeyRotation.

---

## v1.6.0

**Date:** 2026-10-11
**Previous release:** v1.5.0

### Summary

Feature release closing the largest gaps to open62541: ECC security policies, reverse connect, a Local Discovery Server with mDNS, the OPC UA JSON and XML data encodings, and server-side DataChangeFilter / sampling. Every feature is interoperability-tested against open62541 v1.5.9, and against Eclipse Milo 1.1.8 where Milo implements it, through [opcua-interop v0.7.0](https://github.com/otfabric/opcua-interop/releases/tag/v0.7.0).

Several changes alter what existing clients and servers observe — read **Behaviour changes** before upgrading.

### Behaviour changes

- **Minimum Go version is now 1.26** (was 1.25), required by `golang.org/x/crypto` v0.58.0.
- **Unchanged values no longer notify.** A write of an identical value, or a `ChangeNotification` without a change, produces no data-change notification unless the monitored item's trigger asks for it (a timestamp-only change needs `StatusValueTimestamp`).
- **The sampling interval is enforced.** A monitored item with a sampling interval above 0 is sampled at most once per interval and keeps the latest value; previously every write was queued. Request `0` to receive every change. `RevisedSamplingInterval` is now the revised request (0 stays 0, negative means the publishing interval, otherwise 1 ms – 1 h); it used to echo the publishing interval.
- **Unusable monitored items are rejected** per item: a malformed `IndexRange` (`BadIndexRangeInvalid`), a filter on a non-Value attribute or non-numeric deadband (`BadFilterNotAllowed`), a percent deadband without `EURange` (`BadMonitoredItemFilterUnsupported`), an invalid deadband (`BadDeadbandFilterInvalid`). They were silently accepted.
- **NodeSet2 import applies variable values and attributes.** `ImportNodeSetXML` and the built-in namespace 0 now set Value, DataType, ValueRank, ArrayDimensions and (when present) AccessLevel / UserAccessLevel of variables; standard variables that used to be empty now serve their values.
- **X.509 user tokens must be signed.** On a secured channel the server requires the `UserTokenSignature` (proof of possession); a missing signature used to skip the check.
- **Non-enabled security policies are rejected at OpenSecureChannel** (`BadSecurityPolicyRejected`) instead of at CreateSession.
- **A server no longer acts on a ReverseHello it receives.** It used to close the connection and dial the announced ServerUri as a TCP address; it now answers `BadTcpMessageTypeInvalid`.
- **FindServers** applies the `serverUris` filter to the server itself and honours `endpointUrl` when choosing its discovery URLs.
- **Event monitored items** no longer receive a data notification when `ChangeNotification` is called on their node; creating a monitored item no longer re-notifies the other items on that node.
- **Secured channels reject out-of-sequence chunks** (`BadSequenceNumberInvalid`, Part 6 §6.7.2.4). A peer that does not keep sequence numbers contiguous on a secured channel loses its channel; channels without security are not checked.
- After a failed CreateSubscription the client deletes subscriptions of its own session that it does not know; `Server.Close` waits (bounded by the request timeout) for a discovery registration already on the wire; DeleteMonitoredItems is synchronous; Variant arrays are limited to 32 dimensions.

### Added — security

- **ECC security policies `ECC_nistP256` and `ECC_nistP384`** on client and server: ECDSA-signed OpenSecureChannel, ephemeral ECDH + HKDF key derivation with fresh keys on every renewal, `EccEncryptedSecret` for passwords and issued tokens, ECDSA X.509 user tokens.
- **AEAD ECC security policies `ECC_nistP256_AesGcm`, `ECC_nistP256_ChaChaPoly` and `ECC_curve25519`** (OPC UA 1.05.07, the set open62541 enables by default) on client and server: AES-128-GCM / ChaCha20-Poly1305 message protection, Ed25519 application and user certificates, X25519 key agreement, ChannelThumbprint binding, key chaining on renewal and channel-bound session signatures.
- New dependency: `golang.org/x/crypto` v0.58.0 (ChaCha20-Poly1305 only). The library remains pure Go; no cgo.
- Client options `PrivateKeySigner(crypto.Signer)` and `AuthPrivateKeySigner(crypto.Signer)`; `PrivateKeyFile` also loads ECDSA keys (PKCS#8, SEC1; PEM or DER).
- Server option `ApplicationIdentity(cert, key)`, repeatable: one application certificate per key type for servers that offer RSA and ECC endpoints.
- `opcua.SelectEndpoint(endpoints, policy, mode, certDER)` picks the best endpoint usable with the client certificate's key type; ECC endpoints rank above RSA ones, AEAD policies first, and endpoints with equal advertised SecurityLevel are ordered by the library's ranking.
- A server with ECC-only certificates can register with a discovery server; the registration client uses the certificate that fits the endpoint.
- The client and server refuse a security policy that is not implemented by name instead of failing later in the handshake.

### Added — transport

- **Reverse connect** (Part 6 §7.1.3) on client and server. Client: `opcua.ReverseConnect(listenAddr, …)`, `opcua.ReverseConnectListener(l, …)` (one listener serves many servers), `opcua.ReverseServerURI`; the announced ServerUri and EndpointUrl are validated and, with security, the ServerUri must match the server certificate. Works with `AutoReconnect` and the discovery helpers. Server: `server.WithReverseConnect(clientURL, …)`, `Server.AddReverseConnect`, `Server.ReverseConnects` and a `ReverseConnect` handle; one idle connection is kept available, with retry back-off.
- `uacp`: `ReverseDialer`, `Conn.AcceptHello`, `ListenReverse` / `NewReverseListener` / `ReverseListener`, `Dialer.AcceptReverse`; sentinel `errors.ErrReverseHelloRejected`.

### Added — discovery

- **Local Discovery Server:** `server.WithLocalDiscoveryServer` accepts RegisterServer / RegisterServer2 (validation, expiry after 60 min by default, semaphore files, registration only over a secured channel and only for the registrant certificate's URI unless opted out) and returns registered servers from FindServers.
- **Registration with a discovery server:** `server.WithDiscoveryRegistration(ldsURL, …)` registers in the background (RegisterServer2 with fallback to RegisterServer), renews, retries with back-off and unregisters on `Close`, without blocking `Start`.
- **Multicast discovery (LDS-ME):** `server.WithMulticastDiscovery` announces the server (and, on an LDS, its registered servers) with a built-in, dependency-free mDNS / DNS-SD implementation and serves FindServersOnNetwork with record ids, paging and capability filter.
- Client: `RegisterServer`, `RegisterServer2`, `FindServersWithFilter`, `FindServersOnNetworkWithFilter`, `opcua.DiscoverServers`, `opcua.DiscoveryURL` (well-known LDS port 4840).
- `server.ApplicationURI(uri)` for servers without a certificate; `Server.RegisteredServers()`, `Server.ServersOnNetwork()`; `uasc.SecureChannel.RemoteCertificate()`.

### Added — data encoding

- **OPC UA JSON (Part 6 §5.4) and XML (Part 6 §5.3) DataEncodings** in `ua`: `EncodeJSON` / `DecodeJSON` / `EncodeXML` / `DecodeXML` for all built-in types, generated structures, enumerations and registered custom structures. JSON forms: 1.05 Compact (default) and Verbose, 1.04 reversible; 1.04 non-reversible encode only. This is a data encoding — the transport stays UA-TCP / UA Binary.
- Options `WithJSONForm`, `WithNamespaceArray`, `WithServerArray`, `WithIndent`, `WithMaxDepth`, `WithMaxArrayLength`, `WithXMLRootName`, `WithoutXMLNamespace`; `RegisterDataTypeInfo` for the DataType / encoding NodeIds of custom structures; `StatusCodeDesc.Symbol`.
- Existing `MarshalJSON` display formats of `Variant`, `DataValue`, `NodeID` and friends are unchanged.

### Added — subscriptions

- **Server honours `DataChangeFilter`** on CreateMonitoredItems and ModifyMonitoredItems: triggers Status, StatusValue (default) and StatusValueTimestamp; absolute deadband on numeric scalars and arrays; percent deadband on variables with an `EURange` property.
- **Server honours the monitored item's `IndexRange`**: only the range is reported and changes outside it do not trigger.
- Client: `opcua.NewDataChangeFilter` and `SubscriptionBuilder.DataChangeFilter`.

### Fixed

Found by the new chaos and parallelism suites for the v1.6.0 features (`chaos/secure`, `chaos/datachange`, `chaos/reverse`, `chaos/discovery`, `chaos/codec`):

- **Security:** sequence numbers of secured channels were never verified — on the RSA policies and `ECC_nistP256` / `ECC_nistP384` a replayed request was executed again and a multi-chunk message with a lost or reordered chunk was accepted. Multi-chunk messages on SignAndEncrypt channels with a block cipher exceeded the peer's 65535-byte buffer by one byte and dropped the connection. Races on channel renewal (server rewrote its policy and peer certificate) and on unsolicited OpenSecureChannel messages (client). `ActivateSession` wrote the protected password into the identity token shared by all sessions.
- **Monitored item ids are stable across reconnects.** The id `Monitor` returns keeps denoting the same item after the subscription is recreated on the server; `Unmonitor`, `ModifyMonitoredItems`, `SetMonitoringMode` and `SetTriggering` translate it to the server's current id. Before, an id obtained before a reconnect could address a different item afterwards. The id returned by `Monitor` can therefore differ from the id on the wire.
- **A SecureChannel renewal cannot change the security mode.** The server refuses an OpenSecureChannel renewal that names another mode than the channel was opened with (`BadSecurityModeRejected`); it used to adopt it, so a renewal could downgrade SignAndEncrypt to Sign.
- **Subscriptions follow a session change.** When the application re-activates or replaces the session after the client's own recovery, subscriptions are recreated in the new session instead of being deleted on the server while the client still lists them; a subscription that stays silent for three keep-alive intervals while other Publish responses arrive is recreated. Before, a client could report `Connected` with a subscription that never delivered again.
- **`TransferSubscriptions` requires the owner.** The server only transfers a subscription to a session of the same user (`BadUserAccessDenied` otherwise); it used to hand any subscription to any session that asked by id.
- Publish requests queued in a session are answered when the session is closed (`BadSessionClosed`) or its subscriptions are transferred away, instead of staying unanswered until the client's request timeout.
- A notification message republished during recovery is no longer delivered a second time.
- `uacp`: an Acknowledge with buffer sizes above those of the Hello made the client slice past its buffer and panic.
- **Session AuthenticationTokens are unguessable.** The server issues an opaque NodeId with 256 bits from the cryptographic random generator; it used to be a 31-bit number from `math/rand`.
- **Client:** a response with too few results panicked `ReadValue`, `WriteValue`, `WriteAttribute`, `Browse`, `Monitor` and `Cancel` (now `BadUnknownResponse`); a subscription whose recreation failed on a healthy connection was never retried; a lost CreateSubscription response left an orphan subscription on the server; the mode set with `SetMonitoringMode` was lost on recreation; `ModifyMonitoredItems` could dereference nil when racing `Unmonitor`; a server's Error message at OpenSecureChannel could surface as `io.EOF` instead of its status code.
- **Server:** a request handled during `Close`, or a refused CreateSession, left a session behind; two samples could be taken within one sampling interval and the sampler timer stayed armed after its last item; data race in `Node.Value()`; an IndexRange write into an Uncertain array was rejected; built-in NodeSet values were shared (and raced) between all servers in a process.
- **Discovery:** `Close` abandoned an in-flight registration that the discovery server then processed after the unregistration; a registration with a lost response was not unregistered; `RegisterRequestTimeout` did not bound an attempt; overlapping registrations withdrew each other's mDNS announcement; `ServersOnNetwork()` was not empty after `Close`.
- **Data encoding:** concurrent first use, `RegisterDataTypeInfo` while coding, half-registered custom types, order-dependent lookup by name, mismatched XML metadata for ExtensionObjects; Variant dimension overflow and unbounded array allocation from a length prefix.

Other fixes:

- `ua`: nil `*Variant`, `*DataValue`, `*DiagnosticInfo` and `*GUID` pointers and body-less ExtensionObjects no longer panic or corrupt the binary stream; DateTime values outside 1678–2262 no longer overflow; `NewVariant` accepts arrays of ByteStrings of different lengths.
- Client: the endpoint re-fetch after `BadCertificateInvalid` uses the client's own connection method (dial or reverse listener).

### Interoperability

- Peers: open62541 v1.5.9 and Eclipse Milo 1.1.8 via opcua-interop **v0.7.0** (OpenSSL-based open62541 build with ECC endpoints, reverse connect, LDS / mDNS, DataChangeFilter flags and a `codec` command on both adapters).
- See [`interop/COVERAGE.md`](interop/COVERAGE.md) for the per-direction evidence of every feature above; Milo 1.1.8 has no ECC, no reverse connect and no discovery server, so those rows are open62541-only.

### Known limitations

- ECC: `Sign` mode follows open62541's key derivation, which differs from the Part 6 1.05.07 Sign-only rule implemented by the OPC Foundation .NET stack; use `SignAndEncrypt` when in doubt. Where open62541 and the specification text differ for the AEAD policies, go-opcua follows open62541 (see `docs/security.md`). Not implemented: `ECC_curve448`, Brainpool.
- mDNS: no probing / conflict resolution; real multicast is verified on Linux only.
- open62541 v1.5.9 cannot XML-encode structures, enumerations, DataValue or matrices and cannot JSON-decode a structure encoded in place in an ExtensionObject; go-opcua reads and writes the Part 6 forms.
- When registering with a discovery server its certificate is not validated unless `RegisterCertificateValidator` is set.
- An item re-enabled from `Disabled` does not report immediately; `ModifySubscription` does not re-revise items that use the default sampling interval.
- A forged mDNS announcement can stay cached for up to 24 h.
- Triggering links set with `SetTriggering` are not restored when a subscription is recreated after a reconnect.

---

## v1.5.0

**Date:** 2026-10-11
**Previous release:** v1.4.0

### Summary

Hardening release. Peer interoperability moves to open62541 v1.5.9 / Eclipse Milo 1.1.8 (opcua-interop v0.6.0) with 32 more verified ledger rows; a chaos / parallelism suite and a much larger Go↔Go conformance suite found and fixed defects in SecureChannel renewal, session handling, the publish loop and reconnect; the OPC UA schema is refreshed to UA-1.05.07; merged coverage is 91% with a 90% gate.

Several fixes change behaviour that existing deployments may have relied on — read **Behaviour changes** before upgrading.

### Behaviour changes

- **Sessions are enforced.** Services other than discovery and session management require an activated session; requests without one (or with a closed session's token) get `BadSessionIdInvalid` / `BadSessionNotActivated` instead of being served.
- **Sessions time out.** The server drops a session that is idle longer than its revised timeout, with its subscriptions.
- **Enabled security is enforced.** `CreateSession` over a policy/mode the server did not enable is rejected (`BadSecurityPolicyRejected` / `BadSecurityModeRejected`).
- **SecurityToken lifetime is revised and enforced.** The server grants at most its configured lifetime (and that value when the client asks for `0`), retires superseded tokens after lifetime + 25%, and closes a channel whose token was never renewed. Clients retire superseded tokens on the same schedule, measured on the local clock.
- **Stalled clients are disconnected.** A client that does not read a response within `WithResponseWriteTimeout` (default 15s) loses its channel.
- **Subscription ids** are monotonic from a random base and never reused; they no longer start at 1.
- **`Client.Close` waits** for the client's monitor goroutine (bounded by the context); the dial timeout now also covers the HEL/ACK handshake.
- **Attribute types:** `EventNotifier` is served as Byte (was Int16); the `DataType` of helper-created variables is a NodeId derived from the value (was `ExpandedNodeId i=267`); `NewFolderNode` no longer adds a reference back to the namespace Objects folder (the hierarchy was cyclic).
- An untrusted client certificate is answered with a transport `ERR` (`BadCertificateUntrusted`) instead of an undecodable ServiceFault.

### Added

- **Server options** `WithResponseWriteTimeout(d)` (default 15s) and `WithMaxPendingResponses(n)` (default 256).
- **`uasc.SecureChannel.Disconnected()`** and **`uasc.SecureChannel.ReleaseTokens()`**.
- **Server sends `StatusChangeNotification(BadTimeout)`** when a subscription expires; AutoReconnect clients recreate expired or deleted subscriptions (and on `BadNoSubscription`) through the existing recovery handler.
- **Panic containment in the server:** a panic in a handler or application callback fails that request with `BadInternalError`; a panic while decoding drops only that channel. Both are logged at Error with the stack.
- **AddNodes applies `VariableAttributes`** (value, data type, access levels, display name, description); an unset `SpecifiedAttributes` mask is read as "all", as open62541 clients send it.
- **Status codes** `StatusUncertainOverRange`, `StatusUncertainUnderRange`; new structures (`NumberRange`, alias-name types) and 123 NodeIds from the UA-1.05.07 schema.
- **`chaos/` package** and `make chaos`: seeded chaos monkey over a fault-injecting proxy (`internal/testutil.ChaosProxy`), parallelism tests and hostile raw-frame tests. Knobs: `CHAOS_SEED`, `CHAOS_DURATION`, `CHAOS_LOG`.
- **Conformance suite** grown from ~85 to ~200 Go↔Go tests (security matrix, identities, session and channel lifecycle, raw Publish protocol, monitored items, events, history, view, attributes, node management, query); the API matrix now also covers `Node`, `Subscription`, the builder, `Session`, `monitor` and every client/server option.
- **`.github/workflows/schema-check.yml`**: weekly check that opens a tracking issue when the upstream OPC Foundation schema changes.

### Fixed — server

- **SecureChannel renewal** reused the TokenId and swapped keys on the live instance: every peer session (open62541, Milo) failed with `could not verify signature` at its first renewal. Renewal now issues a new TokenId on a fresh instance and keeps the old token valid until it expires.
- A renewal request carrying a session `AuthenticationToken` (as open62541 sends) was rejected with `BadSecureChannelTokenUnknown`.
- Username passwords on secured endpoints were never decrypted; X509 user-token signatures were checked against the wrong nonce.
- One client that stopped reading stalled every client (responses are now written by a per-channel writer).
- A truncated 8–11 byte frame panicked `readChunk`; a silent TCP connection blocked the accept loop; a peer reset during the handshake stopped the server accepting connections.
- Lock-order deadlock between the subscription and monitored-item services; recursive read lock in Browse; data races on subscription parameters, `Node.refs` and stored `DataValue`s.
- Publish responses were sent on the channel a subscription was created on rather than the requesting one; a transferred subscription kept serving the old session; Publish without a subscription hung; a full publish queue dropped requests silently; idle subscriptions effectively never expired.
- RBAC could not be enabled through the public API; reading `RolePermissions` failed the whole Read; user-defined event types were rejected in `OfType`; MapNamespace variables could not be monitored.
- NodeSet2 import stored references declared on both ends twice and kept the `"1:"` prefix in browse names; reverse raw history reads returned the oldest values; `SoftwareVersion` was ignored in ServerStatus.
- Building the address space was quadratic in the number of references; `server.New` is several times faster.

### Fixed — client

- Reconnect closed the session it had just restored, leaving the client `Connected` with dead subscriptions; the restore path never resumed publishing; a second drop during recovery left the client stuck on a dead channel; a failed recreate dropped the subscription for good.
- A consumer that stopped reading after `Cancel` blocked the publish loop for all subscriptions; `Subscribe` / `Cancel` could block for a keep-alive period.
- The HEL/ACK handshake ignored the context and had no timeout; `Close` could race the monitor and leak a server session; a failed `Connect` left the state at `Connecting`.
- The client adopted the policy URI and certificate from every OpenSecureChannel response; token renewal rounded the lifetime to whole seconds (a tight renew loop below 1.34s).
- `Monitor` remembered items the server had rejected, which aborted subscription recreation after a reconnect.
- Encoding a nil `*LocalizedText` panicked.

### Interoperability

- Peers: **open62541 v1.5.9**, **Eclipse Milo 1.1.8** via [opcua-interop v0.6.0](https://github.com/otfabric/opcua-interop/releases/tag/v0.6.0) (digest-pinned in `interop/harness_test.go` and `.github/workflows/interop.yml`).
- Ledger: **231 verified** rows (was 199). Newly verified: SecureChannel renewal under a live subscription (all four directions), HistoryRead continuation C→O / C→M, RegisterNodes (all four), AddNodes / DeleteNodes (C→O, O→S, M→S), ModifySubscription and ModifyMonitoredItems (C→O, C→M), SetPublishingMode and SetMonitoringMode (all four), EventFilter WhereClause comparison operators and event queue overflow (C→O, C→M).
- Recorded peer limits: the Milo reference server has no NodeManagement service set; Milo's SDK does not pass `ReleaseContinuationPoints` to its history backend.

### Changed

- **Schema** refreshed to UA-1.05.07 (2026-07-30 hotfix); `schema/update-schema.sh` now fetches the upstream `latest` branch and writes `Opc.Ua.NodeSet2.xml` to `internal/schema/`, where it is embedded.
- **Coverage gate** raised from 80% to 90% (`make coverage`, `codecov.yml`); merged coverage is 91%.

### Known limitations

- Request handling is still serial: a slow or blocking handler (for example a user method callback) delays all clients. Only the write side is decoupled.
- Reference types and browse names created through the node helpers are always in namespace 0.
- Any `BadSessionIdInvalid` / `BadSubscriptionIdInvalid` / `BadNoSubscription` service fault makes the client start recovery, including faults provoked by an application request.
- DataChangeFilter (deadband, trigger) and the sampling interval are ignored by the server; every write notifies.
- Raw history delete removes the sample at the end time (Part 11 specifies an exclusive end).
- `ServerStatus` child nodes `BuildInfo`, `ShutdownReason` and `SecondsTillShutdown` have the wrong value types; `MapNamespace` reads are not synchronised with writes.

---

## v1.4.0

**Date:** 2026-07-30
**Previous release:** v1.3.1

### Summary

Minor release: make logging silent by default (no longer delegates to `slog.Default()`), document the dual error model and lifecycle/observability contracts, and ship subscription/session correctness fixes that were staged ahead of the release.

### Added

- **ERRORS.md** — Go sentinel errors vs wire `ua.StatusCode`.
- **OBSERVABILITY.md** — silent slog default and metrics callback semantics.
- Client guide / API sections for lifecycle and concurrency.
- **Makefile `vuln`** — `govulncheck ./...`, included in `make check`.
- Unit tests for `discardHandler` (`Handle` / `WithAttrs` / `WithGroup`) on client and server, plus `WithSlogLogger(nil)`.
- **`uasc.NewCryptoChannel`** — construct a crypto-only `SecureChannel` for session/user-token helper tests (not for Open/SendRequest).
- **`export_test.go`** — testing helpers for subscription recreate paths (`TestingRecreateSubscription`, `TestingRecreateDelete`, `TestingRecreateCreate`).
- Deeper coverage for subscription notify/publish/recreate, server session service, history continuation, attribute service, and secure-channel crypto helpers.

### Changed

- **Default logger** — client (`newConfig`) and server (`New` / `newServerNoNS`) use a discard `slog.Handler` (`Enabled` always false). `WithLogger(nil)`, `SetLogger(nil)`, and `WithSlogLogger(nil)` restore that silent default.
- **API.md** / **README** — document silent logging; link ERRORS and OBSERVABILITY guides.
- **README** — note Go 1.25 floor tracks `go.mod` / CI and codegen tooling.
- **golang.org/x/sys** — bump indirect `v0.42.0` → `v0.44.0` (fixes [GO-2026-5024](https://pkg.go.dev/vuln/GO-2026-5024); Windows-only, not called by this module).

### Fixed

- **Server session timeout clamps** — `sessionTimeoutMin` / `Max` / `Default` are now proper `time.Duration` values (`100ms` / `30m` / `60s`). Previously they were bare integers compared against `time.Duration`, so the floor was effectively ~100ns rather than 100ms.
- **Subscription recreate** — after a successful standalone `recreateSubscription`, call `resumeSubscriptions` so the publish loop is not left permanently paused when the last subscription was forgotten during recreate.

### Compatibility

Behavioural change: applications that relied on the previous default of writing through `slog.Default()` must pass an explicit logger via `WithLogger` / `SetLogger`. Protocol behaviour is otherwise unchanged aside from the session-timeout clamp and subscription-recreate resume fixes above.

---

## v1.3.1

**Date:** 2026-07-25
**Previous release:** v1.3.0

### Summary

Patch release raising the **core-library coverage gate to 80%** and aligning Codecov with the local `make coverage` metric. No public API or protocol behaviour changes.

Highlights:
- **`make coverage` threshold 75% → 80%** — measured with `-coverpkg` over `COVER_PKGS` (unit + conformance)
- **Codecov aligned** — CI passes the same `COVER_PKGS` list as `coverpkg` to [`go-ci.yml@v2`](https://github.com/otfabric/.github/blob/v2/.github/workflows/go-ci.yml) ([otfabric/.github v2.0.2](https://github.com/otfabric/.github/releases/tag/v2.0.2))
- **Unit-test depth** for event WhereClause evaluation, `EmitBaseEvent`, HistoryRead/Update dispatch, historian delete/modified/aggregates, client certificate trust-list option, and package-level discovery helpers
- **`codecov.yml`** — project target 80%; ignore `examples/`, `cmd/`, `tests/`, `interop/`, `internal/testutil/`

### Testing and CI

- `server/event_monitor_test.go` — `evalEventFilter` operators (`OfType`, comparisons, `And`/`Or`/`Not`), cyclic/null passthrough, `EmitBaseEvent` delivery/filtering/disabled mode
- `server/attribute_service_test.go` — HistoryRead (raw / modified / at-time / processed / release CP) and HistoryUpdate (update / delete raw / delete at-time) with `SetHistorian`
- `server/historian_ext_test.go` — `DeleteRawModified`, `ReadModified`, Min/Max/Count aggregates
- `server/server_config_options_test.go` — `WithClientCertificateTrustList`
- `discovery_helpers_test.go` — package-level `FindServers` / `GetEndpoints` / `FindServersOnNetwork`
- `server/alarms_scaffold_test.go` — `AlarmsConditionsSupported` probe
- `.github/workflows/ci.yml` — `coverpkg` matches Makefile `COVER_PKGS`
- `codecov.yml` — status target and ignore paths

### Compatibility

No intentional breaking changes. Library behaviour is unchanged; only tests, coverage gates, and CI/Codecov configuration.

---

## v1.3.0

**Date:** 2026-07-25
**Previous release:** v1.2.0

### Summary

Minor release focused on **Part 4 correctness** for Read/Write/Browse, **subscription and monitored-item semantics**, **event subscriptions**, **subscription recovery**, and **historical access** — with matching public APIs and a large expansion of open62541 / Milo interop coverage ([opcua-interop v0.5.0](https://github.com/otfabric/opcua-interop/releases/tag/v0.5.0)). Also absorbs race-detector test timeout fixes that were prepared as an unreleased v1.2.1 patch.

Highlights:
- **IndexRange** on array and matrix Values, with Part 4 status codes and helpers in `ua`
- **Monitored-item queues** that honor `QueueSize`, `DiscardOldest`, and the Overflow InfoBit
- **Subscription lifecycle** — revise clamps, monitoring/publishing modes, `MoreNotifications`, Publish ACK, delete and lifetime expiry
- **Events** — `EventFilter` (SelectClauses / OfType / comparison WhereClauses), `EmitBaseEvent` with custom `Fields`
- **Republish / TransferSubscriptions** on server and client (`Client.Republish`, `Client.TransferSubscriptions`) plus `WithSubscriptionRecoveryHandler`
- **HistoryRead / HistoryUpdate** via pluggable `HistoryProvider`; default `*Historian` also covers update/delete/at-time/modified/processed aggregates
- **Interop evidence ledger** — **199** verified / **316** total rows; **376** interop test functions against digest-pinned adapter images
- **Public API freeze** for the v1.3.0 surface (see [`docs/api-freeze-review.md`](docs/api-freeze-review.md)); Query / NodeManagement / A&C stay out of scope
- **Server test suite under `-race`** no longer times out in CI (nodeset import cache + Query subtype recursion guard)

No intentional breaking changes for correct callers. Servers that previously ignored queue or monitoring-mode parameters now follow Part 4 — notification batches may differ.

### Read, Write, and Browse

- **IndexRange / NumericRange** — 1D (`"i"`, `"i:j"`) and multi-dimensional (`"a:b,c:d"`) Value Read/Write; ByteString IndexRange slices bytes. Scalar + IndexRange → `BadIndexRangeInvalid`; empty/out-of-range → `BadIndexRangeNoData`; write size mismatch → `BadIndexRangeDataMismatch`.
- **TimestampsToReturn** — Read and DataChange notifications honor Source / Server / Both / Neither; invalid enum → `BadTimestampsToReturnInvalid`.
- **Write EncodingMask** — value-only Writes succeed; status and/or timestamp bits → `BadWriteNotSupported`.
- **Browse ResultMask** — omitted fields are cleared on `ReferenceDescription`s (`NodeID` always kept).
- **BrowseNext** — early `ReleaseContinuationPoints` invalidates the token (`BadContinuationPointInvalid`).
- **Client certificate trust** — `WithClientCertificateTrustList` is enforced at `OpenSecureChannel` (CreateSession retained as defense-in-depth).

### Subscriptions and monitored items

- **QueueSize** revised to `max(1, requested)` (cap 100), returned as `RevisedQueueSize`.
- **DiscardOldest** — `true` keeps the newest `QueueSize` samples; `false` keeps the oldest `QueueSize-1` plus the newest (e.g. writes `1..5` / QS=3 → `[1,2,5]`).
- **Overflow** — InfoBit `0x480` when `QueueSize > 1` and the queue overflows; queues are per-item.
- **SetMonitoringMode** — Disabled (no enqueue) / Sampling (enqueue only) / Reporting (Publish).
- **SetPublishingMode** — disable holds queues; re-enable delivers the queued window.
- **Create/ModifySubscription revise** — publishing interval clamped; `RevisedLifetimeCount >= 3 × RevisedMaxKeepAliveCount`.
- **MoreNotifications** — honors `MaxNotificationsPerPublish` with partial drain.
- **Publish ACK** — Results + AvailableSequenceNumbers; keepalives do not fabricate DataChange.
- **Delete / lifetime expiry** — second delete → `BadSubscriptionIdInvalid` / `BadMonitoredItemIdInvalid`; idle lifetime removes the subscription.
- **monitor package** — zero-value `Request.MonitoringMode` means Reporting (use `SetMonitoringMode` for Disabled/Sampling).

### Events

- Event monitored items accept `EventFilter` SelectClauses and WhereClause operators (`OfType`, comparisons, `And`/`Or`/`Not`); invalid filters are rejected.
- `EmitBaseEvent` delivers a `BaseEventType`-shaped event (optional custom `Fields`) and applies each item’s filter.
- `EmitEvent` remains for raw `EventFieldList` delivery.
- `ModifyMonitoredItems` can update a live EventFilter.
- Event queues are bounded (max 50). Alarms/Conditions, historical events, and shelving are not included.

### Subscription recovery

- **Server Republish / TransferSubscriptions** — returns available sequences; missing → `BadMessageNotAvailable`; transfer reassigns session/channel under lock.
- **Client helpers** — `Client.Republish` (protocol response only; does not mutate notify channels) and `Client.TransferSubscriptions`.
- **`WithSubscriptionRecoveryHandler`** — observes Transfer → Republish → Recreate outcomes during `AutoReconnect`.
- ACK removes sequences from the retransmission set.
- `SendInitialValues` is accepted but currently a no-op. Durable subscriptions are not included.

### Historical Access

- Pluggable `HistoryProvider`; default in-memory `*Historian` (per-node ring buffer, default 1000 samples, process-lifetime only).
- Raw `ReadRawModifiedDetails` with session-bound continuation points (30s TTL, max 100 active).
- Optional interfaces on the same provider (implemented by `*Historian`): UpdateData, DeleteRawModified (`isDeleteModified=false`), DeleteAtTime, ReadAtTime, ReadModified, ReadProcessed (Average/Minimum/Maximum/Count).
- `returnBounds` is accepted but bounding/interpolation is not implemented for raw reads. Historical events are not included. HistoryRead stays unsupported until `SetHistorian` is configured.

### New and changed public APIs

#### `ua` — NumericRange and timestamp helpers

```go
type NumericRange struct {
    Start int // inclusive
    End   int // inclusive
}

func ParseNumericRange(s string) (NumericRange, error)
func ParseNumericRanges(s string) ([]NumericRange, error)
func SliceVariantRead(v *Variant, rangeStr string) (*Variant, StatusCode)
func MergeVariantWrite(current *Variant, rangeStr string, newVal *Variant) (*Variant, StatusCode)
func ApplyTimestampsToReturn(dv *DataValue, ts TimestampsToReturn) StatusCode
```

Used by the server for Value IndexRange and timestamp filtering; safe to call directly.

#### `opcua` — client recovery helpers

```go
func (c *Client) Republish(ctx context.Context, subscriptionID, sequenceNumber uint32) (*ua.RepublishResponse, error)
func (c *Client) TransferSubscriptions(ctx context.Context, subscriptionIDs []uint32, sendInitialValues bool) (*ua.TransferSubscriptionsResponse, error)
func WithSubscriptionRecoveryHandler(f func(SubscriptionRecoveryEvent)) Option
```

#### `server` — BaseEvent emission

```go
type BaseEvent struct {
    EventID    []byte
    EventType  *ua.NodeID
    SourceNode *ua.NodeID
    SourceName string
    Time       interface{} // time.Time
    Message    *ua.LocalizedText
    Severity   uint16
    Fields     map[string]*ua.Variant // custom SelectClause fields
}

func (s *Server) EmitBaseEvent(nodeID *ua.NodeID, event *BaseEvent) error
```

#### `server` — HistoryProvider / Historian

```go
type HistoryProvider interface {
    ReadRaw(nodeID *ua.NodeID, startTime, endTime time.Time, numValues uint32, returnBounds bool, continuationPoint []byte) (*ua.HistoryReadResult, error)
    ReleaseContinuation(continuationPoint []byte)
}

// Optional capabilities (type-assert; *Historian implements all):
// HistoryDataUpdater, RawHistoryDeleter, AtTimeHistoryDeleter,
// AtTimeHistoryReader, ModifiedHistoryReader, ProcessedHistoryReader

func NewHistorian() *Historian
func (h *Historian) EnableNode(nodeID *ua.NodeID, maxSamples int)
func (h *Historian) RecordValue(nodeID *ua.NodeID, dv *ua.DataValue)
func (h *Historian) IsEnabled(nodeID *ua.NodeID) bool
func (s *Server) SetHistorian(h HistoryProvider)
```

### Interoperability

Verified four-direction against open62541 and Milo for IndexRange, timestamps, Browse ResultMask / BrowseNext release, queue windows, subscription timestamps, and subscription lifecycle (revise / publishing-mode / monitoring-mode / delete). Write EncodingMask is verified in three directions; Go→Milo is `unsupported` (Milo soft-accepts). Peer capability rows on [opcua-interop v0.5.0](https://github.com/otfabric/opcua-interop/releases/tag/v0.5.0) include:

- `discovery.find-servers` / `translate.browse-path` — all applicable directions
- `event.subscription` / decode / select / `of-type` / `severity-threshold` — all four (as applicable)
- `history.read.raw` — all four; `history.read.continuation` — open62541→Go and Milo→Go
- `subscription.server.republish` / `transfer` — open62541→Go and Milo→Go
- `subscription.client.republish` / `transfer` — Go→open62541 and Go→Milo
- `subscription.recovery.reconnect` — Go→open62541 and Go→Milo (`recreated`)

| Image | Pin |
|-------|-----|
| open62541 | `ghcr.io/otfabric/opcua-interop-open62541@sha256:f2cad1899750433cf99268b59f2c9dd2747f6960d2a3ea1b736b10e77b36c084` |
| Milo | `ghcr.io/otfabric/opcua-interop-milo@sha256:88cbb7ce46a474fbfeaa7c4ab31b53bb1968e48f5593a1cdcb39c7bcaf53a0e9` |

Digests are fix-forwarded on the same `v0.5.0` tag when opcua-interop requirements change (no RC / `v0.5.1` pins). See [INTEROP.md](INTEROP.md) and [`interop/COVERAGE.md`](interop/COVERAGE.md) for the full matrix. Docs updated in `API.md`, `README.md`, and `docs/*`.

### Bug fixes and test infrastructure

Absorbed from the skipped v1.2.1 patch:

- **`server` tests: nodeset import cached across tests** — `newTestServer()` was calling `New()` (full built-in XML nodeset import, ~0.4 s each under `-race`) for every server-package test case, exceeding the 120 s CI per-package timeout. A `sync.Once` cache (`warmNS0Cache`) imports once per test binary; later servers copy the cached nodes in microseconds. Server package time under `-race`: **>120 s → ~11 s**.
- **`getSubRefs` infinite recursion guard** — `HasSubtype` expansion for `QueryFirst`/`QueryNext` could loop on the cyclic built-in type hierarchy. A `visited` map (`getSubRefsVisited`) prevents re-traversal; individual query tests now run in <50 ms instead of 41+ s.
- **`newServerNoNS()`** (package-private) — lightweight `Server` constructor that skips nodeset import; used by the test helper.

Additional hardening in this release:

- **`DefaultDialer` / UACP ACK cloning** — `ReceiveBufferSize` / `SendBufferSize` / related options no longer mutate the shared `uacp.DefaultClientACK` (previously poisoned later HEL/ACK handshakes with `message too large: 57 > 5 bytes`). `NewConn` / `Listen` / `Accept` also clone ACK templates per connection.
- **`Variant.Decode` array-length guard** — negative lengths other than `-1` (null array) return `BadEncodingLimitsExceeded` instead of panicking in `reflect.MakeSlice` (fuzz regression corpus retained).
- **Ephemeral listen port (`:0`)** — `uacp.ParseEndpoint` accepts port `0`; `Server.Start` rewrites listen/endpoint URLs to the OS-assigned port and exposes `Server.Port()`. Interop Go servers bind `:0` instead of `freePort()` pick-then-release, eliminating `address already in use` flakes under load.
- **Fuzz targets expanded** — `ua` (Variant, NodeID, ExtensionObject, ParseNodeID, NumericRange, EventFilter, ContentFilter, DecodeService, common binary shapes), `uasc` headers, `uacp` Hello/Header.
- **Lifecycle / recovery stress** — concurrent Close+subscribe, cancel-during-publish, event+data-change together, blocking recovery-handler contract, history continuation-point session close under `-race`, sequence-number rollover.
- **Interop ledger tooling** — `go generate ./interop` renders [`interop/COVERAGE.md`](interop/COVERAGE.md) / [`interop/GAPS.md`](interop/GAPS.md) from `capabilities.json` + `coverage.json`.
- **Make targets** — `make verify` runs `go vet`, unit, race, and interop; `make check` includes fmt/lint/verify/coverage.

### Known limitations

- Broad EventFilter WhereClause surface and custom event emission are **deferred**; C→ history continuation is **deferred**
- `write.encoding-mask` Go→Milo is **unsupported** (strict `BadWriteNotSupported` claim)
- No Alarms/Conditions, historical events, durable subscriptions, or full bounding/interpolation for raw HistoryRead `returnBounds`

---

## v1.2.0

**Date:** 2026-07-22
**Previous release:** v1.1.1

### Summary

Minor release focused on **X.509 security hardening**, **server API correctness**, and a large step forward in **test coverage** (50% → 81%).

Highlights:
- **ApplicationURI SAN verification** — the client now binds the server certificate to the `ApplicationURI` advertised in its `ApplicationDescription`, closing an OPC UA PKI identity gap.
- **Strict key-usage enforcement** — server certificates that declare a `KeyUsage` extension must include `DigitalSignature` (and `KeyEncipherment` for SignAndEncrypt); verification is now a hard failure instead of a warning.
- **Server-side X.509 user token validation** — the server validates the `UserTokenSignature` (signature over `serverCertificate || serverNonce`) and calls an application-provided `X509UserValidator` for trust decisions.
- **Critical server nil-pointer fixes** — 14 distinct nil-pointer panic paths in `server/` were found and fixed; the entire subscription/monitored-item service set now handles unauthenticated or malformed requests without crashing.
- **`AddObject` / `AddVariable` API fixed** — both methods were silently broken (nil back-reference on every registered node); they now work correctly and are covered by tests.
- **New documentation** — `API.md` (full public API reference with table of contents) and `INTEROP.md` (compatibility matrix against open62541 and Eclipse Milo).
- **Coverage** reaches 81%, well above the 75% threshold enforced by `make coverage`.

No breaking changes for correct existing callers. Minor version bump.

### Security hardening

#### Client — ApplicationURI SAN verification (OPC UA Part 6 §6.2.2)

`SecurityFromEndpoint` now stores the server's `ApplicationURI` from the endpoint `ApplicationDescription`. `validateServerCertificate` compares the certificate's URI SANs against this stored value. Trusting the CA alone is insufficient: the URI SAN is the OPC UA identity binding that ties a certificate to a specific application instance.

```go
// Automatic when using SecurityFromEndpoint — no API change required.
// InsecureSkipVerify() bypasses this check as before.
```

#### Client — Strict key-usage validation (OPC UA Part 6 §6.2.4)

Certificates that declare a `KeyUsage` extension are now required to include `DigitalSignature` (and additionally `KeyUsageKeyEncipherment` for `SignAndEncrypt` mode). Previously a missing bit produced a warning; it is now a rejected connection. Certificates that do not declare any `KeyUsage` extension are still accepted for interoperability with legacy deployments.

#### Server — X.509 user token validation

The server now fully validates `X509IdentityToken` presented in `ActivateSession`:
1. The token certificate must be parseable.
2. The `UserTokenSignature` (signature over `serverCertificate ‖ serverNonce`) is verified with the token certificate's public key — this prevents certificate-replay attacks.
3. An application-supplied `X509UserValidator` hook is called for trust-store and policy decisions.

```go
v := server.X509UserValidator(func(certDER []byte) error {
    // parse certDER, check trust store, enforce your policy
    return nil // or ua.StatusBadIdentityTokenRejected
})
srv, _ := server.New(
    server.WithX509UserValidator(v),
    // ...
)
```

### New server API

#### `ListenOn(addr string) Option`

Binds the server to a specific host/port without going through `EndPoint`:

```go
srv, _ := server.New(server.ListenOn("0.0.0.0:4840"))
```

#### `UsernameValidator` and `WithUsernameValidator`

Previously an internal type; now a first-class exported type and option:

```go
v := server.UsernameValidator(func(user, pass string) error {
    if user != "admin" || pass != secret {
        return ua.StatusBadUserAccessDenied
    }
    return nil
})
srv, _ := server.New(server.WithUsernameValidator(v))
```

#### `X509UserValidator` and `WithX509UserValidator`

New type and option for server-side X.509 user token trust decisions (see Security hardening above).

#### `AllowUsernameOnNone() Option`

Permits username/password authentication on `SecurityModeNone` endpoints (opt-in; disabled by default for safety).

### Bug fixes

#### Server — `AddObject` / `AddVariable` always panicked

Every node registered via `NodeNameSpace.AddNode` had its `ns` back-reference left `nil`. Any subsequent call to `Node.AddObject` or `Node.AddVariable` on that node immediately panicked. Both methods now work correctly:
- `AddNode` sets `n.ns = as`.
- `AddVariable` registers the new child node in the namespace (previously it returned the cloned child without inserting it).

#### Server — `AddNamespace` did not inject server reference

`NewNameSpace(name)` creates a `NodeNameSpace` with `srv = nil`. `AddNamespace` now sets `nns.srv = s` on any `*NodeNameSpace` instance that arrives without a server reference, so `Browse`, `ChangeNotification`, and `SetAttribute` work correctly on namespaces registered after construction.

#### Server — `Browse` nil type definition

`NodeNameSpace.Browse` called `td.DataType()` on the result of `as.srv.Node(...)` without a nil check. Any reference pointing to a node that does not exist in the server's address space panicked. The nil case is now handled gracefully.

#### Server — `node.DataType()` nil `ReferenceTypeID`

The method logged a warning about a nil `ReferenceTypeID` but then immediately called `.IntID()` on it in the next statement. The warning is now followed by a `continue`.

#### Server — `nodeset2_import.go` — nil node before `AddRef` (7 sites)

All six node-type sections of `refsImportNodeSet` called `node.AddRef(...)` after a `Warn`-but-no-`continue` nil check, or with no nil check at all. All seven call sites now skip the reference loop when the node cannot be resolved.

#### Server — subscription / monitored-item service nil panics (7 critical paths)

All service handlers that compare session tokens against a nil `Session()` result now guard with `sess == nil`:

| Method | Symptom |
|---|---|
| `SetMonitoringMode` | `!ok` check came *after* the nil dereference |
| `DeleteMonitoredItems` | Missing `continue` after `!ok`; nil `item` used on fallthrough |
| `CreateMonitoredItems` | `sess` nil, used immediately |
| `ModifyMonitoredItems` | `sess` nil, used immediately |
| `SetTriggering` | `sess` nil, used immediately |
| `DeleteSubscriptions` | `session` nil, used immediately |
| `CloseSession` | `SubscriptionService` nil before `Start()` |

#### Server — `Subscription.run()` goroutine nil session / channel panic

`CreateSubscription` sets `sub.Session = srv.Session(...)` which returns `nil` for an invalid token. The background `run()` goroutine then panicked on `s.Session.PublishRequests`. Both `Session` and `Channel` are now checked at the start of `run()` with an immediate clean shutdown. `keepalive()` also guards against a nil `Channel`.

#### Server — `ChangeNotification` before `Start()`

`MonitoredItemService` is `nil` until `initHandlers()` is called inside `Start()`. Any call to `ChangeNotification` (or `SetAttribute`, which calls it) during pre-`Start()` namespace population panicked. The method now returns early when `MonitoredItemService == nil`.

#### `uasc.SecureChannel` — new `SecurityPolicyURI()` accessor

The field was private and inaccessible to callers that need to inspect the negotiated policy URI without access to the internal `Config`. A public accessor is now exported.

### Documentation

- **`API.md`** — comprehensive public API reference for the `opcua`, `server`, `ua`, `uasc`, `uacp`, `uapolicy`, `monitor`, and `errors` packages, with a full table of contents.
- **`INTEROP.md`** — compatibility matrix showing verified behavior against open62541 and Eclipse Milo across all security policies, authentication methods, and service operations.

### Testing

Test coverage increased from ~50% to **81%** (threshold enforced at 75% via `make coverage`).

New test files and significant additions include:
- `ua/enums_all_values_test.go`, `ua/enums_string_methods_test.go` — 100% branch coverage for all generated enum `FromString` / `String` methods.
- `ua/extobjs_header_test.go` — `Header` / `SetHeader` for all generated request/response types.
- `server/server_config_options_test.go` — all server `Option` constructors.
- `server/channel_broker_test.go`, `server/query_service_test.go` — previously 0% covered.
- `server/subscription_service_test.go`, `server/monitored_item_service_test.go` — regression tests for all nil-panic fixes.
- `server/namespace_node_test.go` — `AddObject`, `AddVariable`, `AddNamespace` back-reference, `Browse` nil td, `DataType()` nil ref.
- `uasc/secure_channel_test.go` — accessors, `conditionLocker`, `mergeChunks`, `notifyMonitor`, `isReconnectTrigger`, `getActiveChannelInstance`.
- `uacp/conn_test.go` — `minNonZero`, `defaultNetDialer`, live connection accessors.
- `config_test.go` — `setCertificate` URI extraction, `loadPrivateKey` PEM/DER/PKCS#8 branches.
- `conformance/` — cross-package coverage of `uasc` and `opcua` root via in-process client/server tests.

### Compatibility

All additions are backward-compatible. The stricter certificate validation (ApplicationURI SAN, key usage) is a security fix; callers with correctly configured certificates are unaffected. `InsecureSkipVerify()` bypasses both new checks. Minor version bump.

---

## v1.1.1

**Date:** 2026-07-09
**Previous release:** v1.1.0

### Summary

Patch release focused on **interop hardening** with strict OPC UA clients and servers (certificate chains, encrypted-channel handshakes, large responses), plus **monitoring ergonomics** and **transport-layer improvements** in `uacp`.

Highlights:
- **Certificate chains** (leaf + intermediate) are parsed correctly on connect; thumbprints use the leaf certificate only.
- **Server secure-channel handshake** now includes `ReceiverCertificateThumbprint` on OpenSecureChannel responses.
- **Large server responses** (e.g. Browse of a big folder) are split across multiple chunks instead of dropping the connection.
- **`monitor.ItemError`** — batch monitored-item creation succeeds for valid nodes and reports per-item failures individually.
- **`uacp.ParseEndpoint`** and default dial timeouts for direct `uacp` package users; DNS resolution delegated to `net.Dialer`.

No breaking API changes. Patch version bump.

### Bug fixes

#### Certificate chains on connect

Servers that present their application instance certificate as a **leaf plus intermediate chain** (e.g. Siemens WinCC Unified Runtime) previously failed validation because `x509.ParseCertificate` rejects trailing DER. The client now uses `x509.ParseCertificates`, validates the leaf against the trust pool with intermediates, and `uapolicy.PublicKey` / `Thumbprint` extract the **leaf** certificate only. Session signature paths use the same chain-aware helpers.

#### Server OpenSecureChannel response missing client thumbprint

The server recorded the client's certificate on incoming OPN requests but never set `cfg.Thumbprint`, so OpenSecureChannel responses carried an empty `ReceiverCertificateThumbprint`. Strict clients (UaExpert, Prosys) reject encrypted channels against the server. The thumbprint is now derived from the client's `SenderCertificate` when the OPN request is processed.

#### Server large responses dropped the connection

`sendResponseWithContext` encoded the entire response as a single chunk. Responses larger than the negotiated buffer (common when browsing folders with many nodes) overflowed the client's receive buffer and closed the connection. Server responses now use `EncodeChunks(maxBodySize)` with per-chunk sign/encrypt/write, mirroring the client request path. `SetMaximumBodySize` is called on the server after symmetric keys are established. The UACP server handshake also negotiates send/receive buffer sizes to the **minimum** of what each side advertises.

#### Monitor batch failed on first bad node

`monitor.Subscription.AddMonitorItems` returned immediately on the first per-item `StatusCode` failure, abandoning valid items in the same batch. It now collects `ItemError` values for rejected items (recoverable via `errors.As`), cleans up speculatively registered handles, and still returns successfully created items. The server's `CreateMonitoredItems` handler rejects unknown nodes individually with `BadNodeIDUnknown` instead of failing the whole request.

### New features / improvements

#### `monitor.ItemError`

```go
type ItemError struct {
    NodeID     *ua.NodeID
    StatusCode ua.StatusCode
}
```

`AddMonitorItems` returns `(items, errors.Join(itemErrors...))` when some items fail. `errors.Is(err, ua.StatusBadNodeIDUnknown)` works via `Unwrap`.

#### `uacp` endpoint parsing and dial timeouts

- `ParseEndpoint(endpoint)` — parse and validate `opc.tcp://` URLs **without DNS**; requires a host and validates explicit ports. Hostname resolution is deferred to `net.Dialer` / `net.Listen` (standard library happy eyeballs).
- `uacp.DefaultDialTimeout` (10s); `Dial` / `DialTCP` use it by default.
- `DialWithTimeout` / `DialTCPWithTimeout` for explicit timeouts (zero = no dial timeout beyond `ctx`).
- `opcua.DefaultDialTimeout` is now an alias of `uacp.DefaultDialTimeout`.

### Testing

- `uapolicy/cert_utils_test.go` — chain thumbprint and public-key extraction.
- `config_test.go` — leaf+intermediate chain validation.
- `conformance/monitor_chunk_test.go` — partial-batch monitor (`ItemError`), multi-chunk browse with small negotiated buffer.
- `uacp/dial_timeout_test.go` — default dial timeout and zero-timeout behavior.
- `monitor/subscription_test.go` — `ItemError` unit test.

### Compatibility

No breaking API changes. All additions are new types/functions or relaxed behavior (partial monitor success, chain parsing). Patch version bump.

---

## v1.1.0

**Date:** 2026-07-09
**Previous release:** v1.0.2

### Summary

Feature and hardening release, and the first release prepared for open-source distribution under the MIT license.

Highlights:
- New **server-side Query service** (QueryFirst/QueryNext) with a full Part 4 `ContentFilter` evaluator.
- A new **client↔server conformance test suite** (conformance, adversarial, concurrency, and property-based tiers) covering the client/server API surface over a real `opc.tcp` loopback.
- **Correctness fixes** in the binary codec, the client's fault handling, and the server's fault routing.
- **Open-source preparation**: SPDX license headers across the codebase and licensing/documentation updates.

No breaking API changes. Minor version bump.

### New features

#### Server-side Query service (QueryFirst / QueryNext)

The server now implements the Query Service Set. Previously `QueryFirst`/`QueryNext` returned `Bad_ServiceUnsupported`.

- `QueryFirst` matches candidate nodes by `TypeDefinition` (with `IncludeSubTypes` via the type tree), applies the `ContentFilter` WhereClause, and builds `QueryDataSet`s by resolving each `QueryDataDescription` (`RelativePath` + attribute read). It honors `MaxDataSetsToReturn` and reports per-NodeType `ParsingResults` and a `FilterResult`.
- `QueryNext` supports pagination via a continuation-point store, releasing continuation points, and returns `Bad_ContinuationPointInvalid` for unknown tokens.
- A specified but unknown `View` returns `Bad_ViewIdUnknown`; a null view scans the whole address space. Empty `NodeTypes` returns `Bad_NothingToDo`.

The Service Support Matrix in the README now lists QueryFirst/QueryNext as supported on both client and server.

#### Full ContentFilter evaluator

New self-contained `ContentFilter` evaluator (`server/content_filter.go`) implementing full Part 4 semantics:

- All 18 `FilterOperator`s: `Equals`, `IsNull`, `GreaterThan`, `LessThan`, `GreaterThanOrEqual`, `LessThanOrEqual`, `Like`, `Not`, `Between`, `InList`, `And`, `Or`, `Cast`, `InView`, `OfType`, `RelatedTo`, `BitwiseAnd`, `BitwiseOr`.
- Three-valued logic (TRUE/FALSE/NULL) for the logical operators.
- Operand resolution for `LiteralOperand`, `ElementOperand` (with forward-only, cycle-checked element references), `AttributeOperand`, and `SimpleAttributeOperand`.
- Implicit numeric/string comparison, the OPC UA `Like` grammar (`%`, `_`, `[]`, `[^]`, `\` escaping) translated to a Go regexp, and a `Cast` conversion for the common built-in scalar types.
- A structural validation pass producing a `ContentFilterResult` with per-element/per-operand status codes.

#### Node enumeration API

New optional `Nodes()` accessors return a snapshot of a namespace's nodes:

```go
func (as *NodeNameSpace) Nodes() []*Node
func (ns *MapNamespace) Nodes() []*Node
```

The Query service uses these to scan candidate nodes; custom namespaces that implement the same signature participate automatically.

#### New and modernized examples

New runnable examples: `readmulti` (auto-chunked batch read), `history-read-simple` (`ReadHistoryAll` iterator), `serverstatus`, `metrics` (`WithMetrics`/`WithRetryPolicy`), `node-summary` (`Node.Summary`), `regread` (register-nodes), and dedicated server examples `server/node_server`, `server/map_server`, `server/NodeSet2_server`, and `server/method_server`. Existing `read`/`write`/`subscribe`/`method`/`translate`/`history-read` examples were reworked to demonstrate both the high-level convenience wrappers and the low-level service calls.

### Bug fixes

#### Binary encoder nil-pointer asymmetry

`ua/encode.go` wrote zero bytes for a nil pointer field, but the decoder always allocates and reads pointer fields. Any message that left a pointer field nil produced a stream that could not be decoded symmetrically. The encoder now writes the zero value for a nil pointer, matching decode (a nil `*NodeID` encodes as the null NodeID `0x00 0x00`). Existing messages that fully populate their pointers are unaffected. Added round-trip idempotence tests covering empty `QueryFirstRequest`/`QueryNextRequest`, `ContentFilter` with each operand type, and nil `*NodeID`.

#### Operation-level ServiceFaults no longer disconnect the client

The client's read dispatcher forwarded every failed message to the connection monitor, which treats any notification as a connection failure. A normal operation-level ServiceFault (a decoded response carrying a non-OK `ServiceResult`, e.g. a bad NodeID or an invalid filter) therefore tore down the whole connection. The dispatcher now forwards only connection/transport-level failures and the faults that actually require the channel, session, or subscriptions to be recreated (`Bad_SecureChannelIdInvalid`, `Bad_SessionIdInvalid`, `Bad_SubscriptionIdInvalid`, `Bad_NoSubscription`, `Bad_CertificateInvalid`). Ordinary faults are returned to the caller with the connection left usable. Auto-reconnect behavior is unchanged.

#### Server no longer tears down the secure channel on a per-request error

When a single request failed to decode/process, the server's channel broker closed the entire secure channel without replying, so the client blocked until its full `RequestTimeout` (and `Client.Close` then blocked too). The broker now returns a `ServiceFault` correlated to the offending `RequestID` and keeps serving the channel; only connection-level failures close it.

#### Node.Description panic

`Node.Description` could panic because the server's node constructors stored the wrong value type (a numeric NodeClass instead of a `LocalizedText`) under the Description attribute. The server constructors now store a `LocalizedText`, and the client-side `Node.Description` performs a checked type assertion and returns an error instead of panicking on unexpected types.

### Testing

#### New conformance test suite (`conformance/` package)

A new in-process client↔server test suite exercises the full client/server API surface over a real `opc.tcp` loopback:

- **Conformance** per service set (attribute, view, method, node management, subscription, events, history, query, misc).
- **Adversarial** tests for malformed/hostile inputs and edge cases.
- **Concurrency** tests (safe under `-race`).
- **Property-based** round-trip/invariance tests using `pgregory.net/rapid` (added as a dependency).
- An **API coverage matrix** (`matrix_test.go`) that reflects over the client/server APIs to guard against untested surface.
- Shared harness and a rich node `Fixture` in `internal/testutil` (scalars of every common type, arrays, access-controlled nodes, a callable method, an event source, and a typed/subtyped `VariableType` hierarchy for Query).

Unit tests were also added for the ContentFilter evaluator (`server/content_filter_test.go`: operator matrix, three-valued logic, `Like` grammar, `Cast`, validation).

### Open-source preparation / licensing

- **SPDX headers**: every first-party Go file now begins with `// SPDX-License-Identifier: MIT`. Code-generator templates (`cmd/*`) and the generation orchestrator (`internal/cmd/gen`) emit the SPDX header, and `stringer` output is post-processed so generated files stay consistent with `go generate ./...`.
- **LICENSE**: added the OT Fabric copyright line; the project remains MIT-licensed.
- **Documentation**: `README.md` badges refreshed (pkg.go.dev reference, Codecov, release), the examples table expanded, and the Query rows updated; `API.md` documents the client Query API and the new `Nodes()` accessors.

### Compatibility

No breaking API changes. All additions are new methods/behavior; the encoder change only affects previously-undecodable output; SPDX headers and licensing updates are non-functional. Minor version bump.

---

## v1.0.2

**Date:** 2026-03-24
**Previous release:** v1.0.1

### Summary

Production-grade hardening release. Makes the library fully slog-native, removes the custom logger abstraction, hardens NodeSet2 XML import against malformed input, adds generator tests and CI drift detection, and finishes the panic audit.

### Breaking changes

#### Logger package removed

The `logger/` package and `logger_alias.go` re-exports have been deleted. The library is now slog-native internally — all logging uses `*slog.Logger` directly.

```go
// Before
import "github.com/otfabric/go-opcua/logger"
opcua.WithLogger(logger.NewSlogLogger(handler))

// After
import "log/slog"
opcua.WithLogger(slog.New(handler))
```

#### `WithLogger` accepts `*slog.Logger`

The client option `WithLogger` now takes `*slog.Logger` directly instead of the former `logger.Logger` interface. The separate `WithSlogLogger` option has been removed (merged into `WithLogger`).

```go
// Before
opcua.WithSlogLogger(myLogger)

// After
opcua.WithLogger(myLogger)
```

#### `SetLogger` accepts `*slog.Logger` (server)

The server option `SetLogger` now takes `*slog.Logger` directly instead of `logger.Logger`.

#### `uacp.Dialer.Logger` and `uasc.Config.Logger` type changed

The exported `Logger` fields on `uacp.Dialer` and `uasc.Config` have changed from `logger.Logger` to `*slog.Logger`.

#### `uacp.Conn.SetLogger` accepts `*slog.Logger`

The `SetLogger` method now takes `*slog.Logger`.

#### `TypeRegistry.New(nil)` returns nil instead of panicking

`TypeRegistry.New` with a nil NodeID now returns nil instead of panicking. This protects runtime paths processing incoming messages with potentially malformed type IDs.

#### Stricter NodeSet2 XML import validation

`ImportNodeSetXML` now returns contextual errors instead of panicking when NodeSet2 XML contains invalid node IDs, reference targets, or reference types. All 29 uses of `ua.MustParseNodeID` on XML-derived data have been replaced with `ua.ParseNodeID` and error propagation.

Error messages include the import phase, node type, and offending value:
```
nodeset import: variable: parse node id "not-valid": ...
nodeset import: reference type "ns=1;i=1": parse reference target "bad-ref": ...
nodeset import: data type "ns=1;i=2": unknown reference type "NonExistent"
```

### New features

#### Slog-native logging

All internal logging now uses `*slog.Logger` with structured key-value fields. No `Debugf`/`Infof`/`Warnf`/`Errorf` format-string logging remains in production code.

The default logger is `slog.Default()`, which means the library respects any global slog configuration set by the application.

#### Generator test coverage

`internal/cmd/gen` now has focused tests covering:
- Enum type discovery (sorted, deduplicated)
- Generated file list validation (no duplicates)
- File cleanup behavior
- Missing file tolerance

#### CI generation drift detection

A new `gen-drift` CI job runs `go generate ./...` and fails if the working tree becomes dirty, ensuring generated files stay in sync with source changes.

A new `check-gen` Makefile target provides the same check locally: `make check-gen`.

#### NodeSet2 import regression tests

New test suite `TestImportNodeSetXML_BadInput` covers 12 malformed XML scenarios including invalid node IDs for each node type, invalid alias references, invalid reference targets, unknown reference types, and malformed XML.

### Improvements

#### All logging converted to structured slog

243+ log call sites across all packages (`client`, `server`, `uacp`, `uasc`) converted from printf-style format strings to structured slog calls with meaningful key-value fields.

#### Deterministic generator targets

`discoverEnumTypes` now deduplicates discovered types using `slices.Compact` after sorting, and returns errors instead of calling `log.Fatalf`.

#### Generator error propagation

All generator functions (`clean`, `generate`, `stringer`, `run`) now return errors instead of calling `log.Fatalf`, making failures actionable and testable.

#### Nil-safe map lookups in NodeSet import

Reference type lookups in NodeSet import now use the comma-ok pattern and return descriptive errors for unknown reference types instead of nil-pointer panics.

### Migration guide

1. **Logger package** — remove all imports of `"github.com/otfabric/go-opcua/logger"`. Use `*slog.Logger` directly.
2. **`WithLogger`** — change argument from `logger.Logger` to `*slog.Logger`. Remove calls to `WithSlogLogger` (use `WithLogger` instead).
3. **`SetLogger` (server)** — change argument from `logger.Logger` to `*slog.Logger`.
4. **`uacp`/`uasc` Logger fields** — update any direct assignments of `Dialer.Logger` or `Config.Logger` to use `*slog.Logger`.
5. **NodeSet import errors** — callers of `ImportNodeSetXML` should handle more granular errors from stricter validation.
6. **CI** — the new `gen-drift` job will fail PRs that modify generator inputs without regenerating. Run `make gen` before committing generated file changes.

---

## v1.0.1

**Date:** 2026-03-24
**Previous release:** v1.0.0

### Summary

Production hardening and maintainability release. Replaces shell-driven code generation with a Go-based driver, tightens package boundaries, unifies configuration patterns, eliminates avoidable panics, internalizes non-public packages, documents service support, and reduces root package sprawl.

### Breaking changes

#### `server.New` returns `(*Server, error)`

`server.New` now returns an error instead of panicking on bootstrap failures. All server option functions also return `error`, matching the client's `Option func(*Config) error` pattern.

```go
// Before
srv := server.New(opts...)

// After
srv, err := server.New(opts...)
```

#### Server options return errors instead of logging warnings

`EnableSecurity` and `EnableAuthMode` now return `fmt.Errorf` for invalid or duplicate configurations instead of silently logging warnings.

#### `schema` package moved to `internal/schema`

The `schema` package (NodeSet2 XML types and embedded spec data) is now internal. Use `server.ImportNodeSetXML(data []byte)` instead of unmarshaling into `schema.UANodeSet` directly.

```go
// Before
import "github.com/otfabric/go-opcua/schema"
var nodes schema.UANodeSet
xml.Unmarshal(data, &nodes)
srv.ImportNodeSet(&nodes)

// After
srv.ImportNodeSetXML(data)
```

#### `stats` package moved to `internal/stats`

The experimental `stats` package is now internal. It was not intended for downstream use.

#### `testutil` package moved to `internal/testutil`

The test helper package is now internal. It was not intended for downstream use.

#### Root package helpers removed

The following functions have been removed from the root `opcua` package and moved to their canonical locations:

| Function | New location |
|----------|-------------|
| `AggregateType` | `id.AggregateType` (returns `(uint32, bool)` instead of `*ua.NodeID`) |
| `ReferenceTypeDisplayName` | `ua.ReferenceTypeDisplayName` |
| `TypeDefinitionDisplayName` | `ua.TypeDefinitionDisplayName` |
| `DataTypeDisplayName` | `ua.DataTypeDisplayName` |
| `StandardNodeID` | `ua.StandardNodeID` |
| `SelectEndpoint` | `ua.SelectEndpoint` |

### New features

#### Go-based code generation driver

`generate.sh` has been replaced by `internal/cmd/gen/main.go`. The new driver:
- Cleans an explicit list of generated files (no shell globs).
- Runs each generator in dependency order.
- Discovers enum types via Go's `go/ast` parser and runs `stringer`.
- Uses `go tool stringer` (version pinned in `go.mod` via the `tool` directive).
- Does not install tools or run `go mod tidy`.

Generation is invoked via `go generate ./...` or `make gen`.

#### Pinned stringer version

`stringer` is now declared as a tool dependency in `go.mod` (`golang.org/x/tools v0.43.0`) and invoked via `go tool stringer` instead of `go install ...@latest`.

#### `server.ImportNodeSetXML`

New public API for importing custom NodeSet2 XML data without depending on schema types:

```go
data, _ := os.ReadFile("my-model.xml")
if err := srv.ImportNodeSetXML(data); err != nil {
    log.Fatal(err)
}
```

#### `WithSlogLogger` option

Both client and server now accept `WithSlogLogger(*slog.Logger)` as a convenience option for configuring structured logging without manually wrapping a handler.

#### Service support matrices

Comprehensive service support matrices added to:
- `docs/server-guide.md` — server-side service status
- `docs/client-guide.md` — client-side method coverage
- `README.md` — combined matrix with accurate unsupported-service markers

### Improvements

#### Package tiering

All packages are now explicitly classified into three tiers in `docs/architecture.md`:
- **Tier 1 (stable public):** `opcua`, `server`, `ua`, `id`, `monitor`, `errors`
- **Tier 2 (advanced public):** `uacp`, `uasc`, `uapolicy`, `logger`, `schema/` (data files), `server/attrs`, `server/refs`
- **Tier 3 (internal):** `internal/schema`, `internal/stats`, `internal/testutil`, `internal/goname`, `internal/cmd/gen`

#### Panic discipline

- Three panics in `server.New` replaced with error returns (XML unmarshal, namespace assertion, node set import).
- Panic in `monitor/subscription.go` goroutine replaced with `sendError`.
- All remaining panics audited and documented as justified (`Must*` helpers, init-time registration, or internal invariants).

#### Unified config semantics

Client and server option patterns now follow the same model: `type Option func(*config) error` with error aggregation. Invalid configurations fail explicitly instead of being silently ignored.

#### Code generation documentation

Generation flow documented in `CONTRIBUTING.md` with a table mapping each generator to its inputs and outputs.

### Migration guide

1. **`server.New`** — add error handling: `srv, err := server.New(opts...)`.
2. **`schema` import** — replace `schema.UANodeSet` + `xml.Unmarshal` + `ImportNodeSet` with `srv.ImportNodeSetXML(data)`.
3. **`stats` import** — remove direct imports of `stats`; the package is now internal.
4. **`testutil` import** — remove direct imports of `testutil`; the package is now internal.
5. **Relocated helpers** — update imports to use `id.AggregateType`, `ua.SelectEndpoint`, `ua.ReferenceTypeDisplayName`, etc. The root package wrappers have been removed.

---

## v1.0.0

**Date:** 2026-03-24
**Previous release:** v0.1.15

### Summary

Makes all generated Go identifiers fully idiomatic by removing spec-derived underscore names from exported constants, fields, and symbols. This is a **breaking change** — all exported identifiers containing underscores have been renamed to CamelCase, and `id.Name()` now returns OPC UA spec names instead of Go identifier spellings.

### Breaking changes

#### Identifier renames

All exported generated identifiers now use idiomatic Go CamelCase without underscores. Approximately 14,600 `id` package constants, plus status code constants and schema struct fields, have been renamed.

Common rename patterns:

| Old name | New name |
|----------|----------|
| `id.ServerType_ServerArray` | `id.ServerTypeServerArray` |
| `id.Server_ServerStatus_CurrentTime` | `id.ServerServerStatusCurrentTime` |
| `id.AggregateFunction_Average` | `id.AggregateFunctionAverage` |
| `id.WellKnownRole_Anonymous` | `id.WellKnownRoleAnonymous` |
| `id.FindServersRequest_Encoding_DefaultBinary` | `id.FindServersRequestEncodingDefaultBinary` |
| `StatusGoodEdited_DependentValueChanged` | `StatusGoodEditedDependentValueChanged` |

#### Go initialism normalization

Standard Go initialisms are now consistently applied across all generators:

| Token | Normalized |
|-------|-----------|
| `Id` | `ID` |
| `Uri` | `URI` |
| `Url` | `URL` |
| `Xml` | `XML` |
| `Json` | `JSON` |
| `Guid` | `GUID` |
| `Tcp` | `TCP` |
| `Tls` | `TLS` |
| `Http` | `HTTP` |
| `Https` | `HTTPS` |
| `Dns` | `DNS` |
| `Uadp` | `UADP` |

#### `id.Name()` returns spec names

`id.Name()` now returns the original OPC UA specification name (with underscores) instead of the Go identifier spelling:

```go
id.Name(2005) == "ServerType_ServerArray"  // was: "ServerTypeServerArray"
```

#### Schema struct field renames

`schema/uaNodeSet.go` struct fields and types updated to use Go initialisms:
- `NodeIdAttr` → `NodeIDAttr`
- `TransactionIdAttr` → `TransactionIDAttr`
- `UriTable` → `URITable`
- `NodeId` → `NodeID`
- `NodeIdAlias` → `NodeIDAlias`

XML tags are unchanged — wire format compatibility is preserved.

### New features

#### Shared naming formatter (`internal/goname`)

All code generators now use a single shared naming formatter (`internal/goname.Format`) that:
- Removes underscores and applies CamelCase conversion.
- Normalizes all standard Go initialisms.
- Validates generated identifiers.

#### Collision detection

The `cmd/id` generator now detects naming collisions (where distinct spec names would normalize to the same Go identifier) and fails with a clear error. No collisions exist in the current OPC UA specification.

### Lint and quality

- **ST1003 exclusion removed** — The `.golangci.yml` exclusion for `ST1003` on generated files and `schema/` has been removed. All generated code now passes staticcheck without exceptions.
- **ST1016** — Fixed inconsistent receiver name `n` → `s` on `StatusCode.Error()`.
- **ST1021** — Fixed `AttributeID` type comment format.

### Migration guide

This release contains no compatibility aliases. Update all references mechanically:

1. Replace `id.Foo_Bar_Baz` with `id.FooBarBaz` (remove all underscores).
2. Replace `StatusFoo_Bar` with `StatusFooBar`.
3. Update any code using `id.Name()` that expected Go-style names — it now returns spec-style names with underscores.
4. Update `schema.NodeIdAttr` → `schema.NodeIDAttr` and similar field references.

---

## v0.1.15

**Date:** 2026-03-24
**Previous release:** v0.1.14

## Summary

Renames the Go module from `github.com/otfabric/opcua` to `github.com/otfabric/go-opcua`, migrates CI and release workflows to shared reusable workflows, upgrades Go and all dependencies, expands the linter configuration, and fixes all lint issues across the codebase.

## Module rename

- **Go module** — `github.com/otfabric/opcua` → `github.com/otfabric/go-opcua`. All import paths across the entire codebase (source, tests, examples, commands, documentation) are updated accordingly.
- **Retract directives removed** — The `retract` block referencing old `otfabric/opcua` tags (v0.7.2, v0.2.4, v0.2.5) has been dropped since it no longer applies to the new module path.

## Go and dependency upgrades

- **Go version** — `go 1.23` → `go 1.25.0`.
- **testify** — v1.10.0 → v1.11.1.
- **golang.org/x/exp** — updated to 2026-03-12 snapshot.
- **golang.org/x/term** — v0.27.0 → v0.41.0.
- **golang.org/x/sys** — v0.28.0 → v0.42.0.

## GitHub workflows

- **CI** (`ci.yml`) — Replaced the inline multi-job workflow (test matrix, coverage, lint, integration) with a single call to the shared reusable workflow `otfabric/.github/.github/workflows/go-ci.yml@v2`. Test matrix now targets Go 1.25 and 1.26. Triggers on pushes and PRs to all branches.
- **Release** (`release.yml`) — Replaced the inline release workflow (version detection, tag creation, release notes extraction, GitHub release creation) with a call to the shared reusable workflow `otfabric/.github/.github/workflows/go-package-release.yml@v2`. Supports a `release-name-prefix` parameter (`go-opcua`).
- **goreleaser** — Removed `.goreleaser.yml` and the `make release` target. Release is now handled entirely by the shared workflow.

## Linting and code quality

- **golangci-lint** (`.golangci.yml`) — Expanded from 2 linters (`govet`, `unparam`) to 8 linters with all checks enabled: `errcheck`, `govet`, `ineffassign`, `staticcheck` (full SA/S/ST/QF), `misspell`, `godot`, `nilerr`, `exhaustive`. Added `gofmt` and `goimports` formatters. No exclusions except ST1003 on generated code (OPC UA spec names use underscores). All issues fixed at the source across code, tests, examples, and cmd/.
- **errcheck** — All unchecked error returns resolved across the entire codebase: `defer` calls wrapped in `defer func() { _ = ... }()`, cleanup `Close()`/`SetDeadline()`/`WriteByte()` calls prefixed with `_ =`, and `xml.Unmarshal`/`ImportNodeSet` in server init now panic on error.
- **godot** — Trailing periods added to all comments (production code, tests, examples, generated template).
- **misspell** — `occured` → `occurred`, `taht` → `that`.
- **ineffassign** — Removed 3 dead assignments to `action` in `client.go` reconnect logic.
- **exhaustive** — Added missing switch cases for `reconnectAction`, `ConnState`, and `crypto.Hash`.
- **goimports** — Fixed import grouping in `cmd/id/main.go` and `uacp/endpoint_test.go`.
- **staticcheck QF** — Applied 44 quickfix suggestions: removed redundant embedded field selectors (`.Header.`, `.PublicKey.`, `.MessageHeader.`, `.SequenceHeader.`, `.TCPConn.`), replaced `strings.Replace(..., -1)` with `strings.ReplaceAll`, converted untagged switches to tagged switches, and lifted loop conditions.
- **staticcheck ST1003** — Renamed 25 underscore-named variables and methods to camelCase across `client_sub.go`, `subscription.go`, `server/`, and examples (e.g. `recreate_delete` → `recreateDelete`, `matching_endpoints` → `matchingEndpoints`).
- **staticcheck ST1016** — Standardized inconsistent receiver names across 10 files (`server/namespace_map.go`, `server/namespace_node.go`, `server/nodeset2_import.go`, `ua/expanded_node_id.go`, `ua/status_gen.go`, `uapolicy/`, `uasc/`).
- **staticcheck ST1020/ST1021** — Fixed 48 exported method comments to start with the method name and 5 exported type comments to start with the type name, following Go doc conventions.
- **staticcheck ST1000** — Added package doc comments to all 11 packages that lacked them (`id`, `logger`, `monitor`, `schema`, `server`, `server/attrs`, `server/refs`, `testutil`, `tests/go`, `tests/python`, `cmd/service/goname`).
- **.gitignore** — Reorganized with categories (Python, binaries, IDE, coverage, certificates). Added `/bin/`, `cover.*`, `coverage.*`, `*.out`. Removed `vendor/`, `build/`, `dist/`, `__debug*`.
- **Makefile** — Removed the `release` target (goreleaser). Added `coverage` to the `check` target.

## Documentation

All references to `otfabric/opcua` updated to `otfabric/go-opcua` across:

- **README.md** — Title, badges, `go get` command, import paths, overview text.
- **API.md** — Module path and `pkg.go.dev` links.
- **CONTRIBUTING.md** — Title and `git clone` URL.
- **docs/architecture.md**, **docs/client-guide.md**, **docs/security.md**, **docs/server-guide.md** — Module path references and import paths in code examples.

## Files changed

196 files changed, +1130 / -1235 lines.

---

## v0.1.14

**Date:** 2026-03-12
**Previous release:** v0.1.13

## Summary

New unified github release flow.

---

## v0.1.13

**Date:** 2026-03-11
**Previous release:** v0.1.12

## Summary

Implements `fmt.Stringer` for `*ua.LocalizedText` and `*ua.QualifiedName` so that `fmt.Sprintf("%v", v)` and logging print readable text instead of struct literals (e.g. `&{3 en-US Siemens AG}`).

## LocalizedText and QualifiedName display

- **`(*ua.LocalizedText).String() string`** — Returns the text; if locale is set, returns `"locale: text"` (e.g. `"en-US: Siemens AG"`). Nil receiver returns `""`.
- **`(*ua.QualifiedName).String() string`** — Returns the name only when namespace is 0, otherwise `"ns:name"` (e.g. `"2:Temperature"`). Nil receiver returns `""`.

CLI and tools that print variant values, display names, or browse names no longer need custom formatting for these types; `%v` and default logging use the new methods.

---

## v0.1.12

**Date:** 2026-03-11
**Previous release:** v0.1.11

## Summary

Adds batch read (`ReadMulti`) and client-side recursive browse (`BrowseWithDepth`) APIs, with tests and documentation updates.

## ReadMulti (batch read)

- **`Client.ReadMulti(ctx, items []ReadItem, opts ...ReadMultiOption) ([]ReadResult, error)`** — Batch read of N node/attribute pairs in one or more OPC UA Read calls. Chunks by `DefaultReadMultiChunkSize` (32) or by `ReadMultiWithChunkSize(n)`. Results match input order; each result has `DataValue` and `StatusCode`. Use for large subtrees or bulk export to reduce round-trips.
- **`ReadItem`** — NodeID, AttributeID, optional IndexRange.
- **`ReadResult`** — DataValue and StatusCode per item.
- Empty or nil `items` returns `(nil, nil)` without sending a request.

## BrowseWithDepth (client-side recursive browse)

- **`Node.BrowseWithDepth(ctx, opts BrowseWithDepthOptions) ([]BrowseWithDepthResult, error)`** — Client-side recursive browse up to `opts.MaxDepth`. Returns a flat slice of references with depth (no iterator). Options: MaxDepth, RefType, Direction, NodeClassMask, IncludeSubtypes. Standard OPC UA Browse is single-level; recursion is implemented via multiple Browse calls (same as Walk/WalkLimit).
- **`BrowseWithDepthOptions`** — MaxDepth (-1 = unlimited), RefType (0 = HierarchicalReferences), Direction, NodeClassMask, IncludeSubtypes.
- **`BrowseWithDepthResult`** — Ref (*ua.ReferenceDescription) and Depth.

## Tests and documentation

- **Tests:** `TestReadMulti`, `TestReadMultiChunking`, `TestReadMultiEmptyItems`, `TestReadMultiMixedAttributes`, `TestNodeBrowseWithDepth`, `TestNodeBrowseWithDepthMaxDepthZero`, `TestNodeBrowseWithDepthInverse`.
- **API.md:** ReadMulti and BrowseWithDepth types and behavior; empty-items note.
- **README.md:** Reading and Browsing rows mention ReadMulti and BrowseWithDepth.
- **docs/client-guide.md:** "Batch read (ReadMulti)" and "Recursive browse (BrowseWithDepth)" sections with examples.

---

## v0.1.11

**Date:** 2026-03-11
**Previous release:** v0.1.10

## Summary

Exposes the remaining standard-node name lookups in the `id` package and adds
a type-definition display helper so browse UIs can show "PropertyType",
"FolderType", and other well-known names instead of raw NodeIDs.

## Type definition display

- **`id.VariableTypeName(id uint32) string`** — Standard name for well-known VariableTypes in namespace 0 (e.g. 68 → "PropertyType", 63 → "BaseDataVariableType"), or "" if unknown.
- **`id.ObjectTypeName(id uint32) string`** — Same for ObjectTypes (e.g. 58 → "BaseObjectType", 61 → "FolderType").
- **`TypeDefinitionDisplayName(typeDefID *ua.NodeID) string`** — Root package: tries VariableTypeName then ObjectTypeName; otherwise returns the NodeID string. Use when displaying type definition columns (e.g. browse) so "PropertyType" is shown instead of "i=68".

## id package: Object, Variable, Method names

All seven name maps used by `id.Name(id)` are now exposed as dedicated helpers:

- **`id.ObjectName(id uint32) string`** — Well-known Object nodes (e.g. 84 → "RootFolder", 85 → "ObjectsFolder", 2253 → "Server").
- **`id.VariableName(id uint32) string`** — Well-known Variable nodes (e.g. 2256 → "Server_ServerStatus", 2258 → "Server_ServerStatus_CurrentTime").
- **`id.MethodName(id uint32) string`** — Well-known Method nodes (e.g. 11492 → "Server_GetMonitoredItems").

Together with existing `DataTypeName`, `ReferenceTypeName`, `VariableTypeName`, and `ObjectTypeName`, callers can resolve standard names by node class when displaying NodeIDs (e.g. in browse or diagnostics).

---

## v0.1.10

**Date:** 2026-03-11
**Previous release:** v0.1.9

## Summary

Adds type and status display helpers, namespace-qualified path resolution,
symbolic node name lookup, TCP-only dial for diagnostics, and documentation
improvements for path semantics and CSV/JSON consistency.

## DataType display names

- **`id.DataTypeName(id uint32) string`** — Returns the standard OPC UA name for well-known DataTypes in namespace 0 (e.g. 10 → "Float", 12 → "String", 294 → "UtcTime"), or "" if unknown.
- **`DataTypeDisplayName(dataTypeID *ua.NodeID) string`** — Convenience in the root package: standard name for known ns=0 DataTypes, otherwise the NodeID string. Use to normalize type rendering (e.g. "Float" instead of "i=10").

## Status code helpers

- **`StatusCode.Symbol() string`** — Short symbolic name only (e.g. "Good", "BadServiceUnsupported"), stripping the "Status" prefix. Use for compact status rendering instead of `Error()`.
- **`StatusCode.Uint32() uint32`** — Raw 32-bit value for consistent CSV/JSON serialization.

## Variant array

- **`Variant.IsArray() bool`** — Returns true if the variant value is an array (one- or multi-dimensional). `ArrayDimensions()` was already present (returns `[]int32`).

## Connection diagnostics

- **`uacp.DialTCP(ctx, endpoint) (net.Conn, error)`** — TCP-only connect to the endpoint host:port; no OPC UA HEL/ACK or secure channel. Caller must close the returned connection. Use for TCP reachability checks (e.g. ping) without creating a session.

## Path resolution

- **Path semantics docs** — Godoc and API.md/client-guide now state start node, namespace handling, and error behavior for `NodeFromPath`, `NodeFromPathInNamespace`, `Node.TranslateBrowsePathInNamespaceToNodeID`, and `Node.TranslateBrowsePathsToNodeIDs`.
- **`Client.NodeFromQualifiedPath(ctx, path) (*Node, error)`** — Parses namespace-qualified path syntax `ns:segment.ns:segment` (e.g. `0:Server.0:ServerStatus`, `2:DeviceSet.4:PLC_Name`) and calls TranslateBrowsePathsToNodeIDs with per-segment namespace indices. Start node is Objects folder.

## Symbolic node names

- **`id.NodeIDByName(name string) (uint32, bool)`** — Reverse lookup from well-known standard node names (namespace 0) to numeric ID. Names include full spec names ("Server", "ObjectsFolder", "Server_ServerStatus_CurrentTime") and short aliases: "CurrentTime" → 2258, "ServerStatus" → 2256, "Objects" → 85.
- **`StandardNodeID(name string) (*ua.NodeID, bool)`** — Root package helper: returns `ua.NewNumericNodeID(0, id)` when `id.NodeIDByName(name)` succeeds. Use for CLI or config that accepts symbolic names (e.g. `get value -n CurrentTime` instead of `-n i=2258`).

## CSV/JSON and canonical form

- **`ua.NodeID.String()`** — Godoc and API.md now state that output is canonical (namespace 0 omitted; round-trip with `ParseNodeID`).
- **`StatusCode.Uint32()`** — See above; supports consistent numeric serialization.

## Endpoint troubleshooting

- **Verification** — `EndpointDescription` fields `TransportProfileURI`, `ServerCertificate`, and `Server.ApplicationURI` are already exposed and used; no code change; documented for endpoint output tooling.

## Documentation

- README.md path resolution row updated with `NodeFromQualifiedPath` and symbolic names (`StandardNodeID`, `id.NodeIDByName`). Quickstart comment added for `StandardNodeID("CurrentTime")`.
- docs/client-guide.md: connection diagnostics (ping) section, path semantics table with `NodeFromQualifiedPath`, and symbolic node names (`StandardNodeID`) subsection.
- API.md: all new functions and tables (path semantics, DataType/StatusCode/Variant, uacp.DialTCP, id.NodeIDByName, StandardNodeID, NodeID canonical, StatusCode.Uint32).

---

## v0.1.9

**Date:** 2026-03-11
**Previous release:** v0.1.8

## Summary

Adds an API to resolve well-known reference type NodeIDs to their standard
names (e.g. "HasComponent", "Organizes") so tools like `opcuactl browse refs` can
show names instead of raw NodeIDs (i=47, i=46) in the reference type column.

## Reference type display names

- **`id.ReferenceTypeName(id uint32) string`** — Returns the standard OPC UA
  name for a well-known reference type in namespace 0 (e.g. 47 → "HasComponent",
  35 → "Organizes"), or "" if unknown.
- **`ReferenceTypeDisplayName(refTypeID *ua.NodeID) string`** — Convenience
  helper in the root package: returns the standard name when the NodeID is in
  namespace 0 and known, otherwise returns the NodeID string. Use when
  displaying the reference type column in browse refs or similar UIs.

Clients can call `ReferenceTypeDisplayName(ref.ReferenceTypeID)` when rendering
`ReferenceDescription` rows to show "HasComponent" instead of "i=47".

---

## v0.1.8

**Date:** 2026-03-11
**Previous release:** v0.1.7

## Summary

Adds subscription sampling interval control and a deduplicating walk API:
callers can set the server-side sampling rate for monitored items independently
of the publishing interval, and can walk the address space with each node
yielded at most once.

## Client: Subscription sampling interval

- **`SubscriptionBuilder.SamplingInterval(d time.Duration)`** — Sets the
  requested sampling interval for monitored items added by `Monitor` or
  `MonitorEvents`. The server samples at this rate (converted to milliseconds
  on the wire); the subscription's publishing interval still controls how often
  notifications are sent to the client. If not set or zero, the server uses
  the fastest practical rate (unchanged from before).

## Browsing: WalkLimitDedup

- **`Node.WalkLimitDedup(ctx, maxDepth)`** — Same as `WalkLimit` but yields
  each node at most once, keyed by NodeID. When a node is reachable via
  multiple hierarchical paths, only the first occurrence (by traversal order) is
  yielded. Callers no longer need to maintain their own visited set to avoid
  duplicate nodes.

---

## v0.1.7

**Date:** 2026-03-11
**Previous release:** v0.1.6

## Summary

Fixes a **regression introduced in v0.1.5** that broke connection establishment
(e.g. `opcuactl browse` or any client connecting with `--security-mode None`).
The generic encoder no longer skips nil optional fields; nil is now encoded as
the correct OPC UA null representation so message layout stays valid.

## Bug fix: Encoder regression (nil optional fields)

In v0.1.5 we changed `ua/encode.go` to skip nil pointer fields entirely
(return `nil, nil`) to avoid calling `BinaryEncoder.Encode()` on a nil receiver.
That broke the OPC UA binary wire format: the server expects **all fields at
fixed offsets**. Omitting bytes for nil optional fields corrupted the message
layout and caused "failed to open a new secure channel" / EOF during connect.

- **`ua/encode.go`** — Reverted the early-exit that returned no bytes for any
  nil pointer. Nil optional fields are no longer skipped.
- **`ua/qualified_name.go`** — When the receiver is nil, `Encode()` now
  returns the OPC UA null QualifiedName encoding (namespace 0 + string length
  -1), i.e. 6 bytes, so struct field offsets are preserved.
- **`ua/node_id.go`** — When the receiver is nil, `Encode()` now returns the
  OPC UA null NodeID (two-byte form, id=0), i.e. 2 bytes, so optional NodeID
  fields keep a fixed layout.

Connection establishment and all messages with optional `*QualifiedName` or
`*NodeID` fields now encode correctly.

## Other changes

- **testutil**: Test client uses longer `DialTimeout` and `RequestTimeout`
  (30s) so tests have time to connect under load (e.g. race detector).
- **examples/browse**: Test uses `testutil.NewTestServer` / `NewTestClient`
  (dynamic port, shared timeouts); removed unused `join` helper (lint).

---

## v0.1.6

**Date:** 2026-03-11
**Previous release:** v0.1.5

## Summary

Improves error messages when the server closes the connection (EOF) during
subscription or monitored-item creation. Callers (e.g. `monitor event` /
`monitor alarm` against servers that do not support event subscriptions) now
see a clear hint instead of a raw "EOF".

## Client: EOF handling in subscription path

When the server closes the connection instead of returning a service fault
(e.g. WAGO PLC not supporting OPC UA event or alarm subscriptions), the SDK
previously surfaced **io.EOF** with no context.

- **`Subscription.Monitor()`** — If the request returns `io.EOF`, the
  returned error now wraps it with: "connection closed while creating
  monitored items (server may not support event or alarm subscriptions)".
  Callers can still use `errors.Is(err, io.EOF)`.
- **`Client.Subscribe()`** — If `CreateSubscription` returns `io.EOF`, the
  returned error now wraps it with: "connection closed while creating
  subscription (server may not support subscriptions)".

Documentation and doc comments for `Monitor` and `SubscriptionBuilder.Start`
note that connection-close errors may wrap `io.EOF` with this hint.

---

## v0.1.5

**Date:** 2026-03-11
**Previous release:** v0.1.4

## Summary

Adds the depth-limited `WalkLimit` API for browsing the address space and fixes a
nil pointer dereference when encoding `HistoryReadRequest` with optional
`DataEncoding` (e.g. `history value` / `history event` commands).

## Client: WalkLimit (depth-limited walk)

- **`Node.WalkLimit(ctx, maxDepth)`** — Same as `Walk` but stops recursing when
  depth reaches `maxDepth`. The node at `maxDepth` is still yielded. Use for
  "find node", "find type", or "browse tree" style tools to avoid unbounded
  traversal (e.g. a `-depth` flag on the CLI). If `maxDepth < 0`, depth is
  unlimited (equivalent to `Walk`).
- **`Node.Walk(ctx)`** — Unchanged; now implemented via `WalkLimit(ctx, -1)`.

## Bug fix: HistoryReadRequest encoding with nil DataEncoding

Encoding a `HistoryReadRequest` whose `HistoryReadValueID` entries had
`DataEncoding == nil` caused a panic in `QualifiedName.Encode()` (nil pointer
dereference). This affected `HistoryReadRawModified`, `HistoryReadEvent`, and
other history read calls when the optional `DataEncoding` field was omitted.

- **`ua/encode.go`** — Nil pointer fields that implement `BinaryEncoder` are
  now encoded as no bytes instead of calling `Encode()` on a nil receiver.
- **`ua/qualified_name.go`** — `QualifiedName.Encode()` guards against a nil
  receiver and returns `(nil, nil)`.

---

## v0.1.4

**Date:** 2026-03-11
**Previous release:** v0.1.3

## Summary

Adds server certificate validation infrastructure and two new client options:
`InsecureSkipVerify()` and `TrustedCertificates()`. When `SecurityMode` is
`Sign` or `SignAndEncrypt`, the client now validates the server certificate by
default. Use `TrustedCertificates()` to trust self-signed servers or private
CAs, or `InsecureSkipVerify()` to disable validation for development.

## Client: Server Certificate Validation

The SDK previously performed no X.509 trust-chain validation of the server's
certificate — it parsed the certificate only to extract the RSA public key for
signing and encryption. This release adds opt-in validation and a deprecation
path toward secure-by-default behavior.

### New Options

| Option | Description |
|--------|-------------|
| `TrustedCertificates(certs ...*x509.Certificate)` | Add CA or self-signed certificates to the trust pool. Merged with the system CA pool. Enables full validation (chain, expiry, key usage). |
| `InsecureSkipVerify()` | Disable all server certificate validation. Certificate is still parsed for its public key. **INSECURE — development only.** |

### Validation Checks (when `TrustedCertificates` is configured)

| Check | Description |
|-------|-------------|
| **Trust chain** | Verifies the certificate chains to a trusted root CA (system pool + user-supplied certs) |
| **Expiration** | Rejects expired or not-yet-valid certificates |
| **Key usage** | Warns if `DigitalSignature` / `KeyEncipherment` bits are missing |

### Validation Points

Server certificate validation runs at two points in the connection flow:

- **`Dial()`** — validates `RemoteCertificate` (set via `SecurityFromEndpoint`
  or `RemoteCertificate` option) after `OpenSecureChannel`
- **`CreateSession()`** — validates `ServerCertificate` from the
  `CreateSessionResponse` after verifying the session signature

### Behavioral Summary

| Scenario | Certificate check | How to configure |
|----------|------------------|------------------|
| `SecurityMode == None` | No certificate exchanged, nothing to validate | Default |
| `Sign` or `SignAndEncrypt` (default) | Full validation: chain, expiry, key usage | Default |
| `Sign` or `SignAndEncrypt` + self-signed server | Fails unless cert added to trust pool | `TrustedCertificates(serverCACert)` |
| `Sign` or `SignAndEncrypt` + skip verify | No validation, just parse for public key | `InsecureSkipVerify()` |

### Config Changes

Added `serverCertValidator` to the internal `Config` struct:

```go
type serverCertValidator struct {
    insecureSkipVerify bool
    trustedCerts       *x509.CertPool
    trustedCertsList   []*x509.Certificate
}
```

## Documentation

- **API.md** — added `InsecureSkipVerify()` and `TrustedCertificates()` to the
  options table
- **docs/security.md** — new "Server Certificate Validation" section with
  usage examples, trust configuration, and dev-mode skip
- **docs/client-guide.md** — added new options to the client options table
- **README.md** — updated security feature description

## Files Changed

6 files changed. Hand-written Go: 3 files (config.go, client.go, config_test.go).

---

## v0.1.3

**Date:** 2026-03-11
**Previous release:** v0.1.2

## Summary

Patch release with a small improvement for anonymous authentication when using
the client (e.g. `--auth anonymous` in example CLIs).

## Client: anonymous auth without pre-set PolicyID

When `AuthAnonymous()` is applied before the server's endpoints are known (for
example when using `--auth anonymous` on the command line), the
`AnonymousIdentityToken` is created without a policy ID. The client now
resolves the correct anonymous user token policy from the server's advertised
endpoints after `CreateSession` and sets it on the token, so anonymous
authentication works correctly without requiring endpoint or security options
to be applied first.

---

## v0.1.2

**Date:** 2026-03-11
**Previous release:** v0.1.1

## Summary

This release brings the OPC UA schema files up to the latest OPC Foundation
specification and adds a security layer to the server: access restrictions,
role-based access control (RBAC), and session identity-to-role mapping. Three
new code generators were added and the existing service generator was hardened
to skip JSON-only types.

## Schema Update

Updated all schema files from the OPC Foundation UA-Nodeset repository:

- **NodeIds.csv** — refreshed; thousands of new/renamed node identifiers
- **StatusCode.csv** — new status codes added
- **Opc.Ua.Types.bsd** — new structured types and enumerations
- **Opc.Ua.NodeSet2.xml** — expanded node set with role permissions
- **Opc.Ua.PredefinedNodes.xml** — added (new file, used by .NET tooling)
- **AttributeIds.csv** — added (new file, 27 attribute IDs)
- **ServerCapabilities.csv** — added (new file, 39 capability identifiers)
- **Opc.Ua.NodeIds.permissions.csv** — added (new file, 557 default permission entries)

## New Code Generators

| Generator | Input | Output | Description |
|-----------|-------|--------|-------------|
| `cmd/attrid` | `AttributeIds.csv` | `ua/enums_attribute_id_gen.go` | AttributeID enum constants (replaces hand-maintained block) |
| `cmd/capability` | `ServerCapabilities.csv` | `ua/server_capabilities_gen.go` | 39 `ServerCapability*` constants, `KnownCapabilities` map, `ValidateCapability()` |
| `cmd/permissions` | `Opc.Ua.NodeIds.permissions.csv` | `server/default_permissions_gen.go` | 557 default node permission entries for RBAC |

## Code Generation Fixes

- **Service generator** (`cmd/service`): added `-nodeids` flag and
  `filterByBinaryEncoding()` to skip types that only have a JSON encoding in
  the spec — prevents generating codec registrations for types that cannot be
  serialized over OPC UA Binary.
- **`generate.sh`**: updated to run the three new generators; added descriptive
  header comment; fixed shellcheck warnings (SC2035, SC2086).

## Server Security & RBAC

### Access Restrictions (OPC UA Part 3 §5.2.11)

- `checkAccessRestrictions()` enforces `SigningRequired` and
  `EncryptionRequired` bits against the secure channel's security mode.
- `checkAccessRestrictionsForBrowse()` only enforces restrictions when the
  `ApplyRestrictionsToBrowse` bit is set.
- Wired into Read, Write, Browse, and Call service handlers.
- Added `SecurityMode()` getter on `SecureChannel`.

### Role-Based Access Control

- **`RBACAccessController`** — checks node `rolePermissions` against the
  session's assigned roles for Read, Write, Browse, and Call operations.
  Nodes without role permissions are unrestricted.
- **`RoleMapper`** function type and `DefaultRoleMapper` — maps identity tokens
  to well-known role NodeIDs (anonymous → `Anonymous`, others →
  `AuthenticatedUser`). Configurable via `WithRoleMapper()` server option.
- **Session identity tracking** — `ActivateSession` now extracts the
  `UserIdentityToken` and resolves roles through the configured `RoleMapper`.

### Well-Known Roles

- New `ua/well_known_role.go`: 12 well-known roles from the spec (Anonymous,
  AuthenticatedUser, Observer, Operator, Engineer, Supervisor, ConfigureAdmin,
  SecurityAdmin, SecurityKeyServer, SecurityKeyServerAdmin,
  SecurityKeyServerAccess, SecurityKeyServerPush).
- Each role has `String()`, `NodeID()` methods and lookup via `RoleByName` map.

### Node RolePermissions

- Server `Node` stores `[]*ua.RolePermissionType` resolved from the generated
  default permissions at import time via `resolveRolePermissions()`.
- `AttributeIDRolePermissions` and `AttributeIDUserRolePermissions` are served
  from the node as `[]*ua.ExtensionObject`.

## Server Capabilities Expansion

- `OperationalLimits` expanded from 1 field to 12 (all defaulting to 32):
  `MaxNodesPerRead`, `MaxNodesPerWrite`, `MaxNodesPerBrowse`,
  `MaxNodesPerMethodCall`, `MaxNodesPerRegisterNodes`,
  `MaxNodesPerTranslateBrowsePathsToNodeIDs`, `MaxNodesPerNodeManagement`,
  `MaxMonitoredItemsPerCall`, `MaxNodesPerHistoryReadData`,
  `MaxNodesPerHistoryReadEvents`, `MaxNodesPerHistoryUpdateData`,
  `MaxNodesPerHistoryUpdateEvents`.
- Server capability nodes generated dynamically from the struct.

## Code Quality

- Enabled `unparam` linter in `.golangci.yml` — `make check` now catches
  unused parameters.
- Fixed 4 genuine unused-parameter issues in `secure_channel.go` and
  `race_test.go`:
  - `newSecureChannel`: removed 3 dead parameters (`secureChannelID`,
    `sequenceNumber`, `securityTokenID`) — values were only used by
    `NewServerSecureChannel` which sets them on `openingInstance` directly.
  - `sendResponseWithContext`: wired up `ctx` for cancellation checks and
    write deadlines.
  - `mergeChunks`: removed always-nil error return.
  - `race_test.go`: removed unused goroutine parameter.

## Generated Code Changes

All generated files were regenerated from the updated schema:

- `id/` — NodeID constants (DataType, Method, Object, ObjectType, ReferenceType,
  Variable, VariableType)
- `ua/enums_gen.go` — updated/new enum types
- `ua/enums_strings_gen.go` — stringer output for all enums
- `ua/extobjs_gen.go` — extension object codecs
- `ua/register_extobjs_gen.go` — filtered to binary-encoded types only
- `ua/status_gen.go` — new status codes
- `connstate_strings_gen.go` — regenerated

## Files Changed

52 files changed, ~232k insertions, ~53k deletions (bulk is schema XML and
generated code). Hand-written Go: 19 files, +866 / -73 lines.
