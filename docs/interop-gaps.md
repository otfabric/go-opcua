# Interop gaps and workarounds

What go-opcua does not implement, where it behaves differently from what an
older version or another stack might lead you to expect, and the deviations
of other OPC UA stacks you may meet when you connect go-opcua to them. Every
peer entry comes from the interop suite ([INTEROP.md](../INTEROP.md)): the
test that found it skips with the reason or pins the behaviour, and the
ledger row says `unsupported` with the reason `peer-deviation`. A limit of the
opcua-interop adapter or of the test PKI is no deviation: such a row is
`unverified`.

Versions: the peers are open62541 1.5.11, Eclipse Milo 1.2.0, async-opcua
0.20.1, UA-.NETStandard 2.0.4, node-opcua 2.198.5, opcua-asyncio
(`asyncua`) 3.0.1, o6-python 3.1.2 (a Python layer over open62541 at
master commit `7a932c1d`, not an independent stack) and awcullen/opcua 1.5.0
(Go), as packaged by opcua-interop v0.29.0. The interop suite runs
against them for every pull request that changes code: a test that pins a
deviation fails when the peer no longer has it, one that skips does not. The
entries on go-opcua were last read one by one against v1.31.0 (2026-11-12);
v1.42.0 removed two of them, on triggering links and on raw history deletes.
The entries on the peers were compared with the versions above when the suite
moved to them (2026-12-31).

## What go-opcua does not implement

| Gap | Who has it | Workaround |
|---|---|---|
| **The OpenAPI mapping** of the UA JSON services. UA JSON over HTTPS and WebSockets (`https-uajson`, `wss-uajson`) is implemented in the client and the server (since v1.25.0; tested against UA-.NETStandard, `interop/transport_uajson_peer_test.go`), as are the binary `opc.https` and `opc.wss` transports. | — | Use `https-uajson` or `wss-uajson`. |
| **Push certificate management persists through a store.** Without `PushManagement.Store`, pushed trust lists, certificates and keys live in memory only; `server/pushstore` keeps them in a local directory, one atomic write per ApplyChanges (v1.43.0). The pull model of Part 12 (package `gds/gdsserver`, `gds.PullClient`) and the push model (`server.WithPushManagement`, package `gds`) are implemented, the push model with the three default certificate groups and certificate groups of the application, GetCertificates, CreateSelfSignedCertificate, DeleteCertificate, ResetToServerDefaults, TransactionDiagnostics, PFX keys and the certificate alarms of 1.05; the pull model with the three default certificate groups, CSRs of every key type, PEM and PFX keys, the RolePermissions and audit events of the GDS NodeSet, and a `MemoryStore` or a file-based `gdsserver.NewFileStore`. | UA-.NETStandard | Set `PushManagement.Store` to `pushstore.OpenDir`, or implement `server.CertificateBatchStore` over the application's storage. |
| **Dynamic decoding from a DataTypeDictionary** (OPC 10000-5 Annex D) and of JSON-encoded bodies. Decoding from the DataTypeDefinition Attribute is implemented (`opcua.DynamicTypeDecoding`, since v1.43.0; tested against the go-opcua server only). | Milo, UA-.NETStandard, node-opcua, asyncua | Generate or register Go types (`ua.RegisterExtensionObject`); use the binary encoding. |
| **Time-scheduled Ethernet (TSN)**, AMQP over WebSockets | open62541 (Ethernet / TSN) | Plain Ethernet, UDP, MQTT or AMQP for data. |

## go-opcua behaviour you may notice

| Behaviour | Why | What to do |
|---|---|---|
| Username logins are refused with `BadUserAccessDenied` unless the server has `WithUsernameValidator`; issued tokens unless it has `WithIssuedTokenValidator` (since v1.8.0). | Part 4 leaves acceptance to the server; accepting unchecked credentials is unsafe. | Register a validator. `server.New` logs a warning per unvalidated token type. |
| A HistoryRead of events with fewer than two of NumValuesPerNode, StartTime and EndTime fails with the service result `BadHistoryOperationInvalid`. asyncua's `Node.read_event_history()` sends none of them unless given `starttime` / `endtime` / `numvalues`. | Part 11 §6.5.2.1: at least two of the three shall be specified. | Give a time range, or one time and a number of events. |
| A peer that leaves gaps in sequence numbers on a secured channel loses the channel (`BadSequenceNumberInvalid`). | Part 6 §6.7.2.4. | Nothing for compliant peers. |
| Writing the same value again produces no data-change notification; a timestamp-only change needs trigger `StatusValueTimestamp`. | DataChangeFilter semantics (Part 4 §7.22.2). | Use `StatusValueTimestamp`. |
| A BrowseNext that releases continuation points is answered without results (since v1.43.0); of the other stacks in the interop suite, Milo (since 1.2.0) does the same and the others answer with one `Good` result per point. The client accepts both. | Part 4 §5.9.3.2: "the results and diagnosticInfos arrays are empty". | Check the service result of a release. |
| A discovery server registration does not validate the LDS certificate unless asked to. | Opt-in. | Pass `server.RegisterCertificateValidator`. |
| mDNS has no probing or conflict resolution, and real multicast is verified on Linux only. | Scope of the built-in responder. | Prefer the LDS registry over mDNS on untrusted networks. |
| PubSub: chunked NetworkMessages and UADP discovery use the layout of the OPC Foundation .NET stack 2.x where the specification is ambiguous. They interoperate with UA-.NETStandard 2.0.4; open62541 1.5.11 sends and accepts neither. | open62541 drops chunks and ignores discovery probes. | Keep MaxNetworkMessageSize large enough to avoid chunks towards open62541; configure DataSetMetaData on readers instead of relying on discovery. |
| PubSub over MQTT: go-opcua speaks MQTT 3.1.1 unless `SetMQTTVersion` asks for 5.0; only 5.0 carries the content type and UAMessageType of a message, a 3.1.1 subscriber tells the mapping from the payload. | Part 14 §7.3.4.4 leaves the default to the implementation; open62541 1.5.11 speaks 3.1.1. | Use `MQTTVersionBestAvailable` with brokers that speak 5.0. |
| PubSub over AMQP: ExactlyOnce is not supported (the component is in the Error state), and DataSetMetaData is not retained (AMQP has no retained messages). | AMQP 1.0 settlement has no exactly-once in practice; Part 14 B.3. | Put the metadata on a queue address so late subscribers still get it. |
| ECC: where open62541 1.5.11 and Part 6 1.05.07 differ (curve25519 key material, ChannelThumbprint), go-opcua follows open62541. | open62541 is the only peer of the interop suite with these curves; with Milo the suite covers nistP256. | Prefer SignAndEncrypt with ECC_nistP256 / P384 or the AEAD policies with other stacks. See [Security](security.md). |

## Peer deviations

What each stack does differently from Part 4 / Part 6, as observed by the
interop suite. None of these needs a change in go-opcua; the workaround is
on the side of the application that talks to the peer.

### open62541 1.5.11

- **XML codec:** cannot encode structures, enumerations, DataValue, DiagnosticInfo, matrices or a null Variant, and cannot decode DataValue, DiagnosticInfo or XmlElement. **JSON:** cannot decode a structure encoded in place in an ExtensionObject (its own 1.05 output) and rejects unknown members. go-opcua writes the Part 6 forms and reads open62541's ([encodings](encodings.md)).
- **Clients** must send the certificate's SAN URI as ApplicationUri, otherwise `BadCertificateUriInvalid`.
- **LDS registration** (since 1.5.10, advisory open62541-SA-2026-0051): RegisterServer and RegisterServer2 only on a channel with a client certificate whose application URI is the registered serverUri, otherwise `BadSecurityModeInsufficient` or `BadCertificateUriInvalid`. A go-opcua server registers with its own certificate (`WithDiscoveryRegistration` picks the most secure endpoint the certificate fits) and the ApplicationURI of that certificate.
- **ECC endpoints** all have the same SecurityLevel: pin the policy rather than relying on `opcua.SelectEndpoint`.
- **FindServersOnNetwork** returns the record whose id is `startingRecordId` too; "Only records with an identifier greater than this number will be returned" (Part 4 §5.5.3.2). open62541 `master` follows the clause, 1.5.11 does not. A go-opcua client that pages with the RecordID of the last record gets that record again; since v1.57.0 the go-opcua LDS returns only greater ids and numbers its records from 1.
- **PubSub:** publishes its own ConfigurationVersion, discards KeepAlive and delta frames, wraps JSON sequence numbers at 65535, MQTT is QoS 0 without TLS, GetSecurityKeys returns no usable TimeToNextKey (0 or negative), and a reader in Error after its MessageReceiveTimeout stays there. go-opcua handles the sequence numbers and the TimeToNextKey ([PubSub](pubsub.md)).
- **MQTT publisher** started before its broker accepts connections stays in Error, and a refusing broker can crash it (double free); fixed in the opcua-interop adapter (v0.8.2), not upstream. Start the broker first.
- **Alarms & Conditions** (experimental in 1.5.11, a build option): ignores an Acknowledge / Confirm / AddComment comment without a locale (the go-opcua client sends the session locale), sends RefreshStart / RefreshEnd only to event items on the Server object, rewrites Message on every method call, and reports the Confirm event with a null Time. A repeated Acknowledge answers `Bad_EventIdUnknown`. ConditionRefresh needed a fix in the opcua-interop adapter to accept the SubscriptionId.
- **Client** stalls its subscription when a node-opcua server answers a request under the token that was current when the request was sent (see node-opcua below).
- **Push management:** of the Part 12 1.05 additions only the DefaultUserTokenGroup trust list; no GetCertificates, CreateSelfSignedCertificate, TransactionDiagnostics, HTTPS group trust list, PFX keys (SupportedPrivateKeyFormats PEM, DER) or certificate alarms, and ResetToServerDefaults answers `Bad_InternalError`.

### Eclipse Milo 1.2.0

- A Write of a DataValue with a SourceTimestamp or StatusCode is accepted (`Good`) instead of `BadWriteNotSupported`. Read back to confirm.
- JSON DataValue: up to 1.1.8 Milo read and wrote only its own form, with the Variant nested in `"Value"`; 1.2.0 has the form of Part 6 §5.4.2.18. Send Variants rather than DataValues to an older Milo; go-opcua reads both forms.
- XML DateTime keeps milliseconds only.
- `ReleaseContinuationPoints` of a HistoryRead does not reach the history backend.
- The server refuses more than 4 connection attempts per second from one address (`Stack.ConnectionLimits`); many clients behind one NAT address can hit it.
- ECC: 1.2.0 has the policies with the suffixes `_AesGcm` and `_ChaChaPoly` only. The interop suite covers `ECC_nistP256_AesGcm` and `ECC_nistP256_ChaChaPoly`; choose one of these with Milo.
- A TransferSubscriptions to the session that already owns the subscription answers `BadNothingToDo`, as Part 4 §5.14.7.4 has it.
- `issuer/certs` and `issuer/crl` of its trust list directory hold the intermediate CAs and their CRLs; without the CA there a client certificate that an intermediate CA issued is refused.
- The conditions of the server SDK (since 1.2.0) are not in the adapter, so go-opcua's client is untested with them.
- No NodeManagement in the reference server, no reverse connect, no LDS or mDNS, no PubSub.

### async-opcua 0.20.1

- No EventQueueOverflowEventType; the oldest events are dropped silently. Size event queues generously.
- A Write with a SourceTimestamp is accepted (`Good`).
- Under `StatusValueTimestamp`, a timestamp change inside a deadband is reported; a percent deadband without EURange answers `BadDeadbandFilterInvalid` where go-opcua returns `BadMonitoredItemFilterUnsupported`. Treat both as "filter refused".
- Over SecurityPolicy None, ActivateSession carries a null ServerNonce (open62541 rejects that; go-opcua accepts it where no user token is protected with it).
- Certificates are trusted by exact match only, no CA chains: put the go-opcua leaf certificate into its trust store.
- MaxByteStringLength is 65535.
- JSON is the 1.04 `{"Type":..,"Body":..}` form (go-opcua reads it with `ua.WithJSONForm`); no ECC, LDS, mDNS or PubSub.

### UA-.NETStandard 2.0.4

- The client refuses to send a UserName token over SecurityPolicy None: offer username on a secured endpoint or with a token policy that has its own SecurityPolicyUri.
- The client of an https-uajson endpoint keeps to JSON for the whole session since 2.0.3 ([OPCFoundation/UA-.NETStandard#5220](https://github.com/OPCFoundation/UA-.NETStandard/pull/5220)). The 2.0.2 client sent the CreateSession in JSON and the rest of the session in binary when the server offered https-uabinary at the same URL before it, as go-opcua does. go-opcua serves both mappings, so the session worked either way.
- The client keeps a wss-uajson session on one WebSocket since 2.0.4. The 2.0.3 client sent each request on a new one, while the 2.0.3 server gave every WebSocket its own SecureChannel, so the two could not open a session with each other ([OPCFoundation/UA-.NETStandard#5293](https://github.com/OPCFoundation/UA-.NETStandard/issues/5293)). go-opcua's server takes both.
- The server (2.0.3 and 2.0.4) binds a session to the wss-uajson WebSocket it was activated on (`Bad_SecureChannelIdInvalid` on another one), and reads the next message of a WebSocket only once it has answered the current one ([HttpsTransportListener.cs](https://github.com/OPCFoundation/UA-.NETStandard/blob/3c986806ea3c3ca08b0aed95b4d8e4f80a157915/src/Opc.Ua.Bindings.Https/Https/HttpsTransportListener.cs#L3065-L3166)). Neither is clearly against the specification: Part 4 §5.7.3.1 ties a session to a SecureChannel until an ActivateSession moves it, Part 6 §7.4.1 makes all HTTPS communication via a URL one SecureChannel, and Part 6 §7.5 says nothing of the kind for WebSockets. Since v1.56.0 the go-opcua client keeps a session on one WebSocket with its requests multiplexed on it ([go-opcua#189](https://github.com/otfabric/go-opcua/issues/189)), so sessions and subscriptions work with this server; before, it opened a second WebSocket while a Publish waited and subscriptions failed ([go-opcua#190](https://github.com/otfabric/go-opcua/issues/190)). Multiplexing cannot remove the wait of the server: a Read sent while Publish requests wait there is answered after them, each up to its keep-alive time, and the client keeps one Publish request outstanding per subscription and one more. `TestDotnetServer_Transport_WSSJSON` asserts the binding and logs that delay. In the interop run of [go-opcua#191](https://github.com/otfabric/go-opcua/pull/191), with one subscription (publishing interval 200 ms, keep-alive count 5, so a keep-alive time of 1 s), ten Reads took from 1.5 ms to 2.0 s, 1.6 s on average: up to two keep-alive times. A short publishing interval and keep-alive count keep the wait short; it is not the latency of a production deployment. The go-opcua server shares one channel among the WebSockets (server guide, UA JSON).
- The end time of a raw HistoryRead is exclusive, and releasing a continuation point answers with a null HistoryData.
- Historical events: DeleteEventDetails answers an unknown EventId with `Bad_NoEntryExists`, as go-opcua does, a deleted one with `Good`; when every operation of a HistoryUpdate fails, the node status is that Bad status (go-opcua: `Bad_NoData`, Part 11 §6.9.7.2). The WhereClause is applied after a page was cut at NumValuesPerNode, so a filtered page can hold fewer events and still carry a continuation point; an `And` element after its operands is `Bad_EventFilterInvalid` (put the `And` first, as Part 4 §7.7.1 does). Insert and update need EventType and Time among the SelectClauses, replace needs EventId (`Bad_ArgumentsMissing`).
- The XmlDecoder reads namespace-qualified elements only: do not use `ua.WithoutXMLNamespace` with .NET peers.
- ECC application certificates issued by an RSA CA are refused. The test PKI has no ECC CA, so ECC between go-opcua and .NET is untested.
- Over opc.wss and opc.https the server offers SecurityMode None only, unless it asks for a TLS certificate of the client.
- The server is no discovery server. The stack has an LDS with multicast discovery of its own (`Opc.Ua.Lds.Server`), which the interop suite does not run.
- Push management: CreateSelfSignedCertificate refuses a certificate slot that holds a certificate (`Bad_InvalidState`) until DeleteCertificate empties it, and DeleteCertificate refuses the only application certificate at once (`Bad_InvalidState`), so with one application certificate there is no slot to create one for; no ResetToServerDefaults. GetCertificates, the TransactionDiagnostics, the HTTPS and UserToken trust lists, PFX keys and the alarms work.
- Alarms & Conditions: a repeated Acknowledge with the same EventId answers `Bad_ConditionBranchAlreadyAcked`; every method call reports an event with a new Time.
- PubSub (Opc.Ua.PubSub 2.0.4): an MQTT publisher needs MQTT 5.0 (it sets the MQTT 5 content type on every publication); subscribing works on 3.1.1 too. Its UDP transport sends with TTL 1 unless configured, which also limits unicast, and with IP_MULTICAST_LOOP off (`UdpTransportOptions.MulticastLoopback`): a subscriber on the publisher's host receives none of its multicast unless loopback is turned on. The encoder writes an empty String with length 0 (go-opcua: the null String, length -1), always sets MessageIsValid and drops a DataSetMessage without it; the JSON encoder leaves out the `UaType` the DataSetMetaData implies (go-opcua decodes it since v1.9.0). Discovery answers DataSetMetaData and DataSetWriterConfiguration probes only. No AMQP transport and no compression. The stack has an SKS, an Ethernet transport and Actions, and the interop suite has not tested go-opcua with them: the opcua-interop adapter does not offer them, nor a PublishSubscribe information model.

### UA-.NETStandard 2.0.4 (GDS)

The Global Discovery Server and GDS client (Opc.Ua.Gds.Server / .Gds.Client 2.0.4; opcua-interop adapter dotnet-gds):

- The server sends its certificate with its issuer (SendCertificateChain defaults to true), which Part 6 allows; the go-opcua client signs over the leaf and accepts the chain. The open62541 1.5.11 client cannot connect to such a server (CONTAINER_CONTRACT §16.3), nor to a go-opcua server with `server.IssuerCertificates`, which does not send issuers by default; async-opcua clients can since 0.20.
- StartSigningRequest, StartNewKeyPairRequest and FinishRequest need a SignAndEncrypt session, CheckRevocationStatus at least Sign; GetCertificateStatus needs a CA, self or application admin role. FindApplications is open to Anonymous.
- QueryServers and QueryApplications return records with the ServerCapability NA, which Part 12 §6.5.10 and §6.5.11 exclude (seen until the interop test registered another capability): register one of Annex D that applies.
- UnregisterApplication revokes the application's certificates, and CheckRevocationStatus reads the GDS CRL (`Bad_CertificateRevoked`). The ECC CA's CRL is well formed (1.5.378 named sha256WithRSAEncryption inside the TBSCertList).
- Since 2.0.3 the server binds FinishRequest to the client certificate of the request (Part 12 §7.9.5): another application certificate gets `Bad_UserAccessDenied` (`TestDotnetGDSPull_GoClient_DotnetServerRequests`), as with go-opcua's `gdsserver` since v1.57.0. Requests stored before the upgrade to 2.0.3 are refused: make them again. go-opcua's GDS does the same with requests stored before v1.57.0.
- Since 2.0.3 the server revokes a certificate that a renewal replaced (Part 12 §7.9.6, verified by the same test); 2.0.2 answered `Bad_InvalidArgument`. A revocation closes the SecureChannels open with the revoked certificate, and a replaced certificate no longer manages its application (ApplicationSelfAdmin): use the renewed certificate.
- The client reads a TrustList with the MethodIds of FileType (Part 4 §5.12.2.2), which the go-opcua server resolves since v1.22.0.

### node-opcua 2.198.5

- After a SecureChannel renewal the server answers a request under the token the request used. The go-opcua client copes; open62541's client stalls.
- A Read with an IndexRange on a scalar returns `Good` (want `BadIndexRangeNoData`).
- Event queues are revised to at least 100, so a small event queue overflows late. The server has the EventQueueOverflowEventType event; the suite does not provoke it.
- Alarms & Conditions: RefreshStart / RefreshEnd go only to event items on the Server object (monitor `i=2253` for ConditionRefresh), the source of a condition must be a HasEventSource target, Message is rewritten by each method, and a repeated Acknowledge answers `Bad_EventIdUnknown`.
- A Write with a SourceTimestamp is accepted (`Good`).
- UserName over a None endpoint works only with an encrypted password.
- **TransferSubscriptions** between two anonymous sessions on a None channel is refused with `BadUserAccessDenied`, as Part 4 §5.14.7 requires: transfer between sessions of the same user.
- Push management: of the Part 12 1.05 additions only GetCertificates and the DefaultUserTokenGroup trust list; the DefaultHttpsGroup TrustList is an empty file, a TransactionDiagnostics variable fails to encode (`Bad_DataTypeIdUnknown`), ResetToServerDefaults answers `Bad_InternalError`, PEM keys only, no CreateSelfSignedCertificate and no TrustListOutOfDate alarm.
- The server registers only with a discovery server that has a certificate, and reports success when the registration failed: give the go-opcua LDS a secured endpoint (the default) and check `Server.RegisteredServers()`.
- The server answers AddNodes, DeleteNodes, AddReferences, DeleteReferences, HistoryUpdate and Query with `BadServiceUnsupported`; no open-source PubSub, no Part 6 XML codec. ECC is experimental and not in the opcua-interop adapter, so it is untested.
- The server historizes variables only: a HistoryRead with ReadEventDetails is answered with the service fault `BadHistoryOperationInvalid`.

### opcua-asyncio (asyncua) 3.0.1

- **Read and Write:** TimestampsToReturn is not applied (both timestamps come back, for `Neither` too); a Write with a SourceTimestamp is accepted.
- **Subscriptions:** no sampling (every write is reported, the revised SamplingInterval is the publishing interval); a MonitoredItem ignores its IndexRange, and ModifyMonitoredItems does not apply a new ClientHandle; a percent deadband is accepted and not applied; no EventQueueOverflow event; SetTriggering is served to the `Admin` role only; GetMonitoredItems and ResendData answer `BadNothingToDo`. The client keeps one Publish request outstanding.
- **TransferSubscriptions** between two anonymous sessions on a None channel is refused with `BadUserAccessDenied`, as Part 4 §5.14.7 requires: transfer between sessions of the same user, or on a secured channel.
- **HistoryRead** with NumValuesPerNode truncates without a continuation point.
- **Historical events** (the opcua-interop fixture, which adds paging and the WhereClause to the stack's storage): both ends of the time range are inclusive, a range without events answers `Good` (want `Good_NoData`), continuation points are stateless (a released one still continues the read), OfType matches the exact event type only (Part 4 §7.7.3 includes subtypes), and HistoryUpdate is refused with `BadUserAccessDenied`. Filter on the concrete event types you need; treat `Good` without events as no data.
- **Discovery:** RegisterServer with IsOnline=false keeps the server listed; no mDNS.
- **Sessions:** MaxRequestMessageSize is revised to 65536; the server diagnostics are off unless the application turns them on (`Server.enable_diagnostics`).
- **Strings:** go-opcua encodes an empty Go string as a null String, which asyncua reads as `None`.
- Node management is served to the `Admin` role only; no ECC. The reverse connect client, the Part 6 JSON encoding and the PubSub module of asyncua are not in the opcua-interop adapter, so they are untested; the server dials a go-opcua client.

### o6-python 3.1.2 (open62541 at `7a932c1d`)

o6 is a Python layer over open62541, so most of what you meet is open62541's.

- **Push management:** AddCertificate to the DefaultApplicationGroup checks the KeyUsage of Part 6 §6.2.2 and refuses a certificate without it with `BadCertificateUseNotAllowed`; a self-signed certificate needs keyCertSign as well. GetCertificates, CreateSelfSignedCertificate, DeleteCertificate, the DefaultHttpsGroup trust list, TransactionDiagnostics, the certificate alarms and PFX keys are not provided; ResetToServerDefaults answers `BadNotImplemented`. Give pushed certificates the full KeyUsage.
- **Reverse connect:** in the interop suite the client reads the endpoints over a reverse connection and then opens the secured channel to the EndpointUrl of the ReverseHello itself. The suite has not tested a client that cannot reach that URL; keep it reachable, or use a plain reverse connection, which stays on the connection the server opened.
- **Subscriptions:** a TransferSubscriptions between two anonymous sessions on a None channel is refused with `BadUserAccessDenied`.
- **Discovery:** the server is no discovery server (RegisterServer answers `BadServiceUnsupported`); no mDNS.
- **Strings:** a null String reaches o6's Python code as an empty `str`.
- No DiagnosticInfos for ReturnDiagnostics; no ECC, opc.wss, opc.https or JSON transport in the opcua-interop adapter.

### awcullen/opcua 1.5.0

- **Subscriptions:** a percent deadband is accepted and not applied: every change is reported, and an item without EURange is not refused. The absolute deadband works with the trigger `StatusValue`; under `StatusValueTimestamp` a timestamp change inside the deadband is reported. Filter in the client.
- **Republish:** the server removes a message from its retransmission queue when it answers a Republish for it. Part 4 §5.14.5 and §5.14.6 keep it there until it is acknowledged, so a second Republish of the same number answers `BadMessageNotAvailable` and its acknowledgement `BadSequenceNumberUnknown`. Take what the first Republish returns.
- **Events:** the server evaluates Equals and OfType in a WhereClause; any other operator (`GreaterThanOrEqual`, `And`, …) selects no event. Send OfType alone and filter the rest in the client. Event queues hold 1024 events whatever was requested; there is no EventQueueOverflowEventType.
- **Not served:** TransferSubscriptions, node management, HistoryUpdate, Query, RegisterServer and FindServersOnNetwork are answered with `BadServiceUnsupported`; there are no conditions and no push management.
- A Write with a SourceTimestamp is accepted (`Good`), and the value stored with the server's own timestamp.
- **Diagnostics:** a Read of the ServerDiagnosticsSummary structure returns no value: read its counters one by one. No DiagnosticInfos for ReturnDiagnostics.
- **Sessions:** the timeout is revised to at least two minutes.
- **Reverse connect:** the client does not hand out the endpoints it reads over a reverse connection, so the application cannot check the server certificate against them.
- No ECC, opc.wss, opc.https, mDNS, PubSub, JSON or XML codec.

## go-opcua defects found by interop

Fixed; listed so that you can tell whether an upgrade helps with a symptom.

| Symptom | Found with | Fixed in |
|---|---|---|
| Strict clients (UaExpert, Prosys) reject encrypted channels: empty ReceiverCertificateThumbprint in OPN responses | UaExpert, Prosys | v1.1.1 |
| Sessions die at 75 % of the channel lifetime (`could not verify signature`): server-side renewal reused the TokenId and swapped keys in place | open62541, Milo | v1.5.0 |
| An open62541 renewal is rejected with `BadSecureChannelTokenUnknown` | open62541 | v1.5.0 |
| A Variable added through AddNodes reads back null (SpecifiedAttributes 0 means all) | open62541, Milo | v1.5.0 |
| An XmlElement inherits the document's default namespace | Milo | v1.6.0 |
| About one channel in 1023 starts at sequence number 1024 (must be below 1024 for the RSA policies) | async-opcua | v1.8.1 |
| Aes256_Sha256_RsaPss asymmetric messages split into blocks of the wrong size (SHA-512 padding for RSA-OAEP-SHA256) | UA-.NETStandard | v1.8.1 |
| CreateSession returns no ServerEndpoints when the client dialled a host name no endpoint matches | UA-.NETStandard | v1.8.1 |
| `WithClientCertificateTrustList` reads only the first certificate of a client's chain | UA-.NETStandard | v1.8.1 |
| The client drops the caller's `ReturnDiagnostics` and `AuditEntryId` | all peers (no diagnostics returned) | v1.8.1 |
| A scheduled renewal renews a token that `Renew` already replaced, from a used sequence number | asyncua | v1.8.1 |
| A Republish answered without the requested message rewinds the subscription's sequence numbers | asyncua | v1.8.1 |
| A JSON DataValue field without `UaType` fails to decode when the reader has DataSetMetaData | UA-.NETStandard | v1.9.0 |
| A Call with the MethodId of the ObjectType (the InstanceDeclaration) on an instance answers `Bad_MethodInvalid` | UA-.NETStandard (GDS client) | v1.22.0 |
