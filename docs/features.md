# Features

What the client, the server and PubSub do, which services and protocols they
support, and which package has it. What is verified against other stacks is in
[FEATURE-STATUS.md](FEATURE-STATUS.md), what is missing in
[LIMITATIONS.md](../LIMITATIONS.md), and the ConformanceUnits of the Profiles in
[profiles.md](profiles.md).

## Client

| Area | Capabilities |
|------|-------------|
| **Connection** | Secure channel, session management, auto-reconnect, connection state callbacks, `SkipNamespaceUpdate`, configurable `DialTimeout` |
| **Transports** | `opc.tcp`, `opc.wss` and `opc.https` with UA Binary; UA JSON over `opc.wss` (sub-protocol `opcua+uajson`) and `opc.https` (`application/json`) with `TransportProfile`, set by `SecurityFromEndpoint` for a wss-uajson or https-uajson endpoint |
| **Reverse connect** | `ReverseConnect` / `ReverseConnectListener`: wait for the server to connect (firewall/NAT traversal), one listener for many servers, ServerUri/EndpointUrl validation, auto-reconnect and discovery over reverse connections |
| **Reading** | Single/batch reads, all attributes, `Node.Value()`, `Node.Summary()`, `ReadMulti` (chunked batch N×attributes) |
| **Writing** | Single/batch writes, any attribute, `WriteValue`, `WriteAttribute` |
| **Browsing** | Forward/inverse/both, continuation points, `BrowseAll`, `Walk` / `WalkLimit` (depth-limited), `WalkLimitDedup`, `BrowseWithDepth` (client-side recursive, returns slice) |
| **Path resolution** | `NodeFromPath`, `NodeFromPathInNamespace`, `NodeFromQualifiedPath` (ns:name), `Node.TranslateBrowsePathInNamespaceToNodeID` (TranslateBrowsePathsToNodeIDs). Symbolic node names: `ua.StandardNodeID("CurrentTime")`, `id.NodeIDByName(name)` |
| **Subscriptions** | Data-change, events, modify/cancel, `SetTriggering`, `SetPublishingMode`, builder `Timestamps`, `SamplingInterval` and `DataChangeFilter` (trigger, deadband); Part 4 queue / lifecycle semantics on go-opcua servers |
| **Alarms & Conditions** | `NewConditionEventFilter` / `ParseConditionEvent`, `Acknowledge`, `Confirm`, `AddComment`, `EnableCondition` / `DisableCondition`, `TimedShelve` / `OneShotShelve` / `Unshelve`, `ConditionRefresh` / `ConditionRefresh2`; v1.05 `Suppress` / `Unsuppress`, `RemoveFromService` / `PlaceInService`, `Silence`, `Reset`, `Respond`, `GetGroupMemberships` and every `*2` variant; `ReadAlarmMetrics` / `ResetAlarmMetrics`; `NewAuditConditionEventFilter` / `ParseAuditConditionEvent`, `WithAuditEntryID` (Part 9) |
| **Monitoring** | `monitor` package: callback/channel subscriptions; batch add with per-item `ItemError`; zero-value `MonitoringMode` defaults to Reporting |
| **Methods** | `Call`, `CallMethod` (auto-wrap args), `MethodArguments` introspection; typed contracts generated from the NodeSet (`uamethod`) |
| **Files** | `filetransfer`: FileType Open / Read / Write / Close with `io.Reader` and `io.Writer`, `ReadAll` / `WriteAll`, the Properties; FileDirectoryType CreateDirectory / CreateFile / Delete / MoveOrCopy (Part 20) |
| **History** | Read: raw/modified, events, processed, at-time. Update: data, events. Delete: raw/modified, at-time, events. Paging helpers `ReadHistory` / `ReadHistoryAll` (values) and `ReadEventHistory` / `ReadEventHistoryAll` (events) follow continuation points and release the one left on early stop; `HistoryReleaseContinuationPoints`; Annotations: `ReadAnnotations` / `UpdateAnnotations`, `HistoryReadAnnotations` / `HistoryUpdateStructureData` |
| **Node Management** | `AddNodes`, `DeleteNodes`, `AddReferences`, `DeleteReferences` |
| **Query** | `QueryFirst`, `QueryNext` |
| **Discovery** | `FindServers`, `FindServersOnNetwork` (filters, paging), `NewNetworkBrowser` (mDNS), `GetEndpoints`, `ua.SelectEndpoint`, `opcua.SelectEndpoint` (aware of the client certificate's key type), `DiscoverServers` (well-known LDS port 4840), `RegisterServer` / `RegisterServer2`. Server: Local Discovery Server, registration with an LDS, mDNS (LDS-ME) without dependencies |
| **Security** | The policies of [Protocol support](#protocol-support): RSA, ECC and the obsolete ones; RSA, ECDSA, Ed25519 and Ed448 application certificates and, for the Brainpool policies, certificates on these curves |
| **Authentication** | Anonymous, username/password, X.509 certificate, issued token |
| **Certificate management** | `gds` package: push model of Part 12 §7 against a server's ServerConfiguration — TrustList read / write of every certificate group (`WithTrustList`), AddCertificate / RemoveCertificate, CreateSigningRequest, UpdateCertificate (PEM or PFX keys), GetRejectedList, ApplyChanges / CancelChanges, GetCertificates, CreateSelfSignedCertificate, DeleteCertificate, ResetToServerDefaults, TransactionDiagnostics, CertificateGroups; pull model of Part 12 §6–§7.9 against a Global Discovery Server — `gds.PullClient` with the Directory and CertificateDirectory methods (CSRs of every key type, PEM or PFX keys), `Enroll` (register, request, wait, read the trust list) and the result as client or server options |
| **Retry** | Pluggable `RetryPolicy`, exponential backoff (without jitter); a request that changes the server and may have been carried out is not sent again (`ErrOutcomeUnknown`) |
| **Metrics** | Pluggable `ClientMetrics` interface for request/response/error/timeout tracking |

## Server

| Area | Capabilities |
|------|-------------|
| **Namespaces** | Custom `NameSpace` interface, `NodeNameSpace` in-memory implementation |
| **Services** | Read, Write, HistoryRead/HistoryUpdate of data and events (via `HistoryProvider`), Browse, BrowseNext, TranslateBrowsePaths, Call |
| **Node Management** | AddNodes, DeleteNodes, AddReferences, DeleteReferences (opt-in with `EnableNodeManagement`, authorized per operation); audit events of Write, HistoryUpdate and NodeManagement (`WithAuditing`, `WithChangeAuditing`) |
| **Subscriptions** | Create, Modify, Delete, Publish, Republish, TransferSubscriptions, SetPublishingMode; revise clamps, `MoreNotifications`, Publish ACK |
| **MonitoredItems** | Create, Modify, Delete, SetMonitoringMode, SetTriggering; exact `QueueSize`/`DiscardOldest`/Overflow; `DataChangeFilter` (Status / StatusValue / StatusValueTimestamp, absolute and percent deadband), `AggregateFilter` (every standard Part 13 Aggregate but AnnotationCount, which is historical only, `server/aggregate`), sampling interval, per-item `IndexRange`; per-item rejection for unknown nodes and unusable filters |
| **View** | RegisterNodes, UnregisterNodes |
| **Query** | Opt-in (`WithQuery`): QueryFirst, QueryNext with full ContentFilter evaluation (all 18 operators, 3-valued logic), type/subtype matching, access control, and session-bound continuation points |
| **Session** | Create, Activate, Close (with DeleteSubscriptions), Cancel; `WithSessionObserver` (connections, sessions, refused requests); security audit events of the SecureChannel and Session services (`WithAuditing`) |
| **Methods** | Register handlers via `RegisterMethod`, argument introspection; typed contracts generated from the NodeSet (`uamethod`) |
| **Files** | `AddFile` / `ServeFile`: FileType (Part 20 §4.2) with per-session handles, the Open mode rules and the Properties, on a `MemoryFile`, `OSFile` or own backend; `AddFileDirectory`: FileDirectoryType file systems (§4.3) on a `MemoryDirectory` or an `OSDirectory` (`os.OpenRoot`) |
| **Events** | `EmitEvent` (raw fields) and `EmitBaseEvent` (`BaseEvent` + custom `Fields` + EventFilter SelectClauses / WhereClause) |
| **Alarms & Conditions** | `AddCondition`: ConditionType, AcknowledgeableConditionType, AlarmConditionType and the limit / off-normal alarm subtypes with their standard components; Enable / Disable, AddComment, Acknowledge / Confirm with EventId checks, Retain, shelving, suppression, ConditionRefresh / ConditionRefresh2; v1.05 OutOfService / Silence / Latched states with Suppress / Unsuppress / RemoveFromService / PlaceInService / Silence / Reset and every `*2` variant, DialogConditionType (Respond / Respond2), condition branches, alarm groups and alarm suppression groups, AuditConditionEventType events (`WithAuditing`), OnDelay / OffDelay, ReAlarmTime / ReAlarmRepeatCount, AudibleEnabled / AudibleSound, FirstInGroupFlag / FirstInGroup, AlarmMetricsType with Reset (`AddAlarmMetrics`, `WithAlarmClock`); methods run through the Call service and the `AccessController` (Part 9) |
| **History** | Pluggable `HistoryProvider`; default in-memory `*Historian` with optional update/delete/at-time/modified/processed interfaces; processed reads with every standard Part 13 Aggregate (`server/aggregate`), also for a provider with raw reads only; Annotations (`EnableAnnotations`, UpdateStructureDataDetails, ReadAnnotationDataDetails); historical events (`EnableEventHistory`, HistoricalEventFilter, ReadEventDetails, UpdateEventDetails, DeleteEventDetails) |
| **Access Control** | RolePermissions, DefaultRolePermissions and AccessRestrictions enforced for every session; a pluggable `AccessController` narrows the access per operation |
| **NodeSet2 Import** | Load standard or custom NodeSet2 XML via `ImportNodeSetXML`, including variable values, data types and access levels |
| **Reverse connect** | `WithReverseConnect` / `AddReverseConnect`: connect to listening clients, keep one idle connection available, retry with back-off, add and remove targets at run time |
| **Transports** | `opc.tcp`, `opc.wss` (`WebSocketEndPoint`) and `opc.https` (`HTTPSEndPoint`) with UA Binary; `EnableUAJSON` adds the UA JSON mappings wss-uajson and https-uajson on the same listeners |
| **Security** | Same encryption policies as client (server-side) |
| **Certificate management** | `WithPushManagement`: ServerConfiguration push model of Part 12 §7 — the DefaultApplicationGroup (trust list with CRLs, issuers and size limits that validates new channels and sessions), DefaultHttpsGroup (TLS certificate of opc.https / opc.wss, swapped live; TLS client trust list) and DefaultUserTokenGroup (X.509 user token trust list) and certificate groups of the application with their own trust lists and certificate types; UpdateCertificate with PEM or PFX keys, CreateSigningRequest (RSA, NIST / Brainpool ECC, Ed25519, Ed448), CreateSelfSignedCertificate, DeleteCertificate, GetCertificates, GetRejectedList, ResetToServerDefaults, transactional ApplyChanges with TransactionDiagnostics, CertificateExpired / TrustListOutOfDate alarms; SecurityAdmin over SignAndEncrypt; optional `CertificateStore`, with `server/pushstore` keeping every ApplyChanges in a directory in one atomic write, restored at the next start. `gds/gdsserver`: a Global Discovery Server (pull model of Part 12 §6, §7.9) — application directory, CAs issuing certificates and CRLs for CSRs of every key type (RSA, NIST / Brainpool ECC, Ed25519, Ed448) and new key pairs (PEM or PFX), the DefaultApplicationGroup, DefaultHttpsGroup and DefaultUserTokenGroup with their TrustLists, role-based access with the RolePermissions of the GDS NodeSet, GDS audit events, `MemoryStore` or file-based `NewFileStore` |
| **Authentication** | Anonymous, username/password, X.509, issued token identity tokens |

## Service support matrix

Per-area verification status: [docs/FEATURE-STATUS.md](FEATURE-STATUS.md).

| Service Set | Service | Client | Server |
|---|---|:---:|:---:|
| **Discovery** | FindServers | Yes | Yes |
| | FindServersOnNetwork | Yes | Yes (`WithMulticastDiscovery`) |
| | GetEndpoints | Yes | Yes |
| | RegisterServer | Yes | Yes (`WithLocalDiscoveryServer`) |
| | RegisterServer2 | Yes | Yes (`WithLocalDiscoveryServer`) |
| **Secure Channel** | OpenSecureChannel | Yes | Yes |
| | CloseSecureChannel | Yes | Yes |
| **Session** | CreateSession | Yes | Yes |
| | ActivateSession | Yes | Yes |
| | CloseSession | Yes | Yes |
| | Cancel | Yes | Yes |
| **Attribute** | Read | Yes | Yes |
| | Write | Yes | Yes |
| | HistoryRead | Yes | Yes (via `HistoryProvider`; default `*Historian` supports raw/modified/at-time/processed and events; Part 13 Aggregates for any provider) |
| | HistoryUpdate | Yes | Yes (when historian implements optional updater/deleter interfaces; default `*Historian` does, for data and events) |
| **View** | Browse | Yes | Yes |
| | BrowseNext | Yes | Yes |
| | TranslateBrowsePathsToNodeIDs | Yes | Yes |
| | RegisterNodes | Yes | Yes |
| | UnregisterNodes | Yes | Yes |
| **Query** | QueryFirst | Yes | Yes |
| | QueryNext | Yes | Yes |
| **Method** | Call | Yes | Yes |
| **Node Management** | AddNodes | Yes | Yes |
| | DeleteNodes | Yes | Yes |
| | AddReferences | Yes | Yes |
| | DeleteReferences | Yes | Yes |
| **MonitoredItems** | CreateMonitoredItems | Yes | Yes |
| | DeleteMonitoredItems | Yes | Yes |
| | ModifyMonitoredItems | Yes | Yes |
| | SetMonitoringMode | Yes | Yes |
| | SetTriggering | Yes | Yes |
| **Subscription** | CreateSubscription | Yes | Yes |
| | ModifySubscription | Yes | Yes |
| | SetPublishingMode | Yes | Yes |
| | Publish | Yes | Yes |
| | Republish | Yes | Yes |
| | TransferSubscriptions | Yes | Yes |
| | DeleteSubscriptions | Yes | Yes |

## Protocol support

| Layer | Protocol | Supported |
|-------|----------|:---------:|
| Encoding (wire) | OPC-UA Binary | Yes |
| | OPC-UA JSON (Compact) service messages of https-uajson and wss-uajson | Yes |
| Encoding (values only, not a transport) | OPC-UA JSON — 1.05.04 Compact and Verbose, 1.04 reversible; non-reversible encode only | Yes |
| | OPC-UA XML — built-in types, structures, NodeSet2 values | Yes |
| Transport | UA-TCP (`opc.tcp://`) | Yes |
| | UA-TCP reverse connect (ReverseHello) | Yes (client and server) |
| | WebSockets (`opc.wss://`, Part 6 §7.5, wss-uasc-uabinary, sub-protocol `opcua+uacp`) | Yes (client and server) |
| | HTTPS (`opc.https://`, `https://`, Part 6 §7.4, https-uabinary) | Yes (client and server) |
| | HTTPS with UA JSON (`opc.https://`, Part 6 §7.4.5, https-uajson, `application/json`) | Yes (client and server) |
| | WebSockets with UA JSON (`opc.wss://`, Part 6 §7.5.2, wss-uajson, sub-protocol `opcua+uajson`, security policy None) | Yes (client and server) |
| Message security | None / Sign / SignAndEncrypt | Yes |
| Security policy | None | Yes |
| | Basic128Rsa15 (a client needs `AllowObsoleteSecurityPolicies`) | Yes |
| | Basic256 (a client needs `AllowObsoleteSecurityPolicies`) | Yes |
| | Basic256Sha256 | Yes |
| | Aes128Sha256RsaOaep | Yes |
| | Aes256Sha256RsaPss | Yes |
| | ECC_nistP256 | Yes |
| | ECC_nistP384 | Yes |
| | ECC_nistP256_AesGcm (AES-128-GCM) | Yes |
| | ECC_nistP256_ChaChaPoly (ChaCha20-Poly1305) | Yes |
| | ECC_curve25519 (Ed25519, X25519, ChaCha20-Poly1305) | Yes |
| | ECC_brainpoolP256r1 / ECC_brainpoolP384r1 | Yes (not constant time, see [Security](security.md#brainpool-and-curve448)) |
| | ECC_curve448 (Ed448, X448, ChaCha20-Poly1305) | Yes |
| | PubSub-Aes128-CTR / PubSub-Aes256-CTR | Yes (PubSub UADP message security) |

PubSub (Part 14) is implemented in the `pubsub` packages: UDP (`opc.udp://`, unicast and multicast), Ethernet (`opc.eth://`, UADP only), MQTT 3.1.1 and 5.0 (`mqtt://`, `mqtts://`) and AMQP 1.0 (`amqp://`, `amqps://`) transports with the UADP and JSON message mappings; the PubSub-Aes128-CTR / PubSub-Aes256-CTR policies secure UADP messages and are not secure-channel policies. See [PubSub](pubsub.md).

## Packages

| Package | Purpose |
|---------|---------|
| `opcua` | Client, Node, Subscription (incl. Republish / TransferSubscriptions), config options, recovery handler, retry, metrics |
| `ua` | OPC-UA types and codec: Variant, DataValue, NodeID, StatusCode, NumericRange, EventFilter helpers, ExtensionObject registry, `SelectEndpoint` |
| `server` | Server, NameSpace, AccessController, events (`EmitBaseEvent`), pluggable `HistoryProvider` / `*Historian` (data and event history), service handlers |
| `server/attrs` | Attribute helper constructors for building nodes |
| `server/refs` | Reference helper constructors for address-space links |
| `monitor` | High-level `NodeMonitor` with callback and channel-based subscriptions |
| `gds` | Certificate management clients of Part 12: push (`Client`: trust lists of every group, signing requests, certificate updates (PEM, PFX), self-signed certificates, transaction diagnostics) and pull (`PullClient`: application directory, certificate requests, `Enroll`) |
| `gds/gdsserver` | Global Discovery Server (Part 12 pull model): application directory, CA issuing certificates and CRLs, TrustList, pluggable `Store`, DiscoveryAdmin / CertificateAuthorityAdmin / SecurityAdmin roles |
| `gds/gdsid` | NodeIds of the GDS information model (namespace `http://opcfoundation.org/UA/GDS/`) |
| `uafx` | OPC UA FX (OPC 10000-81): `Inspect` reads the AutomationComponents, Assets, FunctionalEntities, ConnectionEndpoints and ConnectionManager of a server; `EstablishConnections` and `CloseConnections` call the connection Methods ([docs/uafx.md](uafx.md)) |
| `uafx/fxserver` | Adds the UAFX model (with DI) to a server; imports NodeSets with the namespace indexes of the server; `EnableConnections` serves EstablishConnections and CloseConnections with PubSub |
| `uafx/fxdataid`, `uafx/fxacid`, `uafx/fxcmid`, `di/diid` | NodeIds of the UAFX Data, AC and CM namespaces and of the DI model |
| `filetransfer` | Client of the File Transfer of Part 20: FileType and FileDirectoryType |
| `rolemgmt` | Client of the role management of Part 18: the RoleSet of a server |
| `uamethod`, `gds/gdsmethod`, `di/dimethod`, `uafx/fxmethod` | Contracts of the standard Methods, generated from the NodeSets: arguments, checks and calls |
| `server/aggregate` | The Aggregates of Part 13 over raw values |
| `server/pushstore`, `server/rolestore`, `server/pubsubstore`, `pubsub/sksstore`, `uafx/fxstore` | Durable storage of the push certificate management, the RoleSet, the PubSub configuration, the Security Key Service and the UAFX connections |
| `uafx/fxcm` | UAFX ConnectionManager |
| `errors` | Sentinel errors for `errors.Is()` checking |
| `id` | Well-known NodeID constants (generated from OPC-UA schema) |
| `uacp` | OPC-UA Connection Protocol over TCP and TLS WebSockets; `ParseEndpoint`, `DialWithTimeout`, `ListenWebSocket` |
| `uasc` | OPC-UA Secure Conversation (secure channel); the HTTPS channels (`NewHTTPSChannel`, `NewHTTPSJSONChannel`) and the wss-uajson channel (`NewWebSocketJSONChannel`) |
| `uapolicy` | Security policy implementations (encryption, signing); certificates, keys, signing requests, CRLs and PFX files for the key types `crypto/x509` lacks (Brainpool, Ed448) |
| `pubsub` | PubSub runtime (Part 14): publishers, subscribers, configuration builders; sub-packages `message`, `uadp`, `jsonmsg`, `transport` (`udp`, `eth`, `mqtt`, `amqp`), `security`, `sks`, `remote` |

Their reference is on [pkg.go.dev](https://pkg.go.dev/github.com/otfabric/go-opcua) and in [API.md](../API.md). Test-only packages (`interop/`, `conformance/`, `chaos/`, `tests/`) are not part of the public library surface.
