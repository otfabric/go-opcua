# Limitations

What go-opcua does not do, and what has not been verified. The workarounds, the
behaviour you may notice, and the deviations of peers are in
[docs/interop-gaps.md](docs/interop-gaps.md); the evidence per capability is in
[INTEROP.md](INTEROP.md) and the ledger [interop/COVERAGE.md](interop/COVERAGE.md).

## Scope not implemented

- The OpenAPI mapping of the UA JSON services. UA JSON over HTTPS and
  WebSockets (`https-uajson`, `wss-uajson`) and the binary `opc.https` and
  `opc.wss` transports are implemented.
- The `UserAccessLevel`, `UserWriteMask` and `UserExecutable` of a NodeSet
  are not ignored, as OPC 10000-6 Annex F has it ("Not used"): present, they
  restrict the attribute beneath them, and absent they do not open the nodes
  of type definitions and of the models of the OPC Foundation, SelectionListType
  Variables, nor nodes with RolePermissions under the `DefaultAccessController`. This is
  deliberate; see [docs/security.md](docs/security.md#access-of-imported-nodes).
- Push certificate management keeps its changes in memory unless
  `PushManagement.Store` is set; `server/pushstore` stores them in a local
  directory (no network file systems) with the private keys unencrypted, as
  0600 files. It does not keep the pending transaction, the rejected list or
  the key a CreateSigningRequest generated: after a restart UpdateCertificate
  with the certificate of such a request fails (`Bad_SecurityChecksFailed`)
  unless it brings its key.
- Dynamic decoding of custom structures (`opcua.DynamicTypeDecoding`) reads
  the DataTypeDefinition Attribute only: a server that describes its types
  with a DataTypeDictionary (OPC 10000-5 Annex D, the 1.03 mechanism) and not
  with the Attribute is not supported, and its structures stay
  ExtensionObject bodies. A JSON-encoded body (the UA JSON transports) is
  decoded with the option only, and one that cannot be decoded refuses the
  response, as it cannot be kept; the client sends the structures it decoded
  as binary bodies (`UaEncoding` 1, OPC 10000-6 §5.4.2.16). The server refuses
  a JSON-encoded body of a type without a Go type. An XML-encoded
  body stays as it is; binary bodies inside JSON and XML are decoded.
- An ExtensionObject without a Go type is kept as it is (TypeId, encoding and
  body) and written back unchanged in UA Binary; this is a property of the
  library, OPC 10000-6 does not ask for it. Its limits:
  - The bytes after the structure in the body of a registered type (of a
    later version of the structure, say) are skipped and lost when the value
    is encoded again. OPC 10000-6 §5.2.2.15 does not say what a decoder does
    with them.
  - NodeIds in an opaque body have the NamespaceArray of the peer that wrote
    it. Nothing maps them: `server/pubsubstore` and the records of
    `uafx/fxserver` map the TypeId to the NamespaceArray of the server, not
    the body.
  - JSON cannot represent an object with a TypeId and no body (null), and
    a body of the null length (length zero). XML cannot represent the null
    length of a binary body (length zero) nor an empty XML body (no body).
    OPC 10000-6 §5.1.11 makes null and empty the same.
  - A TypeId with a NamespaceUri that has no index becomes a String NodeId in
    JSON and XML (OPC 10000-6 §5.4.2.10); the 1.04 JSON form cannot be
    decoded again then. The 1.04 form replaces invalid UTF-8 in an XML
    body.
  - The UaTypeId in JSON is the DataType (OPC 10000-6 §5.4.2.16). A TypeId whose
    DataType is not known (`ua.WithDataTypeEncodings`) is written as it is, and
    a UaTypeId whose encoding is not known becomes the TypeId.
  - An XML body goes into an XML document as the markup it is: one that is not
    well-formed, or that has a declaration of a document, cannot be encoded in
    XML, and `DecodeXML` refuses one. UA Binary and UA JSON do not parse it.
- OPC UA FX (UAFX, OPC 10000-81): the information model, and
  connections with PubSub (EstablishConnections and CloseConnections, served
  by `uafx/fxserver` and called by `uafx`), with ControlGroups; a
  ControlGroup a client controls has no Controls Reference (Part 81
  §6.5.2 wants it from the Object of the client connection, which the
  server does not have). QoS delivery is not implemented (best effort only);
  the QoS configuration of both sides is validated:
  SetCommunicationConfigurationCmd refuses a WriterGroup QoS the
  SupportedQos of the PublisherCapabilities lack, a DataSetReader QoS that
  of the SubscriberCapabilities lack, and one the PubSub runtime cannot
  provide (docs/uafx.md#qos).
  The ConnectionManager (`uafx/fxcm`, served by
  `fxserver.EnableConnectionManager`) keeps its sets and the records of its
  endpoints in memory, and with a Store also durably; its ConnectionManagerLog and the
  AutomationComponentLogs keep their records in memory, and with `LogOptions.Store` also
  durably, written after the call that made them (docs/uafx.md#logs); it lists no
  GlobalDiscoveryServers; it configures the SecurityKeyServer of a
  set, a remote one without RolePermissions and GroupProperties of a
  SecurityGroup and PushTargetProperties of a PubSubKeyPushTarget (AddSecurityGroup and AddPushTarget have no argument for them,
  OPC 10000-14 §8.5.2, §8.7.2), and in SecurityGroupFolders and PushTargetFolders the SKS has only (docs/uafx.md#the-push-model-of-a-set), asks no GDS, resolves no AliasNames, generates no PubSub configuration
  from the flows, and cannot adapt subscribers to the PublisherId of a
  matched PubSubConnection on AutomationComponents with
  CommandBundleRequired that subscribe to each other in a cycle (the
  Connection fails instead). Persistent ConnectionEndpoints of an
  AutomationComponent (with `ConnectionOptions.Store`) keep the endpoints,
  their control, the PubSub components they reference and the
  ConfigurationData stored with the VariableStorage Methods (§6.4.6) or by
  SetConfigurationDataCmd of a persistent endpoint (§6.2.4.3.7), not the
  rest of the server's PubSub configuration (OPC 10000-14 §9.1.2). With a
  Store the ConnectionManager keeps its sets, endpoint records with their
  evidence and run journal; after a restart it re-proves the records
  (what it cannot prove stays Unverified or Unresolved and is never
  closed or adopted), does the owed work in the first step of the next
  Process or Reconcile (an owed set change by Reconcile only, nothing
  resent) and keeps proven endpoints of an unchanged configuration in
  place; an endpoint whose record was lost is Unresolved, never adopted,
  and adoption is all or nothing for a run. A close or enable whose
  outcome cannot be proven by its postcondition stays Unresolved until
  `Settle`, and is never resent. Two ServerAddresses of one server are
  fenced as one only once a record or intent made over each shows the
  same ApplicationUri; adoption compares the PubSub properties of the
  endpoint's own reader, writer, groups and connections, not the rest of
  the server's PubSub configuration, and never adopts a configuration
  with transport or broker settings, group or connection properties,
  LocaleIds or a PublishingOffset, which it cannot compare
  ([docs/uafx.md](docs/uafx.md#persistence-of-the-connectionmanager)).
  Enable and Disable of a persisted
  component with the Methods of its Status Object are not persisted: after
  a restart its enablement follows its endpoints. Without a Store, an
  ElementModify by another client (CloseAndUpdate) of a reader or writer
  an endpoint references is not followed: the endpoint keeps a Reference
  to the replaced component until it is closed (EstablishConnections calls
  are followed with or without a Store). The restart gate of a
  secured SecurityGroup is not protection against a key source rolled back
  to keys used before the restart that the process never saw current. `fxstore.FileStore` survives a power
  loss on Unix systems, only a crash of the process on Windows (no
  directory fsync; `gdsserver.FileStore` neither), and does not support network file systems. The
  Methods Verify of a FunctionalEntity (§6.4.3) and VerifyAsset of an Asset
  (§6.3.3), called on their own, are not served (their checks are commands of
  EstablishConnections), and Parts 82 to 84 are not implemented. None of the pinned references of opcua-interop
  implements UAFX, so it is tested against go-opcua only (see [docs/uafx.md](docs/uafx.md#limits)).
- Time-scheduled Ethernet (TSN) and AMQP over WebSockets.
- What PubSub publishes is authorized when a client configures it, for that
  client, and not again for each message: the events of EventTypes and
  SourceNodes that are added or restricted later are published
  ([docs/pubsub.md](docs/pubsub.md#in-the-server)).
- The PubSubConfiguration file (Part 14 §9.1.3.7): CloseAndUpdate refuses
  SubscribedDataSets (Bad_NotSupported). The ConfigurationVersion (§9.1.3.2, §6.2.12.4)
  follows a change made directly on the runtime (`Server.PubSub()`), the `KeyService` or
  the `KeyPusher` soon after it, when the store has it: a client may read the new
  configuration with the version before, and a crash may lose the change. A
  direct change is not refused when the versions are exhausted: it keeps the last one until
  a restart, and the same is true of one that the store refuses as not valid, until it is. A
  Method of the Security Key Service stands when the store of the PubSub configuration
  cannot be written: the version follows when it can. SecurityGroups that an application
  adds after `Start` give the configuration another version at each start. A change of
  SecurityGroups or push targets by CloseAndUpdate is
  written to the store of the PubSub configuration and then to those of the SKS
  (`pubsub/sksstore`): a crash between the two leaves the first one only, and a write
  of the SKS that fails is settled in the background, when a restart may still have
  what was refused.
- A server with `server.WithPubSub` and without `server.WithPubSubStore` is explicitly
  non-persistent and does not meet "The latest configuration shall be persisted by the
  OPC UA Server and shall be available after a restart" (Part 14 §9.1.2). Its
  ConfigurationVersion and generated GroupVersions start with the current time and are
  not known to be greater than those before a restart (Part 4 §7.43 asks for time
  synchronization then). See the persistence section of
  [docs/server-guide.md](docs/server-guide.md#pubsub-configuration-persistence).
- A GroupVersion (Part 14 §6.3.1.1.2) is not given out for two layouts, across
  restarts with `server.WithPubSubStore` only, and not for a version that is
  configured for a group that was removed before a restart, one after
  `pubsub.LastGroupVersion`, or a WriterGroup that takes the PublisherId and
  WriterGroupId of another one removed before a restart. After a crash or an undo a
  group may have a greater GroupVersion than its layout needs, which subscribers with
  the one before do not take until they have it
  ([docs/pubsub.md](docs/pubsub.md#distribution-and-fixed-layout)).
- The KeyCredentials of brokers and of the SKS (`server.WithKeyCredentials`, Part 14
  §6.4.2.2, §6.2.5.4, Part 12 §8.6.5, v1.43.0) are those of the application, or with
  `server.WithManagedKeyCredentials` those of the push model of Part 12 §8.6. The
  ephemeral key of GetEncryptingKey (§8.6.6) is in memory: a secret encrypted for it
  before a restart is refused. There is no CredentialId Property, and a connection that is
  open keeps its credentials after UpdateCredential and DeleteCredential.
- Inline credentials of a PubSub configuration are known by the name of their property
  and the form of a URL ([docs/security.md](docs/security.md#inline-credentials), v1.45.0):
  OPC UA has no Property for them. Others, such as those in a Variable value, are not
  recognised. The stores of the PubSub configuration and of UAFX keep them in clear.
- The push model of the Security Key Service (Part 14 §8.6, §8.7,
  `security.KeyPusher`, `server.SKSKeyPusher`, v1.43.0): the previous key is not pushed: SetSecurityKeys (§9.1.3.3) has no argument for
  it. Tested go-opcua to
  go-opcua only (see [docs/pubsub.md](docs/pubsub.md#push-model)).
- The keys of a SecurityGroup are by its SecurityGroupId alone, not by SecurityGroupId
  and SKS ApplicationUri, "the unique key for a SecurityGroup in a PubSub application"
  (Part 14 §6.2.5.4). A configuration whose objects name different Security Key Services
  for one SecurityGroupId, which Part 14 allows, is refused; objects that name the same
  one share the SecurityGroup
  ([docs/pubsub.md](docs/pubsub.md#one-sks-for-a-securitygroupid)).
- The SecurityGroups and push targets of a Security Key Service live in memory
  unless `security.OpenKeyService` and `KeyPusherConfig.Store` persist them
  (`pubsub/sksstore`, v1.43.0). The store has no keys: the groups have new
  keys after a restart of the SKS, as after InvalidateKeys, and empty
  SecurityGroupFolders are not stored (see
  [docs/pubsub.md](docs/pubsub.md#sks-persistence)).
- Unplanned key rotation of PubSub (Part 14 §8.4.2, §8.4.3, v1.43.0): a
  Publisher that gets keys of an unknown token, after an InvalidateKeys, uses
  them at once. It does not send "Force key reset" for five KeepAliveTimes
  before it (§7.2.4.4.2): that needs the keys which "shall be discarded and
  replaced" then (§8.3.2), and which the Subscribers that fetched the new
  ones discarded too. A Subscriber that receives that bit fetches keys if its
  KeySource can (`sks.KeySource`), for DataSetMessages and Action messages;
  announcements, which have no MessageNonce check, do not make it. A SecurityGroup of a
  restored configuration is gated after it until the next key change.
- The PubSub configuration of a server (`server.WithPubSub`, the configuration
  Methods and the PubSubConfiguration file) lives in memory unless
  `server.WithPubSubStore` persists it (Part 14 §9.1.2, `server/pubsubstore`,
  v1.43.0). The store keeps the configuration of PublishSubscribe, its
  DefaultSecurityKeyServices and ConfigurationProperties, its
  PublishedDataSets and PubSubConnections with their groups, writers and
  readers; not the SecurityGroups and PubSubKeyPushTargets
  (`pubsub/sksstore` keeps those), their keys, and not the ID reservations of ReserveIds, which end with their
  session (§9.1.3.7.5). A change made on the runtime directly
  (`Server.PubSub()`) is written soon after it. A component another
  mechanism adds below a component a UAFX EstablishConnections call created
  is persisted by neither store (docs/uafx.md). A restored secured group
  gates its SecurityGroup until a newer key is current, so a SecurityGroup
  with static keys stays closed after a restart. With `ua.StatusBadInternalError`
  for a store that does not write, the Methods of §9.1.3 answer with a code
  their tables do not list (none of them covers a store failure): a library
  interpretation.
- mDNS has no probing or conflict resolution.
- History Annotations (Part 11 §5.1.2): the SourceTimestamp identifies an
  Annotation, so a node has at most one per time (§6.9.3 leaves the choice to
  the server). The Annotations Property has a null value; deleting the node or
  the Property does not delete the Annotations of the provider. An empty
  userName is the user of the session, not left empty.
- Change audit events (Part 4 §6.5.7, §6.5.8; Part 11 §5.8): the OldValues
  of an event delete are null (§5.8.8 has a HistoryEventFieldList, and the
  details no filter that says which fields it has), and those of a modified
  delete need a `ModifiedHistoryReader`. OldValues are read from the provider
  before the update or delete, outside it: a concurrent writer can change them
  in between. An event insert names the
  EventIds of the inserted events in the Message. A Write or HistoryUpdate
  the service refuses as a whole reports one event, with the Server object as
  SourceNode.
- Method audit events (Part 4 §6.5.9): CreateSigningRequest reports none: its
  Nonce is entropy of a private key. A Call the service refuses as a whole
  reports one event without arguments, for several Methods with the Server
  object as SourceNode and a null MethodId; Part 5 §6.4.27 has one per Method.
  The Open and Close of a file for reading, Read, GetPosition and SetPosition
  report none, and neither does the end of a session that closes a handle. A
  refused call of a Method with a secret argument (UpdateCertificate with the
  wrong arguments, StartNewKeyPairRequest, SetSecurityKeys) reports null for
  each argument. The LogRecords of a UAFX AutomationComponent and
  ConnectionManager have no entry for a Call request that the server refuses as a
  whole.
- ResetToServerDefaults (Part 12 §7.10.13) publishes SHUTDOWN_4 but does not
  restart the server: the application does (`PushManagement.OnReset`).
- Part 13 Aggregates: the AggregateFilter of a monitored item (Part 4
  §7.22.4) reads no history, and refuses AnnotationCount, which "applies to
  Historical Aggregates only" (Part 13 Table 5). A startTime in the past
  is revised to the first boundary after the creation of the item. The
  server does not wait for late samples before it calculates an interval
  (Part 13 §4.3.2 allows that). An item keeps at most 65536 raw values
  between two calculations, within `WithMaxQueuedPerSession`. Beyond that
  the oldest are dropped.
  A processed read covers at most `aggregate.MaxIntervals` intervals, in
  responses of at most 10000 per node. The server calculates them again for
  each response from a provider without `ProcessedIntervalReader`, and
  searches bounding values one ProcessingInterval beyond the request of a
  raw-only provider.
- Part 20 files: the server adds no FileSystem Object of its own (the
  application adds one with `AddFileDirectory`); a FileDirectory reads the
  backend when it is added and follows only the changes of its Methods; the
  generated Method contracts (`uamethod`, `gds/gdsmethod` for the GDS
  Directory, `di/dimethod` for the Locks of OPC 10000-100 and
  `uafx/fxmethod` for UAFX) cover FileType, FileDirectoryType and the
  families of docs/roadmap.md phase 2.
  `filetransfer.Directory.Entries` recognizes the Objects
  whose TypeDefinition is FileType or FileDirectoryType, not those of a
  subtype. The FileType Methods are tested against go-opcua only, besides
  the TrustList reads and writes of the interop suite.
- The client session keep-alive (`SessionKeepAlive`) runs only for a client
  that `Connect` connected, not for a session set up with `Dial`,
  `CreateSession` and `ActivateSession`, and it does not act on the value of
  the ServerStatus State it reads; `MonitorServerState`, for such a client
  too, does. See
  [docs/client-guide.md](docs/client-guide.md#session-keep-alive).
- `MonitorServerState` is opt in, reads the ServerStatus (it creates no
  Subscription for it) and disconnects in the state Shutdown only. The client
  does not act on the ServiceLevel of a server (OPC 10000-4 §6.6.2.4.2).
- Issued tokens that expire (`AuthIssuedTokenSource`): the renewal, as the
  session keep-alive, runs only for a client that `Connect` connected. After a
  server refused a token that an ECC policy protects and returned no ephemeral
  key with the refusal, the session is renewed only after a reconnect: its key
  is spent (OPC 10000-6 §6.8.2; a go-opcua server returns one).
- `Client.Impersonate` between two identities whose secrets different ECC
  policies protect: the client holds one ephemeral key of the server (OPC
  10000-6 §6.8.2), so after the server refused the new identity the next
  reconnect creates a new session with the old one instead of restoring the
  session.
- Model change events (`server`): only nodes with a NodeVersion Property are
  reported (Part 3 §9.32.2). `ImportNodeSetXML` reports
  nothing. A change of a Property with the SemanticChange bit by a
  `SetValueFunc` or another data source is seen when the application
  announces it with `Server.ChangeNotification`; the server does not poll.
- Views (`server`): the content of a View is the Nodes that forward hierarchical
  References lead to from it; an application cannot narrow it. The server has the
  current version only: a Browse or Query of a View at a timestamp is
  Bad_ViewTimestampInvalid, one of another viewVersion than its ViewVersion
  Property Bad_ViewVersionInvalid. The server updates that Property for the changes
  it sees while it runs, not those of a `MapNamespace`, nor what changed since an
  earlier run. A Node that enters or leaves a View because of a Reference of another
  Node triggers no ModelChangeEvent (Part 3 §5.4 leaves it to the server).
- Event filters (`server`): a select clause or operand with a path that no EventType
  declares is accepted and null, not Bad_NodeIdUnknown (Part 4 Table 145), because
  applications report events with fields of their own. An error in the WhereClause
  does not refuse the item: the element is NULL. A null typeDefinitionId in an
  operand is taken as BaseEventType.
- AddNodes (`server`): RolePermissions and AccessRestrictions are no
  NodeAttributes it takes: they are written with Write. Of the children of a type
  it adds those with the ModellingRule Mandatory only, at most 1000, and only in a
  `NodeNameSpace` other than namespace 0; their values are those of the
  InstanceDeclarations, but for one with a value function.
- References to Nodes of other servers (`server`, AddReferences): the server does
  not connect to the other server. It neither checks the Node nor adds the other
  end there, and the BrowseName and the TypeDefinition of the Reference are empty.
  The ServerArray keeps at most 1000 servers and forgets them, and the References,
  with the process.
- NamespaceMetadata (`server`): a `MapNamespace` has none (OPC 10000-5
  §6.3.14 does not ask for it); NamespaceFile is not provided;
  StaticNodeIdTypes, StaticNumericNodeIdRange and StaticStringNodeIdPattern
  promise no static node. The ConfigurationVersion (OPC 10000-3 §8.58) follows
  a change by a `SetValueFunc` or another data source when the application
  announces it with `Server.ChangeNotification`.
- Managed RoleSet (`server.WithRoleManagement`, OPC 10000-18): the
  configuration of the roles lives in memory unless `server.WithRoleSetStore`
  persists it (`server/rolestore`, v1.43.0). The store keeps the roles
  AddRole added and the Identities, Applications, ApplicationsExclude,
  Endpoints and EndpointsExclude of every role that can change; not the
  RolePermissions of the nodes and the DefaultRolePermissions of the
  namespaces, which are the application's (a RolePermission the application
  gives a role that RemoveRole removed comes back with the next start). The
  restore runs at Start, or at the first change through `Server.RoleSet()`
  before it; MaxRoles and MaxEntries do not limit the roles it restores. The
  first AddRole adds the namespace `server.RolesNamespaceURI` also when its
  write fails. An AddRole whose NodeId a restored role has already (the
  namespace index in the identifier may have moved) gets a suffix `#2`, `#3`.
  With `ua.StatusBadInternalError` for a store that does not write, the
  Methods of §4.2.2 to §4.4.10 and the Write of ApplicationsExclude and
  EndpointsExclude answer with a code their tables do not list (none of them
  covers a store failure): a library interpretation. The roles of namespace 0
  cannot be removed; Anonymous, AuthenticatedUser and TrustedApplication
  cannot be changed. Browse and Read of the role Properties are limited to
  administrators by the RolePermissions of the nodes, not by the
  RoleSet itself (§4.4.1). There are no vendor-specific configuration options next
  to the RoleMapper, with which CustomConfiguration is TRUE. The RoleMapper is not called again when a role changes: an active
  session keeps the RoleMapper roles of its last ActivateSession. Thumbprint
  rules use SHA-1 (Part 6 §3.1.1, the hash where no SecurityPolicy
  applies). Role and GroupId rules need JWT issued tokens and read the
  `roles`, `groups` and `iss` claims only. A session whose endpointUrl
  names no configured Endpoint gets no role that has Endpoints. The added
  role nodes have no NodeVersion, so AddRole and RemoveRole report no
  GeneralModelChangeEvent (Part 3 §9.32.2). RoleSet and `rolemgmt` are tested against go-opcua only: no peer of the
  pinned opcua-interop release manages roles.
- Durable subscriptions (`server`, SetSubscriptionDurable, OPC 10000-5 §9.3):
  the subscription, its MonitoredItems and their queues live in memory. They
  outlive the session for the revised lifetime and another session takes
  them over with TransferSubscriptions, but a restart of the server loses
  them (OPC 10000-4 §6.8 lets a Server store them; this one does not). The
  retransmission queue for Republish is that of the session, as for every
  subscription: the last 200 NotificationMessages of its subscriptions, or
  twice its Publish requests (OPC 10000-4 §5.14.1.1). Limits: `server.DurableSubscriptions` (24 hours
  and 10000 values by default).
- RequestServerStateChange (`server`, OPC 10000-5 §9.4) changes the
  ServerStatus only: the application's `server.ServerStateChangeFunc` decides
  whether to accept a change, and stops or restarts the server itself;
  without one every request is Bad_InvalidState. Administrative rights are
  the ConfigureAdmin and SecurityAdmin roles of the session (from the
  RoleMapper and, with `server.WithRoleManagement`, the RoleSet), and the
  Roles that the RolePermissions of the Method name beyond those of the
  NodeSet.
- The Methods of the Server Object (GetMonitoredItems, ResendData,
  SetSubscriptionDurable, RequestServerStateChange) are tested against
  go-opcua only, but for the calls of GetMonitoredItems and ResendData by the
  client, which open62541 and UA-.NETStandard answer.
- AccessLevelEx (`server`, OPC 10000-3 §8.58) has the bits 8 to 13 that an
  application or a NodeSet states. The server does not persist the Value of a
  Variable: that a NonVolatile one is persisted over a restart is the
  application's.
- ServiceLevel (`server`, OPC 10000-4 §6.6.2.4.2) follows the ServerState
  only. A Running server is always Healthy (255), because the server does not
  measure a degraded state of its own.
- RedundancySupport is None (`server`): there is no server redundancy (OPC
  10000-4 §6.6.2).
- The profileUris of GetEndpoints (`server`) filter only by the
  TransportProfileUri of an Endpoint.
- Servers without Subscriptions: `Client.WatchValues` falls back to Read when
  it starts, for the Value attribute. `Subscribe`, `SubscriptionBuilder` and
  the `monitor` package return the error of the server. `WatchValues` does
  not change the service later, when a reconnect reaches a server that no
  longer supports Subscriptions, and a Read does not see a change that is
  undone before the next one.
- `WatchServers` and `WatchEndpoints` see what the DiscoveryEndpoint answers
  at their interval, without security. They change no connected client. They
  are tested against go-opcua only.
- Sessions in parallel (`server`): the server does its own work one request at
  a time, with one lock. It releases the lock while application code runs that
  a request waits for (docs/server-guide.md, Sessions in Parallel): Methods of
  `RegisterMethod`, `RegisterSerialMethod`, `RegisterAuditedMethod` and
  `RegisterFileMethod`, the FileType Methods of `AddFile`, `ServeFile` and the
  files of a FileDirectory with their `FileBackend` and `Authorize`, the
  `DirectoryBackend` and `Authorize` of the Methods of a FileDirectory, the
  AccessController and the Guards of every service, value functions that are
  read, written, queried or monitored, the update of `UpdateValue`, and
  history providers. The methods of an application's `NameSpace` that the
  server calls outside a request (the sampler, PubSub, UAFX, the alarms, the
  where clause of an EventFilter) run on the server's data executor: at most
  16 calls per NameSpace, each waiting at most 5 s for its turn and 5 s for
  its answer, else `Bad_Timeout`. The changes of
  the Nodes of the server and its modules are sampled later, on another
  goroutine, without their locks: a Node that changes again before is
  reported once, with its later value.
  The Methods
  of this module (push management, GDS but its queries, RoleSet,
  alarms, UAFX) are called with the lock: a slow store or the generation of a key in
  one of them holds up every session. A TrustList of `ServeTrustList` calls its
  `Load`, `Authorize` and `Update` without a lock of its own. Push management
  opens and closes the TrustList files of its groups, and checks the
  SecureChannels again with the certificate validator of the application after
  a change of the trust list, without its lock; its stores are still called with
  it. The PubSub Methods and the other changes of the PubSub configuration run
  in the PubSub transaction, a reservation of the configuration and not a lock
  of the server, also while they call the PubSubConfigurationHook, the
  PubSubConfigurationRestorer and the PubSub stores: a slow one holds up the
  other changes of the PubSub configuration, which wait in turn, and a call
  with a context gives up once that ends. The Methods of the KeyCredentials of
  `WithManagedKeyCredentials` are reserved the same way while they call the
  save function and the validator of client certificates.
- CreateSelfSignedCertificate of push management (OPC 10000-12 §7.10.6): a
  `lifetimeInDays` below 2 is Bad_NotSupported ("A Certificate cannot be
  created that matches the parameters provided"). This is a deliberate library
  interpretation; the clause names no minimum. It defines `lifetimeInDays` as
  the lifetime of the certificate and has the validity period begin one day
  before the call, so a certificate of one day, or of none, would be over when
  it is created. It defines a default for a `keySizeInBits` of 0 but none for
  a `lifetimeInDays` of 0. The lifetime is not extended, and there is no
  option for another reading.
- Default certificate (`WithDefaultCertificate` of the client and the server):
  RSA only, self-signed, valid for 365 days and not renewed. OPC 10000-6 §6.2.2
  recommends the operator as Organization; a server's certificate has the
  ManufacturerName and a client's none. `server.New` and `NewClient` fail on an
  expired default certificate until the files are replaced or removed. Two
  processes that create the same files at the same time: one of them fails and
  reads them on its next start.
- Server certificate validation of the client (OPC 10000-4 §6.1.3):
  revocation is checked only with `TrustList` (an `Enrollment` uses it), from
  the CRLs of the list, not online (OCSP) and not per CA; a partial or
  indirect CRL does not count as one. The host name is checked only for a
  certificate that is not trusted (`OnUntrustedCertificate`).
  `TrustedCertificates` alone checks no revocation, where the server has no
  trust list without it.
- Client and user certificate validation of the server (OPC 10000-4 §6.1.3):
  revocation is checked from the CRLs of the trust list only, not online
  (OCSP). Of the validation options of OPC 10000-12 §7.8.2.10 the two that
  suppress an unknown revocation status are supported, as options of the
  server; its TrustList objects do not have the optional
  DefaultValidationOptions Property (§7.8.2.1), so a manager cannot read or
  change them. A `WithX509UserValidator` without push management and a
  `WithClientCertificateValidator` check what the application makes them
  check.
- A server without `WithClientTrustList`, `WithClientCertificateTrustList`,
  `WithClientCertificateValidator` or `WithPushManagement` has an empty trust list
  and trusts no client application (since v1.50.0). A server that hosts a GDS
  (`gdsserver.Attach`) does not take the CAs and revocation lists of the GDS into
  its client trust list by itself: the application gives them with
  `Server.SetClientTrustList`, and again after a revocation.
- Certificates of open connections (OPC 10000-4 §6.1.7) are validated again at
  each renewal of the SecurityToken and when a trust list is replaced; those of
  the sessions of opc.https, which have none, at that rate. Not done: a server
  certificate changed by ApplyChanges does not make open channels renegotiate
  (OPC 10000-12 §7.10.9); a validator of `WithClientCertificateValidator` is asked again at
  renewals and these checks only.
- opc.https (`server`, OPC 10000-6 §7.4.1): the SecurityMode is Sign, or None, so a
  policy that is enabled with SignAndEncrypt alone is not offered there, and the
  connections whose clause names SignAndEncrypt (keys pulled from and pushed by a
  Security Key Server, OPC 10000-14 §6.2.5.4 and §8.6.1; the SKS of UAFX, OPC
  10000-81 §9.3) use opc.tcp or opc.wss. Operations that need an encrypted channel
  work with a policy that has Sign and SignAndEncrypt enabled (docs/security.md).
  A session there has no certificate of its channel: no registration with a
  discovery server, no ApplicationSelfAdmin of a GDS, and no SetSecurityKeys where
  the configuration names the SKS.
- Dialers of the application: the client takes one for `opc.tcp`, `opc.wss` and
  `opc.https` (`Dialer`, `HTTPClient`). The connections to an MQTT or AMQP
  broker (`pubsub/transport/mqtt`, `pubsub/transport/amqp`) and those of
  `server.WithReverseConnect` use the dialer of the `net` package: a broker or a
  client that is reached only through a proxy needs a tunnel of the system.
- Profiles of OPC 10000-7: the server claims the Micro Embedded Device 2025
  Server Profile, whose mandatory ConformanceUnits are all evidenced in
  [docs/profiles.md](docs/profiles.md), in its default ServerProfileArray. It
  claims it only with an opc.tcp endpoint, a certificate and a SecurityPolicy
  other than None, parallel sessions, model change events and limits that
  reach the minimums of the units (docs/server-guide.md). A limit over all
  sessions counts as it is, not divided over the sessions. The claim does not
  look at what an application puts into the address space or returns from its
  callbacks (`WithServerProfiles` and `WithConformanceUnits` set the two
  lists). Nothing is certified by the OPC Foundation.

  Of the Part 14 Profiles UDP UADP Periodic Fixed 2022 13 of 14 mandatory
  ConformanceUnits of the Publisher are evidenced, and 14 of 15 of the
  Subscriber, the others are partial: a QosCategory or DatagramQos is refused
  on both sides, a Topic of a DataSetReader too.

## Verification

- Tested against open62541, Eclipse Milo, async-opcua, UA-.NETStandard,
  node-opcua, asyncua and awcullen/opcua through
  [opcua-interop](https://github.com/otfabric/opcua-interop), pinned by digest.
  Each ledger row is one capability in one direction; only `verified` rows are
  evidence, the others say whether the peer, the test adapter or a missing test
  is the reason ([GAPS.md](interop/GAPS.md)), and the totals per peer are in
  [docs/FEATURE-STATUS.md](docs/FEATURE-STATUS.md).
- Real mDNS multicast is verified on Linux only.
- ECC is tested with open62541 1.5.11 and, for `ECC_nistP256_AesGcm` and
  `ECC_nistP256_ChaChaPoly`, with Eclipse Milo 1.2.0. Where open62541 1.5.11 and Part 6 1.05.07 differ,
  go-opcua follows open62541.
- Certification: none. OPC Foundation certification has not been attempted.

## Known deviations

- On Windows a nil pointer that application code dereferences (a callback, a
  Method, a NameSpace) can end the process, although its panics are recovered:
  on processors with Intel AMX the Go runtime has too little room on the stack
  for the exception ([golang/go#81238](https://github.com/golang/go/issues/81238),
  open with Go 1.27.5). An explicit `panic` is recovered as elsewhere.
- The process-wide random source, `crypto/rand.Reader`, is outside the
  callback isolation of the library ([design](docs/design/callback-isolation.md)
  §4.2): nonces, keys, certificates and identifiers are drawn from it while
  locks of the library may be held. Replacing it is process configuration;
  a reader that blocks or panics stalls or fails those operations. The
  random sources the library takes as options (`pubsub/security.WithRandom`,
  `fxstore` DomainOptions.Rand) are isolated.

- MaxStringLength and MaxByteStringLength of the ServerCapabilities (`server`)
  are the largest request message, `uacp.DefaultServerACK.MaxMessageSize`
  (2 MiB). The server imposes no other limit on a String or ByteString; a
  longer one cannot arrive because the server refuses the message. OPC
  10000-5 §6.3.2 says that a server that imposes no maximum "shall not"
  provide these Properties, but the ConformanceUnit Base Info Server
  Capabilities 2 requires them, so the server publishes this upper bound.
- The UrisVersion of the Server Object (`server`, OPC 10000-5 §6.3.1) is not
  persisted. It is 0 ("no version information", OPC 10000-4 §7.43) until the
  server starts, then the VersionTime of the Start, raised with each change of
  the NamespaceArray or ServerArray. After a restart of the program it is
  greater than the values of the run before only when the clock of the host is
  synchronized and that run did not change the arrays more often than once a
  second until it ended: a library interpretation, the spec says nothing of
  restarts ([docs/server-guide.md](docs/server-guide.md#namespaces)).
- A SetTriggering request after which the subscription would have more
  triggering links than `WithMaxTriggeringLinksPerSubscription` (`server`) is
  refused as a whole with `Bad_TooManyOperations` (OPC 10000-4 §5.13.5.3,
  Table 73), a library interpretation: the operation results of Table 74 have
  no code for a link refused for a limit.
- The order in which an operation is refused (`server`) is a library
  interpretation: OPC 10000-4 gives the codes of each service (Read §5.11.2,
  Call §5.12.2, CreateMonitoredItems §5.13.2) and the result codes (§7.38.2),
  but no precedence between them. The RolePermissions of the session come
  first, then what holds for every user (a node that does not exist, the
  AccessRestrictions, AccessLevel, WriteMask, Executable, a Method without a
  handler), then the `AccessController`, the Guards and the other decision
  points of the application, whose refusal therefore never replaces those
  codes ([docs/security.md](docs/security.md#decision-points-of-the-application)).
  A node of a namespace of the application other than a `NodeNameSpace` is
  told unknown by the namespace only when the operation is carried out, after
  the `AccessController`.
- A decision of the application that comes back after the session was closed
  or the server began to close refuses the operations of the request that
  have not started (`Bad_SessionClosed`, `Bad_Shutdown`); those it already
  carried out stay done, and an operation that has begun is not interrupted.

- UAFX persisted check (OPC 10000-81 §6.2.4.3.9.2): for a non-persistent
  ConnectionEndpoint the DataSetReader or DataSetWriter must not be
  persisted, which under OPC 10000-14 §6.2.2 Table 4 means 0:NotPersisted
  TRUE. `uafx/fxserver` checks this only with
  `ConnectionOptions.StrictNotPersisted`; by default such endpoints are
  accepted, since few configurations state the property. The check for
  persistent endpoints always runs. 0:NotPersisted on PublishSubscribe is
  not checked, and Enable or Disable of a component with the PubSub
  Methods is not persisted (enablement follows the endpoints after a
  restart). A restored secured group gates its whole SecurityGroup until a
  key newer than the restart becomes current
  ([docs/uafx.md](docs/uafx.md#persistence)).
- UAFX stored ConfigurationData (OPC 10000-81 §5.4, §6.4.6): the stored
  values are applied at `EnableConnections` as the server writes
  (Node.SetAttribute), not through a ValueWriter of the application, so a
  Variable whose value the application serves sees them only on its node
  unless `ConnectionOptions.ApplyStoredValue` takes them.
  A configuration Variable the server has no node of (one of a
  MapNamespace or another NameSpace that serves its own values) is not
  stored (`Bad_NotSupported`).
  A record whose Variable is gone, is no longer a configuration Variable,
  became NonVolatile or changed type is not applied and stays in the store
  (`PersistenceStatus.StoredNotApplied`); ClearStoredVariables cannot name
  it (a NonVolatile Variable is `Bad_NotSupported`, one that is not a
  configuration Variable `Bad_InvalidArgument`); `Connections.StoredNotApplied`
  lists it and `Connections.Discard` removes it. The server does not keep a Variable
  NonVolatile itself: the bit is the application's (OPC 10000-3 §8.58).
  ListStoredVariables leaves out the Variables the caller may not read, a
  library interpretation (§6.4.6.5 does not say). A failed store of
  SetConfigurationDataCmd is `Bad_ResourceUnavailable` or
  `Bad_InternalError` in its ConfigurationDataResult, also a library
  interpretation (Table 14 has no code for it). The ConformanceUnit "UAFX
  ConfigurationDataFolder VariableStorage" (OPC 10000-84 Table 6) is not
  claimed: its Methods have tests of this repository only, and Variables
  without a node of the server are not stored (docs/roadmap.md). A version before v1.43.0 quarantines the `sv/` records, which
  fences EstablishConnections on every AutomationComponent until they are
  discarded.
- UAFX CloseConnections after `Connections.Close` returns the Method
  status `Bad_InvalidState`; OPC 10000-81 Table 23 lists only Uncertain,
  so this is a library interpretation using the general code of Part 4.
- UAFX persistence: a required write the store refuses for good (over its
  Limits) leaves the records of the AutomationComponent out of line with
  the runtime (`PersistenceStatus.Diverged`) until a later write or a
  restart replaces them; the store is not fenced.
- Part 13 Aggregates (`server/aggregate`) follow the clauses where the
  examples of Annex A (AggregateExamples.csv) give other results, in 64 of
  its 1358 rows, each listed with its clause in
  `server/aggregate/deviations_test.go`: TimeAverage and Total extrapolate
  after the end of data (Tables 54 and 56); Total is always sloped
  (§5.4.3.8; the file steps for a Stepped Variable); the PercentTime status
  of four TimeAverage2/Total2 intervals is Bad at 60 % Bad data with
  PercentDataBad 50 (§5.4.3.2.1); Maximum, MaximumActualTime and Range are
  Uncertain when an Uncertain value exceeds the maximum (Tables 59, 61, 62);
  MinimumActualTime and MaximumActualTime set Calculated when Uncertain
  (Tables 60, 61); Count and NumberOfTransitions set Calculated when Bad
  (Tables 69, 72); the first region of DurationBad/PercentBad takes the
  status of the value at or before the start (§5.4.3.32); WorstQuality2
  includes the start bound only and ignores TreatUncertainAsBad (§5.4.3.36).
  Where the clauses leave room the package reads them as the file and
  UA-.NETStandard do: a leading Bad_NoData raw value marks the start of the
  history, an Uncertain value never counts as Good for PercentValues, an
  all-zero aggregateConfiguration is no override, WorstQuality sets
  MultipleValues only when the worst status is not Good, DurationInState
  counts no region that starts with a non-Good value or bound, and the
  end bound of MinimumActualTime2/MaximumActualTime2 is Interpolated.
  TimestampsToReturn Both is accepted for processed reads, although Part 13
  §5.4.3.1 names the source timestamp only.
- ECC follows open62541, not Part 6 1.05.07, for curve25519 key material
  and ChannelThumbprint
  ([docs/interop-gaps.md](docs/interop-gaps.md)).
- PubSub chunked NetworkMessages and UADP discovery use the layout of the OPC
  Foundation .NET stack 2.x where the specification is ambiguous; open62541
  1.5.11 sends and accepts neither.
- PubSub over AMQP has no ExactlyOnce: a WriterGroup, DataSetWriter or
  DataSetReader that asks for it is in the Error state (docs/pubsub.md, OPC 10000-14
  Annex B.3.5).
- PubSub over MQTT: the QoS that a broker grants the response topics of a Requestor
  (`CallAction`) and the metadata queue of a reader is logged when it is lower than
  requested, and changes no state (docs/pubsub.md).
- The ConnectionManager does not map the NodeIds and QualifiedNames in the body of a
  Structure without a registered Go type in the PubSub configuration of a set
  (OPC 10000-81 §6.16.3.2), as it is not decoded.
- UAFX structures in JSON and XML (`ua.EncodeJSON`, `ua.EncodeXML`): a field whose
  DataType is abstract or that allows subtypes is decoded from a JSON or XML body
  only, not from an ExtensionObject with a binary body or, in JSON, one in XML
  (OPC 10000-6 §5.3.1.16, §5.4.2.16), and only as a structure of package `uafx`.
- PubSub NamespaceIndexes (Part 14 §6.2.3.2.2) are mapped by URI with
  `pubsub.WithNamespaceArray`, in UADP messages where the DataSetMetaData has
  Namespaces. Those in the body of a Structure without a registered Go type are
  not, as it is not decoded; those below a Go type with a Decode method of its own
  are mapped, and the ExtensionObjects there are decoded by the index they came
  with. PromotedFields, which are not delivered, are sent as they are. The Namespaces
  the runtime fills in do not follow the NamespaceArray: a value with a namespace
  the server registered after its start, also that of the diagnostics of sessions,
  is sent as Bad_EncodingError. They are stored with the next write of the
  configuration; until then a start fills them in from the array of that start,
  with the ConfigurationVersion the DataSetMetaData has.
- PubSub datagram QoS (UDP, Ethernet) is not delivered: best effort only. A
  WriterGroup, DataSetReader or PubSubConnection with a QosCategory is
  refused, as the runtime has no PriorityMappingTable (OPC 10000-22) to
  translate a PriorityLabel (OPC 10000-14 §5.4.6.4).
- PubSub TransportSettings: the standard types of docs/pubsub.md#transportsettings
  are supported, any other is refused, also a vendor type that decodes; an
  application cannot add one.
- PubSub Actions over UDP: a host name in the ResponseAddress of a request
  (OPC 10000-14 §7.3.2.3) is refused, so that a request does not have the
  Responder look up names (docs/pubsub.md#actions).
- PubSub Actions over a broker: a ResponseAddress other than the
  action-response topic of the request queue (OPC 10000-14 Table 204) is
  refused unless `pubsub.WithActionResponseTopics` names it
  (docs/pubsub.md#actions).
- PubSub DataSetReaders: a Topic in a DatagramDataSetReaderTransportDataType
  (OPC 10000-14 §6.4.1.6.4) is refused, as no field of a datagram has it.
- PubSub discovery of PubSubConnections (`DiscoverConnections`): UADP on a
  datagram connection only; what is announced is returned, not applied, and a
  reader uses none of it. The PubSubConnection announcement of a Publisher is
  not secured, and carries the connections that run in the discovery domain it goes
  to (transport, discovery address and network interface), not all of the
  application, as OPC 10000-14 Table 182 has it without TransportProfileUris. That
  is a deliberate security policy, not conformance: the connections of another
  network are not told there. Interfaces are compared by their configured names
  (docs/pubsub.md#uadp-discovery).
- PubSub DiscoveryAnnounceRate of a PubSubConnection (OPC 10000-14 §6.4.1.2.3): what
  different rates in one discovery domain mean for the PubSubConnection announcement of
  the application (§7.2.4.6.8) is not in Part 14. Each connection is announced
  cyclically at its own rate, a library interpretation: a cyclic announcement can have
  some of the connections only, and a Subscriber that wants all of them sends a probe
  (docs/pubsub.md#uadp-discovery).
- PubSub WriterGroups: the Topic of a DatagramWriterGroupTransport2DataType
  (OPC 10000-14 §6.4.1.3.8) is configured and announced only, as no field of a
  datagram has it; no default name is created (docs/pubsub.md#udp-addresses).
- PubSub: WriterGroupIds and DataSetWriterIds are unique for a PublisherId
  (OPC 10000-14 §6.2.6.1, §6.2.4.1) within one runtime; other runtimes and processes
  with that PublisherId are not known to it. PublisherIds of different DataTypes, such
  as the default ones of UADP (UInt64) and JSON (String), count as different. The ranges
  of these clauses for ids of external configuration tools (0x0001 to 0x7FFF) are not
  enforced: one from 0x8000 that no Session has reserved is accepted.
- PubSub: a server with a configuration that is not valid, such as one with a
  WriterGroupId twice for a PublisherId, does not start, also when its store has the
  configuration. Part 14 does not say what a Publisher does
  then: it is a policy of the library, which neither renumbers nor quarantines the
  components concerned and does not write the store (docs/pubsub.md#before-an-upgrade).
- PubSub: CloseAndUpdate checks the validity of the configuration, and so the ids, of
  the whole update (an update may exchange the ids of two groups). While it is not
  valid the last element is undone: elements after the one in conflict fail with it,
  as the ReferencesResults tell, also if they have nothing to do with it. §9.1.3.7.6
  does not say which elements a Server applies without RequireCompleteUpdate.
- PubSub: the ids that a Session has reserved with ReserveIds (OPC 10000-14
  §9.1.3.7.5) are not refused to the application of the server: an id it uses with
  `Server.ChangePubSubConfiguration` or on the runtime ends the reservation, and the
  Session gets `Bad_ConfigurationError` for it.
- The default PublisherId that a PubSub runtime or a server without a globally
  unique MAC address, ApplicationUri or port creates differs after a restart;
  `pubsub.WithDefaultPublisherID` sets one.
- A server whose PubSub configuration has a datagram QoS, or TransportSettings
  the runtime does not execute, does not start
  (`server.WithPubSub`, `server.WithPubSubStore`), although Part 14 prohibits
  only the communication (docs/pubsub.md#before-an-upgrade).
