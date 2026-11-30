# go-opcua roadmap

Status of 30 November 2026, with the draft v1.43.0. It orders the work that makes the client, the server, PubSub and UAFX equally
complete, with the contracts generated from the OPC Foundation models. Each
item lands as its own PR and release; a phase is done when every item meets
the definition below.

## Definition of complete

A capability is complete when it has:

1. its contract (types, NodeIds, Method arguments, mandatory children, state
   machines) generated from a pinned NodeSet, not written by hand;
2. the server runtime and a typed client API, symmetric;
3. a command in opcuactl;
4. ledger rows against at least one independent peer of opcua-interop
   (INTEROP.md), or a recorded reason why no peer can test it;
5. its documentation, and no entry left in LIMITATIONS.md.

## Phase 0: correctness and documentation

Small fixes that customers run into today.

| Item | Evidence | Reference |
|---|---|---|
| UserRolePermissions returns the full RolePermissions, not those of the session's roles | `server/node.go:227` | Part 3, UserRolePermissions Attribute |
| Cancel drops the cancelled Publish requests without a response; requests put back are lost when the queue is full | `server/session_service.go:600-622` | Part 4 §5.7.5 |
| A re-created subscription comes back with PublishingEnabled true and without its triggering links | `subscription.go:655`, LIMITATIONS.md | Part 4, CreateSubscription, SetTriggering |
| `ImportNodeSetXML` does not remap the namespace indexes of the document and does not reuse a namespace URI the server has | `server/nodeset2_import.go:81-94`; the remapper `internal/nodeset/remap.go` is used by UAFX only | Part 6 Annex F |
| DeleteRawModified deletes the sample at EndTime, which ReadRaw never returns | `server/historian_ext.go:117-154`, `server/historian.go:175` | Part 11, ReadRawModifiedDetails and DeleteRawModifiedDetails |
| The IssuedToken policy advertises an empty IssuedTokenType | `server/server.go:1066` | Part 4, UserTokenPolicy |
| docs/interop-gaps.md says it was checked against v1.31.0 | its header | |

The clause of each fix is read in the specification before the PR (AGENTS.md
rule 3).

Done in v1.42.0 (PR #61): all seven items. The IssuedTokenType is set with
`server.WithIssuedTokenPolicy` and stays empty without it; the clauses are
cited in RELEASE.md. The review of the fixes added four more, also in
v1.42.0: a BrowseName without a prefix is in namespace 0 (Part 6 §5.1.12),
a raw delete without a valid range is refused (Part 11 §6.9.5.1), a full
Publish queue answers its oldest request (Part 4 §5.14.5.1), and
SetTriggering removes links before it adds them (Part 4 §5.13.5.2).

## Phase 1: generation foundation

| Item | Today |
|---|---|
| Pin every input of `schema/update-schema.sh` to a UA-Nodeset commit, with ModelUri, Version, PublicationDate and SHA-256 in a manifest; regeneration from committed inputs only | every input comes from the `latest` branch, no record |
| Check that the RequiredModel versions of the vendored models agree | UAFX requires UA 1.05.06, DI UA 1.05.04, the vendored UA is 1.05.07 |
| One NodeSet model reader shared by the generators and the runtime import | three readers: `cmd/uafx/model.go`, `internal/schema/uaNodeSet.go` (xgen output edited by hand, never regenerated), `internal/nodeset/remap.go` |
| `make check-gen` also fails on new untracked generated files | it runs `git diff --quiet` |
| Use or drop `schema/Opc.Ua.PredefinedNodes.xml` and `schema/UANodeSet.xsd` | no consumer; the XSD is not downloaded either |

Done in v1.42.0 (PR #61, with the work of #60 and #62): all five items. The
inputs are pinned in `schema/manifest.json` and checked by `make gen`; both
unused files are dropped; `internal/nodeset.Parse` is the one reader of
`cmd/uafx` and `server.ImportNodeSetXML`, and
`TestImportedAddressSpaceGolden` holds the imported address space identical
to that of the old reader.

## Phase 2: generated Method contracts

Generate, from InputArguments and OutputArguments of the NodeSets: typed
argument structs with pack and unpack, server binding helpers and client
stubs. Also generate the event each Method generates (AlwaysGeneratesEvent),
the mandatory children of a type (ModellingRule Mandatory) and state machine
transitions (HasTransition, FromState, ToState). Handwritten code keeps the
behaviour: transactions, access checks, persistence.

Before this phase the argument positions were written by hand in every Method
handler (`server/pubsub_sks.go`, `server/alarms_methods.go`,
`server/push_methods.go`, `server/trustlist_object.go`,
`server/pubsub_config_file.go`, `uafx/fxserver/cmfile.go`) and in the GDS
client (`gds/pull.go`, `gds/gds.go`, `gds/trustlist.go`), and the audit event
of each alarm Method was a table (`server/alarms_methods.go`). The shelving
transitions are a switch (`server/alarms.go`), the mandatory children of UAFX
lists (`uafx/inspect.go`, `uafx/fxcm/verify.go`).

The pilot is a public Part 20 FileType and FileDirectoryType, server and
client, which replaces the four FileType implementations (TrustList, push,
PubSub configuration file, ConnectionManager file). Then SKS, push, GDS,
alarms and UAFX.

Progress (v1.43.0): the generator `cmd/methods` (run by `make gen`) emits
the contracts of the Methods of the ObjectTypes `cmd/methods/config.go`
selects into package `uamethod`: typed Input and Output structs with Pack
and Unpack (the count, built-in type and ValueRank checks of the Call
service), the NodeIds of the Method and its ObjectType, the clause, and a
call function. The pilot is done: `server.FileObject` (`AddFile`,
`ServeFile`, `NewFile`, `AddFileDirectory`) and package `filetransfer` are
built on the FileType and FileDirectoryType contracts, and the four FileType
implementations and the `gds` and `pubsub/remote` clients of their files use
them. The second families are done too: TrustListType (OpenWithMasks,
CloseAndUpdate, AddCertificate, RemoveCertificate) for `ServeTrustList`,
push certificate management and the `gds` client;
PubSubConfigurationType (ReserveIds, CloseAndUpdate) for the
PubSubConfiguration file and `pubsub/remote`; PubSubKeyServiceType
(GetSecurityKeys, GetSecurityGroup) for the SKS and `pubsub/sks`. The
RoleSet, Role and ServerType Methods are generated as well. The third
families are done: ServerConfigurationType (OPC 10000-12 §7.10:
UpdateCertificate, CreateSelfSignedCertificate, DeleteCertificate,
GetCertificates, ApplyChanges, CreateSigningRequest, CancelChanges,
GetRejectedList, ResetToServerDefaults) for push certificate management
(`server/push_methods.go`) and the `gds` push client;
SecurityGroupType (OPC 10000-14 §8.4: InvalidateKeys, ForceKeyRotation)
and SecurityGroupFolderType (§8.5: AddSecurityGroup,
RemoveSecurityGroup, AddSecurityGroupFolder, RemoveSecurityGroupFolder)
for the SKS and the `uafx/fxcm` RemoteSKS; PublishSubscribeType (§9.1.3:
SetSecurityKeys, AddConnection, RemoveConnection), whose SetSecurityKeys
`EnableSecurityKeyPush` and `pubsub/sks` use; and PubSubKeyPushTargetType
and PubSubKeyPushTargetFolderType (§8.6, §8.7), for the push targets of the
SKS (`server.SKSKeyPusher`, phase 6). The PubSub configuration model is done:
DataSetFolderType (§9.1.4.5), PubSubConnectionType (§9.1.5), WriterGroupType
and ReaderGroupType (§9.1.6), PubSubStatusType (§9.1.10) and
PubSubDiagnosticsType (§9.1.11), with AddConnection and RemoveConnection of
PublishSubscribeType, for the Methods of `server/pubsub_model.go` and the
`pubsub/remote` client; AddPublishedEvents, AddPublishedEventsTemplate,
AddDataSetFolder and RemoveDataSetFolder are contracts only, and the
Methods the server does not serve of ExtensionFieldsType,
PublishedDataItemsType, PublishedEventsType, DataSetReaderType,
TargetVariablesType and SubscribedDataSetFolderType are not generated. The
GDS families are done: the generator
reads a NodeSet with the one of namespace 0, resolves DataTypes across
both (the built-in type of a subtype by its supertypes, a Structure of
another namespace as an ExtensionObject, NodeIds by namespace URI) and
emits a contracts package per namespace; `gds/gdsmethod` has the
DirectoryType and CertificateDirectoryType Methods (OPC 10000-12 §6.5,
§7.9), which the Directory of `gds/gdsserver` and `gds.PullClient` use.
The UAFX families are done: the generator reads the NodeSets a family
requires, and `uafx/fxmethod` has the Methods of AutomationComponentType,
FunctionalEntityType, FxAssetType, ControlGroupType,
ConfigurationDataFolderType, ConnectionManagerType and
ConnectionManagerConfigurationType (OPC 10000-81 §6.2 to §6.7, F.3), whose
DataTypes are those of the UAFX Data NodeSet, for `uafx`, `uafx/fxcm` and
`uafx/fxserver`; Verify and VerifyAsset are contracts only.
The alarm families are done: ConditionType, DialogConditionType,
AcknowledgeableConditionType, AlarmConditionType, ShelvedStateMachineType
and AlarmMetricsType (OPC 10000-9 §5.5 to §5.8, §9.4), for the alarm Methods
of the server (`server/alarms_methods.go`, `server/alarms_methods105.go`,
`server/alarms_metrics.go`) and the arguments of the client. A contract also
has the EventTypes of the AlwaysGeneratesEvent references of its Method
(OPC 10000-3 §7.16; `Method.Events`), and the server generates the audit
event of each alarm Method from them.
The logs and Locks of UAFX are done: LogObjectType (OPC 10000-26 §5.3,
§5.4) in `uamethod`, for GetRecords of `uafx/fxserver` and
`uafx.GetRecords` (ReleaseContinuationPoint is a contract only), and
LockingServicesType (OPC 10000-100 §7.5 to §7.8) in `di/dimethod`, for the
Locks of the ControlGroups and ConnectionConfigurationSets of
`uafx/fxserver`.
The Call service checks the built-in type and ValueRank of the arguments
of every namespace against the InputArguments Property (a DataType of a
companion specification by its supertypes). The handlers of core, PubSub, SKS,
push, the GDS Directory and UAFX check the rest against the generated
contracts in one place (`internal/methodargs`): the null Variants of OPC
10000-6 §5.1.9, the DataType of a Structure package `ua` knows, and the
inputArgumentResults of every argument that is refused. What remains: a
Structure of another namespace (an ApplicationRecordDataType, the UAFX
DataTypes) and the semantic constraints of a Method (value ranges,
enumerations, required Strings), which no NodeSet has, are checked by the
handlers, which name the argument; a handler of an application (a companion
specification) checks its own with `server.InvalidArguments`. The
Transitions of ShelvedStateMachineType and ExclusiveLimitStateMachineType
(FromState, ToState) and the mandatory children `uafx.Inspect` looks for are
generated (`cmd/methods`, `server/statemachines_gen.go`,
`uafx/mandatory_gen.go`), and so are the States and Transitions of
ConnectionConfigurationSetStateMachineType with their numbers and effects
(`uafx/fxcm/statemachine_gen.go`). Their conditions (OPC 10000-81 §6.9.2) are text
in the specification and stay by hand, compared with the table by a test. Not
generated: the members `uafx/fxcm/verify.go` reads, a selection of optional and
mandatory ones that no ModellingRule makes.

## Phase 3: core symmetry

| Item | Today |
|---|---|
| DataTypeDefinition Attribute on every DataType, imported and ns=0 | done in v1.43.0 |
| Client decoding of structures it has no Go type for, from DataTypeDefinition, per session and namespace URI | done in v1.43.0, opt in (`opcua.DynamicTypeDecoding`) |
| Part 13 aggregates and AggregateFilter in monitored items | HistoryRead processed: every standard Aggregate (`server/aggregate`, v1.43.0), AnnotationCount over the Annotations of an `AnnotationHistoryProvider`, for the Historian and any raw-only provider, checked against every example of Annex A, long reads in pages (Part 11 §6.5.4.2); AggregateFilter of monitored items with the same calculation, at the publishing interval, AnnotationCount refused as historical only (v1.43.0); no ledger row (no peer of opcua-interop v0.22.1 reads processed history or aggregates monitored items) |
| Part 5 Methods: GetMonitoredItems, ResendData, SetSubscriptionDurable, RequestServerStateChange | done in v1.43.0 (Part 5 §9.1–§9.4), with typed client calls; durable subscriptions in memory only (LIMITATIONS.md); no ledger row (not tested against an independent stack) |
| ModelChange and SemanticChange events | done in v1.43.0 |
| NamespaceMetadata, DefaultRolePermissions | done in v1.43.0, with the ConfigurationVersion of the Constant Variables (Part 3 §8.58) |
| RoleSet Methods (AddRole, AddIdentity and the others) | done in v1.43.0, opt in (`server.WithRoleManagement`; client package `rolemgmt`); persisted with `server.WithRoleSetStore` (`server/rolestore`, phase 4, v1.43.0); no ledger row (no peer of opcua-interop manages roles) |
| AuditWriteUpdate, AuditHistoryUpdate, AuditNodeManagement events | done in v1.43.0, with auditing on (`server.WithChangeAuditing(false)` turns them off); no ledger row |
| History annotations (UpdateStructureData) | done in v1.43.0: UpdateStructureDataDetails, ReadAnnotationDataDetails, the Annotations Property (`EnableAnnotations`), `AnnotationHistoryProvider`, client helpers; no ledger row |
| Client session keepalive while idle | done in v1.43.0 |
| ServerProfileArray | done in v1.43.0: every Mandatory ServerCapabilities Property has a value (Part 5 §6.3.2); ServerProfileArray from `WithServerProfiles`, else the Profiles phase 5 evidences |

Done in v1.43.0: the DataTypeDefinition Attribute of every Structure, Union,
Enumeration and OptionSet DataType of namespace 0 and of the imported models,
from the NodeSet Definition with the fields of the supertypes (Part 3 §5.8.3,
Part 6 §F.12); see docs/server-guide.md. GeneralModelChangeEvents for the
nodes that have a NodeVersion, with the NodeVersion maintained, and
SemanticChangeEvents with the SemanticsChanged bit (Part 3 §9.32, §9.33).
NamespaceMetadata Objects for every namespace of a NodeNameSpace, from the
NodeSet Models, and DefaultRolePermissions and DefaultAccessRestrictions
applied to the nodes without their own (Part 3 §5.2.9, §5.2.11; Part 5
§6.3.13; Part 6 §F.2).

Also in v1.43.0: the client decodes the Structures and Unions it has no Go
type for from that Attribute, opt in (`opcua.DynamicTypeDecoding`), with
the DataTypes kept by namespace URI; see docs/client-guide.md. Not done: a
DataTypeDictionary (Part 5 Annex D) and ledger rows against an independent
server. JSON bodies (Part 6 §5.4.6 to §5.4.8) are decoded as well.

Also in v1.43.0: the client session keep-alive. A connected client reads
the ServerStatus State after half the revised session timeout without a
request (`SessionKeepAlive`, Part 4 §5.7.2.1 and §6.7), and a keep-alive
without response is a lost connection; see docs/client-guide.md.

Also in v1.43.0: the managed RoleSet of OPC 10000-18, opt in
(`server.WithRoleManagement`). AddRole and RemoveRole (§4.2.2, §4.2.3),
the Role Methods AddIdentity to RemoveEndpoint (§4.4.5 to §4.4.10) and the
Properties of the roles (§4.4.1), with the roles granted at ActivateSession
next to those of the RoleMapper and re-evaluated for the active sessions on
every change; the client package `rolemgmt`; see docs/server-guide.md and
docs/client-guide.md. Persisted with `server.WithRoleSetStore` (below). Not done:
ledger rows against an independent stack. CustomConfiguration (§4.4.1, Optional)
is TRUE with a RoleMapper; a role with vendor-specific options of its own is not
required (Table 6).

## Phase 4: durable administration

One persistence package for the server, PubSub and UAFX, from
`uafx/fxstore` (Store, Batch, Domain):

- a file store for push certificate management, with an ApplyChanges that is
  atomic in the store too: done in v1.43.0. `server/pushstore` writes each
  ApplyChanges and ResetToServerDefaults in one `fxstore.Domain.Apply`,
  `server.New` restores it, and a failed ApplyChanges applies nothing and
  discards its transaction (Part 12 §7.10.2); the persistence package stays
  at `uafx/fxstore` (docs/architecture.md, Persistence);
- persistence of the PubSub configuration of the server, with NotPersisted
  (Part 14 §9.1.2), for the Go API, the configuration Methods and the
  configuration file: done in v1.43.0. `server.WithPubSubStore` with
  `server/pubsubstore` writes each change of any of them in one
  `fxstore.Domain.Apply` and restores it when the server starts; a write
  that fails undoes the change (`Bad_InternalError`). The components
  EstablishConnections creates stay with `uafx/fxserver`
  (`server.PubSubComponentOwner`; docs/architecture.md, Persistence);
- persistence of the managed RoleSet (`server.WithRoleManagement`): the
  roles AddRole added and the Identities, Applications and Endpoints of
  every role, kept in memory since v1.43.0: done in v1.43.0.
  `server.WithRoleSetStore` with `server/rolestore` writes each change in
  one `fxstore.Domain.Apply` after it succeeded and restores the roles,
  their NodeIds and namespaces by URI, when the server starts; a write that
  fails changes nothing (`Bad_InternalError`);
- restart, failed commit and concurrent change tests through each entry
  point: done in v1.43.0. Push certificate management:
  `TestGDSPush_FileStoreRestart`, `…FailedCommit`, `…Concurrent`
  (`conformance/certmgmt`), every Method over the wire on a FileStore.
  PubSub: `TestPubSubStoreRestart`, `…FailedCommit`, `…Concurrent`
  (`server`), the Methods, CloseAndUpdate, UpdatePubSubConfiguration,
  ChangePubSubConfiguration and PersistPubSubConfiguration, and
  `TestPubSub_ConfigurationStoreRestart` (`conformance/pubsub`). RoleSet:
  `TestRoleSet_StoreRestart`, `…FailedCommit`, `…Concurrent`
  (`conformance/security`) and `TestRoleSetStore*` (`server`).

Done in v1.43.0: all four items.

## Phase 5: profiles and evidence

A profile, conformance unit and test inventory, from which the server
computes ServerProfileArray. First targets: Micro Embedded Device 2025 Server
and Standard UA Client 2025, then the Part 14 UDP UADP Periodic Fixed
publisher and subscriber.

Progress (v1.43.0): the inventory exists for the two first targets
([profiles.md](profiles.md)). `internal/profiles` reads the Profiles from a
pinned export of the Released UACore 1.05 profile group of the OPC
Foundation profile database, expands each target through the Profiles it
includes and maps every ConformanceUnit, mandatory or optional, to tests and
verified rows of the interop ledgers, as evidenced, partial or missing;
`make gen` renders the report and the default ServerProfileArray, and
`go test ./internal/profiles` fails on a test that no longer exists or a
ConformanceUnit without an entry. The first slice left Micro Embedded Device
2025 Server with 16 of 30 mandatory ConformanceUnits evidenced, 10 partial
and 4 missing.

The second slice (v1.43.0) closed 11 of those mandatory server gaps, each
with tests:

- AccessLevel, UserAccessLevel, Historizing and AccessLevelEx on every
  Variable, and WriteFullArrayOnly (Address Space Base, Atomicity and Full
  Array Only); later also NoSubDataTypes, NonVolatile and Constant.
- ServerArray, ServiceLevel and RedundancySupport (Core Structure 2).
- MaxArrayLength, MaxStringLength, MaxByteStringLength,
  MaxMonitoredItemsQueueSize and the ModellingRules and AggregateFunctions
  Folders (Server Capabilities 2, MaxMonitoredItemsQueueSize and
  Subscriptions).
- The profileUris filter (Get Endpoints).
- The requestHandle of every ServiceFault and the timeoutHint of Publish
  (Session General Service Behaviour).
- The capacities and time synchronization documentation (Core Capacities,
  Time Sync - Support).

That left 27 of 30 evidenced and 3 partial. The third slice (v1.43.0) closed
those three, each with tests:

- Sessions served in parallel (Session Multiple): a request that waits for
  the application holds up its session only.
- A default certificate, `server.WithDefaultCertificate` (Security Default
  ApplicationInstance Certificate).
- The SemanticsChanged bit for a value from a data source, announced with
  `Server.ChangeNotification` (SemanticChange Bit).

The server Profile now has 30 of 30 evidenced and is the default
ServerProfileArray, for a configuration with an opc.tcp endpoint, a
certificate and a SecurityPolicy other than None, parallel sessions and model
change events.

Client slice (v1.43.0): the client keeps one Publish request per
Subscription and one more outstanding (at most `MaxPublishRequests`, fewer
after Bad_TooManyPublishRequests), fills a sequence number gap in a live
session with Republish, splits the requests of every service by the
OperationLimits of the server, and documents its capacities and time
synchronization ([client-guide.md](client-guide.md#capacities)); tests show
case-sensitive NodeIds and BrowseNames, a DerivedSignatureKeyLength of 0 for
SecurityPolicy None and a client against a server without type nodes.

Discovery and fallback slice (v1.43.0): `WatchServers` and `WatchEndpoints`
(Discovery Client Find Servers Dynamic and Get Endpoints Dynamic) and
`Client.WatchValues` (Subscription Client Fallback), all opt in.

Client security slice (v1.43.0): `TrustList` and `Client.SetTrustList`, the
whole pulled trust list with its revocation lists (Pull Model for Global
Certificate and TrustList Management), and `OnUntrustedCertificate` and
`InsecureAcceptAnyValidCertificate` (Security Administration), opt in. Client
and server validate the certificate of the peer again at every renewal of the
SecurityToken, with the trust list of that time (OPC 10000-4 §6.1.7), and at
that rate for the sessions of opc.https, which have none.

Obsolete security policies (v1.43.0): Basic128Rsa15 and Basic256 are refused
by a client unless `AllowObsoleteSecurityPolicies` names them (Security Policy
Required).

Client default certificate (v1.43.0): `WithDefaultCertificate` (Security
Default ApplicationInstance Certificate). All 48 mandatory units of Standard
UA Client 2025 are evidenced, 41 of its optional ones. A client has no
ServerProfileArray, so nothing is announced on the wire; nothing is certified
by the OPC Foundation.

Limits slice (v1.43.0): the claim of the server depends on the limits it is
configured with (sessions, continuation points, operation limits, Publish
requests, monitored items), and ServerCapabilities.ConformanceUnits lists the
evidenced units the configuration provides (`WithConformanceUnits` replaces
the list), see [server-guide.md](server-guide.md).

PubSub inventory (v1.43.0): the Publisher and the Subscriber UDP UADP Periodic
Fixed 2022 Profile of Part 14, which the pinned export contains, are targets
of the inventory, with the roles publisher and subscriber. 13 of 14
mandatory units of the Publisher and 14 of 15 of the Subscriber are evidenced,
the others are partial, so neither Profile is. A server does not list them: its
ServerProfileArray and ConformanceUnits hold the units of the Server category.

Fixed layout (v1.43.0): the DataSetOrderings, several DataSetMessages without
PayloadHeader, and the ConfiguredSize, NetworkMessageNumber, DataSetOffset and
GroupVersion of writers and readers, see "Distribution and fixed layout" of
[pubsub.md](pubsub.md).

RawData and timing (v1.43.0): the padding, default values and restrictions of
RawData, reserved bits, PublisherIds by DataType, SamplingOffset and
PublishingOffset in aligned PublishingIntervals, the DataSetClassId of a reader
and the HeaderLayoutUri, see "RawData" and "Timing in the PublishingInterval" of
[pubsub.md](pubsub.md).

UDP addresses (v1.43.0): the default port, broadcast and the Address of a
WriterGroup and of a DataSetReader, see "UDP addresses" and "Datagram QoS" of
[pubsub.md](pubsub.md).

Announcements (v1.43.0): those of changes, the cyclic DataSetWriter
configurations and PubSubConnections, the probe of a reader once it receives messages, and the
PubSubConnections of a Publisher for a Subscriber that asks for them
(`DiscoverConnections`), see "UADP discovery" of [pubsub.md](pubsub.md).

GroupVersion (v1.43.0): it follows the layout of the WriterGroup (Part 14
§6.3.1.1.2), one value in its MessageSettings for the wire, the address space,
the PubSubConfiguration file, the announcements, the store and the UAFX records,
and is published only once the store has it, with the layout it is of where the
stored configuration does not tell it. A restart that ends with the layout that was
published last keeps it, and a WriterGroup that was removed and is added after a
restart has a greater one, see "Distribution and fixed layout" of
[pubsub.md](pubsub.md) and the PubSub configuration persistence of
[server-guide.md](server-guide.md#pubsub-configuration-persistence).

PubSub persistence (v1.43.0, §9.1.2): the initial configuration is stored before
anything communicates, a ConfigurationVersion (§9.1.3.2) stays exact across a
restart of an unchanged configuration, and one that is exhausted, or an SKS that does
not store its part, leaves the original configuration, store and version. The version
follows direct changes and the Methods of the SKS too (§6.2.12.4).

No ledger row of its own for the GroupVersion: the field of the GroupHeader is verified
with open62541 1.5.10 and UA-.NETStandard 2.0.1, both ways, in `pubsub.uadp.codec` (the
case `group-header-group-version`). That it follows the layout is not: the publisher of
the open62541 adapter sends the GroupVersion it is configured with and resets fixed
layouts, its readers do not compare it, the .NET adapter has it in the codec only, and the
other pinned peers of opcua-interop v0.22.1 have no PubSub or do not wire it. A peer whose
publisher changes it with the layout, or whose reader refuses another one, is needed.

Ledger rows (v1.43.0): the inventory cites rows of all five interop ledgers, not of
`interop/coverage.json` only, which gives 19 evidenced units the rows of a capability that
was verified already. 18 new capabilities cover 21 units more, with tests against the
peers of opcua-interop v0.22.1 that can exercise them (`interop/units_peer_test.go`,
`interop/units_c2peer_test.go`). Their rows are `verified`, and the inventory
cites them:

- server: Server Capabilities 2, MaxMonitoredItemsQueueSize and Subscriptions, Session
  Multiple, SemanticChange Bit, Address Space Full Array Only, Subscription Publish Basic,
  Security Role Server Authorization, Security Default ApplicationInstance Certificate.
- client: Get Endpoints Basic, Find Servers with URI, Find Servers Dynamic, Session Client
  KeepAlive, Read Complex, Monitor Complex Value, Monitor by Index, Subscription Multiple
  and Publish Multiple, GetMonitoredItems, ResendData, NodeId IdTypes.

Of the other evidenced units, these are what no adapter of v0.22.1 is known to exercise:

- Server: no adapter reads an Attribute other than the Value (Atomicity, NonVolatile and
  Constant, the OptionSet and AddIn parts of the model), activates a Session again with
  another user (Session Change User), asks for returnDiagnostics (Base Services
  Diagnostics), sends more Publish requests than the server
  queues (PublishRequest Queue Overflow), or shows the ResponseHeader (Session General
  Service Behaviour).
- Client: the fixture of the adapter servers has no String or ByteString with an
  IndexRange contract, Structure with a DataTypeDefinition of its own, Structure argument,
  optional argument or dictionary entry, and no option for small OperationLimits, one
  Session, a changing set of endpoints or a server that loses its MonitoredItems
  (Honour Operation Limits, Single Session, Get Endpoints Dynamic, Renew NodeIds,
  Subscription Fallback).
- PubSub: the adapters have no DataSetOrdering, periodic announcements, probe of a reader,
  changed DataSet or Parameters Methods.
- The Documentation and Time Sync units are documents, which no peer tests. Type
  Pre-Knowledge and the client's Atomicity and Full Array Only are what a client does not
  send.

Ledger rows of the units a peer can exercise (v1.43.0): 9 more capabilities, with tests
against the peers of opcua-interop v0.22.1 (`interop/units_model_peer_test.go`,
`interop/units_c2peer_test.go`, `interop/pubsub_codec_peer_test.go`). Their rows are
`verified`, and the inventory cites them:

- server, with all six peer clients (asyncua with Engineering Units and Fixed
  SamplingInterval since the adapter of v0.21.0, rows `test-not-run` until the Interop
  workflow has passed): Core Views Folder, Locations Object, Namespace
  Metadata, Engineering Units, Estimated Return Time, Fixed SamplingInterval, and the type
  hierarchy of Custom Type System. The peers but async-opcua also show the fields of the
  structures they decoded, which the tests compare. No adapter follows HasEncoding, so its
  Encoding Objects are not exercised.
- client, with all six peer servers: Security Default ApplicationInstance Certificate.
- Publisher and Subscriber, with the codecs of open62541 and UA-.NETStandard: Periodic
  Fixed Settings without security, as bytes. The codecs have no keys, so the variants of
  the layout for integrity and confidentiality are not exercised, and no pinned peer runs
  the layout: the publisher of the open62541 adapter resets it.

Two rows were wrong: `discovery.endpoints` of the Go client named tests that only connect,
and the GDS test logged the result of QueryServers without asserting it.

Next slice: adapter commands of opcua-interop for the units no peer exercises.

## Phase 6: UAFX Part 84

On the persistence of phase 4: SecurityKeyServer of the ConnectionManager
wired to `pubsub/sks`, ConnectionManager and AutomationComponent logs,
publisher QoS, ConfigurationData and VariableStorage persisted. See the
limits in [uafx.md](uafx.md#limits).

Progress (v1.43.0): the SecurityKeyServer of the ConnectionManager is wired
to `pubsub/sks` with the pull model (Part 81 §6.7.3.2, §6.7.3.3, E.5):
`fxcm.Options.SecurityKeyServer` (`RemoteSKS`, `LocalSKS`) adds and removes
the SecurityGroups of a set, kept as `sks/` records of the Store, and names
the SKS in the SecurityKeyServices; `fxserver.ConnectionOptions.SecurityKeys`
(`sks.Puller`, `sks.EndpointDialer`) pulls the keys on the
AutomationComponents. With UsePushModel it adds the PubSubKeyPushTargets of a
set and connects their SecurityGroups (`fxcm.SecurityKeyPushServer`, `push/`
records; OPC 10000-14 §8.6, §8.7). No ledger row (no peer of opcua-interop implements UAFX). The push model
of the SKS itself is done (OPC 10000-14 §8.6, §8.7): `security.KeyPusher`,
`sks.PushDialer` and the KeyPushTargets of the address space
(`server.SKSKeyPusher`), InvalidateKeys and ForceKeyRotation (§8.4.2,
§8.4.3), which push too, the SecurityGroupFolder Methods (§8.5.4, §8.5.5),
and the check of the target that the caller is the SKS of its
SecurityKeyServices (§9.1.3.3). CloseAndUpdate changes the SecurityGroups,
PubSubKeyPushTargets, DefaultSecurityKeyServices and ConfigurationProperties
(§6.2.12, §8.6.2, §9.1.3.7.6) and updates the ConfigurationVersion, with the
RolePermissions and properties of both (§6.2.12.2, §6.2.12.3, §8.3.2). Not
done: the Force key reset bit of a Publisher (§7.2.4.4.2; a Subscriber fetches keys for it); no
ledger row. SupportedSecurityPolicyUris
(§8.5.1), the limits and defaults of AddSecurityGroup (§8.5.2), and
SecurityGroups and push targets that survive a restart, without their keys
(`pubsub/sksstore`), are done. The
AutomationComponentLog and the ConnectionManagerLog (Part 81 §6.2.2, §6.7.2;
OPC 10000-26 §5): `fxserver.ConnectionOptions.Log` and
`fxserver.ConnectionManagerOptions.Log` add the LogObjects with GetRecords,
fed by the calls, cleanups, runs, transitions and writes; the Manager passes
a SpanContext with its calls (`fxcm.Options.TraceCalls`), so that the
records of the AutomationComponents follow those of the ConnectionManager;
the client reads them with `uafx.ReadLog`. `fxserver.LogOptions.Store`
persists the records (OPC 10000-26 §5.1; the ConformanceUnit LogObject
Persistent Storage of the Logging Facets of Part 84 Tables 20 and 48); the
facets have tests of the repository only and are not claimed.
MaxStorageDuration, the
LogOverflowEventType event and the records of monitored state changes
(Part 81 §6.8.2) are done, and so are the AuditClientUpdateMethodResultEventType
events of the calls of the ConnectionManager (§6.7.3.2) and its
CloseConnectionErrorEventType events (§8.11).
ConfigurationData and VariableStorage are persisted (Part 81 §5.4, §6.4.6,
§6.2.4.3.7): with a Store, the ConfigurationData folder of every
FunctionalEntity has SetStoredVariables, ClearStoredVariables and
ListStoredVariables; SetConfigurationDataCmd of a persistent endpoint
stores the Variables it writes; the values are `sv/` records of the Store,
one Apply per change, applied again by `EnableConnections`; the client
calls them with `uafx.SetStoredVariables`, `uafx.ClearStoredVariables` and
`uafx.ListStoredVariables`. The ConformanceUnit "UAFX
ConfigurationDataFolder VariableStorage" (Part 84 Table 6: "Supports the
SetStoredVariables, ClearStoredVariables, and ListStoredVariables Methods of
ConfigurationDataFolderType"), optional in its Facet, is not claimed. No
Method or result is missing for it; what is: a test against an independent
AutomationComponent or ConnectionManager (the Methods have tests of this
repository only), and Part 84 units in the inventory the ConformanceUnits
Property is computed from (internal/profiles, OPC 10000-7 only; an
application names them with `server.WithConformanceUnits`). It also depends on
the application: a configuration Variable without a node of the server (a
MapNamespace) is `Bad_NotSupported`, which Table 52 has for a non-volatile one
only, and one with a ValueWriter needs `ConnectionOptions.ApplyStoredValue`
for "shall apply the stored values ... after a power cycle" (§6.4.6.3). A
record of a Variable that is gone stays until `Connections.Discard`, and
`ConnectionOptions.ApplyStoredValue` takes the stored value of a Variable
with a ValueWriter.
Datagram QoS: validation of the QoS configuration of both sides; QoS
delivery is not implemented (best effort only). The Qos of a flow and the
ReceiveQos of its SubscriberConfigurations are Variables of the
ConnectionManager and reflected onto the PubSub configuration (Part 81
§6.13.3.2, §6.13.3.3, E.6.2, E.6.5).
The PubSub runtime checks the datagram QoS of WriterGroups, DataSetReaders
and PubSubConnections (OPC 10000-14 §6.4.1.1.1, §6.4.1.2.5, §6.4.1.2.6,
§6.4.1.3.5, §6.4.1.3.6, §6.4.1.6.2, §6.4.1.6.3) and refuses what it cannot
provide, which without a PriorityMappingTable is every QosCategory
(§5.4.6.4).
SetCommunicationConfigurationCmd checks the WriterGroup of a publishing
endpoint against the SupportedQos of the PublisherCapabilities of the
AutomationComponent, its FunctionalEntities and their OutputData, and the
DataSetReader of a subscribing endpoint against those of the
SubscriberCapabilities and the InputData, and refuses a QoS they lack with
`Bad_ConfigurationError` before anything is applied (Part 81 §6.2.4.3.9.2,
§6.2.7, §6.2.8, §6.4.2, §6.4.4, §6.4.5).

TransportSettings are checked in one place for the five levels, and what the
runtime does not execute is refused
([pubsub.md](pubsub.md#transportsettings)).

The other ExtensionObjects of the PubSub configuration are told apart in the
same way: MessageSettings, SubscribedDataSet, DataSetSource, the Addresses and
the DiscoveryAddress
([pubsub.md](pubsub.md#other-extensionobjects)), and what fxcm compares for
adoption. ResourceUri and AuthenticationProfileUri of a broker are checked
([pubsub.md](pubsub.md#credentials-of-a-broker)) and select a KeyCredential of
the server (`server.WithKeyCredentials`, OPC 10000-14 §6.4.2.2, OPC 10000-12
§8.6.5), also that of an SKS with a user name (§6.2.5.4,
`sks.EndpointDialer.KeyCredentials`), and those of single queues, also of
Actions (§6.4.2.3 to §6.4.2.6). The push model of KeyCredentials (OPC 10000-12 §8.6) is
`server.WithManagedKeyCredentials`, with GetEncryptingKey (§8.6.6) and encrypted
secrets (§8.6.7).

Follow-up: investigate starting a server with only the affected PubSub
components in the Error state. Part 14 §5.4.6.4 prohibits the communication
that cannot be established; it does not require the unrelated functionality
of the server to be unavailable, as it is when the configuration of
`server.WithPubSub` or `server.WithPubSubStore` is refused.

Not done after that: priority on the wire (a
PriorityMappingTable of OPC 10000-22 mapping PriorityLabels to DSCP or
PCP).

## Release housekeeping

- v1.43.0: the section in RELEASE.md carries `**Status:** draft`, which docsync
  (v0.6.1) accepts without a time limit and the Release workflow (otfabric/.github
  v3.9.0) refuses to publish. The PR that finalizes the notes removes the line;
  the version is then to be tagged within a day of its merge.

## Access control follow-up

- The mandatory roles of a session (Part 3 §4.9.1, Part 18 §4.3), Anonymous,
  AuthenticatedUser and TrustedApplication, assigned by the server whatever the
  RoleMapper returns: done in v1.43.0.
- Audit of the access control of the server, and enforcement of the
  RolePermissions and AccessRestrictions of the normative NodeSets (Part 3
  §5.2.9, Part 6 §F.2, §F.3) under every `AccessController`: done in v1.43.0. A
  node without RolePermissions in a namespace without default ones stays up to
  the `AccessController`.

## Later, on demand

OpenAPI mapping (Part 6 Annex G), Parts 82 and 83, TSN, AMQP over
WebSockets, generation of the service types from Opc.Ua.NodeSet2.Services.xml
instead of Opc.Ua.Types.bsd (with the BSD output as the oracle).
