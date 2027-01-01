# Upgrading

What to check before an upgrade, by what you run. [RELEASE.md](../RELEASE.md) has every
change with the Part and clause it follows; this page has the changes that stop a
working installation, and what to do about them.

The library stays on v1. Corrections towards the specification and secure defaults are
in minor releases, and most have no option to restore the behaviour before.

## To v1.98.0

| Change | What to do |
|---|---|
| client: with a `RetryPolicy`, a request that changes something at the server is not sent again when the server may have carried it out; it fails with an error that matches `errors.ErrOutcomeUnknown` and, as before, its cause | Look at the server before you repeat it ([ERRORS.md](../ERRORS.md)); compare errors with `errors.Is`, not `==`. `RetryUnknownOutcome(true)` sends it again as before |
| monitor: `Unsubscribe` waits, up to its context, until the `MsgHandler` has returned | Do not hold a lock that the handler takes; or `NodeMonitor.SetUnsubscribeWait(false)` |
| server: `opcua+uajson` connections have a share for each source, 125 of 1000 | `WithMaxConnectionsPerSource`, as for the other transports |
| pubsub: DataSets with large values of any type count against the 16 MiB that wait for a DataSetHandler or TargetWriter; the streams of a reader without filters keep values of 64 MiB | Filter on PublisherId, WriterGroupId and DataSetWriterId; watch `Counters.DataSetsDropped` and `TargetWriteErrors` |
| server: the clients of one address have together a quarter of the Subscriptions (256), MonitoredItems (25000), memory of the Subscriptions (768 MiB) and of the continuation points (32 MiB) of the server, or what one Session may have if that is more, up to half; and of the handles of a file (8 of 32) | With many clients behind one address (a gateway, address translation, tests on 127.0.0.1) set `WithMaxSubscriptionsPerSource`, `WithMaxMonitoredItemsPerSource`, `WithMaxQueuedBytesPerSource`, `WithMaxContinuationPointBytesPerSource` and `FileConfig.MaxHandlesPerSource`; the limit of the server or more lifts them |
| server: a request counts in `WithMaxRequestBytesInFlight` before it is decoded, with up to 256 bytes for each of its bytes; the bytes of `opc.https` and `opcua+uajson` are shared by network address, and an `opc.https` request without memory for 10 s gets the HTTP status 503 | Nothing with the default of 1 GiB; raise a small limit of your own if `request_backpressure` grows |
| server: `Start` during a `Close` waits for it, up to its context (before, it returned nil and left a server that did not work); a second `Close` waits for the first | Do not call `Close` from a function that the server calls while it closes (a SessionEndGuard); give `Start` a context with a deadline where it must not wait |

## To v1.96.0

- A `KeyPusherConfig.OnError` that relied on being called in order with the
  `OnChange` functions: they now run on goroutines of their own. Read
  `KeyPusher.DroppedErrors` for the failures not reported.
- An EventSource of your own for PublishedEvents can implement
  `pubsub.AuditEventSource` to keep room for its audit events; without it every
  event is ordinary and the queue holds 1000, as before, and the losses are now
  counted (`PubSub.PublishedEventsDropped`). With the server's EventSource events
  that are not audit events take at most 750 places.
- With an AccessController or Guards deciding on events, a subscription flooded
  with events that are not audit events overflows at 768 waiting events, not 1024.

## To v1.95.0

| Change | What to do |
|---|---|
| server: a NameSpace of the application is asked by the server's own code on a goroutine of the server, at most 16 calls at a time and 5 s each | Answer from memory; a NameSpace must not wait for the client, the server or the runtime |
| server: `AddNamespace` returns -1 for a NameSpace whose `Name`, `SetID` or `ID` does not answer in 5 s, panics or ends its goroutine | Check the index it returns |
| server: a value function of the application is called by the server's own code with a limit of one second; a panic is a Bad_InternalError value | Keep value functions fast; serve slow values from memory and update them with `SetAttribute` |
| server: samples of a NameSpace or value function of the application are taken on a stage of their subscription | A test reads what such an item reported once it is reported (`require.Eventually`) |
| server: a `RegisterHandler` Handler runs without the lock of the request order, so other requests of the session may run meanwhile, and must return a non-nil pointer to a Response of package ua | Order what the Handler shares with other requests yourself; return the ua Response of the service |
| server: `Close` waits for a ValueWriter, and for the close of a file's content, at most 5 s | A ValueWriter returns when its context ends |

## To v1.94.0

| Change | What to do |
|---|---|
| gds/gdsserver: `Config.SelfAdmin` is asked without the lock of the GDS, and its yes is ignored when the application changed meanwhile | Nothing; a SelfAdmin may now call the GDS |
| pubsub/security: the keys of a KeyService come from a key source seeded from `WithRandom`; a failing source fails key generation from the next seed on | A test that makes the source fail expects the failure at the next seed |
| server: a `WithAlarmClock` Clock is read when the server is entered and its timers are started after the locks | A test clock sees its timers once the call that starts them returns; a timer started late is due at the time it was meant for |
| server: `ServerMetrics` and `SessionEndGuard`s are called after the request or session end, on a goroutine of the server | A test reads what they recorded once the call is reported (`require.Eventually`); watch `Server.MetricsDropped` |
| server: a `ClientCertificateValidator` that does not decide within the authorization limit (5 s) refuses the channel | Keep validators fast; fetch revocation data ahead of time |
| uafx/fxserver: `OnStoreError` is called after the write, on a goroutine of the store | Nothing, unless a test reads what it recorded at once |
| pubsub: a `KeySource` of the application that does not answer within one second fails the message | Answer from memory; fetch keys ahead of time, as `sks.KeySource` does |
| pubsub/security, pubsub/sks: `KeyPusher`, `KeySource` and `Puller` observers are called on a goroutine of their own; `Close` waits at most 10 s in all and returns `ErrCloseTimeout` also for an observer that does not return | Read what they recorded once it is reported; handle `ErrCloseTimeout`; never call `Close` from an observer; watch `ObserverPanics` |
| `PrivateKeySigner`, `server.ApplicationIdentity` and `PushManagement` ask a custom `crypto.Signer` for its public key once, when the option is built | Connect an HSM key before building the option; one that has no public key yet is asked where it is used |
| pubsub: a `WithKeySourceLookup` of the application that does not answer within one second finds no source | Answer from memory |
| server: an AccessController asked for sampling or publishing that does not decide within 5 s denies the item | Keep AccessControllers fast; answer from memory |
| ua, pubsub: a `BinaryEncoder`, `BinaryDecoder`, `DataTypeEncodings` or `WithDynamicTypes` function of the application that does not return within one second fails the encoding or decoding | Keep codec code pure and fast; it must not wait for the client, the server or the runtime |
| pubsub: `EventSource.SubscribeEvents` is called after `Start` or `AddDataSetWriter` returns | Events published before the subscription is made are not seen; wait for the subscription in tests |
| uafx/fxstore: `DomainOptions.Rand` is read by `OpenDomain` only | A source that fails makes `OpenDomain` fail, not a write |

## To v1.93.0

| Change | What to do |
|---|---|
| uasc: a custom `crypto.Signer` (an HSM) signs an OpenSecureChannel within the RequestTimeout, one call at a time, and its signature is verified with the certificate | A signer slower than the RequestTimeout raises it; a signer whose key does not belong to the certificate fails the opening |
| uafx: the Observers of an `fxcm.Manager` receive the Events on a goroutine of the Manager, after the call that reported them returned | Call `Manager.FlushObservers` before you read what an Observer collected; an Observer no longer needs to be safe for concurrent calls |
| uacp: a `net.Dialer` whose `Control` function blocks no longer holds up a dial beyond its context, `Timeout` and `Deadline`; at most 4 dials given up wait for it | A `Control` function that blocks gets Bad_ResourceUnavailable for further dials until it returns |
| uafx: an `fxcm.Manager` drops the Events its Observers do not take in time, for all of them | Keep Observers fast; `fxserver.ConnectionManager` synchronizes its sets again by itself |
| uasc: the errors of an OpenSecureChannel signature wrap their cause besides Bad_SecurityChecksFailed | Compare them with `errors.Is`, not `==` |
| uacp: with several callers of `ReverseListener.Accept` that want the same connection, the first to look at it takes it | Nothing, unless the order of waiting callers mattered; give each caller a match of its own |
| client: with the default `DeliveryBlock` a subscription whose consumer does not keep up no longer holds up the client; its publishing is suspended on the server, and its delivery fails (the subscription is deleted) if its queue fills nevertheless. `DeliveryQueueSize` with `DeliveryBlock` is a number of NotificationMessages, larger than the headroom, each up to `MaxNotificationsPerPublish` notifications (set it to bound the memory) | Read the channel promptly, or watch `Subscription.DeliveryState` or `WithDeliveryHandler` and create a failed subscription again |
| client: `LoadDataTypes`, `DecodeExtensionObjects` and an ActivateSession (change of identity, token renewal) wait for another one in progress only until their context ends, with the error of the context | Give the call a context with the time it may wait; repeat it |
| client: a decoding without resolution (the publish loop during a recovery) keeps the values of DataTypes not resolved yet undecoded (`Bad_DataTypeIdUnknown`) instead of failing with `Bad_ResourceUnavailable` | Decode them later with `DecodeExtensionObjects`, as before |
| client: `Subscription.Cancel` during a recreation of the subscription returns at once; the recreation deletes the subscription it made and fails | Nothing |
| client: the state, recovery and server-state handlers and the ConnStateChan run on a goroutine of their own that the client does not wait for (Connect and Close wait at most 10 s); a full queue keeps the latest state and drops other events | Do not rely on a handler having run before the client goes on; a handler that must stop the client calls `Close` |
| client: the `OnUntrustedCertificate` handler is waited for at most `UntrustedCertificateWait` (default 30 s), then the certificate is refused with `Bad_Timeout` | A handler that asks a person sets `UntrustedCertificateWait` to the time it needs |

## To v1.92.0

| Change | What to do |
|---|---|
| uafx/fxstore: a `Domain` write that waits for another one whose `Store.Apply` runs ends its wait with its context, and after `DomainOptions.Wait` (default 10 s) with `ErrBusy` (not committed) instead of waiting without bound; a `Require` that ends its wait is owed (`ErrFenced`) | Repeat an `Apply`; run `Settle` after a `Require` that returns `ErrFenced`, as before |
| uafx/fxserver: a connection Method (EstablishConnections, CloseConnections, the storage, Lock and ControlGroup Methods) waits for another one at most the new `ConnectionOptions.CallWait` (default 10 s): `Bad_ServerTooBusy`, or `Bad_Timeout` when its context ends; `RetryRestore` and `Discard` return `ErrBusy` or the context's error; `Connections.Close` waits `CallWait`, then returns `ErrBusy` | Repeat the call; after a `Close` that returns `ErrBusy`, close the Store only once the call in progress returned |
| uafx/fxserver: a write of the store waits for another one at most `StoreTimeout`, then is not made (`Bad_ResourceUnavailable`); the readers (`Persistence`, the reservation of PubSub identifiers) no longer wait for the store | Repeat the call |
| uafx/fxstore: a `Domain` no longer waits for `Store.Apply` or `Store.Load` after the context of the call ended: the write has an unknown outcome (the domain is fenced) and the call keeps running; the next writes and `Settle` wait for it at most `DomainOptions.Wait` (`ErrBusy`); a call whose context already ended is not made (not committed). The Batch an `Apply` takes is copied | A Store that honours its context behaves as before; settle the domain as after any unknown outcome |
| uafx/fxcm: a write of the store waits for another one at most `StoreTimeout`, then is not made (`fxstore.ErrBusy`, not committed); `Manager.StoreStatus` and the checks of a set no longer wait for the store | Repeat the operation |

## To v1.91.0

| Change | What to do |
|---|---|
| gds/gdsserver: while a change writes the Store, another change waits at most `Config.StoreWait` (default 10 s) and then fails with Bad_ServerTooBusy (`ErrStoreBusy` from `ApproveRequest`) instead of waiting without bound; the Store is called without the locks of the GDS and of the server | Repeat the change, or raise `Config.StoreWait` for a Store that writes for longer |
| gds/gdsserver: FinishRequest succeeds once the application with the certificate is stored, also when the deletion of the request fails (it is made again later); `IssuedCertificate.RequestID` records the request | A custom Store keeps the new field |

## To v1.90.0

| Change | What to do |
|---|---|
| server: a change or check of the PubSub configuration waits for another that holds the PubSub transaction (its store write, its hook) at most `WithStoreWait` (default 10 s), then fails with `server.ErrStoreBusy` (Bad_ServerTooBusy over the wire, where an ended context still gives Bad_Timeout) instead of waiting without bound | Repeat the change, or raise `WithStoreWait` for a store that writes for longer |
| server: `Close` waits for a write of the PubSub store in the background at most `WithStoreWait` | None |

## To v1.89.0

| Change | What to do |
|---|---|
| server: while the Push Management Store writes a change, the other changes of Push Management fail with Bad_ServerTooBusy (`SetGroupTrustList` returns it) instead of waiting for the write; a Store that calls the server's push Methods no longer deadlocks | Repeat the change |

## To v1.88.0

| Change | What to do |
|---|---|
| server: a change of the RoleSet waits at most `WithStoreWait` (default 10 s) for another whose `RoleSetStore` write runs, then fails with `server.ErrStoreBusy` (Bad_ServerTooBusy); before it waited without bound, and a store that called the RoleSet deadlocked | Repeat the change; set `WithStoreWait` for slow stores. A `RoleSetStore` must not change the RoleSet |

## To v1.87.0

| Change | What to do |
|---|---|
| pubsub/security: KeyPusher changes wait at most `WithStoreWait` of the KeyService for a change whose `PushTargetStore` write is in flight, then fail with `ErrStoreBusy` (Bad_ServerTooBusy); before they waited for the lock | Repeat the change; set `WithStoreWait` for slow stores. A `PushTargetStore` must not call the KeyPusher |
| pubsub/security: a SecurityGroup removed while a change of the push targets is written is disconnected after `WithStoreWait`; the store holds the connection until the next write | Call `SettleUpdate` with the KeyPusher, or make the next change |

## To v1.86.0

| Change | What to do |
|---|---|
| pubsub/security: `InvalidateKeys`, `RemoveSecurityGroup` and the removals, replacements and key-invalidating modifications of `UpdateConfiguration` withdraw the keys before the store is written; while it runs and after it failed, `GetSecurityKeys` and a `KeySource` of the group fail with `ErrKeysWithdrawn` (wraps `ErrNoKeys`, Bad_InvalidState) instead of handing out the old keys | Repeat a failed `InvalidateKeys`, removal or update; the group has keys again once one is written. `ForceKeyRotation` of such a group fails with `ErrKeysWithdrawn`: call `InvalidateKeys` |

## To v1.85.0

| Change | What to do |
|---|---|
| pubsub/security: the KeyService writes its `SecurityGroupStore` without its lock, one change at a time; a change waits at most `WithStoreWait` (default 10 s) for another's write and then fails with `ErrStoreBusy` (Bad_ServerTooBusy), as does a change the store makes; `GetSecurityKeys` and a `KeySource` fail with `ErrStoreBusy` instead of writing when a key change on time needs a new reservation (written in the background) or the group's change is being written past its KeyLifetime | Repeat a change that fails with `ErrStoreBusy`. A store may now read the KeyService (`GetSecurityKeys`, `SecurityGroups`) while it writes |

## To v1.84.0

| Change | What to do |
|---|---|
| pubsub/security: a SecurityGroup created with the id of one removed, while the keys of that one may be held, or one that replaces a SecurityGroup in `UpdateConfiguration`, starts after its reservation instead of at SecurityTokenId 1; the store holds tombstones (`StoredGroup.RemovedUntil`); a removal fails with `ErrSecurityGroupLimit` while as many tombstones as `WithMaxSecurityGroups` have not expired | A `SecurityGroupStore` of the application keeps `RemovedUntil`: one that drops it restores the tombstone as a SecurityGroup without configuration, and `OpenKeyService` fails. An `sksstore` directory with a tombstone is not opened by v1.83.0 and before. Expect a removal refused after many removals within the time the keys are held |

## To v1.83.0

| Change | What to do |
|---|---|
| pubsub/security: a KeyService of `OpenKeyService` stores a reservation of SecurityTokenIds (`StoredGroup.LastTokenID`, 64 after the last key, `WithReservedTokenIDs`) and starts after it, and as many again, at a restart; a key change on time after it writes first and fails when the store refuses; a stored group whose ids would pass a full cycle fails the open (Bad_InvalidState) | Nothing, unless a `SecurityGroupStore` of the application interprets `LastTokenID`: it is the reserved id now. Expect SecurityTokenIds to skip about 128 at each restart |

## To v1.82.0

| Change | What to do |
|---|---|
| pubsub: `Close` waits for the goroutines of the runtime at most `WithCloseTimeout` (10 s) and then returns `ErrCloseTimeout`; goroutines that application code holds up outlive it | A caller of `Close` handles `ErrCloseTimeout` (callbacks may still be running); one whose callbacks or transports take longer on purpose sets `WithCloseTimeout` |

## To v1.81.0

| Change | What to do |
|---|---|
| pubsub: the DataSource is read on a goroutine of its own with a deadline (`WithDataSourceTimeout`, 10 s): a read that does not return in time, or that a cycle finds still running, gives Bad fields (`Counters.DataSourceTimeouts`); one that ends its goroutine no longer puts its writer group in Error | A DataSource that may take longer than 10 s sets `WithDataSourceTimeout`, one with a schedule a timeout below its PublishingInterval; it returns when its context ends |

## To v1.80.0

| Change | What to do |
|---|---|
| pubsub: the TargetWriter (and MirrorWriter) runs on a goroutine of each DataSetReader, with a deadline (`WithTargetWriteTimeout`, 10 s): calls of different readers run concurrently; a call that returns after its deadline fails with `ErrTargetWriteTimeout`; writes that find 64 calls of their reader waiting fail with `ErrTargetWritesBehind`; a TargetWriter that ends its goroutine no longer restarts the connection | A TargetWriter given several readers protects its own state for concurrent calls and returns when its context ends; one that takes longer than 10 s sets `WithTargetWriteTimeout`; a test that checks a write right after a message waits for it |

## To v1.79.0

| Change | What to do |
|---|---|
| pubsub: the DataSetHandlers run on a goroutine of each DataSetReader instead of the receiving goroutine of the transport: the DataSets of different readers are delivered concurrently, and those of a reader whose handlers fall more than 256 DataSets (an estimated 16 MiB) behind are dropped (`Counters.DataSetsDropped`); `Close` drops those that wait; a handler that ends its goroutine no longer restarts the connection | A handler given to several readers protects its own state for concurrent calls; one that needs every DataSet keeps up, or hands them to a queue of its own; a test that checks what a handler received after a message waits for it |

## To v1.78.0

| Change | What to do |
|---|---|
| pubsub: the `FieldMetaDataResolver`, `WithDefaultSecurityKeyServices` and `WithNamespaceArray` are called before the runtime's lock in `New`, `Start`, `FillNamespaces` and the `Add` methods; the resolver gets a copy of each variable, also for a PublishedDataSet that is then refused | The resolver may be asked about a PublishedDataSet the runtime then refuses: one that recorded the variables it was asked about as configured checks the result of `AddPublishedDataSet` instead; one that changed the variable changes the configuration it adds |

## To v1.77.0

| Change | What to do |
|---|---|
| pubsub: a `WithTransportConfig` hook gets a copy of the configuration of the connection, and it and the `WithKeyCredentials` lookups run without the locks of the runtime, for several connections concurrently | A hook that changed the configuration of the connection changes it in the configuration given to `New` or `AddConnection` instead, and sets only the `transport.Config` it is given; a hook or lookup that relied on the lock to serialise its own state uses a mutex of its own |

## To v1.76.0

| Change | What to do |
|---|---|
| server, uafx/fxserver: MonitoredItems of the Nodes of the server and its modules are sampled after the change, on another goroutine; a Node that changes again before is reported once | A client that needs every value of such a Node reads its history or events; an application that waits for the notification of a server Node waits for the Publish, not for the call that changed it |

## To v1.75.0

| Change | What to do |
|---|---|
| server: a Write of a Value, `WriteValue` and `UpdateValue` return `Bad_Timeout` when their context ends while another write of the same Variable runs | A client retries the write; give `WriteValue` and `UpdateValue` a context that lasts as long as they may wait |

## To v1.74.0

| Change | What to do |
|---|---|
| server: the methods of the ServerMetrics of `WithMetrics` are called without the lock of the requests, for different requests concurrently | Make the implementation safe for concurrent use (atomic counters, a mutex of its own) |

## To v1.73.0

| Change | What to do |
|---|---|
| server: CreateCredential, GetEncryptingKey, UpdateCredential and DeleteCredential of `WithManagedKeyCredentials` return `Bad_Timeout` when the context of the call ends while another of them runs; the save function and the validator of client certificates run without a lock of the server | A client retries the call; do not call `SetKeyCredential` from the save function: it waits forever, as before |

## To v1.72.0

| Change | What to do |
|---|---|
| server: a PubSub Method that changes the configuration, ReserveIds, CloseAndUpdate, `ReservePubSubIDs` and `UpdatePubSubConfiguration` return `Bad_Timeout`, and `PersistPubSubConfiguration` the error of its context, when that context ends while another change of the PubSub configuration runs; the PubSubConfigurationHook and the PubSubConfigurationRestorer run without a lock of the server | A client retries the call; give `PersistPubSubConfiguration` a context that lasts as long as it may wait; do not wait in a hook for another change of the PubSub configuration |

## To v1.71.0

| Change | What to do |
|---|---|
| server: a TrustList of `ServeTrustList` no longer makes a call wait for another one: Open or OpenWithMasks during CloseAndUpdate, AddCertificate or RemoveCertificate, and one of these during an Open or another change, return `Bad_TooManyOperations`; `Load`, `Authorize` and `Update` are called without a lock of the TrustList | A client retries the call; guard the state behind `Load` and `Update` for concurrent calls, and do not wait in them for another call of the same TrustList |

## To v1.70.0

| Change | What to do |
|---|---|
| server: `AddNamespace` asks a `NameSpace` for its `Name` once, when it is added, and the server keeps it: the NamespaceArray, a NodeSet import and the other lookups no longer ask again | A `NameSpace` whose name changes after it is added is not supported; give it its final name before `AddNamespace` |
| server: `AddNamespace` calls `Name`, `SetID` and `ID` without a lock of the server; another `AddNamespace` meanwhile waits for it | Do not call `AddNamespace` from `Name`, `SetID` or `ID`: it waits for itself |
| server: the Nodes of a FileDirectory are added to and deleted from a `NameSpace` of the application while other sessions are served; a Method of a FileDirectory called while `AddFileDirectory` builds it returns `Bad_TooManyOperations` | Guard the `NameSpace` as for Read; retry the call once `AddFileDirectory` returned |

## To v1.69.0

| Change | What to do |
|---|---|
| server: a `NameSpace` of the application is called by Call, for the Object, the Method and its InputArguments, while other sessions are served | Guard the state of the `NameSpace` for concurrent calls of different sessions, as for Read |

## To v1.68.0

| Change | What to do |
|---|---|
| server: the Methods of a FileDirectory call the `DirectoryBackend` and `FileDirectoryConfig.Authorize` while other sessions are served | Guard state they share with other code of the application, as for a `ValueFunc`; `MemoryDirectory` and `OSDirectory` do |
| server: a Method of a FileDirectory while another one of the same FileDirectory runs is refused with `Bad_TooManyOperations`, instead of waiting | Retry the call once the running one returned |
| server: the Open of a file that a Delete or MoveOrCopy of its FileDirectory deletes, moves or copies, or that CreateFile with requestFileOpen just created, returns `Bad_InvalidState` while that Method runs | Retry the Open once the Method returned, or handle the file being gone |

## To v1.67.0

| Change | What to do |
|---|---|
| server: the FileType Methods of `AddFile`, `ServeFile`, the files of a FileDirectory and `RegisterFileMethod` without a handler run while other sessions are served; the `FileBackend` and `Authorize` may be called concurrently for different sessions | Guard state a `FileBackend` or `Authorize` shares between handles, as for a `ValueFunc`; the built-in backends do |
| server: a handler of `RegisterFileMethod` runs as one of `RegisterSerialMethod`: a call while one runs is refused with `Bad_TooManyOperations` | Retry the call once the running one returned; guard state the handler shares with other requests |

## To v1.66.0

| Change | What to do |
|---|---|
| server: a `NameSpace` of the application is called by Read, Write, Browse, BrowseNext, TranslateBrowsePathsToNodeIds, Query, AddNodes and DeleteNodes while other sessions are served | Guard the state of the `NameSpace` for concurrent calls of different sessions, as for a `ValueFunc` |

## To v1.65.0

| Change | What to do |
|---|---|
| server: the `ValueFunc` of a Variable that a client writes or queries, or of a ViewVersion, runs while other sessions are served | A function that relied on no other request running meanwhile guards the state it reads itself, as for a Read |

## To v1.64.0

| Change | What to do |
|---|---|
| server: the `SessionObserver` is called after the event, in order, on a goroutine of the server | Do not rely on `OnSessionActivated` having returned when the client's ActivateSession is answered, nor on `OnConnectionOpened` before the first message; read `ResourceUsage().Rejected[LimitSessionEventNotReported]` for dropped calls |

## To v1.63.0

| Change | What to do |
|---|---|
| server: a Method of `RegisterSerialMethod` or `RegisterAuditedMethod` runs while other sessions are served | A handler that relied on no Write, AddNodes or other Method running meanwhile guards that state itself |
| server: a call of a serial Method while one runs is refused with `Bad_TooManyOperations` instead of waiting | Retry the call once the running one returned; a handler does not call its own Method |

## To v1.62.0

| Change | What to do |
|---|---|
| server: the AccessController and the Guards are called without the lock of the requests in every service | Nothing for one that only decides. One that keeps state of its own guards it for concurrent calls of different sessions |
| server: a decision that a change overtook (session, user, Roles, permissions, Node, Method handler) refuses the operation once instead of deciding again | A client that changes Roles or permissions while it calls retries a refused operation itself |

## To v1.61.0

| Change | What to do |
|---|---|
| client, server, pubsub and the other packages: a log record reaches your handler shortly after the call, from a goroutine of the logger; `Enabled`, `WithAttrs` and `WithGroup` are called there too | Nothing for a handler that writes somewhere. A test that reads the output right after an operation waits for it, or reads it after `Close`. A handler that blocks no longer stalls the library: watch `LogRecordsDropped` |
| pubsub: `Counters.Panics` no longer counts panics of the log handler | Read `Counters.LogHandlerFailures` for them |

## To v1.60.0

| Change | What to do |
|---|---|
| server: a request of an audited service reserves its audit records before it is admitted (`WithMaxAuditsInFlight`, 65536); past the limit it waits | Nothing for most servers. A client that writes or calls in very large batches while audits pile up waits like at `WithMaxRequestsInFlight`; raise the limit if `LimitRequestBackpressure` counts grow |
| server, pubsub: allowed decisions, responses and admitted actions take no more than three quarters of the SecurityObserver queue | Nothing, unless you count on every ordinary observation: raise `QueueSize`, and read `SecurityFactsDropped` for the losses that matter |

## To v1.59.0

| Change | What to do |
|---|---|
| server: `ReportEvent`, `EmitBaseEvent`, `ReportAuditEvent`, the events of Conditions and alarms, the audit events of the server and the events of ConditionRefresh are delivered after the call returned, by a goroutine of the server, in commit order | A client needs no change: events arrive within the publishing interval as before. Code that read an event queue or the event history right after the call waits for the event. Do not rely on the event being delivered on your goroutine or while you hold a lock |
| server: past 65536 undelivered events (64 MiB) an event is not kept; the items that would get it get `EventQueueOverflowEventType` | Nothing, unless your application reports bursts of that size faster than the server delivers them: then spread them, or watch the overflow events |

## To v1.58.0

| Change | What to do |
|---|---|
| server: GeneralModelChangeEvents, SemanticChangeEvents and the ModelChangeEvents of Views are delivered by a dispatcher of the server after the change is committed, in commit order, no longer on the goroutine of the change. An event can reach a MonitoredItem after the call that changed the address space returned. Under a burst the server merges the changes not yet delivered into one event per source, and past its bounds sends a BaseModelChangeEvent without Changes (Part 3 §9.32.5) | A client that refreshes its view of the address space on these events needs no change. A test that read the events right after a change waits for them: they arrive within the publishing interval as before, unless an `AccessController` or guard is slow to decide; one that does not decide within 5 seconds denies the event |
| server: the server no longer reads or replaces the value function of a NodeVersion or ConfigurationVersion Property that the application set with `SetValueFunc`: the application owns that version and keeps it current. The server still advances the version it sets itself | Keep the version properties to the server (do not call `SetValueFunc` on them), or advance them in your value function when the model changes |

## To v1.57.0

| Change | What to do |
|---|---|
| GDS, FinishRequest: the client certificate must be the one that started the request (Part 12 §7.9.5); requests record its digest in `gdsserver.Request.ClientCertificateHash`, and FinishRequest with another certificate, or none, is `Bad_UserAccessDenied` | Requests stored by an earlier version have no digest and can no longer be finished (`Attach` logs them): make them again. A custom `Store` keeps the new field. A session over opc.https cannot start a certificate request |
| server: CreateSession refuses a clientNonce shorter than 32 or longer than 128 bytes (`Bad_NonceInvalid`); AddReferences checks the NodeClasses of both ends (`Bad_ReferenceNotAllowed`, `Bad_InvalidSelfReference`); a TrimmedString with leading or trailing whitespace is `Bad_TypeMismatch`; SetTriggering is bounded by `WithMaxTriggeringLinksPerSubscription` | Clients that sent such requests correct them; each refusal is required by the cited clause and no option restores the old behaviour |
| server, FindServersOnNetwork: the records after `startingRecordId` are returned, not that one as well, and record ids count from 1 | Page with the id of the last record you have |

## To v1.55.0

| Change | What to do |
|---|---|
| server: sessions per source (`WithMaxSessionsPerSource`, by default max(1, `WithMaxSessions`/8)) and connections per source (`WithMaxConnectionsPerSource`, by default max(1, `WithMaxConnections`/8)); at the limit of the server a session or connection of another source goes only after 10 s | Several clients behind one address (a gateway, NAT, a test bench on 127.0.0.1) with more sessions or connections than the share: raise `WithMaxSessions` / `WithMaxConnections` or set the per-source option up to one below it |
| server, with `WithAuditing(true)`: the requests of clients before authentication are audited one by one only within `WithUnauthenticatedAuditRate` (128 a second, a source max(1, rate/8)); beyond it a summary audit event reports them | Tools that count audit events one by one read the `Aggregated*` fields of the summary events |
| server: an `EventHistoryProvider` and the `Historian` are called on a goroutine of the server through bounded queues; a call that does not return within 5 s is abandoned | Code that reads the event history right after the event waits for it |
| server: `OnRejected` is called after the response, on a bounded lane of the server | Code that reads its record of rejections right after the request waits for it |
| server: `WithResponseWriteTimeout` above 60 s is an error | Use at most 60 s |

## To v1.54.0

| Change | What to do |
|---|---|
| UAFX: InitLock of the Lock of a ListToBlock or ListToRestrict of a ControlGroup that is not controlled needs the Role ConnectionAdmin, as EstablishControl, which takes the same Locks; a session without it gets `Bad_UserAccessDenied` and the Lock stays free. Before, every session the `AccessController` admitted could take it. The Locks of a controlled ControlGroup stay its controller's, RenewLock and ExitLock the owner's | Give the clients that lock ControlGroups ConnectionAdmin in the RoleMapper: `roles = append(roles, ns.ConnectionAdmin())` ([UAFX guide](uafx.md#controlgroups)). Or decide with a `fxserver.ConnectionOptions.ControlAuthorizer`: it gets `ControlInitLock` with the ControlGroup, the Lock and the caller; one that returns `ua.StatusOK` for it restores the access of v1.53.0. A `ControlAuthorizer` you already have is now asked for InitLock too: allow `ControlInitLock` where it should be allowed |
| UAFX: a client that holds a Lock of a ControlGroup or controls one is its application, known by its ApplicationUri, only on a session whose client certificate the server validated (SecurityPolicy other than None, `server.Session.ClientTrusted`). On SecurityPolicy None, and with `WithInsecureAcceptUntrustedClientCertificates`, it is the session: another session with the same ApplicationUri does not write or call the items of its ListToRestrict, renew or exit its Locks, lock its group or release it (`Bad_Locked`, `Bad_UserAccessDenied`). A LockContext with another ApplicationUri gives the Locks to the sessions with a validated certificate for it only. When the session of a controller on None ends, the group stays controlled by no session | Let a client that renews, exits or writes through its Locks from several sessions connect on a secured endpoint with a certificate the server trusts. Clients on None keep their Locks and control in one session. A ConnectionAdmin's ReleaseControl ends the control of a group whose controlling session ended; `ConnectionOptions.ControlAuthorizer` decides who else may. There is no option for the earlier matching by ApplicationUri alone |
| server: `Server.RegisterHandler` before Start replaces a handler registered before it for the same service, so the last one answers (before: the first). After Start it changes nothing and logs a warning (before: it added a handler for a service without one, while requests were served) | Register each handler once, before `Start`. No option restores the earlier behaviour |
| pubsub/security, server: the SKS has limits: 256 SecurityGroups with 64 MiB of key material and configuration together (`security.DefaultMaxKeyBytes`; a SecurityGroup counts for `MaxPastKeyCount` + 1 + `MaxFutureKeyCount` keys of 68 bytes with PubSub-Aes256-CTR, and for its id, folder names, RolePermissions and GroupProperties), 256 SecurityGroupFolders, and per `KeyPusher` 256 push targets and 256 push target folders; PushTargetProperties take at most 64 KiB. AddSecurityGroup, AddSecurityGroupFolder, AddPushTarget, AddPushTargetFolder, `UpdateConfiguration` and CloseAndUpdate above a limit are `Bad_ResourceUnavailable` (`security.ErrSecurityGroupLimit`, `security.ErrPushTargetLimit`) and change nothing | An SKS with more raises the limits with options of its KeyService: `security.NewKeyService(security.WithMaxSecurityGroups(n), security.WithMaxKeyBytes(b), security.WithMaxSecurityGroupFolders(f), security.WithMaxPushTargets(t), security.WithMaxPushTargetFolders(p))`, or the same options of `security.OpenKeyService`. `math.MaxInt` and `math.MaxInt64` restore the behaviour of v1.53.1, without a bound on the memory callers the Authorizer allows can make the SKS use. A client of these Methods handles `Bad_ResourceUnavailable`: remove what is no longer used |

## To v1.53.0

| Change | What to do |
|---|---|
| The client and the server refuse the application instance certificate of their peer (`Bad_CertificateUseNotAllowed`) when a critical keyUsage or extendedKeyUsage lacks a use of OPC 10000-6 §6.2.2 Table 50, or the keyUsage lacks digitalSignature or, RSA, keyEncipherment (also in Sign mode). A self-signed certificate made with Go without `x509.KeyUsageCertSign` is one of them | Check the certificates of your clients and servers: `openssl x509 -noout -ext keyUsage,extendedKeyUsage,basicConstraints -in cert.pem`. Issue them with the uses of Table 50: RSA digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment and extendedKeyUsage serverAuth (server), clientAuth (client) or both; ECC digitalSignature; self-signed also keyCertSign, which does not make it a CA. In Go add `x509.KeyUsageCertSign` to self-signed templates. No option accepts them; a server can validate client certificates with a `WithClientCertificateValidator` of its own until they are replaced |
| A certificate with the cA flag TRUE is refused when its revocation is not checked: on the client without a `TrustList` or with SuppressRevocationStatusUnknown, on the server with `WithTrustListValidation` SuppressRevocationStatusUnknown. When it is checked the certificate is accepted with a warning in the log and a security event | Issue application instance certificates with `basicConstraints=critical,CA:FALSE` (`openssl req -x509` makes CA:TRUE unless told). Until then validate with a `TrustList` and the revocation lists of its CAs, or restore the acceptance with `opcua.ServerCertificateCAFlag(opcua.CAFlagAccept)` or `server.WithClientCertificateCAFlag(server.CAFlagAccept)`. `CAFlagRefuse` refuses such certificates always |
| A suppressible usage error (a non-critical extension that lacks a use, a missing extension) is logged at Warn and reported as `server.SecurityCertificateWarning` or `opcua.SecurityEventCertificateWarning`; the server audits it as AuditCertificateMismatchEventType with Status TRUE | Nothing. `server.WithStrictClientCertificateUsage()` and `opcua.StrictServerCertificateUsage()` refuse such certificates |

## To v1.52.3

| Change | What to do |
|---|---|
| A chain whose issuer is not a CA by its uses is refused with `Bad_CertificateIssuerUseNotAllowed`: an issuer needs the cA flag TRUE, keyCertSign in its keyUsage if it has one, cRLSign as well if its keyUsage has keyEncipherment, dataEncipherment or keyAgreement, and a keyUsage with keyCertSign and cRLSign if it has a URI in its subjectAltName ([security guide](security.md#which-certificates-issue-certificates)) | Issue certificates with a CA certificate: `openssl x509 -noout -ext basicConstraints,keyUsage,subjectAltName -in ca.pem` shows `CA:TRUE` and `Certificate Sign, CRL Sign`. A CA certificate without them is replaced by one with them for the same key and name. Application instance certificates with the cA flag TRUE stay accepted as themselves; they issue nothing. There is no option |

## To v1.52.0

| Change | What to do |
|---|---|
| `ua.DecodeXML` refuses an XmlElement, or the XML body of an ExtensionObject of a type that is not registered, that holds a declaration (`<!DOCTYPE …>`, `<!ENTITY …>`, another `<!…>`) or an XML declaration (`<?xml …?>`), with `Bad_DecodingError`. `ImportNodeSetXML` leaves such a Value out with a warning | Give the XmlElement the content of an element: text, comments, CDATA sections, processing instructions and whole elements, as `ua.EncodeXML` writes it |
| Push management and `ServeTrustList` objects with the Purpose ApplicationCertificateType refuse a certificate with CloseAndUpdate, AddCertificate or UpdateCertificate (`Bad_CertificateUseNotAllowed`, `Bad_CertificateIssuerUseNotAllowed` for an issuer in its chain) when a critical keyUsage or extendedKeyUsage lacks a use of Part 6 §6.2.2 Table 50, or a CA certificate lacks keyCertSign or, with a critical keyUsage, cRLSign. Nothing of the TrustList or the transaction changes. A non-critical or missing extension is accepted with a warning in the log and an AuditCertificateMismatchEventType | Issue the certificates with the uses of Table 50: RSA digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment and an extendedKeyUsage with serverAuth or clientAuth (serverAuth for the certificate of the server); ECC digitalSignature; self-signed also keyCertSign; CA certificates keyCertSign and cRLSign. `crypto/x509` marks keyUsage critical, so a certificate made with Go (`x509.CreateCertificate`) that lacks one of these bits is refused: add `x509.KeyUsageCertSign` to self-signed templates. Check the certificates a manager pushes before the upgrade: `openssl x509 -noout -ext keyUsage,extendedKeyUsage` shows the uses and which extension is critical. Trust lists the application sets are not checked |
Nothing changes without the new options.

| Change | What to do |
|---|---|
| The documentation of `Client.Subscribe` said that a notification that does not fit in the channel is dropped and counted. The client has always waited for the channel instead, and meanwhile processes no Publish response of any of its subscriptions | Nothing, if the application reads its channels promptly. One whose consumer may fall behind sets a delivery queue: `SubscriptionParameters{Delivery: opcua.DeliveryDropOldest, DeliveryQueueSize: 1024}` or `NewSubscription().DeliveryQueue(1024, opcua.DeliveryDropOldest)`, and watches `Subscription.DeliveryStats().Dropped`. Without one, the default `DeliveryBlock` keeps every notification |
| `ResourceMetrics.OnLimit` is called after the limit was reached and counted and the locks were released, on a goroutine of the server for it, one call at a time in the order the limits were reached; it may come after `Server.Close` returned. It was called on the goroutine that reached the limit, for the queue kinds with locks of the subscription held. While it does not return, up to 1024 reports wait; the calls beyond them are dropped and counted by `Server.LimitReportsDropped`. There is no option for the synchronous call | Nothing for an `OnLimit` that increments counters. One that reads `ResourceUsage` or other state of the server reads it at the time of the call, not of the limit; take the count of a kind from `ResourceUsage().Rejected`, which counts every limit when it is reached. One that blocked to slow the server down slows nothing now: use the limits of the server (`WithMaxRequestsInFlight`, `WithHandshakeRate`). Watch `LimitReportsDropped` |

## To v1.51.0

| Change | What to do |
|---|---|
| Application code that panics in one operation of a Write, Call, HistoryUpdate or node management request fails that operation with `Bad_InternalError`; the others are carried out and the request is answered with their results, where it was answered with a ServiceFault `Bad_InternalError` | Clients and tests that expected the ServiceFault find `Bad_InternalError` in the result of the operation. Nothing on the server |
| A `ClientCertificateValidator` that returns `Bad_InternalError` (or panics, or ends its goroutine) refuses the client with `Bad_SecurityChecksFailed` on the wire; the `SessionObserver` and the audit event have `Bad_InternalError` | Nothing. Read the reason from `Rejection.Status` or the audit event |
| A client callback that ends the goroutine of the connection monitor (`runtime.Goexit`) ends the connection: the client closes the session and the secure channel, reports `Closed` and does not reconnect. A `ConnStateHandler` sees `Closed` after the secure channel and the connection are closed | Return from the callbacks; create a new client after `Closed` |

## To v1.50.0

| Change | What to do |
|---|---|
| `gdsserver.Config.AutoApprove` approves only renewals: a request whose certificate carries nothing (ApplicationUri, subject, host names, IP addresses) that a certificate of the application of the same group and type does not, one the GDS issued for an approved request and that is neither revoked nor expired. Every other request waits for `GDS.ApproveRequest`: the first request of an application, requests of a CertificateAuthorityAdmin, and names the application gave itself in its DiscoveryUrls. Certificates issued and requests approved before v1.50.0 authorize nothing, and those requests wait again | Expect the first request of each application after the upgrade to wait for one approval; its renewals are approved at once after that. List the requests that wait with `GDS.Requests` (each with its ApplicationUri, DomainNames and subject), check the names, and call `GDS.ApproveRequest(ctx, r.ID, true)`, or `false` to reject one. Until then FinishRequest returns `Bad_NothingToDo`: give the clients that enroll (`gds.PullClient.WaitForCertificate`, `Enroll`) a timeout that leaves time for the approval. An application whose host names change gets a certificate for the new ones after an approval |
| The ApplicationUri and the application name a certificate gets are fixed when the request is made, as its host names were | Change the record before the request, not between the approval and FinishRequest |
| A `Store` of your own keeps `Request.Approval`, `Request.ApplicationURI`, `Request.ApplicationName` and `IssuedCertificate.Approval` | Persist the new fields. A Store that drops them makes the GDS hold every request for approval |
| A server without `WithClientTrustList`, `WithClientCertificateTrustList`, `WithClientCertificateValidator` or `WithPushManagement` trusts no client application certificate: OpenSecureChannel with a SecurityPolicy other than None is `Bad_SecurityChecksFailed`, and so is CreateSession over `opc.https`. SecurityPolicy None is not affected | Give the server the certificates of its clients, or of their CA with its revocation list: `server.WithClientCertificateTrustList(clientDER)`, or `server.WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{caDER}, TrustedCrls: [][]byte{crlDER}})`; with a GDS, `WithPushManagement` or `Server.SetClientTrustList` with the list it returns ([security guide](security.md#validating-client-certificates-server)). For a while, where users are authenticated and the network restricts who connects: `server.WithInsecureAcceptUntrustedClientCertificates()`, which logs a warning at `Start` and gives no session the Role TrustedApplication |
| UAFX: `fxserver.EnableConnections` gives EstablishConnections and CloseConnections RolePermissions for the Role ConnectionAdmin of the UAFX Data namespace (Call) and for every session (Browse), as Part 81 §6.2.4.1 and §6.2.5.1 recommend, where the Methods have no RolePermissions of their own or of their NodeSet and their namespace has no DefaultRolePermissions. A session without ConnectionAdmin gets `Bad_UserAccessDenied` | Give the sessions that establish connections the Role in the RoleMapper: `roles = append(roles, ns.ConnectionAdmin())`, with `ns` from `fxserver.AddModel` ([UAFX guide](uafx.md#who-may-call-them)). Or set RolePermissions on the two Methods before `EnableConnections`, or DefaultRolePermissions on their namespace (`srv.SetNamespaceDefaults`). For a while: `fxserver.ConnectionOptions{LegacyConnectionPermissions: true}`, which logs a warning |
| Push management: GetCertificates, CreateSelfSignedCertificate and DeleteCertificate, which the server adds to ServerConfiguration, have the RolePermissions namespace 0 gives UpdateCertificate (SecurityAdmin), unless they have their own or namespace 0 has DefaultRolePermissions. A `PushManagement.Authorizer` is asked only for calls these allow, as for the other push Methods | Nothing for SecurityAdmin. An Authorizer that lets another Role manage certificates needs that Role in the RolePermissions of the three Methods, as of the standard ones: write the RolePermissions Attribute, or `srv.Node(ua.NewNumericNodeID(0, id.ServerConfigurationGetCertificates)).SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue(perms))` with `perms` the `[]*ua.ExtensionObject` of `ua.RolePermissionType` entries. `PushManagement.LegacyMethodPermissions: true` restores the earlier access until then, with a warning |
| With an `AccessController` of the application or a Guard, an operation on a node that does not exist, whose AccessRestrictions the channel does not meet, or that its AccessLevel, WriteMask or Executable rule out for everyone has that result (`Bad_NodeIdUnknown`, `Bad_SecurityModeInsufficient`, `Bad_NotReadable`, `Bad_NotWritable`, `Bad_AttributeIdInvalid`, `Bad_NotExecutable`; `Bad_MethodInvalid` for a Method without a handler), and the controller is not asked about it | Nothing for controllers that only refuse. Clients and tests that expected `Bad_UserAccessDenied` for such nodes get the code of the node. A controller that counts or logs its calls sees none for these operations; log the refusals of the server from the audit events or the results instead |
| A decision point of the application that answers a code that is neither `ua.StatusOK` nor Bad refuses with `Bad_UserAccessDenied` | Return `ua.StatusOK` to allow, and a Bad code to refuse with another code |
| `Session.Roles()`, `Session.Identity()` and `MethodCallerFromContext` return copies, and each Authorizer, `CallPrivilege` and KeyService Authorizer is handed one: changing it no longer changes what the server checks or records | Code that changed the `MethodCaller` or the `security.Caller` to influence later checks maps the user to Roles with a `RoleMapper` or the managed RoleSet instead. A Method handler that changes its `MethodCaller` and reads it again keeps its own copy: call `MethodCallerFromContext` once |
| An operation that the application allows after the session was ended or the server began to close is `Bad_SessionClosed` or `Bad_Shutdown` | Nothing; the operations of the request carried out before stay done |

## To v1.49.1

| Change | What to do |
|---|---|
| `FileDirectoryConfig.Authorize` is asked for the source of MoveOrCopy as well as for its target: with op `MoveOrCopy`, and for a move also `Delete` | Nothing for an `Authorize` that decides by path. One that allows MoveOrCopy only for certain targets, or refuses `Delete` in a directory where files are renamed, allows the sources it should: check `op` and `path` together |
| A JSON document whose parse tree would take more than 32 bytes for each byte of it and 16 MiB more is `Bad_EncodingLimitsExceeded` | Nothing, unless a document has hundreds of thousands of values of one character: send fewer at once |
| The OldValue and NewValue of the audit event of a Write are `Bad_UserAccessDenied` when its SourceNode is no longer in the address space | An auditor that needs the values of deleted nodes takes them from where the application reports audit events itself, such as a log |
| An event reported with `Server.ReportAuditEvent` is not published by a PubSub PublishedEvents whose filter is narrowed to EventTypes other than the AuditEventType and its subtypes | Report audit events with an EventType of AuditEventType or a subtype, or let the filter of the PublishedEvents through for them |

## To v1.49.0

| Change | What to do |
|---|---|
| The subscriptions of a server hold about 3 GiB together (`WithMaxQueuedBytes`): their queues, monitored items and the NotificationMessages kept for Republish, also of subscriptions whose session ended. Beyond it queues overflow; while it is used up, CreateSubscription and the items of CreateMonitoredItems are `Bad_OutOfMemory` | Nothing for 100000 monitored items with full queues of numbers, which take about 1.7 GiB. A server with many large values queued, or with clients that do not acknowledge, sets the budget: `server.WithMaxQueuedBytes(8 << 30)`, and watches `ResourceUsage().QueuedBytes` |
| The requests a server has received and not answered yet are bounded over all connections and transports: `WithMaxConnections` × `WithMaxPendingResponses` of them and about 1 GiB of decoded requests (`WithMaxRequestsInFlight`, `WithMaxRequestBytesInFlight`). Beyond either a request waits and its connection is not read; nothing is refused | Nothing for servers whose application answers requests as they come. A server whose ValueWriters, Methods or history providers hold many large requests at once sets the bytes: `server.WithMaxRequestBytesInFlight(4 << 30)`, and watches `request_backpressure` and `ResourceUsage().RequestBytesInFlight` |
| The asymmetric cryptography of clients that have not authenticated yet is paced: 200 a second with a burst of 2400 by default (`WithHandshakeRate`), over OpenSecureChannel with security, CreateSession, ActivateSession and the TLS handshakes of `opc.wss` and `opc.https`. A new handshake that waits 10 s in vain is refused (`Bad_TcpServerTooBusy`, `Bad_ResourceUnavailable`, or a failed TLS handshake); renewals never are | Nothing for servers whose clients connect at less than that sustained rate: every client of a restarted server with the default limits reconnects within the burst. A server that accepts more new secure connections a second sets the rate: `server.WithHandshakeRate(1000, 0)`, and watches `handshake_delayed` and `handshake_refused`. Brainpool policies cost several times RSA-2048; on small machines lower the rate (docs/security.md) |

## To v1.48.0

| Change | What to do |
|---|---|
| A server closes a session that is not activated yet for a new one: the oldest one of a SecureChannel with 4 of them (`WithMaxUnactivatedSessionsPerChannel`), and at `WithMaxSessions` the oldest one of any channel (OPC 10000-4 §5.7.2). Its ActivateSession fails with `Bad_SessionIdInvalid` | Nothing for clients that activate a session right after creating it. A client that creates more sessions on one channel before activating them needs `WithMaxUnactivatedSessionsPerChannel` |
| The server revises CreateSubscription and ModifySubscription so that RevisedPublishingInterval × RevisedLifetimeCount is at most one hour: the LifetimeCount first, then the MaxKeepAliveCount (the LifetimeCount stays at least three of it), and a PublishingInterval above 20 minutes down to 20 minutes. A requested lifetime of up to 1 hour is not changed; durable subscriptions keep their own limit (`WithDurableSubscriptions`) | Clients that use the revised values need nothing. A server that has to keep longer subscriptions, for clients that come back after more than an hour, sets the lifetime: `server.WithMaxSubscriptionLifetime(24 * time.Hour)`. Every subscription that outlives its session is kept that long with its queues, so size it to the memory and clients you expect, or use durable subscriptions |

## To v1.47.0

| Change | What to do |
|---|---|
| A Responder of PubSub Actions over a broker answers only at the `action-response` topic of its request queue, unless `pubsub.WithActionResponseTopics` names others. A request with another ResponseAddress is rejected (`ActionRequestsRejected`) and its Action does not run; the Requestor times out | Give the Responder the topics of the Requestors that set a ResponseAddress: `pubsub.WithActionResponseTopics("replies/+")`, or `"#"` for any topic as before. Requestors of go-opcua without `ActionTarget.ResponseAddress` use the default topic and need nothing |

## To v1.46.0

| Change | What to do |
|---|---|
| PubSub over MQTT: a WriterGroup, DataSetWriter or DataSetReader whose RequestedDeliveryGuarantee needs a higher QoS than the broker has is in the Error state, where its messages were sent or received with the lower QoS | Use a broker with the QoS (some cloud brokers have no QoS 2), or ask for the guarantee it has |
| `transport.Connection.Send` of the MQTT transport fails for a QoS above the Maximum QoS of the broker | The same |

## To v1.45.0

| Change | What to do |
|---|---|
| A client that reconnects takes a new server certificate only when it is for the ApplicationUri it knows and the host of the endpoint URL, and for a trusted server. With `InsecureSkipVerify` it takes none ([security guide](security.md#certificates-of-open-connections)) | Issue server certificates with the ApplicationUri and every name or address clients use. After a change of the ApplicationUri or the name, and with `InsecureSkipVerify`, create a new `Client` |
| `Node.References` and `Client.BrowseAll` fail for more than 1048576 references | Use `Node.BrowseAll` |
| UA Binary messages whose values take more memory than 16 bytes for each byte and 16 MiB more are `Bad_EncodingLimitsExceeded` ([encodings.md](encodings.md#limits-and-hostile-input)) | Nothing, unless a message has hundreds of thousands of values of one or two bytes: read or write fewer at once |
| The encrypted chunks of an OpenSecureChannel exchange have at most 64 blocks of the key together | Nothing: a message has some six |
| Nonces of an RSA SecurityPolicy have exactly its SecureChannelNonceLength: 16 bytes with Basic128Rsa15, 32 with the others, otherwise `Bad_NonceInvalid` | Nothing with conformant peers; correct one that sends another length |
| A NodeId with the NamespaceUri or ServerIndex flag, which only an ExpandedNodeId has, is refused | Send an ExpandedNodeId where the type is ExpandedNodeId, a NodeId elsewhere |
| An `ua.XMLElement` that is not well-formed, or that has `<?xml … ?>` or a DOCTYPE, cannot be encoded in UA XML | Give the XMLElement the content of an element: text and whole elements |
| An audit event in an event history keeps its EventType, SourceNode and AttributeId when it is replaced | A provider of your own that implements `EventHistoryUpdater` keeps these fields of an event with `Audit` |
| A Method call whose session lost a Role or was closed while the `AccessController` was asked is refused, and the controller and the Guards can be asked more than once for a call | None, unless they count calls |
| A Write that waits for a `ValueWriter` is refused when its session ended or lost the right to write the Variable, and the `AccessController` is asked for it again | None |
| A Variable that a client adds with AddNodes begins with null when its user may not read the Value of the VariableType or InstanceDeclaration | Give the Value in the NodeAttributes, or the Role the Read permission of the type |
| DeleteNodes of a node with a NodeVersion Property is refused when the user may not delete the Property; a `NodeManagementAccessController` is asked for it, and another `AccessController` gets a `CheckWrite` for it | Give the Roles that delete such nodes DeleteNode of the Property, or the DefaultRolePermissions of the namespace |
| A Role that AddRole adds after a RemoveRole, or to a RoleSet restored from its store, has a NodeId with a UUID | Use the NodeId that AddRole returns, not one built from the name; stored Roles keep theirs |
| ModelChangeEvents and SemanticChangeEvents have the Changes of the nodes that the session may browse, in a HistoryRead only of nodes that are still there, and `CheckBrowse` is asked for these nodes | Give the Roles that follow the address space Browse of its nodes |
| `gds.PullClient` (StartSigningRequest, StartNewKeyPairRequest, FinishRequest, Enroll) and `gds.Client` (UpdateCertificate, CreateSigningRequest, the KeyCredentials) fail with `gds.ErrNotEncrypted` on a channel with the mode None or Sign, before anything is sent; also without a key or password, and with a key or secret that is encrypted itself | Connect to an endpoint with SignAndEncrypt, or over opc.https with a security policy. opc.wss with the mode None or Sign, and UA JSON with the policy None, are not encrypted channels. A certificate of a server that offers no such endpoint is installed on the machine |
| GDS: an application whose ApplicationUri is not in its normal form (the scheme in lower case, no spaces or other characters that a URI escapes) gets no certificate; the log names those of the store | Unregister it, which revokes its certificates, and register it with the normal form. Earlier versions read the store as before |
| GDS: the revocation of a certificate ends the open requests of the application | The application, with another certificate, or an administrator makes the requests again |
| GDS: a query of a large directory without MaxRecordsToReturn, or with a long pattern, may end with `Bad_QueryTooComplex` | QueryApplications with MaxRecordsToReturn, then StartingRecordId with the NextRecordId; a shorter pattern |
| GDS: the stored `Issuer` has new fields (`History`, `ScheduledCRL`, `Listed` of its revoked certificates) | A `Store` of your own keeps them (a JSON or gob encoding of the struct does). Stores of earlier versions are read: expired certificates on a CRL stay until the next scheduled one. Earlier versions read the store and drop the new fields when they write an issuer: they then know only the revoked certificates on the CRL, and those that left it have expired. Keep a copy of the store for a downgrade |
| GDS: a `Store` gets the records of replaced CAs, `Issuer.Name` with `-retired-` and 32 hexadecimal digits, without a private key | A `Store` of your own accepts such names. Earlier versions ignore the records |
| `gds.DecodePrivateKey` refuses an encrypted PEM key of more than 2000000 PBKDF2 iterations | Encrypt the key with fewer: OpenSSL has 2048, this module 100000 |
| A server has at most 1000 SecureChannels, and as many connections of opc.https and of opcua+uajson. At the limit the oldest unused SecureChannel without a Session is closed | Raise `server.WithMaxConnections` above what your clients need, together with `WithMaxSessions` |
| opc.https and opcua+uajson: requests beyond the backlog of their Session or network address are refused with `Bad_ResourceUnavailable`, or the HTTP status 503 | Clients behind one proxy share the share of its address until their Sessions are activated: raise `WithMaxPendingResponses` for many of them |
| A Session is closed after 10 ActivateSession requests in a row that fail | A client with another password creates a new Session; its subscriptions are transferred |
| Connections with a TLS client certificate that a changed trust list of the DefaultHttpsGroup does not accept are closed | Nothing: a client with a new certificate connects again |
| A semaphore file of a registered server on another host (UNC path) counts as missing | Give the discovery server a path on its own host |
| `Server.Start` of a server that runs, or of a closed one with PubSub, is an error | Make a new Server |
| A UAFX ConnectionManager with a `fxcm.ClientDialer` and a ServerAddress or SecurityKeyServer without ServerUri connects to the host of the Address, not to the one its server returns, and over a secured channel refuses a certificate that is not for it. `opcua.InsecureNoSecurity` in the `Options` of the dialer does not turn off the security that the SecurityMode asks for | Set the ServerUri, the ApplicationUri of the server, or issue its certificate with the host name or IP address of the Address ([UAFX guide](uafx.md#running-a-connectionmanager)) |
| A UAFX ConnectionManager fails a run on a server whose NamespaceArray has more than 512 entries or 32 KiB | Nothing for other servers; use fewer namespaces |
| `uafx.ReadLog` returns at most 100000 records | Read a larger log with `uafx.GetRecords` |
| GetRecords of the UAFX logs (`fxserver.LogOptions`) is `Bad_UserAccessDenied` without the Role SecurityAdmin, ConfigureAdmin or ConnectionAdmin | Give the readers one of the Roles, or set the RolePermissions of the Method ([uafx.md](uafx.md)) |
| Open, Read, Write and CloseAndUpdate of the PubSubConfiguration file need an encrypted channel (`Bad_SecurityModeInsufficient` otherwise), and so do `remote.Client.ReadConfiguration` and `UpdateConfiguration`. There is no option to allow the modes None and Sign | Connect configuration tools with SignAndEncrypt, or over opc.https with a policy that has Sign and SignAndEncrypt enabled ([security guide](security.md#pubsub-configuration-file)) |
| A PubSub configuration whose WriterGroups, ReaderGroups or DataSetReaders name different Security Key Services for the same SecurityGroupId is refused, at every way into the configuration. A server whose store has one does not start (`Start` names the SecurityGroupId and both objects); a persistent UAFX endpoint with one is quarantined. Objects that name the same Security Key Service are not affected, whatever the order of a redundant set, discovery URLs or inheritance | Before the upgrade, run `pubsub.Validate` of the new version on the configuration ([pubsub guide](pubsub.md#one-sks-for-a-securitygroupid)); it does not know the DefaultSecurityKeyServices of a server: fill them in where an object has none. Give the objects the same SecurityKeyServices, or one of the two SecurityGroups another SecurityGroupId, at its SKS and its other participants too. For a server that does not start, correct the store with the server stopped ([recovery](pubsub.md#before-an-upgrade)) |
| A PubSub configuration Method, UAFX EstablishConnections and the ConnectionManagerConfiguration file refuse an inline credential, such as the `password` of a broker, over a channel that is not encrypted (`Bad_SecurityModeInsufficient`). Configurations without one work as before | Connect with SignAndEncrypt, or over opc.https with a policy that has Sign and SignAndEncrypt enabled; or use KeyCredentials ([what counts as a credential](security.md#inline-credentials)) |
| The client functions do not send an inline credential over such a channel, and not the arguments of UpdateCredential and SetSecurityKeys (`uamethod.ErrNotEncrypted`): `uamethod`, `remote.Client`, `sks.SetSecurityKeys`, `uafx.EstablishConnections`, `fxcm.Manager` | The same; a `uamethod.Caller` that wraps a client and a `fxcm.Session` of your own need the method `ChannelEncrypted() bool`, for example that of the `*opcua.Client` |
| Audit events and `fxcm.Event.InputArguments` have null values for inline credentials | Nothing |
| UAFX CloseConnections disables and removes PubSub components only with the rights of the Disable and Remove Methods (`Bad_UserAccessDenied` for the endpoint otherwise), as EstablishConnections creates and enables them. The CleanupTimeout, aborted calls and the recovery after a restart are not affected | Give the sessions that close connections the Role ConfigureAdmin, or what stands for it (a ConnectionManager that establishes them has it), and let a `PubSubAuthorizer` allow Disable, RemoveDataSetReader, RemoveDataSetWriter, RemoveGroup, RemoveConnection and RemovePublishedDataSet ([UAFX guide](uafx.md#rights-of-closeconnections)) |
| The elements of CloseAndUpdate for SecurityGroups and push targets need the RolePermissions, AccessRestrictions, AccessController and Guards of the Object of their Method too, such as a SecurityGroupFolder | Nothing, unless a folder has RolePermissions or a Guard: the callers then need what they need for its Methods ([pubsub guide](pubsub.md)) |
| `security.KeyService.Authorize` with `OpGetSecurityKeys` is `Bad_NotFound` for an unknown SecurityGroup | Code that reads keys for a remote caller with `Authorize` and `GetSecurityKeys` calls `AuthorizedSecurityKeys` instead |
| DataSetReaders that a change of the configuration adds are PreOperational and receive nothing until it is stored and accepted; between the calls of `server.HoldPubSubConfiguration` and its release, and `BeginChange` and `End`, as well | A hook or an application that waits for such a reader to receive waits after the change |
| `server.WithPubSubAuthorizer` is not asked for Close of that file | Nothing, unless the application counts the calls |
| The queues of data items and the raw values of AggregateFilters count to the limits of a subscription and a session, as those of events do | Nothing for items with default queues. Set `WithMaxQueuedPerSession` for many items with long queues of large values |
| A history of the `Historian` has at most 16 MiB of values, or 64 bytes for each value of `EnableNode` | Call `Historian.SetMaxBytes` for histories of arrays, strings or files |
| A client makes a `MemoryFile` at most 16 MiB large, and a `MemoryDirectory` has at most 4096 files and directories and 64 MiB of files | Set `MaxSize`, or `MaxEntries`, `MaxBytes` and `MaxFileSize`, for more; a negative value is no limit |
| `filetransfer` `ReadAll` and `ReadAllAndClose` with a limit of 0 or less read at most 64 MiB | Give the limit of larger files |
| A QueryFirst has at most 100 NodeTypes and 1000 DataToReturn, and its responses about 1 MiB of values | Follow the continuation points with QueryNext |
| SetPublishingMode, TransferSubscriptions and DeleteSubscriptions take at most as many SubscriptionIds as `WithMaxSubscriptions`, at least 1024 | None |
| A PubSub connection ignores the secured messages of a new sender when it has 4096 others of the kind and SecurityGroup (16384 ActionRequests without RequestorId), and forgets none for it | Let Requestors send a RequestorId; set the MessageReceiveTimeout of readers whose publishers come and go ([pubsub guide](pubsub.md)) |
| RawData of a secured message is decoded with the DataSetMetaData of a secured reader that takes it, if there is one, not with that of an unsecured reader | Give the secured readers their DataSetMetaData |
| A Responder of Actions over a broker does not answer at a topic its runtime publishes or takes requests at, nor at one that begins with `$` | Nothing. Limit the topics further with `pubsub.WithActionResponseTopics` ([pubsub guide](pubsub.md)); from v1.47.0 they are limited by default |
| `remote.Client.ReadConfiguration` returns the NamespaceIndexes of the NamespaceArray and refuses a file with an index that has no namespace; `remote.Client` takes Methods, Status and State with a BrowseName of namespace 0 only | Nothing, unless you mapped the Namespaces of the file yourself |
| `sks.EndpointDialer` for an SKS without an ApplicationUri connects to the host of its URL and wants a certificate for that host (`Bad_CertificateHostNameInvalid`) | Set the ApplicationUri in the SecurityKeyServices, as Part 14 has it, or use a host name of the certificate in the URL |
| `sks.KeySource` waits at least `Config.MinRetry` (1 s by default) between two scheduled calls | Set it for an SKS with a KeyLifetime below 2 s |

## To v1.44.0

No configuration has to change for most installations. The release has stricter limits on
what peers send ([security guide](security.md)), and these changes:

| Change | What to do |
|---|---|
| A server refuses a WebSocket that a browser opens for a page of another host. Clients that send no `Origin` are not affected | List the hosts of your web applications with `server.WebSocketOrigins` |
| A server refuses a Hello with a ReceiveBufferSize below 1024 bytes; certificate chains with Ed448 have no SHA-1 or MD5 signatures; RSA keys have at most 16384 bits | Replace such certificates |
| Event filters, event queues, history reads and notifications have limits; a NotificationMessage has about 1 MiB | Nothing: results that are cut short follow with continuation points or MoreNotifications. Filters with more than 1024 SelectClauses are refused |
| The UAFX Methods and the Methods that PubSub Actions call act with the rights of their caller; the Shelving Methods need the rights of the ShelvingState too | Give the Roles the permissions of the nodes they act on |
| The history of a node that was deleted and added again by a client is not readable | Call `EnableNode` of the Historian again |
| PubSub: a RawData field of a DataType without content is refused, and DataSetMetaData from the network has limits ([pubsub.md](pubsub.md)) | Use another DataType or field encoding for such a field; split larger DataSets |
| Stores of `sksstore` have schema 2 | Keep a copy of the directory for a downgrade: earlier versions refuse schema 2 |
| A UAFX ConnectionManager with a Store sends nothing to a system that shows another ApplicationUri than the record has (`Bad_InvalidState`) | Give a replaced system the ApplicationUri of the one before, or establish its connections again |

## To v1.43.0

### Checklist

1. **Servers with CA-issued client certificates**: put the current CRL of every CA of the
   chain in the trust list before the upgrade ([below](#certificates-and-revocation-lists)).
2. **Servers with administrators**: give them their Roles, or set the RolePermissions
   ([below](#roles-and-permissions)).
3. **Clients of old servers** that offer Basic128Rsa15 or Basic256 alone: name the policy
   with `opcua.AllowObsoleteSecurityPolicies` ([below](#security-policies-and-channels)).
4. **opc.https**: enable Sign for each policy; change clients with a fixed SignAndEncrypt
   ([below](#opchttps)).
5. **Issued tokens (JWT)**: upgrade both sides together ([below](#users-and-sessions)).
6. **PubSub**: run `pubsub.Validate` on every stored configuration before the upgrade
   ([below](#pubsub-and-uafx)).
7. **Handlers of a server** (Methods, AccessController, value functions): check that they can be
   called concurrently ([below](#server-applications)).

Test the upgrade with a copy of the configuration and of the trust lists: a server that
refuses its stored PubSub configuration does not start, and a client without a Role
gets `Bad_UserAccessDenied` from a Method that it could call before.

### Certificates and revocation lists

| Change | What to do |
|---|---|
| The server accepts a CA-issued client certificate only with a chain to a self-signed CA certificate and a current CRL of each CA. Else `Bad_SecurityChecksFailed` | Replace `server.WithClientCertificateTrustList(ca)` with `server.WithClientTrustList`, whose lists have the CRLs (TrustedCrls, IssuerCrls) and the intermediate CAs. Refresh them before their nextUpdate. `server.WithTrustListValidation` relaxes single checks |
| A CRL whose thisUpdate is to come is not current | Keep the clocks together |
| The client validates the server certificate again at each renewal of the channel, and closes the connection when it is refused | Add a new server certificate to the trust list of the clients before the server uses it |
| ApplyChanges of push management and ResetToServerDefaults close the channels whose certificate the new list does not accept | Expect reconnections |
| `gds.Enrollment.ClientOptions` applies the whole pulled trust list, revocation lists included | Check that the GDS publishes current CRLs |
| The ApplicationUri of the peer has to be in its certificate (`Bad_CertificateUriInvalid`), and the certificate of CreateSession has to be that of the channel | Set `ApplicationURI` to the URI of the certificate, or leave it out: it is read from there |

The details are in the security guide:
[server](security.md#validating-client-certificates-server),
[client](security.md#trust-list-with-revocation-client),
[open connections](security.md#certificates-of-open-connections). A server whose clients
have self-signed certificates in the trust list needs nothing.

### Roles and permissions

| Change | What to do |
|---|---|
| The server enforces the RolePermissions and DefaultRolePermissions of the nodes for every session, under every `AccessController`. A controller narrows the access; it does not widen it | Read [what to configure](security.md#rolepermissions-what-to-configure) |
| PubSub configuration Methods need ConfigureAdmin, the Security Key Service SecurityKeyServerAdmin (push: SecurityKeyServerPush), push certificate management and the RoleSet SecurityAdmin; audit events are for SecurityAdmin | Assign the Roles with `server.WithRoleMapper` or `server.WithRoleManagement`. To keep the access of others, set the RolePermissions of the Methods with `Node.SetAttribute`, the defaults of a namespace with `Server.SetNamespaceDefaults`, or the calls of one Method with `Server.SetCallPrivilege` |
| The server assigns Anonymous, AuthenticatedUser and TrustedApplication itself | A RoleMapper need not return them, and cannot take them away |
| Imported NodeSets: a Variable with CurrentWrite and no UserAccessLevel is writable, UserAccessLevel only restricts, `Executable="false"` is applied | Check the Variables of your NodeSets ([access of imported nodes](security.md#access-of-imported-nodes)) |
| Browse and BrowseNext leave out References to nodes the user may not browse; History has its own permissions (ReadHistory and others); events need ReceiveEvents on their EventType and SourceNode | Give the Roles these permissions where you set RolePermissions |
| CreateMonitoredItems of a Variable that the user may not read succeeds and reports the bad status; access is checked at each sample | Read the status of the notifications |

### Security policies and channels

| Change | What to do |
|---|---|
| A client refuses Basic128Rsa15 and Basic256 (`errors.ErrObsoleteSecurityPolicy`) | `opcua.AllowObsoleteSecurityPolicies("Basic256")` for a server with nothing else, and `server.RegisterObsoleteSecurityPolicies` for such a discovery server; see [obsolete policies](security.md#obsolete-security-policies) |
| A ServerNonce outside 32 to 128 bytes is `Bad_NonceInvalid` | Update the peer |
| RSA certificates of opc.https servers with KeyUsage need KeyEncipherment | Issue the certificate again |

### opc.https

Its endpoints have the mode Sign, or None with policy None; SignAndEncrypt is not
offered, TLS encrypts. A policy with SignAndEncrypt alone is left out, and `Start` fails
when opc.https has no policy left: enable Sign for it. Clients with
`SecurityMode(SignAndEncrypt)` or a saved endpoint select the endpoint again
(`SecurityFromEndpoint`). `sks.EndpointDialer`, `sks.PushDialer` and `fxcm.RemoteSKS`,
which need SignAndEncrypt, use opc.tcp or opc.wss.

### Users and sessions

| Change | What to do |
|---|---|
| An issued token under an RSA policy is sent as an RsaEncryptedSecret | Upgrade client and server together |
| A password or an issued token in clear text is refused with the mode Sign | Offer a SecurityPolicy for the user token policy, or use SignAndEncrypt |
| When an issued token expires, the session becomes anonymous, or is closed when its endpoint has no Anonymous token | Renew it: `opcua.AuthIssuedTokenSource` |
| An anonymous session does not move to another channel with the mode Sign; TransferSubscriptions checks the application or the user | Use a user identity, or SignAndEncrypt. The client creates the subscriptions again otherwise |

### Server applications

| Change | What to do |
|---|---|
| The requests of different sessions are handled in parallel | Make handlers safe for concurrent calls. `Server.RegisterSerialMethod` serializes one Method, `server.WithParallelSessions(false)` all services |
| `AccessController.CheckRead` is called for samples and Publish responses, outside of requests | Make it safe for concurrent calls, and fast |
| Call checks the arguments: a wrong type is `Bad_InvalidArgument` with a result for each argument | Read InputArgumentResults |
| A request without operations is `Bad_NothingToDo`; a Variable without a value is `Bad_NoValue` | Adapt clients that looked for other codes |
| TranslateBrowsePathsToNodeIds compares the namespace of a TargetName | Give each element the namespace of the BrowseName |
| `EmitBaseEvent` gives EventId, EventType, Time, ReceiveTime and Message a value; Severity is 1 to 1000 | None, unless you compared them |
| Model change events are on for nodes with a NodeVersion | None |

### Client applications

| Change | What to do |
|---|---|
| One Publish request per subscription and one more are outstanding, at most `opcua.MaxPublishRequests` (10) | Lower it for a server with few requests |
| An idle session is kept alive with a Read of the server state | None |
| Requests are split by the OperationLimits of the server | None |

### PubSub and UAFX

Before the upgrade, run `pubsub.Validate` of the new version on every stored
configuration and correct what it reports ([before an upgrade](pubsub.md#before-an-upgrade)):

- QoS (DatagramQos, QosCategory), TransportSettings, MessageSettings and other objects that the
  runtime does not execute are refused with `Bad_ConfigurationError`; they were ignored
  ([TransportSettings](pubsub.md#transportsettings));
- a RequestedDeliveryGuarantee NotSpecified on a broker transport is refused: set BestEffort;
- duplicate WriterGroupIds and DataSetWriterIds of a PublisherId are refused, and data on
  the discovery address 224.0.2.14;
- a publisher or a server with an invalid configuration, one in its store included, does
  not start.

On the wire, sequence numbers start at 0, and field names of the JSON mapping and of UAFX
structures in JSON and XML are those of the specification: upgrade JSON publishers and
subscribers together.

## To v1.35.0 and earlier

| Version | What stops working | What to do |
|---|---|---|
| v1.35.0 | Sign-only channels of the NIST and Brainpool ECC policies derive other keys | Upgrade both sides, or `ECCSignLegacyKeyLength` |
| v1.33.0 | A GetEndpoints answer that differs from the endpoints of the session | `opcua.DiscoveredEndpoints` with the right list, or `opcua.InsecureSkipDiscoveredEndpointsCheck` for a server known to differ |
| v1.32.0 | Stricter server limits | Read the limits in the [server guide](server-guide.md#capacities) |
| v1.29.0 | Clients and servers without security, clients without a trust list | `InsecureNoSecurity` where that is meant, `TrustedCertificates` elsewhere |
| v1.6.0, v1.5.0 | See "Behaviour changes" in their release notes | |
| v1.0.2, v1.0.1 | Exported names | The migration guides in their release notes |
