# Design: application callback isolation

Status: **architecture approved by the maintainer (2026-12-04),
revision 3.1**. This is workstream 1 of the P0 callback-isolation
initiative. Revision 3 followed the maintainer's changes-requested review
of #174 (findings F01–F14, the decisions on Q1–Q10, and the addendum).
Revision 3.1 applies the maintainer's decisions on the qualified points
and the conditions on WS3a (§17.1, §17.2). §17 maps each finding to the
section that resolves it.

Implementation, one pull request per step: WS3a (`internal/callback`)
shipped in v1.55.0, unused by the library. WS2a, the model-change commit
journal of §6 (`server/model_journal.go`) with its per-subscription
authorization stage, ships in v1.58.0: model and semantic change events
are committed in order and delivered by a dispatcher with no library lock
held, and an application-owned NodeVersion or ConfigurationVersion is no
longer read or overwritten. WS2b-1 ships in v1.59.0: every other event
of the server (Conditions, audits, the events of the application,
ConditionRefresh) is committed to the same journal and delivered the same
way (§6.6). WS2b-2 ships in v1.60.0: native audits are not bound by the
events of the journal, a request of an audited service reserves its
records at the in-flight admission (`WithMaxAuditsInFlight`, back
pressure), the boundary part is the budget of `WithUnauthenticatedAuditRate`
with its summaries, and `Server.AuditingStatus` exposes the auditing state;
the SecurityObserver queues keep a reserve for the security facts
(OBS-R03). The lifecycle part is not a reserved count: the audits of the
end of a channel or a session, like the actions of the server on a
Condition, never wait and are not dropped for the bound of the events;
they are bounded by the limits of channels, sessions and conditions and
count against `WithMaxAuditsInFlight`, which only requests wait for.
WS3b ships in v1.61.0: the library logs through `internal/callback.Logger`
(§4.3): a level snapshot that the lane refreshes, owned and redacted
records, one lane per logger and its derived loggers, `WithAttrs` and
`WithGroup` applied in the lane, failures and drops counted and never
logged, and the `slog.Default()` records of the codec through a logger of
their own. The hot paths count by message (PubSub `Counters`, the server's
`ResourceUsage` and limit reports); their per-message records are at Debug
level and go through the lane like the others. The SecurityObserver and
SessionObserver are not log handlers: the first has its queue (`internal/secobs`),
the second one of the server (WS4b, v1.64.0). WS4a (v1.62.0) calls the AccessController and the Guards
without `serviceMu` in every service, adds the generation of Method handler
registrations, and refuses a decision that a change overtook instead of
making it again (§8.3 point 4, Q2). WS4b (v1.63.0) calls the Methods of
`RegisterSerialMethod` and `RegisterAuditedMethod` without `serviceMu`, with
a per-method reservation taken at admission (§8.4). v1.64.0 calls every
method of the SessionObserver on its ordered, bounded queue, off the
connections and the requests. v1.65.0 calls the value function of a written
or queried Variable and of a ViewVersion without `serviceMu` and without
`Node.valueMu`, and a write waits for `valueMu` without `serviceMu`. v1.66.0
calls a `NameSpace` of the application without `serviceMu` in Read, Write,
Browse, BrowseNext, TranslateBrowsePathsToNodeIds, Query, AddNodes and
DeleteNodes, for the Nodes of the operation, the types and References it
follows and the checks of access; a decision is checked again after it. v1.67.0 calls the FileType Methods of the application's files (with
their `FileBackend` and `Authorize`) without `serviceMu` and without a
lock of the handle: each operation reserves its handle until it
returns, and a handle closed meanwhile is closed when it ends; a handler
of `RegisterFileMethod` is serial (§8.4). v1.68.0 calls the
`DirectoryBackend` and `Authorize` of the Methods of a FileDirectory
without `serviceMu` and without `FileDirectory.mu`: one Method of a
FileDirectory runs at a time, reserved at its start (§8.4), and the files
it deletes, moves or copies are held against an Open until it returns; its
nodes are still added to and deleted from its NameSpace with the locks.
v1.69.0 calls a `NameSpace` of the application without `serviceMu` in Call,
for the Object, the Method it stands for and its InputArguments; the
decision is checked again after it. v1.70.0 asks a `NameSpace` for its
name once, when it is added, without a lock of the server, and keeps it for
the NamespaceArray and every lookup by URI; it adds and deletes the Nodes of
a FileDirectory without `FileDirectory.mu`, and in a `NameSpace` of the
application without `serviceMu`. v1.70.1 imports a NodeSet under a
reservation instead of a lock, so that the `NameSpace` it adds Nodes to is
called without a lock of the server. v1.71.0 reserves a TrustList of
`ServeTrustList` instead of locking it: a change runs alone, Opens run
together, a call that meets one it cannot run with fails with
`Bad_TooManyOperations`, and `Load`, `Authorize` and `Update` run without
the lock. v1.71.1 opens and closes the TrustList files of push management
without `pushManager.mu`: an Open counts as an open handle for
AddCertificate and RemoveCertificate while it runs, and the SecureChannels
are checked again with the certificate validator once the lock is released;
the stores of push management stay under it until WS6b. v1.72.0 makes the
PubSub transaction (`pubsubState.txn`) a reservation of the configuration
instead of a mutex: the PubSubConfigurationHook, the
PubSubConfigurationRestorer, the Guards and NameSpaces a change calls run
without a lock of the server, a change still waits, in turn, for the one
before it (Part 14 §9.1.2), and a call with a context ends its wait with it
(only a wait: a free reservation is taken also with a context that ended).
v1.73.0 reserves the changes of the KeyCredentials (`keyCredentials.change`)
the same way, so that their save function and the validator of client
certificates run without a lock of the server. v1.74.0 calls the
ServerMetrics before the lock of the request is taken and after it is
released. v1.75.0 makes `Node.valueMu` a reservation of the Value from its
read to its write: the update of `UpdateValue` and the `NameSpace` a write
calls run without a lock, and a waiting write ends its wait with its context.
v1.76.0 announces the changes of the Nodes of the server and its modules
later, on another goroutine (§6.6): the samples of their MonitoredItems run
without their locks. v1.76.1 asks and closes the connections of the HTTPS
transport, and stops the timer of the handshake rate limit, without the lock
of the limit.
v1.77.0 starts WS5: the PubSub runtime calls the `WithTransportConfig` and
`WithKeyCredentials` hooks, with a copy of the configuration of the
connection, and asks a transport whether its address is unicast, without
`p.mu`. v1.78.0 asks the `FieldMetaDataResolver`, the
`WithDefaultSecurityKeyServices` function and the `WithNamespaceArray`
function before `p.mu` in `New`, `Start`, `FillNamespaces` and the `Add`
methods. v1.78.1 encodes the JSON Action announcements after `p.mu` is
released; v1.78.2 asks the KeySources and the SecurityGroup lookup of the
replay check (`nonceTracker`) without its lock. The inventory still lists paths from the type caches of the codecs
(`uadp.rawTypes.mu`) to the DataTypeEncodings that only dynamic dispatch
reaches. v1.79.0 delivers the DataSets to the `DataSetHandler`s on a bounded
lane per reader (`pubsub/delivery.go`), with the number dropped before a
DataSet in `ReceivedDataSet.Gap` (the gap marker of events). v1.80.0 calls the
`TargetWriter` on a write lane per reader with a deadline
(`pubsub/target_lane.go`): a late or saturated write fails explicitly, and
none overtakes one still running for its reader. v1.81.0 reads the
`DataSource` before the cycle takes `pubMu`, on a goroutine of its own with a
deadline (`pubsub/source.go`): a late read gives Bad fields, as a failing
source did. v1.82.0 completes WS5: `PubSub.Close` waits for the goroutines
of the runtime with a bound (`WithCloseTimeout`, `ErrCloseTimeout`), and the
Action senders of a connection (stopped or evicted) are closed on goroutines
of their own. The
transports of connections already close on their own goroutines, after
`teardownTimeout` at the latest (`pubsub/lifecycle.go`), and the Action
handler already had admission (MaxConcurrent, Bad_TooManyOperations; the
rate bound is counted and observed), a deadline (TimeoutHint, Bad_Timeout)
and a response status for a panic or Goexit (`pubsub/action.go`).
The rest of WS4b (application NameSpaces in the modules of the server, the
Handlers of `RegisterHandler`, the value functions and Close) is
implemented in v1.95.0 (§15, "As implemented (WS4b, v1.95.0)").

Target release: **v1.55.0**, which this work gates (§15). v1.54.0 to
v1.54.2 were released independently of it (§12.2). v1.53.0 shipped
without callback isolation. Its RELEASE.md lists as a known limitation
that the SKS stores still run under the KeyService/KeyPusher lock.

The residual limitation of v1.52.2 (#171, "application callbacks cannot
leave server locks held") is that deferred unlocking makes a panic or a
`runtime.Goexit` of application code safe. It does not make safe
application code that blocks, or that calls back into an API needing a
lock the library holds. This document replaces that limitation with an
architecture:

- §0 the overriding principle: standardise the guarantees, not the
  mechanism;
- §1 the invariant and what counts as a violation;
- §2 how the inventory is produced, its limits, its supplements and its
  fixtures;
- §3 the inventory summary (generated), and the lock regions behind it;
- §4 the callback categories, transports, clocks and random sources, and
  logging;
- §5 the execution foundation: admission, budgets, failure, ownership;
- §6 the model-change commit journal;
- §7 AuditEvents;
- §8 server requests without `serviceMu`: invariants, generations,
  revalidation;
- §9 staged persistence and fencing;
- §10 PubSub;
- §11 the client;
- §12 compatibility, gates and migration;
- §13 the sequence of workstreams and their pull requests;
- §14 the adversarial acceptance tests;
- §15 the release gate;
- §16 the decisions on Q1–Q10;
- §17 the review findings and where each is resolved;
- §18 the revision history.

The machine-readable inventory is
[callback-inventory.json](callback-inventory.json). Its summary tables,
every site that violates requirement 1 or 2, and the lock regions behind
them are in [callback-inventory.md](callback-inventory.md). Both files
are generated by `go run ./internal/cmd/callbackinventory`, as is the
section of §3 between its marks. `TestInventoryInSync` fails when they
differ from a fresh run.

## 0. Guarantees, not mechanism

The initiative standardises **guarantees**:

- no application code under an internal lock (R1);
- no unbounded wait for application code while holding something others
  need (R2);
- bounded admission;
- bounded shutdown;
- invalidated late results;
- protocol obligations kept.

It does not turn go-opcua into an execution framework. The mechanism
depends on the situation:

| Situation | Mechanism |
|---|---|
| No application code configured on the path | Direct library-owned execution: no workers, no timers, no allocations (§5.4) |
| Application-owned caller goroutine (the application called the library and the callback runs back on that goroutine) | Synchronous where safe: no internal lock held, no shared worker blocked |
| Already isolated request with bounded resources | Keep the existing execution architecture |
| Shared essential worker (secure-channel reader, sampler, publish loop, PubSub receive or writer loop) | Explicit callback isolation through the execution foundation (§5) |
| Optional observer | Bounded independent delivery: a lane per observer, with drops counted (§4.3, §5.2 rule 12) |
| Persistent mutation | Staged transaction and fencing (§9) |

Existing execution that already satisfies policy 1.8 stays as it is. The
workstream that owns each mechanism confirms it against the guarantees
above and does not rebuild it:

- `pubsub` runs callbacks after unlock (`runCallbacks`, `protect`) and
  restarts a component whose callback ended its goroutine;
- `secobs.Queue` is a bounded observer queue that drops and counts;
- the client's drop policies use a per-subscription delivery goroutine
  with a bounded ring;
- the server's ValueWriters run off the request, counted;
- the server's in-flight admission uses back pressure (`server/inflight_limits.go`).

The goal is bounded failure containment, protocol correctness and the
availability of unrelated operations. Reducing the inventory's R1 and R2
counts is not the goal: the counts are diagnostics (§2.1).

## 1. Invariant

Application-supplied code is any code the library does not own and calls:

- the methods of an interface the application implements;
- function values and options it supplies;
- providers, clocks, random sources, transports, stores, observers;
- loggers: an `slog.Handler` is application code;
- the callbacks of standard library types the application configures, such
  as a `tls.Config.VerifyPeerCertificate` or a `net.Dialer.Control`.

Two independent requirements, from the maintainer decision of 2026-12-03:

- **R1**: no application code runs, directly or transitively, while the
  library holds an internal protocol, address-space, session, subscription
  or security-state lock.
- **R2**: no library operation waits indefinitely for application code
  while retaining a resource that the application or unrelated protocol
  operations need. Such resources are:
  - an essential worker: the goroutine that reads a secure channel, runs
    the publish loop or samples monitored items;
  - a lock;
  - a request slot;
  - an I/O serialisation;
  - an execution reservation.

Moving a call out of a mutex establishes R1 for it, not R2. A callback
that blocks on the goroutine that reads the secure channel stops every
request of that channel, whether or not a mutex is held. Deferred
unlocking (v1.52.2) establishes neither requirement: it bounds the effect
of a panic or a Goexit, not of a callback that blocks or re-enters.

Further decisions of the maintainer (2026-12-03 and the review of
2026-12-04) that this design follows:

- **Logging.** An application's logging handler is application code: the
  Enabled, Handle, WithAttrs and WithGroup methods of its `slog.Handler`,
  a `slog.LogValuer`, and application-controlled formatting. It never runs
  under internal locks. On shared protocol workers it is either isolated
  or replaced by bounded internal accounting (§4.3). No new logging
  framework.
- **Synchronous callbacks** are acceptable only where isolation and
  bounded impact can be demonstrated:
  - no internal lock held;
  - no shared worker blocked;
  - bounded admission and saturation;
  - safe reentrancy;
  - bounded shutdown;
  - invalidated results rejected.

  Documentation is not an execution bound. No executor or timeout is
  required where the existing architecture already gives these properties
  (§0).
- **Two kinds of reservation.** Internal state locks, and reservations
  that other operations depend on, are distinct from bounded
  execution-capacity reservations:
  - an execution-capacity reservation stays occupied while an abandoned
    callback runs;
  - a mutation reservation is acceptable only if conflicting and reentrant
    operations fail boundedly.
- **Native events and optional consumers.** Native, protocol-mandated
  event generation and delivery is distinct from optional application
  consumers. Normative overflow and ordering are kept. No design promises
  unlimited lossless delivery, unlimited producer progress and bounded
  memory at once.
- **Accounting outlives generations.** The accounting of abandoned
  executions survives reconnects, executor recreation and component
  restarts.
- **Shutdown.** Late results cannot mutate closed or superseded state,
  resurrect resources or authorize new operations. Accounting and cleanup
  remain allowed.
- **SKS.** The store-under-lock execution of the SKS correction is not the
  final design. It shipped in v1.53.0 (#173) with the known limitation in
  RELEASE.md, and workstream 6a removes it (§9.3).
- **Independent patches.** The v1.52.x, v1.53.x and v1.54.x security and
  correctness releases stay independent of this architectural release.

Two exceptions keep their locks by design. They are listed as exceptions,
not as violations:

- A per-connection I/O serialisation (`internal/websocket.Conn.wmu`, and
  `uasc.SecureChannel.sendGate` while bytes are written) may be held while
  the application's `net.Conn` writes, because the connection belongs to
  the application. Such a connection gets connection-local ownership
  (§4.1), and nothing beyond the connection depends on it.
- Configuration-time callbacks that run on the application's goroutine
  before the component serves (one site, `none (construction time)`).

## 2. Inventory method

The generator is `internal/cmd/callbackinventory`: package main, not part
of the library or its API (`codecov.yml` ignores `internal/cmd/**`). It
never runs code of the module. It loads the packages with `go/packages`,
builds SSA and a call graph, and writes the files. The method, as
recorded in the `method` field of the JSON:

1. **Synthetic application.** The tool writes, as a `go/packages` overlay,
   a package that implements:
   - every interface the exported API accepts from an application;
   - every interface the library asserts such a value to (optional
     extensions such as `server.EventHistoryProvider`).

   It passes a function at every exported parameter, at every exported
   struct field (recursively, standard library structs such as
   `tls.Config` and `net.Dialer` included), at every exported package
   variable, and as every result of application code. An `*slog.Logger`
   is `slog.New` of an application handler.
2. **Sites.** The call graph is built by variable type analysis
   (`golang.org/x/tools/go/callgraph/vta`, seeded with CHA) over the whole
   program. A site is a call instruction in library code whose callees
   include synthetic code.
   - A call that the standard library makes on behalf of the library is
     attributed to the library call that enters the standard library
     (`via_external`). Examples: `slog.Logger.Info` calling the handler,
     `tls.Conn.Write` calling a verifier.
   - Application code reached only through an interface or function-value
     call inside the standard library gives the site `reach: possible`.
     Such sites are counted as R1? and R2?.
3. **Locks.** The tool tracks `sync.Mutex`, `sync.RWMutex` and `sync.Once`
   of module types and variables, named by field. A forward data-flow
   analysis in each function gives the locks held before each call. It
   understands:
   - lock helpers that return holding a lock;
   - unlock functions that helpers return;
   - `TryLock`;
   - deferred unlocks;
   - `outside`-style helpers;
   - lock pointers stored in fields.

   Between functions, the locks held on entry are the union over callers
   (may-held). The exception is a function passed to a higher-order
   helper: it inherits only the locks of the callers that pass it.
4. **Path confidence.** Each held lock has a witness path (`lock_paths`)
   and a confidence:
   - `static`: static calls only;
   - `dispatch`: at least one interface method call;
   - `value`: a call of a function value or of external code, resolved
     field-based. A `value` path can be infeasible, so it is reported as
     `R1?`.
5. **Goroutines and resources.** The tool records the goroutine roots from
   which a site is reached. Essential workers, and resources that are not
   mutexes, are hand classified in `kinds.go`.
6. **Reentrancy.** The tool records the exported API whose calls may take
   a lock held at the site.
7. **Classification.** Category, execution model, remediation and
   workstream are hand classified (`kinds.go`). `TestKindsClassified`
   fails when a new kind is not classified.

### 2.1 What the inventory cannot show

The inventory is an aid, not proof of compliance. Its totals are
diagnostics, not assurance. `TestInventoryInSync` proves that the files
are reproducible, and `TestKindsClassified` proves that every kind
discovered is classified. **Neither proves completeness.** The known
limits:

| Limit | Consequence | Supplement (owner) |
|---|---|---|
| Generic functions and types are not instantiated by the synthetic application (`gaps` in the JSON) | application code reached only through a generic type parameter is not found | explicit review of every generic function and type of the library that takes an application type argument, recorded in WS8a (§13) |
| `String`, `Error`, `GoString`, `Format`, `fmt`, `errors`, `reflect`, `encoding/json` and the other `any`-typed packages are not followed; `slog.LogValuer` resolution is not followed | an application `Error` or `LogValue` that runs under a lock, for example while an application error is formatted in a log call, is invisible (fixture: `Format` in testdata, `nosite`) | targeted review of String/Error/Format/LogValue per lock region of §3.2 and per essential worker; the narrow static check of WS8a; the runtime tests of WS8b with adversarial formatters |
| Dynamic calls inside the standard library are resolved context-insensitively (`reach: possible`) | R1? and R2? may be infeasible, and feasible ones may be under-attributed | runtime tests of the dynamic stdlib calls (the `io.ReadFull` reader, `tls` callbacks, `http` handlers, `net` dialer controls) in WS8b |
| Lock propagation between functions is context-insensitive (may-held) | a lock may be reported at a site where no feasible path holds it | the witness path of each lock (`lock_paths`) is validated by hand for every region of §3.2 and by each workstream for its files; a confirmed-infeasible path is recorded with its reason, never silently dropped |
| Channels, `sync.WaitGroup`, `sync.Cond`, reservation flags and request-order slots are not locks to the data-flow analysis | a dependency cycle through them is not found | a dependency-cycle review of channels, WaitGroups and reservations (§3.3 is its current state), repeated by each workstream that adds a reservation |
| Essential workers and resource frames are a hand list (`kinds.go`) | a new essential worker is invisible until it is listed | the essential-worker classification is maintained: each PR that adds a goroutine root states whether it is essential |
| Code outside the module (applications, the standard library itself) | not inventoried | out of scope |

Rule: no workstream claims a path safe because the inventory has no site
for it. A reviewed blind spot is recorded with its evidence in the PR
that reviews it.

### 2.2 Analyzer fixtures

`TestAnalyzerFixtures` runs the analysis on
`internal/cmd/callbackinventory/testdata/fixture`, a synthetic library
with known answers. Each call of application code in the fixture carries
the expected result on its line: violations and locks, `clean`, or
`nosite` for a documented blind spot. An unexpected site fails the test,
and so does a missing one.

| Fixture | Expected |
|---|---|
| lock taken by the caller of the function that calls the application (outer lock) | R1 R2 with the caller's lock |
| `Lock` + `defer Unlock` in the calling function | R1 R2 |
| lock and deferred unlock in a callee that has returned | clean |
| unlock function returned by a helper, called after the callback / before it / deferred (`defer s.lockMu()()`) | R1 R2 / clean / R1 R2 |
| interface dispatch: a library interface method call under a read lock reaches the application | R1 R2 with the read lock |
| application function value called under a lock | R1 R2 |
| library closure stored in a field and called under a lock (field-based value path) | R1? |
| `String`, `Error` and `fmt.Sprint` of an application value under a lock | nosite (blind spot of §2.1) |
| goroutine started under a lock | clean (the goroutine does not hold it) |
| goroutine classified as an essential worker | R2 |
| nested lock scopes: inner released / both held / both closed before the call | R1 R2 with the outer only / R1 R2 with both / clean |
| `TryLock`: success branch / failure branch | R1 R2 / clean |
| `outside`-style helper that releases the caller's lock around the callback | clean |

The fixture test also runs under the race detector. That run is the race
coverage of the analysis code; the whole-module run is too large for it
(§2.3).

### 2.3 Reproducibility and the pinned-toolchain job

The analysis includes the standard library, so its result depends on the
Go release (`go_version` in the JSON). Two CI paths cover it:

- **The Inventory job** (`.github/workflows/ci.yml`, `inventory`):
  - pinned to the Go release that generated the files;
  - sets `CALLBACKINVENTORY_REQUIRE=1`, which turns every skip of the
    whole-module check into a failure;
  - runs the package's tests verbosely, then
    `go run ./internal/cmd/callbackinventory -check`.

  `TestInventoryJobPinned` fails when the job's Go release differs from
  `go_version`, when the job does not set the variable, or when it runs
  under the race detector. So the check cannot pass by skipping, and it
  cannot drift to another standard library.
- **The shared test and race jobs** run the package too:
  - on another Go release, or under `-race`, the whole-module tests skip
    (without the variable);
  - `TestAnalyzerFixtures` runs everywhere, the race job included.

  Analysis and race are therefore both mandatory: the analysis in the
  Inventory job, the analyzer's race coverage in the race job.

Regenerate with `go run ./internal/cmd/callbackinventory` after a change
that adds, moves or removes a site. `-check` compares without writing.

## 3. Inventory summary

### 3.1 Counts

Generated. The R1 and R2 counts are of static and dispatch paths.

<!-- BEGIN generated by go run ./internal/cmd/callbackinventory -->

### Totals

| | Sites |
|---|---:|
| Application execution points | 892 |
| Under an internal lock (static or dispatch path) | 84 |
| On an essential worker (static or dispatch path) | 243 |
| Violating R1 | 54 |
| Violating R2 | 247 |
| R1? (lock only on a function-value path, or reach possible; review) | 437 |
| R2? (reach possible; review) | 46 |
| Reach possible: application code only through an interface or function-value call inside the standard library | 101 |
| Category hand classified (kinds.go) | 892 |

Reviews of the violating sites (review.go, §15 items 1 and 2):

| Verdict | Sites |
|---|---:|
| infeasible | 63 |
| bounded | 508 |
| open | 0 |
| unreviewed | 3 |

### By category

| Category | Sites | R1 | R2 | Execution model |
|---|---:|---:|---:|---|
| authorization | 115 | 0 | 11 | prepare, isolated bounded decision (executor), revalidate, commit; fail closed |
| configuration | 1 | 0 | 0 | none: runs on the application's goroutine while it builds or configures a component, before the component serves |
| data provider | 413 | 41 | 127 | isolated request execution with a deadline (executor); timeouts reported as uncertain where an effect may have happened |
| notification | 42 | 0 | 12 | post-commit delivery outside every lock, ordered by commit sequence |
| observational | 36 | 0 | 6 | bounded asynchronous delivery (internal/callback observational lane, secobs precedent) |
| persistence | 65 | 0 | 4 | staged transaction: prepare, reserve, persist outside locks (executor), reconcile, finalize; fence on uncertainty |
| transport | 217 | 10 | 84 | isolated lifecycle with cancellation and I/O deadlines; only a per-connection I/O lock may be held |
| unclassified | 3 | 3 | 3 |  |

### By remediation

| Remediation | Sites |
|---|---:|
| isolated decision + revalidation | 106 |
| isolated execution with deadline | 364 |
| move out of lock;  | 3 |
| move out of lock; isolated decision + revalidation | 9 |
| move out of lock; isolated execution with deadline | 49 |
| move out of lock; transport deadlines | 19 |
| none (construction time) | 1 |
| observational lane | 36 |
| post-commit dispatch | 42 |
| staged persistence | 65 |
| transport deadlines | 198 |

### By workstream

| Workstream | Sites | R1 | R2 |
|---|---:|---:|---:|
| 2 | 21 | 0 | 0 |
| 3 | 5 | 0 | 0 |
| 4 | 321 | 12 | 33 |
| 5 | 141 | 4 | 60 |
| 6 | 83 | 1 | 11 |
| 7 | 321 | 37 | 143 |

<!-- END generated -->

Every site that violates R1 or R2 is listed, by workstream and file, in
[callback-inventory.md](callback-inventory.md#sites-violating-requirement-1-or-2),
with its locks, essential workers and resources. The JSON has the full
record of each site: goroutines, reentrancy, cancellation, failure
consequences today, and remediation. Line numbers in this section are at
the merge of v1.53.0 into this branch.

### 3.2 Lock regions

Most R1 sites sit below a few lock regions: code that takes a lock and
then calls a function that, many calls down, reaches application code (a
log call, a `ValueFunc`, a transport). The table "Lock regions reaching
application code" of callback-inventory.md lists every region with the
number of R1 sites below it. The largest, checked by hand against the
code:

| Region | What runs application code inside it | Workstream |
|---|---|---|
| `Server.serviceMu`, taken for a whole request by `serve` (`server/service_handlers.go:140`, `lockService`, `server/request_order.go:71`); released only inside `outside`/`outsideAccess` (`request_order.go:81`, `:94`) | AccessController and Guard checks of built-in services, serial methods, RoleMapper, NodeManagement access, audit emission and its `EventAccessController`, `HistoryProvider.ReleaseContinuation`, loggers | 4 (§8) |
| `Server.importMu`, `ImportNodeSetXML` (`server/nodeset2_import.go:46`) | the model-change notification of the imported nodes (ValueFunc, event observers, RecordEvent), loggers | 2 |
| `MapNamespace.Mu` in `changeNotification`, `expireIdentities`, `AddCondition`, `importNodeSet` | `ValueFunc` of the sampled node, filter evaluation over a `NameSpace`, session close and signing | 2, 4 |
| `Node.valueMu`, `updateNodeValue` (`server/write_value.go:66`) | `ValueWriter`, validators, change notification | 4 |
| `histSetMu`, `SetHistorian` (`server/historian.go:200`) | the historian, through model changes of the History nodes | 2 |
| `certAlarms.evalMu`, `groupState.evalMu`, `Condition.emitMu` | condition evaluation, event emission, `RecordEvent` | 2, 4 |
| `pubsubState.txn`, `HoldPubSubConfiguration` (`server/pubsub_group_version.go:89`) and `UpdatePubSubConfiguration` | `PubSubConfigurationStore`, SKS stores, model changes of the PubSub nodes | 6a, 6b, 2 |
| `KeyService.mu` and `KeyPusher.mu` (`lockWith`, `pubsub/security/update.go:153`; `storeLocked`, `store.go:230`; `commitLocked`, `update.go:356`) | `SecurityGroupStore`, `PushTargetStore`, `KeySource`, loggers | 6a |
| `RoleSet.opMu`, `persistLocked` (`server/roleset_store.go:248`) | the RoleSet store | 6b |
| `GDS.mu` (`gds/gdsserver/certdir.go`) | directory and certificate stores, revocation checks | 6b |
| `uafx/fxserver` `Connections.call`, `.health`, `.mu`, `persistence.mu`, `ConnectionManager.mu`, `.amu`; `uafx/fxcm` `set.mu`, `persistence.mu` | the store (`fxstore`), PubSub configuration of the server, method calls to peers | 6b |
| `fileHandle.mu`, `FileDirectory.mu` | `FileContent`/`DirectoryBackend` of the application | 4 |
| client `deliverMu` (`client_sub.go:396`, `client_sub_received.go:88`), `subMux` (`client_sub.go:236`), `Session.activateMu` (`client.go:2121`), `dynamicTypes.mu` (`client_datatypes.go:418`) | notification channels, the transport and dialer, `crypto.Signer`, loggers during network round trips | 7 |
| `uasc.SecureChannel.openingMu` (`uasc/secure_channel.go:1097`), `sendGate` write lock in `renew` (`:1562`), `channelInstance` lock (`:1864`) | `crypto.Signer` and certificate verification while a token is issued or renewed; the application's `net.Conn` | 7, 4 |
| `monitor.Subscription.mu` (`monitor/subscription.go:483`), `gds.PullClient.mu` (`gds/pull.go:53`) | client round trips under the lock | 7 |

### 3.3 Serialisations that are not mutexes

The dependency-cycle review of §2.1, current state. These are recorded as
resources in `kinds.go`:

| Resource | Held while | Effect of a blocked callback |
|---|---|---|
| Per-session request order (`requestOrder`, `server/request_order.go:105`) | the request's handler runs | later requests of the session wait; with `WithParallelSessions(false)` the dispatcher runs the handler itself, so every session waits |
| In-flight admission (`server/inflight_limits.go:136`) | the request's handler runs | a blocked handler keeps its admission; enough of them hold back the connections by back pressure |
| `MonitoredItemService.runSampler` (`server/monitored_item_filter.go:712`), one `time.AfterFunc` for the whole server | `ValueFunc` of sampled nodes | sampling stops for every subscription |
| `Subscription.run`, `channelWriter.run` | event filters, `ValueFunc` through `takeSample` | the publishing of that subscription or channel stops |
| `channelBroker` / `uasc` dispatcher, `serveConn` | transport reads and writes, certificate validation | the channel stops |
| PubSub `runConnection`, `runWriterGroup`, `runReceiver` | `DataSetHandler`, `TargetWriter`, `EventHandler` (receive goroutine), `DataSource` (writer group, under `pubMu`; v1.81.0: its own goroutine, before `pubMu`) | the connection or writer group stops publishing or receiving |
| Client `monitor`, publish loop, `deliverReceived` with `DeliveryBlock` | notification delivery, state handlers (blocking `stateCh` send, `client.go:1481`) | publishing and Republish stop for every subscription of the client |
| `tokenSource` busy flag | the application's token source | identity renewal stops |
| `secobs.Queue` (`internal/secobs/queue.go`) | the observer | nothing: bounded queue, drops counted (the precedent) |
| `Server.Close`: `s.cb.Close` bounded, `s.writers.Wait()` unbounded (`server/server.go:1158`, `:1162`) | the `ValueWriter` goroutines | `Close` waits as long as a writer blocks |
| `PubSub.Close` waits for its `WaitGroup` without a bound | the runtime goroutines | `Close` waits as long as a callback blocks |

## 4. Categories and execution models

`kinds.go` gives the category of each kind of application code. Each
category has a model; §0 decides, per situation, whether that model needs
the execution foundation of §5.

| Category | Model | Lock rule | Deadline | Failure of the callback |
|---|---|---|---|---|
| Observational: loggers, metrics, security observers, refused-call observers, error reports | bounded independent delivery: one lane per observer, bounded queue (items and bytes), explicit overflow and counters, panic and Goexit contained | never under a lock; the enqueue never blocks | none: the library never waits for the lane | dropped events counted; the protocol outcome never depends on the observer |
| Notification: model changes, condition events, state changes, `RecordEvent`, change notifications, the PubSub configuration hook | committed record in a journal owned by the library (§6, §7); optional consumers fed through lanes | after commit, no lock | none on native processing; consumers are bounded by their lanes | the committed state stands; consumer loss is counted and reported |
| Authorization: AccessController family, Guards, Event access, validators, authorizers, `tls` verify callbacks | prepare, decide without locks (bounded), then revalidate and admit the effect as one boundary (§8) | decide with no lock | per decision | refuse (fail closed); a late result is discarded |
| Data provider: historian, methods, `ValueFunc`, `ValueWriter`, `NameSpace`, files, keys, signers, `RetryPolicy`, codecs | bounded execution with a deadline where it would otherwise hold a shared resource (§5); owned inputs and outputs (§5.6) | none held | the server's execution limit; `TimeoutHint` is a hint (§5.3) | the operation fails; a timed-out write or method reports an uncertain outcome; never retried automatically |
| Persistence: stores of SKS, PubSub configuration, RoleSet, push targets, GDS, UAFX | staged transaction with fencing over the real durable mutation domain (§9) | none held while the store runs | per write; a timeout never releases the fence | dependent and conflicting mutations fenced until the outcome is reconciled |
| Transport: net, tls, http, PubSub transports, SKS dialers, UAFX sessions | per transport kind (§4.1) | only the connection's own I/O serialisation | native deadlines where the library owns the transport | the connection fails; shutdown and other connections never depend on it |

### 4.1 Custom transports

A deadline set through application code is not a bound. A custom
`net.Conn` can ignore it, or block, panic or re-enter in `SetDeadline`,
`Close` or `Write`. Treatment per kind of transport:

| Transport | Treatment |
|---|---|
| Library-owned standard transport (`net.Dial`, `net.Listen`, `tls` with library defaults) | Native deadlines and cancellation; no worker hand-off, no extra goroutine |
| Custom dialer: the client's dialer option, SKS and PubSub broker dialers, `net.Dialer.Control` | Bounded admission of concurrent dials per owner. Cancellation through the context. A connection that a dial returns after its caller gave up is closed by the goroutine that ran the dial, which already exists; there is no second unbounded cleanup path, and that goroutine counts against the dial budget until the late `Close` returns |
| Custom `net.Conn`, the application's connection | Isolated, connection-local ownership. Only the connection's own reader and writer touch it, and only its own I/O serialisation is held. `Close` of a custom connection runs on the connection's goroutine or a bounded closer and is never awaited by `Server.Close` or the client's `Close` beyond their deadline |
| Custom TLS signer or validator: `crypto.Signer`, `VerifyPeerCertificate`, `VerifyConnection` | Bounded security execution (§5, authorization budget for verifiers, data budget for signers), never under `openingMu`, `sendGate` or a channel-instance lock. The result is validated: a signature is checked against the certificate's public key before use; a verifier's acceptance never overrides a native refusal |
| Custom PubSub transport (the transport registry) | Bounded lifecycle and per-transport containment: one transport's open, read, write or close never blocks another transport, the PubSub runtime or `PubSub.Close` beyond its bound |

There is no generic worker pool for ordinary socket I/O.

### 4.2 Clocks and random sources

There is no silent provider substitution. When an application-supplied
source fails (panics, ends its goroutine, does not return within its
bound, returns an error), the library does not quietly use another one.

| Source | Use in go-opcua | Failure handling |
|---|---|---|
| Clock for internal execution, resource accounting and shutdown bounds | executor deadlines and limits, request deadlines, the shutdown bound of `Close` (§5.2 rule 9), lane and journal accounting, back-off of settle loops | Library-owned monotonic timing (the monotonic reading of `time.Now`, `time.Timer`). Never an application clock, never wall-clock arithmetic, so a wall-clock step cannot lengthen or shorten a bound |
| Application clock for timestamps and timers: `server.WithAlarmClock` (`server/clock.go:14`) | `Clock.Now` for `UnshelveTime` and condition event times; `Clock.AfterFunc` for shelving expiry, OnDelay/OffDelay, ReAlarmTime | Explicit failure: the operation that needs the time fails before it takes effect (for example, a Shelve method call returns a bad status) and the failure is counted and reported. A documented fallback to the system clock is available only when the application configures it (an additive option). Revision 2's silent per-condition fallback is withdrawn |
| Clock for certificate validity (the trust-list validation clock, internal) | certificate validity checks | Keep the configured policy; fail closed |
| Clock for key lifetime: `pubsub/security.WithClock` (`pubsub/security/keyring.go:63`) | rotation, key start times, restart advance (§9.3) | Never silently change the time basis. If the clock fails, the operation that needs it fails, and `GetSecurityKeys` returns a bad status rather than keys computed on another clock |
| Application random source: `pubsub/security.WithRandom` (`keyring.go:79`) | key material | Fail the cryptographic operation (already the case: `io.ReadFull` error becomes Bad_InternalError, `pubsub/security/policy.go:186`, `keyservice.go:582`) unless a fallback was explicitly authorised by configuration |
| Library default | everything else | `crypto/rand` |

Hot paths use clock snapshots: one read per operation, passed down, and
no executor per clock read.

As implemented (WS8): the GDS (`gdsserver.Config.Now`) and the SKS
(`security.WithClock`) read the clock of the application before their
locks and keep the time for the code under them (`GDS.lock`,
`KeyService.lock`); a clock that fails fails the operation before a lock
or gate is held. Deviation for `WithRandom`: the keys a KeyService
generates under its lock come from a key source of the library, AES-256
in CTR mode, seeded with 48 bytes of the application's source, read before
the lock whenever keys were drawn since the last seed. A source that
fails fails key generation from the next seed on, not at once: key
material is never drawn from the application's reader under a lock.
The alarm clock of the server (`WithAlarmClock`) is read where the server
is entered with no lock held (a request before `serviceMu`, `outside`
before it takes `serviceMu` again, the Condition and AlarmGroup API, the
alarm timers, the certificate alarms); the code under the locks uses the
latest reading, which goes forward only. The timers that code starts and
stops are queued and started or stopped where the server is left (the
end of the request or call); a timer is due at the reading it was started
at plus its duration, so starting it late does not delay it. The system
clock is library code and is called directly. A Domain of `uafx/fxstore`
reads `DomainOptions.Rand` once, in `OpenDomain`, for the key of its batch
identities (AES-256 of a counter), never under its gate.

An application clock never takes part in the library's own bounds. A
failing, frozen or stepping application clock can therefore make the
operations that need it fail. It cannot stop or stretch execution limits,
resource accounting or shutdown.

Replacing the process-wide `crypto/rand.Reader` is process-level
configuration, outside the guarantee. The library cannot isolate a
process-wide reader without an entropy source of its own, which would
override the application's trust decision. LIMITATIONS.md states this
limitation.

### 4.3 Logging

Decision Q1: (a), with the F10 corrections.

- **Placement.** Hot paths (secure-channel dispatcher, PubSub receive and
  writer loops, sampler, publish loop) use internal counters. A summary of
  the counters is logged periodically from a non-essential goroutine.
  Elsewhere on shared workers, logging goes through one bounded lane per
  logger.
- **Isolation.** The lane isolates every method of the application's
  handler: `Enabled`, `Handle`, `WithAttrs` and `WithGroup`, and attribute
  resolution and formatting (`LogValuer`, `String`, `Error`, `Format` of
  attribute values). On a shared worker the decision whether to log comes
  from a level snapshot that the lane refreshes. The worker never calls
  `Enabled`. `WithAttrs` and `WithGroup` of a derived logger run in the
  lane when the logger is derived, never on the worker.
- **Owned data.** The lane receives owned diagnostic data: library types
  and copied scalar values, resolved into a library-owned record before
  enqueueing. It never receives live mutable application objects.
  Copying a `slog.Record` is not enough: its attribute values can be
  application objects.
- **Redaction** happens before data enters a retained queue. Contexts,
  large payloads, certificates, private keys, credentials and
  authentication tokens are never retained. This is the rule of the
  AuthenticationToken fix, applied to every lane.
- **Failures.** Lane drops and handler failures (panic, Goexit, timeout)
  are counted internally and reported through the counters. They are never
  logged through the failing logger, so there is no recursive failure
  logging.
- **Interfaces.** The existing logger interfaces (`*slog.Logger` options)
  are reused. There is no new public logging framework.
- **Off workers.** A log call on the application's own goroutine, with no
  internal lock held, may call the handler directly (§0, synchronous
  where safe).

## 5. Execution foundation (`internal/callback`, WS3a)

This is a package internal to the module. The server, PubSub, the client
and the stores use it only where §0 calls for explicit isolation. The
proposed files are:

- `executor.go`: pools and reservations;
- `admission.go`: budgets and resource-level admission;
- `result.go`: outcomes;
- `lifecycle.go`: shutdown;
- `lane.go`: observational lanes;
- `metrics.go`: counters.

### 5.1 Shape

A sketch of the internal API (proposed, not module code):

```text
type Resource string   // admission key below a category: "historian", "method:ns=2;i=7", "file", ...

type Budget struct {
	Workers    int            // execution reservations of the category (total, queued and abandoned included)
	PerResource int           // reservations one resource may hold in the category
	PerSession  int           // reservations one session may hold (server)
	QueueItems  int           // lanes: items
	QueueBytes  int64         // lanes: bytes
	Limit       time.Duration // the execution limit of one call (documented policy)
}

type Executor struct{ /* one set of pools per long-lived owner */ }

func New(owner string, budgets map[Category]Budget) *Executor

// Do admits f under (category, resource, session), runs it on a worker and
// waits until the limit, ctx or the owner's Close. The outcome is one of:
// Done, Panicked, Exited (runtime.Goexit), TimedOut, Rejected (no capacity:
// never waits), Closed.
func (e *Executor) Do(ctx context.Context, c Category, r Resource, s SessionKey, f func(context.Context) error) Outcome

func (e *Executor) Close(ctx context.Context) error // initiation never blocks; completion waits at most min(ctx, shutdown bound)
```

### 5.2 Rules

1. **Each independent execution consumes its own capacity.** A
   reservation is taken when `Do` admits a call. It is released when `f`
   returns, panics or calls `runtime.Goexit`, not when the caller stops
   waiting. A callback that ignores cancellation keeps its reservation,
   and no replacement worker is started. The number of goroutines that run
   application code is at most the sum of the budgets, whatever the
   callbacks do. The pattern `go cb(); select { case <-done: case
   <-ctx.Done(): }` is never used: it leaks a goroutine per timeout.
2. **Workers are long-lived and created lazily.** A worker is started the
   first time its category needs one, up to the budget, and then takes
   calls from a channel; a call does not start a goroutine. With no
   application code configured, no worker exists (§5.4). A worker whose
   callback calls `runtime.Goexit` ends. Its deferred function records
   `Exited` and starts one successor, as `secobs.Queue` does, so the
   count of live workers never exceeds the budget.
3. **Admission is bounded and never waits** (F01). When no reservation of
   the category, resource or session is free, `Do` returns `Rejected` at
   once, with a documented error: `Bad_ResourceUnavailable` on the
   server's request paths, ErrCallbackCapacity (proposed name) in the
   client and PubSub. A saturated category rejects new dependent work
   promptly and never queues without bound.
4. **Ownership is never inferred from a context value** (F01). A context
   can be retained, copied, passed to another goroutine or reused after
   the callback ended. So it proves neither which worker a call runs on
   nor that a reservation is valid. Contexts carry only cancellation and
   deadlines. They never grant capacity, never bypass admission and never
   select an inline path. **There is no inline nested execution.** A
   callback that calls the library (reentrancy) gets, for every
   independent execution, its own reservation through the same
   non-waiting admission.
5. **Shutdown is a bounded state transition, not a wait for callbacks.**
   No goroutine identity is used: no reentrancy mechanism depends on which
   goroutine calls. `Close` has two parts:
   - **Initiation.** Closing is a state change of the owner. It is
     idempotent, never blocks, and runs no application code. It stops
     admission, cancels the contexts of running calls, and marks every
     running execution as belonging to the closing generation.
   - **Completion.** `Close` then waits for the running executions to end,
     for at most the shutdown bound (rule 9). Executions still running at
     the bound are abandoned and counted (rule 10). `Close` returns an
     error that names how many were abandoned.

   So a callback that calls `Close`, directly or indirectly (through
   another library call, through an application function that calls
   `Close` of a component that shares the owner, or from a goroutine it
   started and waits for), waits at most the shutdown bound. That bound
   includes its own execution, which cannot end while it waits. It never
   waits forever. The library does not try to recognise such calls. A
   second `Close` during completion waits on the same completion and the
   same bound; it does not restart them. Bounded, identity-free semantics
   cover every indirect path. An exclusion based on goroutine identity
   would cover only the direct call on the worker goroutine.
6. **Recursion and cross-category recursion are bounded.** Each nested
   level holds one reservation until it returns, and admission never
   waits. So a chain that needs capacity held by its own outer calls, in
   one category or across categories, ends in `Rejected`, not in a
   wait-for cycle. A self-recursive callback is rejected at the latest
   when its resource or category budget is used up.
7. **Deadlines.** Each call gets the minimum of the context's deadline and
   the category's execution limit. A nested call cannot extend its
   caller's deadline. The callback receives the context; cancellation is
   cooperative. When the deadline passes, `Do` returns `TimedOut` and the
   caller continues. The callback's later result is discarded (rule 11).
8. **Panic and Goexit reporting never uses the application logger on the
   failed worker** (F01). A panic is recovered on the worker. The
   reservation is released first. Then the panic is recorded as an owned,
   redacted report (stack truncated, no application values) in a counter
   and in the observational lane of the owner's logger. The worker never
   calls the application's handler itself, so a logger that blocks cannot
   keep a reservation held. A Goexit is detected by a flag in the worker's
   deferred function (recover does not see it) and handled the same way.
9. **Finite, library-owned shutdown bound.** `Close` waits for at most the
   earlier of two times:
   - its context's deadline;
   - the owner's shutdown bound. This is library-owned and finite, with a
     default of 10 s, configurable by an additive option. It is measured
     on the monotonic clock (§4.2).

   Even with `context.Background()`, `Close` returns within the bound.
   Reservations still occupied then are abandoned: their goroutines finish
   when the callback returns, and do nothing after that except accounting
   and disposal (§5.6). Every wait in the shutdown path is under this
   bound, for every component of the owner: executor, lanes, writers,
   transports. Examples are today's unbounded `s.writers.Wait()` in
   `Server.Close` and the `WaitGroup` wait of `PubSub.Close` (§3.3).
10. **Accounting outlives generations.** Budgets and the count of
    abandoned executions belong to the long-lived owner (the `Server`,
    the `Client`, the `PubSub`), not to a connection, a session or an
    executor instance. A reconnect, a restarted component or a recreated
    executor starts with the reservations of the callbacks still running.
    So does a component started again after `Close`, where the type allows
    it. Each execution carries the generation it was admitted in. When it
    terminates, it releases its reservation in the owner's accounting,
    never in a later generation's fresh budget. Nothing resets the
    counters. Execution-capacity reservations are not dependencies: no
    operation waits for one to be released.
11. **Late results are inert.** A result that arrives after its caller
    stopped waiting is discarded by a generation check (§8.2). So is a
    result that arrives after the owner closed or replaced the state it
    was for: a closed session, a superseded configuration, a stopped
    component. A late result cannot mutate state, resurrect a resource or
    authorize an operation. Accounting and the disposal of returned
    resources (§5.6) still run.
12. **Observational lanes are not the executor.** Each observer (logger
    handler, metrics, security observer, `RecordEvent` consumer) gets one
    lane: a bounded queue in items and bytes, and one goroutine, created
    when the observer is configured. The library never waits for a lane.
    A full lane drops and counts. Native protocol events never go through
    a lossy lane (§6, §7).
13. **Non-waiting admission is not independent progress.** A refusal
    within a bound does not make a loop that serves many consumers
    independent of them. A shared loop that calls application code for
    each consumer in turn (a dispatcher asking each subscription's
    access controller, a sampler asking each node's `ValueFunc`) still
    progresses at the speed of the slowest callback, multiplied by the
    number of consumers. Rule: **a shared library loop never waits on an
    application callback, sequentially or otherwise.**
    - It hands the work to a per-consumer stage: a bounded queue owned by
      the consumer (session, subscription, monitored item, reader),
      served by the execution foundation.
    - It continues at once.
    - The stage completes the work in order for that consumer, and its
      bound and overflow are the consumer's: normative overflow for event
      queues, a refusal or a counted drop elsewhere.

    The loop's progress depends only on library code. A blocked
    application callback stalls at most the consumers whose stage it
    serves. §6.3 point 4 applies this rule to native event dispatch.

### 5.3 Budgets

Decision Q5: conditional (a). The values below are for development and
benchmarks only. Production defaults come from workload and saturation
benchmarks in WS3a and WS8. All values are additive configuration.

| Requirement | Design |
|---|---|
| A total budget per long-lived owner, counting queued and abandoned executions | `Workers` per category per owner; abandoned executions keep their reservation (rule 1) |
| Subsystem or resource-level admission, so that one provider cannot monopolise a category | `PerResource` below each category. Example: 64 blocked historian calls exhaust the `historian` share of the data category, not `ValueFunc`, Method or file services |
| Per-session limits | `PerSession`: one session cannot hold more than its share of any category |
| Queue bounds in bytes as well as items | lanes and delivery queues have `QueueItems` and `QueueBytes` |
| Counters for saturation, timeout, active and abandoned executions | per owner, category and resource. Exposed through the existing metrics and diagnostics paths (server diagnostics, `DeliveryStats`-style accessors), not a new framework |
| No reset across reconnect or executor recreation | rule 10 |
| Lazy worker creation | rule 2 |

Proposed development values: authorization 16 workers (per resource 8,
per session 4, limit 5 s); data 64 (per resource 16, per session 8,
limit 60 s); persistence 4 (one in flight per durable mutation domain,
§9.2, limit 30 s); transport per connection.

**TimeoutHint is a hint** (OPC 10000-4, RequestHeader): a client's statement of how
long it will wait. The server's execution limit is a separate, documented
policy. A request is answered by the earlier of the two. The callback's
reservation lasts until the callback terminates, whatever was answered.

### 5.4 Performance invariant

On ordinary Read, Write, Browse, Publish and the PubSub publish and
receive paths, when no custom application code is configured for that
path, the isolation adds:

- no executor scheduling (no channel hand-off, no goroutine switch);
- no timer;
- no allocation.

"No custom application code" means stored values, the default access
controller, no ValueFunc, no observer, and no logger above the enabled
level.

The decision is made once, when the component is configured (a nil check
of a field or a flag set by the option), not per call through an
interface. Gates, part of WS3a and enforced from WS8:

- `testing.AllocsPerRun` pins the allocation count of each path to its
  v1.53.0 value;
- benchmarks of the same paths are compared with v1.53.0 (`benchstat`)
  and reported in each PR that changes the path;
- a test counts goroutines and timers before and after a burst without
  application code, and requires them equal.

### 5.5 Failure semantics

| Failure | Response |
|---|---|
| Callback panics | `Panicked`: the operation fails (`Bad_InternalError` on the server, an error in the client and PubSub); reservation released; reported per rule 8 |
| Callback calls `runtime.Goexit` | `Exited`: as for a panic; the worker is replaced once |
| Callback exceeds its deadline | `TimedOut`: the caller continues; the late result is discarded; the reservation stays until the callback terminates |
| Executor, resource or session share saturated | `Rejected` at once, with the documented error (rule 3) |
| Reentrant callback | its own reservation through non-waiting admission; runs or is rejected promptly; no lock held, so no lock-order cycle |
| Callback calls `Close`, directly or indirectly | initiation is immediate; completion waits at most the shutdown bound, then abandons and counts what still runs, the calling callback included (rules 5, 9) |
| Late result | discarded by the generation check (§8.2) |
| Late external side effect (write, method) | reported as uncertain: `Bad_Timeout`, with the outcome documented as unknown; never retried automatically (§5.6) |
| Shutdown | bounded by the context of `Close` |

### 5.6 Ownership and late side effects

| Topic | Contract |
|---|---|
| Input ownership | The callback receives owned values: copies, or values the library no longer touches. It may retain them after it returns |
| Output ownership | A value the callback returns becomes the library's. The library copies it where it keeps it beyond the call. The application must not modify a returned value after returning it |
| Transfer of resources | A resource handed over in a result (an `io.ReadCloser` of a file backend, a connection of a dialer, a continuation point) is owned by the library from the moment the callback returns, whether or not the caller still waits |
| A resource returned after a timeout | Disposed of (`Close`, `ReleaseContinuation`) by the worker that ran the callback, under the same reservation, bounded by the disposal limit. It is never published to state and never handed to a later request |
| Concurrency per provider | Documented per extension point. By default an extension may be called concurrently. Serial contracts (`RegisterSerialMethod`, a file handle, a serial store) are kept by a per-resource reservation that lasts **until the callback actually terminates**, not until its caller times out |
| Order of started effects | An effect that has started is ordered before later operations of the same serial domain: a later invocation cannot start while the earlier one runs, timed out or not (Q2). In other domains, no order between an abandoned effect and later operations is promised, and the documentation says so |
| Retries | Timeouts never trigger automatic retries of Methods, external writes or persistence. An uncertain outcome is reported as uncertain |

A timed-out `RegisterSerialMethod` handler keeps its per-method
reservation until it terminates. The next call of that method, including a
reentrant one, finds no capacity and fails promptly with
`Bad_TooManyOperations`. It does not overlap and does not wait without
bound. The same holds for file handles and every other serial contract.

## 6. Model-change commit journal (WS2)

### 6.1 Today

A mutation notes its changes in a collector (`modelChanges`,
`server/model_change.go:190`). One collector covers one service request
(`defer mc.flush()` in each NodeManagement handler,
`server/node_mgmt_service.go:361`, `:560`, `:748`, `:935`) or one Go API
call. `flush` (`:238`) does three things:

- it bumps the NodeVersion of each recorded node that has one, under the
  global `versionMu` (`bumpNodeVersion`, `:315`);
- it emits one GeneralModelChangeEvent (or a BaseModelChangeEvent for
  structure-only changes) at the Server object;
- it calls `reportToViews` (`server/view_events.go:182`), which bumps
  ViewVersions and emits one event per affected View at the View and at
  the Server.

Emission is synchronous: `emitEvent` → `emitWithin`
(`server/event_monitor.go:512`). On the emitting goroutine, under
`serviceMu` on request paths, it runs:

- PubSub forwarding;
- `RecordEvent` of an `EventHistoryProvider`;
- delivery to each monitored item, with the application's Event access
  decisions.

There is no queue and no sequence. Two concurrent mutations can emit
their events in a different order than they committed.

The facts that drive the design:

- a panic between commit and `flush` on the Go API paths, which call
  `flush` without `defer`, loses the event;
- a panic inside `flush` after some NodeVersions were bumped loses the
  event and leaves versions and events disagreeing;
- a NodeVersion property whose value is an application `ValueFunc` is
  read under `versionMu` and then replaced by a static value
  (`server/node.go:554`), so the application's function is silently
  dropped after the first change.

### 6.2 What the specification allows

OPC 10000-3 §9.32
([reference](https://reference.opcfoundation.org/specs/OPC-10000-3/9.32)):

- §9.32.2: the NodeVersion of a Node changes for each ModelChangeEvent
  that concerns it, and the other way round. A Node without a NodeVersion
  does not trigger ModelChangeEvents.
- §9.32.3: the ViewVersion of a View changes when a ModelChangeEvent is
  issued for it (§5.4: Nodes added to or removed from the View).
- §9.32.4: a Server may group changes and issue one ModelChangeEvent
  after the last change of a series.
- §9.32.5 and §9.32.7: a Server may use `BaseModelChangeEventType`
  without details, after which a Client assumes that anything changed
  within the event's source. A Server should issue exactly one
  ModelChangeEvent for an update or a series of updates.
- OPC 10000-5 §6.4.32: `Changes` of a GeneralModelChangeEvent has at
  least one entry. The Verb bits are those of §12.16.
- OPC 10000-3 §9.33.2: a SemanticChangeEvent does not change the
  versions.
- No clause states an order across concurrent changes, or a maximum size
  of `Changes`. The order below is a library guarantee.

### 6.3 Commit journal

1. **Commit inside the boundary.** Under the mutation's own locks, with no
   application code, the library does three things together:
   - updates the address space and references;
   - updates the library-managed NodeVersions of the changed Nodes and
     the ViewVersions of the affected Views;
   - **appends an owned, immutable record to the server's commit
     journal**, with a sequence number from the journal (a journal mutex,
     taken last, held for the append only).

   The append is the commit point of the event obligation. From then on,
   the record belongs to the dispatch mechanism, not to the caller.
2. **No lost sequence.** The append signals readiness itself: a
   non-blocking send on a one-slot channel, which cannot block and runs
   no application code. The caller has no hand-off step. A caller that
   panics, calls Goexit or blocks after the commit cannot stall later
   events or leave a hole in the sequence. A mutation that fails before
   the append has committed nothing, so there is nothing to emit. Capacity
   for the append is reserved before the mutation starts (point 3), so a
   commit never fails for lack of journal space.
3. **Bounds.** The journal bounds:
   - records (undelivered commits);
   - change entries over all records;
   - retained bytes (records hold NodeIds, type definitions and verbs,
     not values);
   - in-flight preparation: mutations that reserved append capacity and
     have not committed.

   A mutation reserves one record and its expected entries before it
   starts. If the reservation would exceed the bounds after compression
   (§6.4), the mutation is refused at its boundary with
   `Bad_ResourceUnavailable` (a service) or an error (the Go API), before
   any effect.
4. **Dispatch.** One dispatcher goroutine per server delivers records in
   sequence order to the native event subsystem: the notifier hierarchy
   and the event queues of monitored items, with normative overflow
   (`EventQueueOverflowEventType`). Native delivery is library code and
   never waits on an optional application consumer. **It never waits on
   application authorization either, neither sequentially nor at all**
   (§5.2 rule 13).
   - Events that need an application Event access decision for a
     monitored item go to that subscription's authorization stage: a
     bounded, ordered queue of (event, item) pairs owned by the
     subscription and served by the authorization budget. The dispatcher
     appends and moves on.
   - The stage asks the application, and appends allowed events to the
     item's event queue in the dispatcher's order.
   - A refused, failed, timed-out or unobtainable decision denies that
     item the event (fail closed, counted).
   - A full stage is treated as overflow of the items it serves, with the
     normative `EventQueueOverflowEventType` marker for each affected
     item.
   - Decisions that need no application code (native permissions, the
     default controller) stay on the dispatcher, synchronously.

   A blocked controller therefore delays only the subscriptions whose
   stage waits for it. The dispatcher, other subscriptions and the
   journal's capacity (§7.3) are unaffected.
5. **Optional consumers** (`RecordEvent`, PubSub forwarding of events,
   observers) are fed from the dispatcher through their own lanes (§5.2
   rule 12). Their blocking, failure or saturation is counted and
   reported (a history gap is reported as such), and never slows native
   processing (addendum).
6. **Reentrancy.** Dispatch holds no lock. A consumer can call any
   supported API, including one that mutates the address space. That
   mutation commits with its own sequence and is dispatched after the
   current one; nested dispatch never runs inline.
7. **Ordering guarantee.** Records are delivered in commit order, and the
   change records inside a record keep the order of the mutation. A
   NodeVersion or ViewVersion that a client reads after receiving an
   event is never older than the one the event announces, because the
   commit happened first.

### 6.4 Groups, Views, versions and compression

Definitions:

- **A group** begins at the first change a mutation notes and ends at its
  commit. One service request is one group (as today), and so is one Go
  API call. A NodeSet import is one group per imported namespace.
- **The version updates of a group** are the NodeVersion changes of its
  Nodes and the ViewVersion changes of the Views whose content or
  NodeVersioned members it changes. They are applied at its commit,
  inside the boundary.
- **The affected event sources** of a group are the Server object (always)
  and each View that reports events (EventNotifier SubscribeToEvents) and
  that the group changes (`changesInView`, `server/view_events.go:210`).
  Each source has its own event obligation: one ModelChangeEvent per
  group per source.

Compression (decision Q7: conditional (a)) applies only to undelivered
records, and only when the journal is at its bounds:

1. Consecutive undelivered records merge into one group. The merged
   group's Changes are the union per Node (verbs ORed). Its versions are
   the latest committed ones, and its affected sources are the union. This
   is the grouping of §9.32.4. Each affected source still gets its own
   event: the Server object one GeneralModelChangeEvent with all changes,
   and each View one with the changes in that View. **No View's event is
   replaced by the Server's or by another View's.**
2. When the merged Changes would exceed the entry bound, the group
   degrades **per source** to a BaseModelChangeEvent (§9.32.5, "re-read
   this source"). The degraded group keeps only the set of affected
   sources, which is bounded by the number of Views. One generic event
   never stands in for events required at different sources.
3. The committed event obligations are never discarded. A compressed
   group still produces at least one event per affected source, carrying
   versions consistent with what a client reads.
4. **What concurrent clients observe:** events in commit order per
   source. A NodeVersion or ViewVersion read after an event is at least
   the announced one. After a BaseModelChangeEvent a client re-reads the
   source, and the re-read sees every change of the compressed series.

### 6.5 Application-owned NodeVersion

- **Library-managed changes.** For changes the library makes, the
  library's internal version state is authoritative. It is updated inside
  the commit boundary and never read from application code under a lock.
- **Application-owned versions.** When the NodeVersion (or ViewVersion)
  property's value is the application's `ValueFunc`, the application owns
  that version. The library never replaces or silently overwrites it:
  today's replacement (`server/node.go:554`) is removed. The contract,
  documented on the setter:
  - the application changes its version for every change it makes;
  - for changes the library makes to such a Node, the library emits the
    event in the journal and the application's version is not updated by
    the library;
  - the library claims no atomicity between an application-owned version
    and the event, and does not read the version inside the commit.
- **Validation boundary.** An application version is read only by the
  data-provider path of a Read, never by the journal.
- **SemanticChangeEvents** follow the same journal (owned record,
  sequence) and change no versions (§9.33.2).

### 6.6 Conditions and other notifications

Condition state changes (`Condition.commitLocked`, `server/alarms.go:914`)
follow the same split:

- the branch and state commit under `Condition.mu` / `emitMu`;
- the event is appended to the journal as an owned record;
- emission runs after the locks, in commit order.

`ChangeNotification` of a node whose value the application owns becomes
a post-commit trigger as well. The sample (`takeSample`) runs on the
sampler under the data-provider model, never under `MapNamespace.Mu`.

## 7. AuditEvents

### 7.1 What the specification requires

OPC 10000-4 §6.5
([reference](https://reference.opcfoundation.org/specs/OPC-10000-4/6.5)):

- SecureChannel (§6.5.5): OpenSecureChannel and CloseSecureChannel are
  audited on success, and every failed invocation is audited.
- Session (§6.5.6): every Session service is audited, successful or
  failed. **Session termination shall always be audited**, timeouts and
  shutdown included, with SourceName `Session/Timeout`,
  `Session/CloseSession` or `Session/Terminated`.
- NodeManagement (§6.5.7), Write that changes system state and
  HistoryUpdate (§6.5.8), Methods that change state (§6.5.9), and
  TransferSubscriptions (§6.5.10) are audited, successful and failed.
- §6.5 does not say what a Server does when it cannot produce an audit.
  The choices below are library decisions.

So a refusal can itself need an audit, and some audits (session
termination, channel close) are caused by the server, not requested by a
client. go-opcua generates all of these today: `server/session_audit.go`,
`server/audit_update.go`, `server/audit_method.go`. Session termination is
audited from `sessionRemoved` (`server/server.go:1193`) with the three
SourceNames.

### 7.2 Three separate stages

1. **Native audit generation** builds the record: outcome, correlation,
   fields (`boundedAudit`, `server/audit_bounds.go:48`). It is library
   code, runs at the operation's completion, and writes into reserved
   capacity of the audit journal (§7.3). It never runs application code.
2. **OPC UA event delivery** moves the record from the journal into the
   notifier hierarchy and the event queues of monitored items. It applies
   the normative filtering and the per-item queue overflow
   (`EventQueueOverflowEventType`). The library adds no second, silent
   loss.
3. **Application consumers** (`RecordEvent`, PubSub forwarding,
   `SecurityObserver`, loggers) are independent lanes. A failing,
   blocking or panicking historian or logger never stalls native audit
   generation, and never turns a committed operation into a fault.

### 7.3 Capacity, reserved before admission

The audit journal holds generated records that are not yet delivered to
the event queues. Delivery is library code with no blocking step: Event
access decisions are made in per-subscription stages, never by the
dispatcher (§6.3 point 4). A record leaves the journal once it has been
handed to the stages, so the journal drains at the speed of the library,
whatever the application's controllers do. Its capacity has three parts:

1. **Lifecycle part, provisioned statically.** One closure slot per
   possible SecureChannel and per possible Session:
   - sized from the configured maximum connections and sessions;
   - reserved when the channel or session is created;
   - held until its end audit is generated.

   This covers CloseSecureChannel, CloseSession, session timeout, identity
   expiry, trust-list-driven closes, reclaim, and shutdown. Termination
   never waits for capacity and never competes with requests.

   **Across auditing configuration changes.** Auditing can be switched
   at runtime (`Server.SetAuditing`, `server/audit.go:45`). Closure slots
   are therefore reserved for every channel and session whether auditing
   is on or off. The reservation is a count, not memory: records are
   allocated only when generated. Turning auditing on later finds every
   existing channel and session already covered. Turning it off releases
   nothing: a channel or session that ends after auditing was turned on
   again still has its slot. The audit generated for a termination
   follows the auditing state at the moment of termination, as today.
2. **Request part, reserved before admission.** When a request has been
   decoded and before its handler starts, the server reserves the audit
   records the request can generate:
   - one per operation for multi-operation requests (WriteValues,
     NodeManagement items, audited method calls, HistoryUpdate details),
     bounded by the server's operation limits;
   - plus the request-level record;
   - plus the certificate subtypes of session services.

   The reservation covers the failure outcome: a failed or refused
   operation uses its reserved slot. Unused slots are returned at the
   response.

   The admission point is the existing in-flight admission
   (`server/inflight_limits.go:136`), whose normative handling is **back
   pressure, never refusal**. A request whose audit reservation is not
   available waits, and its connection is not read meanwhile, with the
   fair share per connection, exactly like a request beyond
   `WithMaxRequestsInFlight`. The server refuses nothing, so no failed
   invocation is created and no audit is owed. The client's own timeout
   governs, and every wait is counted as back pressure. Internally
   generated audits of operations (an audited method the server calls on
   its own behalf) reserve from the same part before they start.
3. **Boundary part, for invocations that fail before admission.**
   Examples: OpenSecureChannel failures before a channel exists, requests
   with an invalid authentication token, decoding failures of auditable
   services. These cannot be reserved in advance: they are as many as
   peers send. They use a fixed boundary pool. When it is exhausted,
   further such failures are counted per class instead of audited one by
   one. When capacity returns, one AuditEvent per class summarises the
   count and the interval.

   **A summary is not an audit.** A summarising event is **not**
   normatively equivalent to the individual AuditEvents that OPC 10000-4
   §6.5 requires for each failed invocation. When the boundary pool is
   exhausted, the server has failed to generate mandatory audits, and it
   says so explicitly, as below. The design promises lossless audits for
   admitted operations and for lifecycle events. For pre-admission
   failures it promises an exact count and individual audits up to a
   bound, never equivalence.

**Prevent overload before invocation where possible.** Pre-admission
failures are kept rare by the limits that act before an invocation
exists:

- the handshake rate (`WithHandshakeRate`, `server/handshake_rate.go:84`);
- the connection limits (`WithMaxConnections`);
- the unactivated-session limit per channel
  (`WithMaxUnactivatedSessionsPerChannel`);
- the in-flight back pressure.

WS2b sizes the boundary pool against these limits, so that within the
configured limits every pre-admission failure gets an individual audit.
Exhaustion then means the limits themselves were exceeded or are
misconfigured.

**Degraded auditing is exposed, never silent.** The server has an
auditing state:

- `complete`: every mandatory audit was generated;
- `degraded`: the boundary pool is exhausted, and failures are being
  counted;
- `lost`: mandatory audits were not generated, with the count per class
  and the interval.

The state and the counters are exposed through:

- the server's diagnostics (additive);
- a security observer event at each state change;
- an Error log line through the logger lane at each change;
- the summarising AuditEvent, which carries the class, the count and the
  interval, and states that individual audits were not generated.

The `lost` count never resets during the life of the server. Resolving
these mechanisms in detail (pool sizing, the exposed names, the
diagnostics nodes) is a precondition of WS2b.

Shutdown (`Server.Close`): sessions and channels are closed with their
termination audits generated from their closure slots (independent
path). Consumer lanes get a bounded drain within the context of `Close`.
After `Close`, consumers receive nothing. Delivery to monitored items at
shutdown cannot reach clients whose channels are closing, which the
specification does not require. Generation and the security observer are
kept.

No recursive refusal: a refusal never needs capacity it cannot get.
Admitted operations have reserved capacity, lifecycle events have
provisioned capacity, and pre-admission failures fall back to counting.

## 8. Server requests without `serviceMu` (WS4)

### 8.1 What `serviceMu` and the request order protect today

`server/request_order.go` says two things:

- the services "were written for one request at a time", so a request is
  handled with `Server.serviceMu` held (`:27-29`);
- the requests of one session are handled one after the other, and the
  services rely on that within a session (`:20-23`).

It lists the application code that still runs inside the lock (`:46-52`).
Before any serialisation changes, the invariants per subsystem, from the
code at the merge of v1.53.0:

| State | Protected today by | Relies on the serialisation at | Hazard without it | Revalidate against | Generation available today |
|---|---|---|---|---|---|
| Session lifecycle (broker, activation, close, timeout) | `sessionBroker.mu`; per-session request order. Closes already happen without `serviceMu`: the reaper (`server.go:1248`), identity expiry (`identity_expiry.go:190`), trust-list rechecks (`client_trust.go:239`) | per-session order (`request_order.go:116-135`); fields such as the server nonce written under both (`session_service.go:146`, `:435`) | effect applied for a session already closed; two activations racing | active session **and its generation** | partly: `*session` pointer identity (`sb.has`, `session_broker.go:653`); no counter |
| User identity and roles | `sess.rolesMu`; the roles slice is replaced, never mutated (`session_broker.go:75-91`) | RoleMapper and identity mapping at ActivateSession run under the lock (`session_service.go:441`, `:445`); RoleSet methods are serial (`roleset_methods.go:109`). Roles also change without the lock (`identity_expiry.go:222`, `roleset_eval.go:388`) | a decision made for an identity or roles that changed before commit | identity, role **and authorization generation** | identity: the token pointer (`issued_token_user.go:101`); roles: none (`sameRoles` compares values) |
| Nodes and the address space | `as.mu`, `n.mu`, `n.valueMu`; NodeManagement checks, Guards and apply run in one hold (`node_mgmt_service.go:126-155`) | check-then-apply of AddNodes, DeleteNodes and Write (`attribute_service.go:576-640`) | a node deleted, or deleted and re-created with the same NodeId, between check and apply | **object incarnation**, not only the NodeId | no: only `*Node` pointer identity. NodeVersion is not one (§8.2) |
| Native permissions (RolePermissions, AccessLevel, UserAccessLevel, AccessRestrictions, namespace defaults) | `n.mu`; namespace defaults in an atomic pointer; RoleSet `opMu`/`mu` | Write's permission check, AccessLevel check and apply under one hold (`attribute_service.go:576-605`) | a grant revoked while a callback decides, and the effect still commits | the current effective permissions and restrictions of the same node incarnation and the current roles | no version |
| Method call | `s.mu` for the method table; serial methods run under `serviceMu` (`method_service.go:201`); `RegisterMethod` handlers run in `outside` (`server.go:809-812`); the server's own modules (file, PubSub, push, RoleSet, audit) register serial methods | serial-method state (PubSub configuration, RoleSet, push transaction, file handles) | the same executable method and the admitted operation | session, roles, `callable`, the handler still registered, the node incarnation | no |
| Write and ValueWriter | `n.valueMu`; per-session `writeQueue` (`value_writer.go:146`) | in-lock check-then-apply; the ValueFunc of a written Variable runs under the lock (`request_order.go:49-50`) | lost or reordered writes; a Guard-locked node written anyway | the same validated value and target state: node incarnation, Guard, permissions | no |
| Guards (LockingServices) | called on the request goroutine under `serviceMu` for Write, Call and NodeManagement (`guard.go:103-116`, `method_service.go:146`) | Guard allow, then apply | another session takes the lock between allow and apply | the Guard's lock state at admission of the effect | no |
| PubSub configuration | `ps.txn` + `ps.mu` | serial audited methods (`pubsub_model.go:184`); hook and authorizer in the reservation `txn` (a mutex before v1.72.0), without a lock | covered by `txn` | configuration generation | **yes**: `ps.version` (`pubsub_config_version.go:59`) |
| Server configuration (push) | `pushManager.mu`, transaction | serial methods (`push.go:696`); `recheckSessions` takes `serviceMu` to wait for ApplyChanges (`client_trust.go:216-238`) | snapshot taken mid-ApplyChanges | configuration generation | **yes**: `userTrust` (`push.go:1040`) |
| File objects and FileDirectory | `FileObject.mu`, `fileHandle.mu`, `fileRegistry.mu` | file methods are serial (`file_node.go:135`); backend and Authorize in-lock | a handle used after its session ended or its rights were revoked | the same handle, resource identity and rights | handle pointer identity; `reauthorize` exists (`file.go:591`) |
| Continuation points | `cpStore.mu`, `cpMemory.mu` | per-session accounting assumes one request per session (`continuation_points.go:238-255`) | wrong limits if requests of one session overlap | session generation; release of ended sessions (`server.go:1210`) | no |
| Subscriptions and MonitoredItems | `SubscriptionService.Mu`, `MonitoredItemService.Mu`; checks already run unlocked and are looked up again (`monitored_item_service.go:667-683`) | not essentially | an item created on a node removed after the check | owner, transfer generation, node incarnation | **yes**: `Subscription.moves` (`subscription_service.go:1219`) |
| Diagnostics | own locks, documented order (`diagnostics.go:28-33`) | no | none | none | not needed |
| Audit emission | `emitEvent`; `auditWrite` already runs off-lock after ValueWriters (`attribute_service.go:707`) | no | none beyond §7 | none | not needed |

The per-session request order stays: it is a property the services rely
on within a session, it is not a lock, and a blocked handler of one
session holds back only that session (and its in-flight admission, §3.3).
What changes is the server-wide `serviceMu` around application code.

### 8.2 Internal generations

NodeVersion is **not** a concurrency version:

- it is opt-in (`server/model_change.go:21-23`);
- it changes only on reference and DataType changes, not on value or
  permission changes (`:24-27`);
- a deleted and re-added Node keeps its NodeVersion (`:37-39`).

WS4 adds internal generations, none of them exported:

| Generation | Changes when | Used by |
|---|---|---|
| Node incarnation | a Node object is created; a re-created NodeId gets a new one | every revalidation of a node-bound effect; a write resolves the node by incarnation, not by NodeId |
| Node permission generation | RolePermissions, UserRolePermissions, AccessLevel, AccessRestrictions of the node, or the namespace defaults, change | authorization revalidation |
| Session generation | activation, identity change, role re-evaluation, close | every revalidation of a session-bound effect (replaces value comparison of roles) |
| RoleSet generation | role or identity-mapping changes | authorization revalidation |
| Method registration generation | a method handler is registered, replaced or removed | Call revalidation |
| Existing | `Subscription.moves`, `ps.version`, `userTrust` | kept |

### 8.3 Revalidation and admission of the effect form one boundary

For every result-producing callback (authorization, data provider, method):

1. **Prepare** under the locks. Capture the operation, the session and
   its generation, the node and its incarnation and permission
   generation, the configuration generation, and owned copies of every
   input (§5.6). Release every internal lock.
2. **Decide** outside every lock. A callback runs through the execution
   foundation where §0 requires it (shared resources), or inline on a
   request goroutine that holds only that session's order and its
   in-flight admission. Failure, timeout, saturation or denial refuse the
   operation with the status the specification gives. A refusal never
   masks a normative status that applies first, and native permissions
   are always checked by the library.
3. **Revalidate and admit, under one hold.** Take the locks again and
   compare every captured generation with the current one. If they all
   match, the effect is admitted in the same hold: a library effect is
   applied there; an application-owned effect is registered as an
   in-flight operation of its resource (operation ownership, §5.6) before
   the hold is released. There is no check, unlock, then start.
4. **Mismatch** refuses an operation that has not started. It is never
   retried automatically.
5. **Application-owned effects** (a Method handler, an external write, a
   store) run after admission, holding their operation reservation. An
   in-flight effect is distinguished from a new one: a later
   revalidation sees it (serial domains refuse the overlap, other domains
   order after it where the contract requires). An uncertain completion
   is reported as uncertain, and Methods, external writes and persistence
   are never retried after one.

Today's revalidation helpers (`stillAsked`, `server/decision.go:37`; the
re-check loop of `authorizeCall`, `server/method_service.go:118`;
`mayStillWrite`, `server/value_writer.go:128`; `reauthorize` of files)
become the generation comparison above, over the full set of captured
generations. The bounded retry of `authorizeCall` becomes a single
refusal (decision Q2).

### 8.4 Serial methods (Q2)

`RegisterSerialMethod` keeps its explicit guarantee, one call of the
method at a time, implemented without `serviceMu` and without any global
serialisation lock:

- the per-method reservation is taken at admission (§8.3 point 3);
- it is held until the handler actually terminates, also after a timeout
  (§5.6);
- a second call that finds the reservation held, reentrant or not, fails
  promptly with `Bad_TooManyOperations`;
- other services and methods are not held up.

The server's own serial modules (file, PubSub, push, RoleSet) keep their
serial contracts the same way, each with its own reservation domain.

## 9. Staged persistence and fencing (WS6a, WS6b)

### 9.1 Four outcomes

A store call ends in one of four states:

| Outcome | Example | Resolution |
|---|---|---|
| Definitely not committed | the store returned an error whose contract says nothing changed (`SecurityGroupStore`: "After an error the store must hold the SecurityGroups it held before", `pubsub/security/store.go:36-46`) | release the fence; the in-memory state stays as before |
| Definitely committed | the store returned nil | publish the prepared state |
| Terminated, outcome unknown | the store panicked, called Goexit, or returned an error that does not say | read-back (load and compare) or settlement by the application, once the original execution has **terminated** |
| Still executing, outcome unknown | the store has not returned and the deadline passed | **no resolution**: the store can still commit later. Read-back proves nothing |

Only the third can be resolved by read-back.

### 9.2 Fencing

1. **The fencing domain equals the real durable mutation domain.**
   `SecurityGroupStore.StoreSecurityGroups` writes the whole collection
   (all groups, `storedGroups`, `pubsub/security/store.go:144-159`), and
   `PushTargetStore.StorePushTargets` writes all targets and folders. So
   the domain is the whole collection, not one SecurityGroup. One write
   per domain is in flight at a time.
2. **No lost updates.** Mutations prepared while a write is in flight are
   applied to the newest prepared state, never to an older snapshot. The
   next write carries all of them (group commit). Each caller receives
   the outcome of the write that carries its change. A later write is
   never based on a state older than one already sent to the store.
   Without this, a late full-collection write could undo a newer one: the
   `sksstore` implementation diffs the wanted records against the current
   ones (`pubsub/sksstore/sksstore.go:204-256`).
3. **Without CAS or fencing tokens**, which is the case of the existing
   store interfaces, the domain stays fenced until the original execution
   has terminated and its outcome is reconciled (§9.1). **A timeout never
   releases the domain for conflicting writes.** Conflicting and reentrant
   mutations fail promptly with a busy status. They do not wait without
   bound, and the store's own reentrant calls cannot deadlock. Reads of
   committed state continue.
4. **Optional extension interface: durable fencing, not only CAS.** A
   conditional write on a revision (compare-and-swap) does not on its own
   make it safe to supersede an unfinished write. A write that has
   already passed its revision check inside the store, and is still
   committing, can commit after the library has moved on. Whether a late
   write is rejected depends on when the store checks, which the library
   cannot observe. A store may therefore implement an extension offering
   **durable fencing**:
   - a fencing token, strictly increasing and durably recorded by the
     store, accompanies each write;
   - the store **checks the token atomically with the commit** and
     rejects a write whose token is lower than one it has already seen;
   - issuing a new token is itself durable: a new token returned by the
     store means that every write with a lower token will be rejected,
     including writes still in flight.

   For example:

   ```text
   FenceSecurityGroups(ctx) (token, error)                      // durable: older tokens are dead from now on
   StoreSecurityGroupsFenced(ctx, token, groups) (revision, error)
   ```

   Only with such a store can a timed-out write be superseded. The library
   obtains a new token, and from then on the old write can no longer
   commit. With any other store, conditional writes included, the domain
   stays fenced until the original execution has terminated and its
   outcome is reconciled (§9.1, point 3 above). The library's own
   `pubsub/sksstore`, backed by `fxstore`, which has a revision and fences
   unknown outcomes until `Settle`, implements the extension in WS6a only
   if `fxstore` can give this commit-time guarantee. Otherwise it
   reconciles. The existing interfaces are unchanged.
5. `uafx/fxstore.Domain` is the precedent for fencing and settlement
   (`ErrFenced`, `Require`, `Settle`).

### 9.3 SKS (pubsub/security, WS6a, the reference design)

v1.53.0 (#173) runs the stores under `ks.mu` / `p.mu`, which is the known
limitation of RELEASE.md. It makes in-memory state change only after a
nil store result, and marks the service "behind" on any other result:

- the next change writes the full state;
- dependent changes write the groups first;
- `SettleUpdate` writes again.

It already persists a **SecurityTokenId high-water mark**: `LastTokenID`,
the id of the last entry with future keys included, and `Since`
(`store.go:19-34`, `:150-151`). At restart it advances by the elapsed
KeyLifetimes with the Part 14 wraparound (`NextTokenID`,
`advanceTokenID`, `keyring.go:24-39`). Key material is never persisted
(`StoredGroup` "has no keys"). Every open regenerates all keys and
rewrites the store (`store.go:120-140`). WS6a moves the stores out of the
locks with §9.2 and closes the gaps below.

The maintainer approved durable reservation windows **in principle**.
The guarantees of this section must be established, with tests, before
WS6a is implemented.

v1.83.0 establishes the reservation window, the serving rule and the
restart, migration and wraparound guarantees (`pubsub/security/store.go`,
`keyservice.go` `advanceLocked`). The marker is settled as none: the
persisted `LastTokenID` is the reservation, and every open advances by W on
top of the elapsed lifetimes, which covers a v1.53.0 store (its
`LastTokenID` is the last id) and costs W ids per restart. The record
format stays, so an older binary reads the store and starts above the
reservation. A write whose outcome is not known leaves its reservation as the
floor of the next (`KeyService.attempted`). The full-cycle refusal counts the
reservation, the elapsed lifetimes and the group's own keys. When a
reservation write fails, no key is served, the current one included: it is
past its lifetime, which a fence never extends.

v1.84.0 adds the tombstones (`pubsub/security/store.go` `removedAfter`,
`aboveLocked`): every change of the SecurityGroups goes through
`setGroupsLocked`, which records a tombstone for each group the change
removes and drops those that expired or whose id is live again. A group that
replaces a live one in an update starts after the replaced one's
reservation, the same rule within one change. The tombstone is a
`StoredGroup` with `RemovedUntil` and a Config of only the id, so a store
that drops the new field fails the open (fail closed) instead of restoring
the group. `sksstore` keeps it under `removed/`, which an older binary
refuses as an unknown record: a downgrade fails closed.

v1.85.0 moves the writes of the SecurityGroups out of `ks.mu`
(`pubsub/security/gate.go`). A gate (a channel of capacity one) is the
fence of the domain. Every change takes it before any lock, waiting at most
`WithStoreWait`, and `storeLocked` releases `ks.mu`, and the KeyPusher lock
of `UpdateConfiguration`, around the store call. Point 2 of §9.2 is met by
serializing changes rather than by group commit: a change prepares from the
committed state after the previous write returned, so every write is of the
newest state, and each caller gets the outcome of its own write. A change
that would wait longer, the store's own reentrant calls included, fails with
`ErrStoreBusy`. Groups replaced by the change in flight are frozen (point 1 of
the key-validity list), and all groups are while a change writes a
reservation before it commits (it may have copied others). The KeyPusher
lock is released during the group write only when the change has no push
targets: KeyPusher changes are not gated, so a planned target change must
not interleave with them.

v1.87.0 gives the push-target domain its gate (`KeyPusher.gate`). Every
change of the push targets takes it before `p.mu`, and `storeLocked` calls
the `PushTargetStore` without `p.mu` (`KeyPusher.unlocked`). A change of
both domains (`UpdateConfiguration`, its undo, `SettleUpdate`) takes the
KeyPusher gate, then the KeyService gate (`acquireWith`), and calls both
stores without both locks (`lockGated`: `heldP`, `withKS`), the push targets
after the groups commit. `ConnectSecurityGroup` settles the groups without
`p.mu`. `NewKeyPusher` holds the gate while it loads. Pushes already ran
outside `p.mu` on the goroutine of each target. The removal of a group is
told after the KeyService gate is released; `groupRemoved` waits for the
KeyPusher gate at most `WithStoreWait` and then disconnects in memory only
(`p.behind`, and `p.stale`, so that the write in flight does not settle the
store); a connection written meanwhile is checked again against the group's
instance after its write, and `UpdateConfiguration` drops from the targets it
writes the groups `ks.groups` no longer has (`liveLocked`), a removal not yet
told. `groupRemoved` takes no gate when no target has the group;
`groupAdded` only tries the gate (a write in flight writes all targets).
Close during a write starts no target goroutine; the change returns
`ErrPusherClosed`.

v1.86.0 withdraws keys (`sksGroup.withdrawn`): `InvalidateKeys` and
`RemoveSecurityGroup` set it on the live group before the write, so it is set
whatever the outcome; `UpdateConfiguration` sets it on the live groups it
removes, replaces or rekeys, just before its write (after planning, so a
refused plan withdraws nothing). Only a written change that installs a new
group (new keys) or removes it ends it. Modifications that keep the keys
copy the group and keep the flag; `ForceKeyRotation` refuses it, since
rotating to future keys that may have been invalidated would serve them.
Keys handed out earlier (KeyRings, runtimes) are outside its reach. Reads never write: a key change on time beyond the
reservation starts a background write (`writeReservations`, which reserves
for the rotations due by then) and fails closed meanwhile. Half of the window
triggers it early, so a healthy store is never reached. The push-target
domain is still written under `p.mu` (a later part). An undo that creates
a group again starts after the tombstone too. A change that is not made
restores the tombstones it had, not recomputed ones. Tombstones cannot be
evicted while keys may be held, so their number is bounded by refusing
removals beyond `WithMaxSecurityGroups` (fail closed). The staged writes of
§9.2 and the withdrawal of keys follow.

**Token id progression (OPC 10000-14 §8.3.2).** The SecurityTokenId
starts at 1 and increments by 1 each time the KeyLifetime elapses, even
when no keys are requested. Past the maximum UInt32 it restarts at 1. The
design follows that progression: no literal monotonicity forever, ids in
1..4294967295, never 0.

- **Durable reservation window.** Today, ids issued by time-based rotation
  after the last write are not durable. With the clock set back across a
  restart, some ids may repeat with new key material (the documented
  caveat at `store.go:104-106`). WS6a makes the persisted `LastTokenID`
  a reservation: the highest id that may be served before the next write,
  set W lifetimes ahead of the current key (W configurable, default 64).
  Time-based rotation inside the window needs no write. Crossing the
  window requires a committed write first.
- **Serving rule.** An id is served only if it is at or below the
  durably committed reservation. A write whose outcome is uncertain
  reserves nothing: its ids are not served. Later reservations start
  above both the committed and the uncertain one, so an id possibly
  persisted by an uncertain write is never reused. The reservation is
  written under the fencing of §9.2. So a late, unfinished write can
  never lower a reservation that a later write raised: without durable
  fencing, the domain stays fenced until it has terminated.

**Guarantees to establish before WS6a:**

| Situation | Guarantee |
|---|---|
| Restart | Every open writes a new reservation before any key is served, and serves no key until that write commits (fail closed at startup; v1.53.0 already rewrites at open). The first id is the stored reservation advanced by max(1, elapsed KeyLifetimes), both offsets from the same stored base, so the maximum is well defined under wraparound. A clock set back cannot repeat an id. A clock set forward skips ids, as the specification's progression does during downtime. All key material is new after a restart |
| Restart after an uncertain write | The store is loaded and the reservation taken from it. Because the uncertain write may or may not have committed, the new reservation starts above the larger of the stored one and the window the uncertain write could have reserved (stored reservation + W), so neither outcome can repeat an id |
| Migration from v1.53.0 | A v1.53.0 store holds `LastTokenID` as the last id with future keys, not as a reservation. A store without the reservation marker (an additive field or record, settled in WS6a) is migrated on first open: the start is advanced by the window W on top of the elapsed lifetimes, to cover ids that v1.53.0 handed out by rotation after its last write. A reservation is written with the marker before any key is served. A v1.53.0 binary opening a migrated store sees an ordinary `LastTokenID` that is higher; its own restart rule stays safe |
| Removal and re-creation | Part 14 §8.3.2 does not say how token ids continue when a SecurityGroup with the same id is created again. The library keeps a durable tombstone of a removed group's reservation in the collection, for the time its keys could still be held: (MaxPastKeyCount + MaxFutureKeyCount + 1) KeyLifetimes after removal. A group re-created with that id within that time starts above the tombstone. After it, every old key has expired, and the sequence may start at 1 again. A `KeySource` bound to the old group serves nothing of the new one (the `added` pointer guard, kept) |
| Wraparound | The existing arithmetic (0xFFFFFFFF → 1, never 0) is kept for reservations, restart offsets and tombstones alike. Uniqueness holds within one cycle of the 32-bit space, the specification's own bound. A reservation plus the elapsed lifetimes that would pass a full cycle since the stored base (more than 2³²−2 lifetimes of downtime) is refused at open as an unsafe state, not wrapped silently |

**Key validity, invalidation and rotation.**

- Committed keys stay usable only within their lifetime, invalidation and
  security policy. A fence never extends a lifetime.
- When the reservation window is exhausted during a fence, the group
  serves no new keys (fail closed) until the store is reconciled.
- **InvalidateKeys and RemoveSecurityGroup withdraw keys at once**, fail
  closed. The old keys stop being served before the store write, whatever
  the write's outcome. Until the write commits, the group serves no keys.
  This changes v1.53.0, where a refused `InvalidateKeys` leaves the old
  keys current (`pubsub/security/store_uncertain_test.go:158-161`), and is
  documented as a behaviour change (§12.3). An uncertain outcome never
  permits serving expired or possibly invalidated keys.
- **ForceKeyRotation is not invalidation.** Part 14 §8.4.3 keeps the
  future keys valid: "The future keys of this SecurityGroup remain
  valid". The current implementation follows this (`ForceKeyRotation`,
  `pubsub/security/keyservice.go`). The key that was current becomes a
  past key, and the next future key becomes current. Under store
  uncertainty a rotation is simply not applied:
  - the current key stays current within its lifetime;
  - the future keys stay valid;
  - nothing is withdrawn;
  - the rotation is reported as failed or uncertain to its caller.

  Its new future key needs an id inside the committed reservation, like a
  rotation on time.
- **Failed invalidation across restart.** Key material is never
  persisted, and every open regenerates all keys with ids above the
  reservation (table above). So no key that existed before a restart is
  served after it, whether the invalidation's write failed, was
  uncertain, or never ran. For an invalidation, a restart therefore
  completes the invalidation's purpose. A **removal** whose write failed
  is not complete: after a restart, the durable state still holds the
  group, and it serves new keys, never the old ones. The failed
  `RemoveSecurityGroup` returned an error to its caller, which must repeat
  it. The documentation of `RemoveSecurityGroup` says so. A removal with
  an uncertain outcome is settled at the next open by the loaded
  collection: present means not removed.
- A removed group's keys are invalid immediately (§8.3.2: "invalid
  immediately after a SecurityGroup is removed", for an SKS in the
  Publisher).

**Domains.** The groups (one domain) and the push targets (one domain) are
written as two staged steps. The push targets stay fenced until the
groups have committed (`commitLocked`, `update.go:356`).
`ConnectSecurityGroup` and target-only updates require the groups domain
to be settled (the existing fence of #173). `KeyPusher` pushes outside
`KeyPusher.mu`, under the transport model.

### 9.4 Other stores (WS6b)

| Store | Today | Change |
|---|---|---|
| `PubSubConfigurationStore` | under `s.ps.txn`; unsettled + `settlePubSubLater` back-off (`server/pubsub_group_version.go:248`) | staged; the txn, a reservation of the configuration domain since v1.72.0, is not held across the store; the settle loop becomes the reconcile step |
| RoleSet store | `persistLocked` under `opMu` (`server/roleset_store.go:248`) | staged; the domain is the whole RoleSet as written; generation check at finalize |
| Push certificate store (`server/push_store.go`) | under `pushManager.mu` | staged; the domain is the certificate group as written |
| GDS (`gds/gdsserver`) | `g.mu` held across store calls; `finishRequest` writes the application then deletes the request (two writes) | staged; the two writes as one prepared batch, reconciled |
| UAFX (`uafx/fxserver`, `uafx/fxcm`) | `fxstore.Domain` with fencing; connection-manager locks held across `Apply` | keep the Domain model; move `Apply` and the method calls to peers out of the `Connections.*`, `ConnectionManager.*` and `fxcm` `set.mu`/`persistence.mu` regions |

v1.88.0 (WS6b, RoleSet) replaces `RoleSet.opMu`, the mutex that serialized
the changes across `StoreRoleSet`, by a gate (`server/roleset_store.go`):
the domain is the whole RoleSet as written, one change at a time, the
store called with no lock (the roles were read under `mu`, which the write
never held). A change waits at most `WithStoreWait` for the gate
(`ErrStoreBusy`), the store's reentrant calls included; a store that does
not return keeps it (no timeout releases the fence). As in the KeyService
(v1.85.0) serialization stands in for the generation check at finalize:
every change prepares from the committed roles after the previous write
returned.

v1.89.0 (WS6b, push certificates) calls the Push Management Store with
`pushManager.mu` released (`storeLocked`, `server/push.go`): the domain is
the one transaction of Push Management (Part 12 §7.10.2 allows one at a
time), and `writing` fences it. A change waits for nothing: every path
that would change the push state while a change is written is refused with
Bad_ServerTooBusy (`busyLocked`: `txLocked`, `ownTxLocked`, `changeLocked`,
`setTrust`, `resetDefaults`, CreateSigningRequest, Open for writing); the end
of the session of the transaction being written leaves it to its write.
Reads (`trust.Load`, the trust list file) go on. The store's failures are
recorded under `diagMu` only (`storeFailed`).

v1.90.0 (WS6b, PubSub configuration) bounds the waits for the PubSub
transaction (`beginPubSub`, `server/pubsub.go`): a change or check waits at
most `WithStoreWait`, then fails with `ErrStoreBusy` (Bad_ServerTooBusy over
the wire), and its context still ends the wait earlier. The transaction
stays held across `StorePubSubConfiguration`, as the fence of the
configuration domain (§9.2: one write per domain, serialization instead of
a group commit, a timeout never releases the fence). This departs from the
row above, which releases the transaction across the store: the server
applies a change to the runtime before it stores it and undoes it when the
store fails (`PubSubConfigurationStore`), which a change built on top of it
in between would make impossible, and the store's `ErrPubSubOutcomeUnknown`
contract needs the configuration it wrote to stay the latest until it is
settled. Serialization therefore stands in for the generation check, as for
the RoleSet (v1.88.0) and the KeyService (v1.85.0); the settle loop stays the
reconcile step of a write with an unknown outcome. The writes in the
background (`settlePubSubLater`, `notePubSubSoon`) held `pubsubState.background`,
a mutex, across the store, and `Close` waited for it without bound: it is a
gate now (`backgroundWrite`) that `closePubSub` waits for at most
`WithStoreWait`. The background goroutines still wait for the transaction
without bound, as no caller waits on them; so do `SetPubSubConfigurationHook`
and `SetPubSubComponentOwner`, set up before the server serves, which return
no error. A note of the Security Key Service's Methods and the release of a
hold that find the transaction busy for longer than `WithStoreWait` are made
in the background.

v1.91.0 (WS6b, GDS) calls the GDS `Store` without `GDS.mu` and without the
lock of the requests (`serviceMu`, through `modulemethod.Outside`): a gate
(`gds/gdsserver/gate.go`) is the fence of the state, held by every change
from its checks to its last write, and a change waits for it at most
`Config.StoreWait` (`ErrStoreBusy`, Bad_ServerTooBusy), outside `serviceMu`
too. Reads take only `GDS.mu`; a CRL renewal that a read makes in passing
takes the gate only when it is free, and is left for a later call otherwise.
The two writes of FinishRequest are one prepared change reconciled: the
application with the issued certificate, which records its RequestID, is the
commit; the deletion of the request that follows is made again by the next
change of the requests when it fails, and a restart that finds a request
whose application has its certificate treats it as completed and deletes it.
FinishRequest therefore succeeds once the certificate is durable.

v1.92.0 (WS6b, UAFX part 1) makes `fxstore.Domain.mu`, held across the
Apply and Load of the `Store`, a gate (`Domain.lock`): the writes of a
domain stay serialized, as its fence requires, the readers keep their
snapshot (`State`, `Status`, `Schema`), and a write that waits for the gate
ends its wait with its context and after `DomainOptions.Wait` (`ErrBusy`).
A `Require` that ends its wait is owed all the same (`owed`, taken by the
next holder of the gate), so the store still follows a change the runtime
made. In `fxserver`, `Connections.call`, which orders the connection
Methods as Part 81 requires, is a gate whose wait is bounded by the
Method's context and `ConnectionOptions.CallWait`; the monitor and the end
of a session try it and do not wait. `persistence.mu` is no longer held
while the store runs: a write gate (`persistence.gate`, bounded by
`StoreTimeout`) orders the read-modify-write of the records, and the
readers take only `mu`. A write that must stand (a rollback, a deletion, a
PubSub change in the safe direction) goes to `Domain.Require` without the
gate when it is busy, so it is owed rather than lost. The PubSub
configuration hook keeps the server's transaction held across its write,
as in §9.4 for PubSub, and waits up to `StoreTimeout` for the gate (not
for a change of a call of this package, which writes nothing there);
nothing holding the gate changes the PubSub configuration. A hook queued
behind a slow write may therefore refuse a change that a longer wait
would have recorded.

v1.92.0 also completes UAFX. `fxstore.Domain` calls the
Store on a goroutine of its own (`storeCall`) and waits only until the
context of the call ends: an `Apply` that has not returned has an unknown
outcome and fences the domain, and the gate stays with the call until it
returns (§9.2: a timeout never releases the fence). Every lock a caller
holds across a `Domain` write is therefore held for a bounded time.
`fxcm` orders its writes with a gate (`persistence.gate`, bounded by
`StoreTimeout`) and releases `persistence.mu` while the store runs, so its
readers do not wait for it. Deviation, recorded: the lock of a set stays
held across the write of its journal, configuration or verdict. That write
is the set's fence (the snapshot of its records and the write are one
step), and releasing the lock would let other changes of the set
interleave with a journal whose memory follows the write; the wait of the
set's readers is bounded (at most twice `StoreTimeout`, with the wait for
the gate) instead of removed. `OpenDomain` loads the Store before the
Domain is shared, with no such bound. The calls
to peers of `fxcm` are WS7. The locks of `fxcm` and its calls to peers follow
in the next part.

Decision Q10: UAFX is in scope in full. No confirmed violation is deferred
while the release claims policy 1.8.

## 10. PubSub (WS5)

`pubsub` already runs most callbacks after unlock (`runCallbacks`,
`protect`, `pubsub/pubsub.go:206`, `:228`). It also restarts a component
whose goroutine a callback ended (`ErrCallbackExited`, `pubsub/exit.go`).
Those stay (§0).

**Wire processing stays separate from delivery.** On the receive
goroutine, the library does three things before any hand-off:

- decodes the message;
- verifies security and tracks sequence numbers;
- reconstructs delta frames and metadata.

Local delivery loss cannot corrupt delta-frame or metadata
reconstruction, security or sequence tracking.

Semantics per callback:

| Callback | Treatment |
|---|---|
| DataSet observer (`DataSetHandler`) | Bounded delivery with explicit overflow: a lane per reader, bounded in items and bytes, with a drop policy, a counter and a report |
| Event consumer (`EventHandler`) | Order preserved within the reader. Loss is reported explicitly: a gap marker with the count is delivered before the next event, and counted |
| `TargetWriter` | Result-producing and state-changing, so never silently dropped. It runs with the data-provider model and a deadline. On saturation or timeout, the write fails explicitly and is reported in the reader's status and diagnostics; the next DataSet does not overtake a write still running for the same target |
| `DataSource` | Deadline-bound retrieval outside `pubMu`. A source that fails or times out yields the existing source-error behaviour of the DataSet's profile. The last good value is used only where the profile already does so; it is not made universal |
| Action handler | Request execution with response semantics: admission, deadline, and a response status for every request (a timeout is a bad status in the Action response), never a silent drop |

Also in WS5:

- the options called under `p.mu` (`WithTransportConfig`,
  `WithKeyCredentials`, `WithNamespaceArray`, `FieldMetaDataResolver`,
  the unprotected `Unicast`) move out of `p.mu`;
- transports get the transport model of §4.1;
- `Close` waits for its goroutines with a bound.

## 11. Client (WS7)

### 11.1 Subscription delivery

**Today.** One Publish goroutine per outstanding Publish request
(`client_sub.go:849-857`) puts responses into an arrival-order queue.
`deliverReceived` drains it under `deliverMu`
(`client_sub_received.go:88`). Acknowledgements are queued on receipt,
after sequence validation and before delivery (`client_sub.go:1333`),
which is the right semantics and is kept. With `DeliveryBlock` (the
default) the channel send happens on that goroutine under `deliverMu`, so
one consumer that does not keep up stalls the delivery of every
subscription, keep-alives, gap filling and Republish
(`subscription_delivery.go:27-32` documents this). `DeliveryBlock`
promises that nothing is dropped.

**Design.** The Publish/Republish engine and the application delivery
are separated:

- **Engine** (library code only): receipt, sequence validation,
  acknowledgement of received NotificationMessages, gap detection,
  Republish and recovery. It hands each received message to the
  subscription's delivery queue, **non-blocking and bounded**. It never
  sends to an application channel and never waits for a consumer.
  Acknowledgements concern receipt, not delivery to the Go channel.
- **Per-subscription delivery**: a bounded queue (items and bytes) and
  the subscription's delivery goroutine, which sends to the application's
  channel in sequence order. This is today's structure of the drop
  policies (`subscription_delivery.go:112-130`), extended to the default.
  One blocked consumer exhausts only its own queue.

| Policy | On saturation |
|---|---|
| `DeliveryBlock` (default) | **Suspend that subscription explicitly; never drop locally, never become DropOldest.** The queue keeps a headroom for everything that can still arrive for the subscription after a suspension is decided (accounting below). When free space falls below that headroom, the client suspends the subscription's publishing on the server (SetPublishingMode false, `subscription.go:684`), off the engine and off `deliverMu`. The server keeps the subscription, and its monitored items keep sampling and queueing. **Recovery:** when the queue drains below a low-water mark, the client re-enables publishing, unless the application itself disabled it (`publishingDisabled`). **Failure:** if suspension cannot be applied (the server refuses, the call times out) and the queue fills, local delivery of that subscription fails explicitly. The client stops queueing for it, counts what it discards, reports the failure, and deletes the subscription on the server (the #169 path), because it can neither deliver nor stop the flow. Failure is terminal for that subscription; the application re-creates it |
| `DeliveryDropOldest` | Drop the oldest queued notification and count it (today's behaviour); also reported through the independent report |
| `DeliveryDropNewest` | Drop the newest and count it (today's behaviour); also reported |

**What the promise is.** `DeliveryBlock` promises **no silent local
loss**: every NotificationMessage the client has received for the
subscription is either delivered to the channel or counted and reported
by an explicit failure. It does **not** promise lossless end-to-end
delivery. While a subscription is suspended, the server's monitored-item
queues can overflow. That loss happens at the server, under the
specification's rules, and it is not always signalled. A data-change
item with a queue size of one replaces its value without setting the
Overflow bit; with larger queues the Overflow bit is set, and event
queues add `EventQueueOverflowEventType`. The documentation of
`DeliveryBlock` states this.

**Headroom accounting.** Each of the following is counted in
notifications and in bytes:

- every outstanding Publish request: each can return one
  NotificationMessage for this subscription;
- every Republish request in flight for its gaps;
- every message held while a gap is filled (`subscriptionGap.held`);
- the reserved slot for an error of the subscription.

A message's size is bounded by the subscription's
MaxNotificationsPerPublish, when the server applies one, and always by the
secure channel's maximum response size. So the headroom is

```text
(outstanding Publish + Republish in flight + held) × maximum notifications and bytes per message + 1 error slot
```

It is recomputed when the number of outstanding Publish requests or the
channel limits change. With MaxNotificationsPerPublish 0 (unlimited), the
bound is in bytes only. The queue's own bounds (items and bytes, §5.3)
include the headroom. A queue that cannot hold its headroom under the
configured bounds is a configuration error reported when the
subscription is created, not a silent drop later.

**Generation ownership.** Suspension and resumption belong to the
client-side subscription and to the server-side generation they were
issued for:

- a SetPublishingMode for a server subscription that has since been
  transferred, recreated or deleted is discarded when it completes;
- after recreation or transfer, the client applies the suspension state
  of the client-side subscription to the new server-side subscription
  (created or transferred with publishing disabled when suspended);
- queued messages keep the generation they were received in, and are
  delivered in order across the change;
- the accounting is that of the client-side subscription, and is not
  reset by a new generation (§5.2 rule 10).

**Reporting** is independent of the saturated channel, which cannot carry
its own failure:

- counters in `DeliveryStats` (additive fields: suspensions, failures);
- a delivery event through an additive client option, delivered on an
  observational lane: suspended, resumed, failed, with the subscription
  id and counts;
- a state accessor of the subscription (additive).

Lost-message reporting of the engine stays as it is: `observeLost` →
`SecurityEventNotificationsLost` and the recovery handler
(`client_security.go:239`, `client_sub_gap.go:202`).

**Cancellation and lifecycle:**

| Event | Behaviour |
|---|---|
| `Subscription.Cancel` (any state, suspended and failed included) | the delivery goroutine ends, the queue is discarded and counted, DeleteSubscriptions is sent; the client never closes the application's channel (as today) |
| Client `Close` | as today: `mctx` cancelled, deliveries closed and discarded (`client.go:1349-1355`) |
| The application closes its channel | the #169 behaviour: the panic is recovered at the send, only that subscription stops, and it is deleted on the server |
| Reconnect, TransferSubscriptions, recreation | the delivery state is client-local and survives: a suspended subscription is transferred or recreated with publishing disabled, and resumes by the same low-water rule; queued messages stay queued |
| StatusChangeNotification (bad status) | queued and delivered in order like any notification; recreation as today |
| Keep-alives | not queued; while publishing is disabled, the server still sends keep-alives (OPC 10000-4 §5.14.1), so the lifetime counter of the suspended subscription stays satisfied |
| Errors of a subscription | go through its queue with one reserved slot, replacing today's unbounded `go s.notify(...)` per error (`client_sub.go:644`, `:650-654`) |

The migration notes (§12.3) document the change. The default no longer
stalls other subscriptions, and saturation now suspends that
subscription on the server instead of blocking the client.

### 11.2 Other client paths

- **State handlers.** `setState` sends on `stateCh` with a blocking send
  (`client.go:1481`). It moves to a bounded lane (latest state wins,
  transitions counted), never on the monitor goroutine.
- **Containment.** `RetryPolicy.ShouldRetry`, the token source, the
  monitor error handler and `OpenSecureChannelHook` run under
  `protect`-style containment and outside the client's locks.
- **`uasc` signing.** `renew` holds the `sendGate` write lock, the
  instance lock and `openingMu` while a `crypto.Signer` signs. Signing
  moves before the locks (§4.1).
- **Round trips.** `Session.activateMu`, `subMux`,
  `monitor.Subscription.mu` and `gds.PullClient.mu` are held across round
  trips. The round trip moves out, with a generation check after it. The
  recovery Republish loop no longer holds `deliverMu` across the network
  (`client_sub.go:396`).

  v1.93.0 does this. `subMux`, `monitor.Subscription.mu`,
  `gds.PullClient.mu` and `deliverMu` in the Republish loop are taken
  for the in-memory steps only. A recreation takes the subscription out
  of the client, counts it as being created, and checks for a `Cancel`
  when it registers the new id. The Republish loop delivers a message
  only if the subscription still expects it. Two serializations stay,
  as gates (§4.1) waited for as long as the caller's context allows: the
  ActivateSession calls of a session (`Session.activation`) and the
  DataType resolutions (`dynamicTypes.gate`, which replaced holding
  `dynamicTypes.mu` across Browse and Read). The resolution that
  `notifySubscription` starts while `deliverMu` is held moves to the
  per-subscription delivery of §11.1.

  v1.93.0 implements §11.1 too: every subscription has a delivery queue
  and goroutine, which decodes and resolves the types, off `deliverMu`;
  `DeliveryBlock` suspends and resumes the publishing as above, and fails
  when its queue fills. Deviations: the headroom and the queue bound are
  counted in NotificationMessages, not in bytes too (a message is bounded
  in bytes by the maximum message size of the secure channel), with the
  bound of outstanding Publish requests (`MaxPublishRequests`), so the
  headroom is not recomputed; the error of a subscription waits in its
  own place, outside the queue and its headroom, and is delivered before
  the queued messages; a keep-alive takes no place. The queue holds up to
  its size of messages of the largest size the server sends (bounded by
  `MaxNotificationsPerPublish`, unbounded at 0). A SetPublishingMode that
  fails is sent again with a back-off (100 ms to 10 s) until the mode is
  applied, the subscription cancelled or the client closed; the requests
  of the application and of the client for one subscription go one at a
  time, so the mode recorded is the one the server applied last. The
  events of a queue are reported under its lock, in the order of its
  changes.

  v1.93.0 signs as §4.1 says for a custom `crypto.Signer`: on a goroutine
  of its own, one call at a time per channel, waited for at most the
  RequestTimeout, its panic and `runtime.Goexit` contained and its
  signature verified with the certificate. Deviation: a signature covers
  the sequence number of its chunk, which orders the channel, so the
  renewal still signs while it holds `openingMu` and the channel-instance
  lock; no other goroutine waits for those as a mutex: the requests stop
  at `sendGate`, now a gate whose waits end with the request's context,
  and the RequestHeader is set before any lock (`prepareRequest`), its
  Timestamp taken again when the request no longer waits. A `net.Dialer`
  with a `Control` function dials as §4.1 says for a custom dialer
  (`uacp.dialTCP`, the late connection closed by the goroutine of the
  dial). Deviation from §4.1: the admission of 4 per `net.Dialer` counts
  the dials whose callers gave up, not all of them, because a dial whose
  caller waits is bounded by that caller, and a fast `Control` function
  (`SO_BINDTODEVICE`, `SO_MARK`) shared by many concurrent dials is the
  common case; the goroutines left behind stay bounded. The
  `match` of `uacp.ReverseListener.Accept` runs on the caller's goroutine
  without the listener's lock. `checkCandidate` validates without
  `trustMu`. The Observers of `fxcm` run on a lane of the Manager (one
  goroutine, in order, 256 Events, the overflow dropped and counted, after
  which `fxserver` synchronizes its sets again), never under its locks; `FlushObservers` gives `fxserver` the
  reflection of a change before its Method returns.

  The other R1 sites of the WS7 files reach no application code, the
  reason recorded for the gate (§15 item 1): the `uapolicy` sites under
  `openingMu` and the instance lock run the standard library's crypto on
  the library's keys (a custom signer takes `signAsymmetric`) with
  `crypto/rand.Reader`, whose replacement is no extension point;
  `internal/appcert` creates its key and certificate with the standard
  library under its own lock, which serialises only the file creation it
  guards. The R1 sites in `ua`, `uamethod` and `uapolicy` under locks of
  `server`, `gds/gdsserver` and `pubsub` (custom `BinaryEncoder`s and
  DataType resolvers under the server's and the PubSub's locks) belong to
  the holders of those locks and are open for the gate review of WS8.
  The R2 sites of the WS7 files that remain hold no lock: they run on the
  caller's goroutine (the `ua.Request` header methods, `ShouldRetry`,
  `ClientMetrics`, the `fxcm` Session calls under `CallTimeout`), on the
  goroutine of their own connection (`uacp.Conn.Receive`, the MQTT and
  AMQP clients, the WebSocket handshake, `postHTTPS`), or on the
  standard library's transports with native deadlines; their execution
  models are for the tests of §14 at the gate (§15 item 3).

  v1.93.0 also moves the handlers. The state handler, the ConnStateChan,
  the recovery handler and the handler of `MonitorServerState` run on an
  observer: one goroutine, in order, a queue of 64 where a state change is
  never dropped (the latest state wins) and other events are dropped and
  counted; `Connect` and `Close`
  wait for it at most their context and 10 s. `RetryPolicy.ShouldRetry`
  is contained (a panic retries nothing). The UntrustedCertificateHandler
  runs outside `trustMu` (the check runs without it, and its result is
  recorded under it only if the trust list is unchanged, else the check
  runs again, at most 3 times) and on an executor of the Authorization
  category, waited for at most `UntrustedCertificateWait` (default 30 s,
  this library's choice: the design gives no value for it), 4 at a time.

## 12. Compatibility, gates and migration

### 12.1 Compatibility

- **No removed exported identifiers** and **no changed signatures of
  existing interfaces or functions**.
- No method is added to an interface the application implements. New
  capabilities are optional extension interfaces the library asserts to,
  or new options.
- No new major version.
- Context-aware callbacks (decision Q4) are additive: optional extension
  interfaces or new configuration methods.
  - Existing signatures are kept.
  - When an application configures both the legacy and the context-aware
    form of the same callback, the context-aware form takes precedence,
    and the documentation of each says so.
  - Every legacy callback gets isolation equivalent to its context-aware
    form, through the execution foundation.
- `MapNamespace.Mu` (decision Q9) stays exported with the same type in
  v1. The library stops creating its own callback-under-lock cycles
  through it. Safe APIs are provided for the cases where applications use
  the field directly today, and the field is deprecated once those
  replacements exist (staged).
- gorelease reports zero incompatible changes for every PR (`make
  api-check`).

Unavoidable runtime changes are listed in §12.3, each with a migration
path. They follow the security-related behavioural-change policy:
`### Breaking` in RELEASE.md, docs/upgrading.md, and a restore option
where one is safe.

### 12.2 Gates

- No weakening of the gorelease, coverage (merged 94 % and Codecov
  patch), race or interop gates. No gate is lowered to land a workstream.
- The inventory job (§2.3) and the race job are both required.
- **Every confirmed isolation violation blocks v1.55.0.** A confirmed
  callback-under-lock path documented in LIMITATIONS.md is never
  compliant (§15).
- The complete release gate of §15 is retained. There is no partial
  adoption of policy 1.8, no v2 and no module-path migration.
- The v1.52.x, v1.53.x and v1.54.x security and correctness releases ship
  independently of this work. None waits for it, and none carries part
  of it.

### 12.3 Migration (docs/upgrading.md, "v1.55.0: callback isolation")

Each PR that changes runtime behaviour adds its entry here and to
`### Breaking` of its RELEASE.md section:

| Runtime change | What an application may notice | What to do |
|---|---|---|
| A blocking handler can time out (data providers, methods, authorization, stores, transports) | the operation fails with `Bad_Timeout` (server) or an error; a write or method may still have taken effect; it is not retried | honour the context; make effects idempotent or check them; raise the budget or limit if the work is legitimately slow |
| Callbacks run outside the library's locks | two callbacks, or a callback and a service, can run at the same time where `serviceMu` used to serialise them | add your own locking where you relied on the implicit serialisation; explicit guarantees stay (`RegisterSerialMethod`, file handles) |
| Capacity is admitted, not queued | a saturated category, resource or session share refuses promptly (`Bad_ResourceUnavailable`, or `Bad_TooManyOperations` for a busy serial method) | size the budgets; do not call the library recursively without bound |
| Observations are asynchronous (observers, metrics, loggers on shared workers) | an observer sees an event after the operation; a full lane drops and counts; some per-message log lines become counters | read the drop counters; size the lane; do not use an observer to veto or order protocol work |
| Model-change, condition and audit notifications are post-commit | events arrive after the mutating call returned, in commit order; under pressure a series may arrive as one GeneralModelChangeEvent per source, or a BaseModelChangeEvent per source | treat a BaseModelChangeEvent as "re-read this source" (OPC 10000-3 §9.32.5) |
| An application-owned NodeVersion is no longer replaced | the library no longer turns a NodeVersion `ValueFunc` into a static value on the first change | keep your version current for the changes you make (§6.5) |
| Auditable requests are admitted with audit capacity | under audit pressure, requests wait by back pressure like `WithMaxRequestsInFlight`; pre-admission failures beyond the boundary pool are summarised by count | size the audit journal; monitor the counters |
| Stores are staged and fenced over the whole collection | while a write's outcome is unknown, conflicting changes of that store are refused until it is reconciled, also after a timeout | implement the settle path or the conditional-write extension; expect busy refusals during an outage |
| SKS: invalidation and removal withdraw keys at once | a group whose `InvalidateKeys` write fails serves no keys until the store recovers (v1.53.0 kept the old keys current) | restore the store; the safe direction is intended |
| SKS: token ids are reserved durably | the store is written about once per W key lifetimes even with no configuration change | none; W is configurable |
| `DeliveryBlock` suspends the slow subscription | instead of stalling every subscription, a consumer that does not keep up has its subscription's publishing disabled on the server until it catches up. No silent local loss, but no lossless end-to-end delivery: the server's item queues can overflow meanwhile, signalled by the Overflow bit and `EventQueueOverflowEventType`, except for data-change items with queue size one, which replace values without a signal. If suspension fails, that subscription fails and is deleted, and the failure is reported | handle the delivery event or check the state; size the queue; use queue sizes above one where every change matters; re-create a failed subscription |
| Clock failures are explicit | an alarm clock that fails makes the operation needing it fail, unless a fallback is configured | configure the fallback explicitly if wanted |
| `Close` is bounded | `Server.Close`, `PubSub.Close` and the client return at their deadline even if a callback still runs | stop your own work through the context |
| Late results are invalidated | a decision, value or store result that arrives after its deadline, or after its session, configuration or component changed, has no effect | nothing |

## 13. Workstream sequence and pull requests

### 13.1 Sequence

This is a dependency order, not a strictly serial one. The execution and
staged-persistence designs prove their guarantees before they are copied
as patterns.

1. **WS1**: this revised architecture (#174).
2. **WS3a**: the execution foundation (admission, ownership, failure
   semantics, shutdown). **WS8b**, the adversarial test suite, starts
   alongside it.
3. Then in parallel:
   - **WS2**: model events (commit journal, native delivery, audit
     journal);
   - **WS6a**: SKS, the reference persistence and fencing design;
   - **WS3b**: observability (lanes, logging);
   - **WS7**: the client (Publish engine, per-subscription delivery,
     transport isolation).
4. Then **WS4** (server requests) and **WS5** (PubSub).
5. Then **WS6b**: the remaining persistence and UAFX.
6. **WS8**: integration and adversarial verification, the v1.55.0 gate
   (§15).

### 13.2 Pull requests

Each PR states:

- the invariant it establishes;
- the failure modes it removes;
- its limitations;
- its deterministic evidence: the rows of §14 it makes pass;
- its §2.1 review of the files it changes;
- its docs/upgrading.md entry (§12.3).

| PR | Depends on | Files | Invariant established |
|---|---|---|---|
| 3a `internal/callback` | WS1 | `internal/callback/*` (new), allocation and goroutine gates next to the gated paths | non-waiting admission per category, resource and session; reservations until termination; no context-based ownership; no inline nesting; no goroutine identity; shutdown as a bounded state transition with a finite library-owned bound, also under `context.Background()` and for direct or indirect `Close` from callbacks; per-consumer stages so that no shared loop waits on a callback (§5.2 rule 13); panic reporting off the application logger; accounting across generations; fast path of §5.4 pinned |
| 8b adversarial suite | 3a (started with it, extended by every PR) | `tests/isolation/*` (new) | the server, PubSub and client with every extension able to panic, Goexit, block or re-enter, under multi-client load |
| 2a commit journal | 3a | `server/model_change.go`, `view_events.go`, `event_changes.go`, `configuration_version.go`, `namespace_map.go`, `event_monitor.go`, `event_emitter.go`, `node.go` (NodeVersion ownership) | §6: no lost sequence, bounded journal, per-source compression, native delivery independent of consumers |
| 2b conditions and audits | 2a | `server/alarms*.go`, `audit*.go`, `session_audit.go`, `event_queue.go`, `event_budget.go`, `inflight_limits.go` (audit admission) | §6.6, §7: audit capacity reserved before admission, lifecycle slots, boundary pool, consumer lanes |
| 6a SKS | 3a | `pubsub/security/store.go`, `update.go`, `keyservice.go`, `keypusher.go`, `keyring.go`, `pubsub/sksstore/*`, `server/pubsub_sks*.go` | §9.2–9.3: stores outside the locks, collection-wide fencing, group commit, durable reservation window, withdrawal on invalidation, conditional-write extension in `sksstore` |
| 3b observability | 3a | `internal/callback/lane*.go`, option plumbing, `internal/secobs` | §4.3: lanes for handlers and observers, counters on hot paths, owned redacted records, no recursive failure logging |
| 7 client | 3a | `client.go`, `client_sub*.go`, `subscription*.go`, `client_datatypes.go`, `monitor/*.go`, `gds/pull.go`, `uasc/secure_channel.go` | §11: engine never waits on consumers; suspend or fail per subscription; round trips and signing out of locks |
| 4a authorization and generations | 3a, 2a | `server/request_order.go`, `decision.go`, `method_service.go`, `attribute_service.go` (access), `view_service.go`, `session_broker.go`, `node.go` (incarnation) | §8.2–8.3: generations, revalidation and admission as one boundary, `serviceMu` released around application decisions |
| 4b data providers | 4a | `server/historian.go`, `history_*.go`, `method_*.go`, `write_value.go`, `value_writer.go`, `monitored_item_filter.go`, `file*.go`, `server.go` (Close, serial methods) | §5.6, §8.4: per-method and per-handle reservations until termination, ownership of returned resources, bounded Close, sampler never blocked |
| 5 PubSub | 3a | `pubsub/*.go`, `pubsub/transport/*` | §10: wire processing separate, per-callback semantics, bounded Close |
| 6b other stores and UAFX | 6a | `server/pubsub_store.go`, `pubsub_group_version.go`, `roleset_store.go`, `push_store.go`, `push.go`, `gds/gdsserver/*`, `uafx/fxserver/*`, `uafx/fxcm/*` | §9.4 with the 6a pattern |
| 8a static gates | 3a | `internal/cmd/callbackinventory` (a `-gate` mode, the narrow formatting/logging check, the generics review list) | no R1 site of static or dispatch confidence; no formatting or log call of a possibly-application value under an internal lock |

Shared files: `server/server.go` and `server/server_config.go` are touched
by 3b and 4b only. Option plumbing goes in each PR's own `*_options.go`
file. Every PR regenerates the inventory and reports the sites it
removed, as a diagnostic.

**Engineering policy.** CONC-R01/CONC-R02 were strengthened as
otfabric/engineering policy 1.8, with go-opcua as its reference
implementation. Moving `.otfabric/policy.yaml` to 1.8 belongs to the PR
that completes the adoption.

## 14. Adversarial acceptance tests

These tests are owned by WS8b and extended by each PR. They use
deterministic synchronisation barriers and controlled fault injection,
never sleeps. They assert state, ordering, execution counts, ownership
and the availability of unrelated operations, not merely that a call
returns.

### 14.1 Release tests C1–C12

| # | Scenario | Required outcome |
|---|---|---|
| C1 | Callback blocks indefinitely | Unrelated protocol operations continue |
| C2 | Callback re-enters the same API | No indefinite deadlock |
| C3 | Callback re-enters another API | No lock-order inversion |
| C4 | Every execution reservation occupied | New dependent work fails within its budget |
| C5 | Repeated timeout under sustained load | Goroutine and queue counts remain bounded |
| C6 | Callback returns after session closure | A stale decision cannot authorize new work |
| C7 | Observer blocks during model change | Address space consistent and accessible |
| C8 | Callback calls `Close` | No self-wait deadlock |
| C9 | Store commits and then stops responding | Persistence uncertainty detected |
| C10 | Callback fails during concurrent mutation | No lost or corrupted state |
| C11 | Callback execution disabled | Existing fast-path performance preserved |
| C12 | Adversarial server: every extension independently panics, Goexits, blocks or re-enters, under multi-client traffic | Unaffected operations remain available |

### 14.2 Mandatory adversarial tests of the review

| Scenario | Required outcome | Design | PR |
|---|---|---|---|
| Context reused from another goroutine | Cannot bypass admission | §5.2 rule 4 | 3a |
| Every worker blocked | Dependent operations fail boundedly; unrelated work continues | §5.2 rule 3, §5.3 | 3a, 4b |
| Callback recursively invokes another callback (same and cross category) | No capacity or lock deadlock | §5.2 rules 4, 6 | 3a |
| Callback calls Close, directly or through another call | Bounded shutdown within the library-owned bound, also with `context.Background()`; no self-wait beyond the bound | §5.2 rules 5, 9 | 3a |
| Serial Method times out but keeps running | The next invocation cannot overlap | §5.6, §8.4 | 4b |
| Timed-out persistence write commits late | Conflicting writes stay fenced | §9.2 | 6a, 6b |
| Two groups share a collection store | No lost updates | §9.2 point 2 | 6a |
| Restart after uncertain SKS persistence | Safe recovery, including UInt32 max → 1 wraparound (Part 14 §8.3.2) | §9.3 | 6a |
| Session or role changes during authorization | A stale allow cannot authorize | §8.3 | 4a |
| Node removed and recreated with the same NodeId | The old decision does not apply | §8.2 node incarnation | 4a |
| One notification consumer stops forever | Other subscriptions continue; Publish recovery stays correct | §11.1 | 7 |
| Application closes its notification channel | Failure confined to that delivery | §11.1 (#169) | 7 |
| Model commit fails before handoff | No permanently missing sequence | §6.3 points 1–2 | 2a |
| Model-change queue at its bounds | Version-consistent, specification-compatible compression | §6.4 | 2a |
| Audit backlog full | No recursive refusal deadlock; lifecycle cleanup still possible | §7.3 | 2b |
| Custom transport ignores deadlines | Other connections and shutdown stay operational | §4.1 | 7, 5, 4b |
| Logger blocks in Enabled, Handle, WithAttrs, WithGroup or formatting | Protocol progress unaffected | §4.3 | 3b |
| Clock or random source fails | No unauthorized fallback | §4.2 | 2b, 6a |
| Repeated reconnects with abandoned callbacks | Accounting stays bounded | §5.2 rule 10 | 3a, 7 |
| No extensions configured | No workers, timers or allocations | §5.4 | 3a |

Additional tests of this design:

- a `DeliveryBlock` subscription suspended and resumed, with a check that
  no notification is dropped locally;
- an invalidation whose write fails, after which no old key is served;
- a reservation window exhausted while fenced, after which no new key is
  served;
- a store that panics after committing, with read-back only after
  termination;
- a PubSub `TargetWriter` that times out, with the failure reported and
  never dropped silently;
- formatters (`Error`, `String`, `LogValue`) that block under each lock
  region of §3.2.

## 15. Release gate (v1.55.0)

A recorded deadline is not proof. v1.55.0 is released only when all of
the following hold:

1. Every R1 site of static or dispatch confidence is resolved, or shown
   infeasible with its witness path reviewed and the reason recorded.
2. Every R1? and R2? site is reviewed, with the result recorded.
3. Every R2 path has a tested execution model: a test of §14 that blocks
   it and shows unrelated operations continue.
4. The analysis blind spots of §2.1 are manually reviewed: generics,
   String/Error/Format/LogValue, dynamic stdlib calls, context-insensitive
   witness paths, channels, WaitGroups and reservations, and essential
   workers.
5. All applicable C1–C12 tests pass, and every test of §14.2.
6. Lifecycle regression tests pass: session, subscription, channel,
   PubSub component, client reconnect and shutdown.
7. Multi-client fault containment is shown (C12).
8. Race and stress tests pass.
9. Persistence fault injection and restart tests pass (§9).
10. Independent interop passes at the pinned versions.
11. There is allocation and performance evidence for disabled hooks
    (§5.4).
12. There is public API and downstream compatibility evidence: gorelease
    zero incompatible changes against the release before v1.55.0, and the
    downstream repositories (opcuactl, opcua-interop) build and pass.

The reviews of items 1 and 2 are recorded in the inventory
(`internal/cmd/callbackinventory/review.go`; the counts in
`callback-inventory.md`, "Reviews"): every violating site has a verdict,
infeasible or bounded with its reason, or open until it is resolved, and
`TestViolationsReviewed` lets the unreviewed and open counts only go down.
The gate holds when both are zero.

As implemented (WS8, v1.94.0): every violating site is reviewed (none
unreviewed); 58 are open, all of them WS4b (the application NameSpaces,
the Handlers of `RegisterHandler` and their Responses, the value functions
of `NewNode`/`SetValueFunc`, and the `FileContent`/`ValueWriter` calls
that `Server.Close` waits for), and the wave after WS8 resolves them before
the gate is claimed. This splits the gate review from WS4b, a deviation
from §13, which put WS4 before WS8.

As implemented (WS4b, v1.95.0): the open sites are resolved and the
ratchet is at zero (none open, none unreviewed).

- A NameSpace of the application is an `appSpace` in the view of the
  server, which `publishNamespaces` builds: the server's own code asks it
  through that view (`space`, `spaceList`, and `internal/spacehook` for
  uafx/fxserver; `TestNamespacesThroughView`) on the data executor, at
  most 16 calls of one NameSpace at a time, each waiting at most 5 s for
  its turn and 5 s for its answer; a call that does not get either,
  panics or ends its goroutine fails. A
  request asks the NameSpace itself, on its own goroutine without its
  lock (`inRequest`). This is a deviation from §8, which asked for every
  NameSpace call to be made with no lock held: the deadline-bounded
  wrapper follows the WS8 precedent for codec code (`internal/appcall`),
  because the server reaches nodes from about 270 call sites, many of
  them under locks that are part of its model (Condition emission, the
  stores), and restructuring each was not proportionate. The wait under
  such a lock is bounded by the deadline, not removed.
- A value function of the application is wrapped where it is set
  (`setValueFuncLocked`, `boundedValue`, one second, `internal/appcall`);
  a request calls the function itself without its lock
  (`requestValueFunc`). `TestNodeValSetOnlyBySetter` keeps the setter the
  only way in.
- The sampler hands samples that ask the application to a data stage of
  their subscription (§5.2 rule 13) and takes the others itself.
- A `RegisterHandler` Handler runs inside `outside`; a Response that is
  not of package ua fails the request, so the server reads only the
  library's headers.
- `Server.Close` waits for the ValueWriters at most 5 s; the contents of
  the files of a session are closed one after the other on a goroutine of
  their own, waited for at most 5 s per call of `closeHandles`.
- The value functions run in an `appcall.Pool` of their own (256), apart
  from codec code; the sample stages are one data resource per
  subscription. WS8 resolves the others with the
models of §4 and §5, and adds these mechanisms:

- observers on ordered lanes (`internal/callback.Lane`): KeyPusher,
  KeySource and Puller observers, `ServerMetrics`, the `SessionEndGuard`s,
  `OnStoreError`; the server's own model listener of the KeyPusher stays
  synchronous through `internal/pushhook`, so the address space changes
  with the push;
- authorization through the executor: `ClientCertificateValidator`, and
  the AccessController and OperationGuards asked for sampling and
  publishing (`decideOffWorker`, on an executor of its own so that the
  sampler never competes with the validator and the stages for a
  reservation); event delivery already goes through the authorization
  stage;
- data providers with a deadline: a KeySource of the application on the
  PubSub workers and a `KeySourceLookup` of the application
  (`isolatedSource`, the SecurityGroup as the resource; the library's own
  sources are told apart by `internal/keysrc`), and codec code of the
  application (`internal/appcall`: a `BinaryEncoder` or `BinaryDecoder` of
  a type outside the module, `DataTypeEncodings`, `WithDynamicTypes`);
- the `EventSource` of PubSub on goroutines of the runtime, in order per
  writer;
- a bounded Close: `KeyPusher`, `sks.KeySource` and `sks.Puller` wait at
  most 10 s and return `ErrCloseTimeout`.

**A confirmed callback-under-lock path documented in LIMITATIONS.md is
never compliant.** Every confirmed isolation violation blocks v1.55.0.
UAFX is included (Q10). The release does not claim policy 1.8 with any
confirmed violation left.

## 16. Decisions on Q1–Q10

| Q | Decision (maintainer, 2026-12-04) | Where |
|---|---|---|
| Q1 Logging | A, with the F10 corrections: counters on hot paths, bounded lanes elsewhere, owned redacted data, every handler method isolated, no recursive failure logging, no new framework | §4.3 |
| Q2 RegisterSerialMethod | A: per-method serialisation kept, including after a timeout; reentrant calls without capacity fail promptly; no global serialisation lock | §5.6, §8.4 |
| Q3 Clock and randomness | Other: the F09 table; no silent substitution | §4.2 |
| Q4 Context-taking callbacks | A: additive context-aware variants (optional extension interfaces or new configuration methods); existing signatures kept; precedence defined when both are configured; equivalent isolation for every legacy callback | §12.1 |
| Q5 Budgets | Conditional A: the F08 requirements; development values only, production defaults from benchmarks | §5.3 |
| Q6 DeliveryBlock | Other: the F04 architecture; suspend or fail explicitly per subscription, never silent DropOldest | §11.1 |
| Q7 Model-change saturation | Conditional A: coherent versions and Views, bounded memory, no lost committed sequence | §6.3, §6.4 |
| Q8 Audit backlog | Other: the F06 design | §7 |
| Q9 MapNamespace.Mu | A plus staged B: keep it (no type change in v1), safe APIs for direct-use cases, deprecate once replacements exist; the library stops creating its own cycles | §12.1 |
| Q10 UAFX | A in full: no deferral of confirmed violations while claiming policy 1.8 | §9.4, §15 |

## 17. Review findings and where they are resolved

| Finding | Resolution | Sections |
|---|---|---|
| F01 Nested inline execution | Removed. Contexts never prove ownership. Each execution has its own capacity. Admission is non-waiting, with a documented error. Shutdown is a bounded state transition with no goroutine identity, covering indirect `Close`. Shared loops never wait on callbacks. Panic reports stay off the application logger on the failed worker. Tests listed | §5.2 rules 3–13, §14.2 |
| F02 Persistence fencing | Four outcomes. Fence until termination and reconciliation, never released by a timeout. Domain = the whole collection; group commit; optional conditional-write extension. Durable reservation window for SecurityTokenId with Part 14 §8.3.2 progression and wraparound. No expired or possibly invalidated keys | §9.1–9.3 |
| F03 Removing serviceMu | Per-subsystem invariant table. Internal generations (NodeVersion is not one). Revalidation and admission as one boundary. Operation ownership for application effects. No auto-retry | §8 |
| F04 Client delivery | Engine and per-subscription delivery separated. Acks on receipt (as today). DeliveryBlock suspends explicitly, fails explicitly if suspension fails, never silent DropOldest. Recovery, reporting, cancellation and lifecycle defined | §11.1, §12.3 |
| F05 Model-change sequencing | Journal append inside the commit boundary. Readiness without hand-off. Bounds on records, entries, bytes and in-flight preparation. Group, version, View and source definitions. Per-source compression. Application-owned NodeVersion contract. Native processing never waits on optional consumers | §6 |
| F06 Audit backlog | Generation, delivery and consumers separated. Lifecycle slots provisioned. Request audits reserved before admission, covering failure and multi-operation requests, with back pressure as the normative handling. Boundary pool with counted summaries. CloseSession and shutdown explicit. No promise of lossless audit of unlimited rejections | §7 |
| F07 Custom transports | Per-kind treatment; no generic socket pool | §4.1 |
| F08 Budgets | Total per owner, per resource, per session, items and bytes, counters, no reset, lazy workers; TimeoutHint is a hint | §5.3 |
| F09 Clock and randomness | Per-source table; no silent substitution; process-wide reader stated as a limitation | §4.2 |
| F10 Logging | Every handler method isolated; owned redacted data; no recursive failure logging | §4.3 |
| F11 Inventory | Limits stated, supplements owned, analyzer fixtures, pinned-toolchain job that cannot skip, race coverage of the analysis | §2.1–2.3 |
| F12 PubSub lanes | Per-callback table; wire processing separate; last-good-value not universal | §10 |
| F13 Ownership and late side effects | Ownership table; serial reservations until termination; no auto-retry | §5.6, §8.4 |
| F14 Release gate | Replaced | §15 |
| Addendum | F04 lifecycle; F05 consumers; F06 CloseSession and shutdown; logging WithAttrs/WithGroup; unskippable inventory job; compatibility; gates; independent patches; containment as the goal | §11.1, §6.3, §7.3, §4.3, §2.3, §12, §0 |

### 17.1 Qualified points and the maintainer's decisions on them

Revision 3 raised five qualifications. The maintainer decided on each
(review of #174 at 8ff31e4, 2026-12-04). The decisions are quoted
verbatim, followed by where this document applies them.

1. **F04: "DeliveryBlock never drops".** With acknowledgements on
   receipt, a received message that cannot be delivered cannot be
   recovered by Republish. So "no drop" can hold only locally, by
   suspending before the queue is full.

   > "DeliveryBlock suspension approved. Account for all outstanding
   > responses, notification counts and retained bytes. Preserve
   > generation ownership. Promise no silent local loss, not lossless
   > end-to-end delivery. Server-side overflow is not always signaled when
   > monitored-item queue size is one."

   Applied in §11.1 (the promise, headroom accounting in notifications
   and bytes over outstanding Publish, Republish and held messages,
   generation ownership, the queue-size-one note) and §12.3.
2. **F06: "reserve native audit capacity before the operation starts".**
   Failures before admission cannot be reserved for in advance.

   > "Bounded audit capacity approved, but summarized failures are not
   > normatively equivalent to mandatory individual AuditEvents. Prevent
   > overload before invocation where possible. Explicitly expose degraded
   > auditing and lost mandatory audit generation. Cover lifecycle
   > reservations across auditing configuration changes. Resolve before
   > WS2b."

   Applied in §7.3: a summary is not an audit; prevention by the limits
   that act before invocation; the `complete`/`degraded`/`lost` auditing
   state and its exposure; closure slots independent of `SetAuditing`.
   The detailed mechanisms are a precondition of WS2b.
3. **F02: durable high-water mark.** v1.53.0 already persists one and
   implements the wraparound (`pubsub/security/keyring.go:24-39`). The gap
   is ids issued by rotation after the last write, under a clock set back
   across a restart (`pubsub/security/store.go:104-106`).

   > "Durable SecurityTokenId reservation windows approved in principle.
   > CAS alone does not safely supersede every unfinished write. Require
   > durable fencing or reconciliation. Establish migration, restart,
   > removal/recreation and wraparound guarantees before WS6a."

   Applied in §9.2 point 4 (durable fencing tokens checked at commit;
   otherwise reconciliation after termination) and §9.3 (the table of
   restart, uncertain restart, migration, removal/re-creation and
   wraparound guarantees, to be established before WS6a).
4. **F02: invalidation under store failure** changes v1.53.0 behaviour.

   > "Immediate fail-closed withdrawal approved for InvalidateKeys and
   > RemoveSecurityGroup. Correct ForceKeyRotation: Part 14 §8.4.3
   > preserves future keys. Do not equate rotation with invalidation.
   > Address failed invalidation across restart."

   Applied in §9.3 (withdrawal for InvalidateKeys and RemoveSecurityGroup
   only; ForceKeyRotation keeps the future keys and withdraws nothing;
   failed invalidation and removal across a restart) and §12.3.
5. **F09: an application clock** that accepts `AfterFunc` but never fires
   cannot be detected as failed.

   > "Application clock qualification approved. No silent fallback.
   > Internal execution, resource accounting and shutdown bounds use
   > library-owned monotonic timing."

   Applied in §4.2.

### 17.2 Conditions on WS3a

> "Do not introduce goroutine identity as a new foundational reentrancy
> mechanism. Establish bounded lifecycle semantics that also handle
> indirect shutdown calls from callbacks."

Applied in §5.2 rule 5: shutdown is a bounded state transition, with no
goroutine identity.

> "Ensure shutdown has a finite library-owned bound even when the caller
> provides context.Background()."

Applied in §5.2 rule 9.

> "Preserve execution accounting across generations."

Applied in §5.2 rule 10.

> "Non-waiting admission alone does not establish independent progress.
> Native event dispatch must not wait sequentially on application
> authorization callbacks."

Applied in §5.2 rule 13 and §6.3 point 4 (per-subscription
authorization stages). §7.3 makes the audit journal's drain independent
of them.

Further decisions:

- the complete v1.55.0 release gate is retained, with no partial policy
  adoption, no v2, no module-path migration and no weakening of existing
  quality gates (§12.2, §15);
- WS3a and the adversarial test foundation (WS8b) may proceed without
  another comprehensive design-review cycle.

## 18. Revision history

**Revision 3.2** (2026-12-05, with workstream 3a): the target moved to
v1.55.0. v1.54.0 became a security release and v1.54.1 and v1.54.2
followed, all independent of this work (§12.2); nothing else changes.

**Revision 3.1** (after the maintainer approved the architecture at
8ff31e4): the decisions on the qualified points, and the conditions on
WS3a, are applied (§17.1, §17.2):

- no goroutine identity;
- shutdown as a bounded state transition with a finite library-owned
  bound;
- per-consumer stages for native event dispatch;
- durable fencing beyond CAS, with the reservation-window guarantees;
- ForceKeyRotation kept distinct from invalidation;
- DeliveryBlock accounting and generation ownership;
- degraded and lost auditing exposed;
- monotonic library timing.

**Revision 3** (after the maintainer's changes-requested review of #174,
and the release of v1.53.0 without callback isolation):

- target moved to v1.54.0;
- §0 added (guarantees, not mechanism);
- every finding F01–F14 and the addendum resolved as mapped in §17;
- decisions Q1–Q10 recorded (§16);
- sequence WS1 → WS3a (with WS8b) → WS2/WS6a/WS3b/WS7 → WS4/WS5 → WS6b →
  WS8 (§13);
- adversarial acceptance tests (§14) and the F14 release gate (§15);
- analyzer fixtures and the pinned-toolchain inventory job (§2.2, §2.3);
- the inventory regenerated after the merge of v1.53.0.

Withdrawn from revision 2:

- the context-marked admission wait;
- withholding acknowledgements and republishing for `DeliveryBlock`;
- the silent alarm-clock fallback;
- in-memory id burning without a durable reservation;
- the blanket `Bad_ResourceUnavailable` for audits with paused accept;
- per-group SKS fencing;
- the release gate based on recorded deadlines.

**Revision 2** (after the coordinator's first review of #174): nested
admission without an inline path; the Publish loop separated from
delivery; clock and random-source failures handled per use; the OPC
10000-4 §6.5 audit analysis; UAFX planned in; the inventory as an aid,
not proof; the fast-path invariant; the migration section.
