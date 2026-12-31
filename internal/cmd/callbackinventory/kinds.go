// SPDX-License-Identifier: MIT

package main

import (
	"regexp"
	"strings"
)

// Hand classification.
//
// The tool decides where application code can run and what is held there.
// It cannot decide what the code is for, which goroutines are essential
// protocol workers, or which non-mutex resources a frame retains. Those
// judgements are made here, by hand, and every site that uses one says so
// in its hand_classification field. TestKindsClassified fails when a kind
// found by the tool matches no rule, so a new extension point cannot enter
// the inventory unclassified.

var methodText = []string{
	"Sites: every call site in library code (module packages except cmd, examples, tests, interop, chaos, conformance, internal/cmd, internal/testutil) whose callees, in a call graph built by variable type analysis (golang.org/x/tools/go/callgraph/vta), include code of a synthetic application. The synthetic application implements every interface and supplies a function at every position the exported API accepts from an application (parameters, exported fields of reachable structs, exported package variables, results of application code); each application type also implements every interface the library asserts a value to (optional extension interfaces).",
	"External code: an application call made inside the standard library (a slog.Handler under (*slog.Logger).Info, a tls.Config callback under (*tls.Conn).Write) is attributed to the library call that enters the standard library (via_external). fmt, errors, reflect, sort, encoding/json and similar any-typed packages are not followed (see opaqueExternal).",
	"Locks: sync.Mutex, sync.RWMutex and sync.Once of module types and variables, identified by their field (field-based: all instances of a type share it). A forward data-flow analysis per function gives the locks held before each call, including lock()/unlock() helpers (a helper that returns holding a lock on some paths only is held by its callers but not passed further), unlock functions returned by helpers, TryLock (held on its success branch only), deferred unlocks, outside()-style helpers that release a caller's lock, and lock pointers stored in fields (serviceLock.mu is Server.serviceMu). Between functions the locks held on entry are the union over all callers (may-held), except that a function passed to a higher-order helper (server.outside, pubsub protect) inherits only the locks of the callers that pass it.",
	"path_confidence: static = the lock reaches the site through static calls (and resolved higher-order calls) only; dispatch = through at least one interface method call; value = through a call of a function value or external code, resolved field-based (every closure stored in a field of that type is a callee): such a path may be infeasible and needs review.",
	"Goroutines: the go statements, external goroutines and exported API from which the site's function is reached (calls of function values are followed only when a function has no other caller). Essential workers and retained non-mutex resources are hand classified (essentialWorkers, frames in kinds.go).",
	"Reentrancy: the exported API whose calls may acquire a lock held at the site (lock_cycle_api_*). A callback that calls one of them on the same goroutine deadlocks (sync.Mutex) or can deadlock behind a waiting writer (sync.RWMutex read lock).",
	"Violations: R1 = an internal state lock may be held at the site (static or dispatch path; value-only paths, and sites whose application code is reached only through an interface or function-value call inside external code (reach possible), are listed as R1? and R2? for review). R2 = the site runs on an essential worker, or holds a lock or a hand-classified resource (I/O serialisation, request slot) that unrelated operations need, without a deadline that bounds the wait.",
}

type kindRule struct {
	re       *regexp.Regexp
	category string
	model    string
	ordering string
	notes    string
}

const (
	catObservational = "observational"
	catNotification  = "notification"
	catAuthorization = "authorization"
	catData          = "data provider"
	catPersistence   = "persistence"
	catTransport     = "transport"
	catConfiguration = "configuration"
)

// remedies are the short remediation codes of the categories.
var remedies = map[string]string{
	catObservational: "observational lane",
	catNotification:  "post-commit dispatch",
	catAuthorization: "isolated decision + revalidation",
	catData:          "isolated execution with deadline",
	catPersistence:   "staged persistence",
	catTransport:     "transport deadlines",
	catConfiguration: "none (construction time)",
}

var models = map[string]string{
	catObservational: "bounded asynchronous delivery (internal/callback observational lane, secobs precedent)",
	catNotification:  "post-commit delivery outside every lock, ordered by commit sequence",
	catAuthorization: "prepare, isolated bounded decision (executor), revalidate, commit; fail closed",
	catData:          "isolated request execution with a deadline (executor); timeouts reported as uncertain where an effect may have happened",
	catPersistence:   "staged transaction: prepare, reserve, persist outside locks (executor), reconcile, finalize; fence on uncertainty",
	catTransport:     "isolated lifecycle with cancellation and I/O deadlines; only a per-connection I/O lock may be held",
	catConfiguration: "none: runs on the application's goroutine while it builds or configures a component, before the component serves",
}

func r(pattern, category, ordering, notes string) kindRule {
	return kindRule{re: regexp.MustCompile(pattern), category: category, model: models[category], ordering: ordering, notes: notes}
}

// kindRules classify the application code a site can reach; the first
// match wins.
var kindRules = []kindRule{
	// The cancel function of an EventSource: the analysis gives every
	// application value with these methods (AuditEventSource is found by a
	// type assertion) a kind of its own; they are one kind of notification.
	r(`\.Subscribe(Audit)?Events result 0$`, catNotification, "message order per reader", "the cancel function of an EventSource"),
	// Logging and observation.
	r(`^log/slog\.Handler\.`, catObservational, "per logger call order", "the application's slog.Handler (WithLogger, WithSlogLogger, Logger fields); see open question Q1"),
	r(`^(opcua|server|pubsub|uafx/fxcm)\.(Client|Server)?SecurityObserver\.|^(opcua\.ClientSecurityObserver|pubsub\.SecurityObserver|server\.SecurityObserver)\.`, catObservational, "queue order", "already isolated by internal/secobs (bounded queue, drops counted)"),
	r(`^(opcua\.ClientMetrics|server\.ServerMetrics|server\.ResourceMetrics|server\.SessionObserver|uafx/fxcm\.Observer)\.`, catObservational, "per session or request", ""),
	r(`^(\(\*server\.Server\)\.ObserveRefusedCalls|\(\*server\.Server\)\.AuditRefusedCalls) param`, catObservational, "", "refused-call observer"),
	r(`^(pubsub/uadp\.DecodeOptions\.MessageError|pubsub/sks\.(Config|PullerOptions)\.OnError|pubsub/security\.KeyPusherConfig\.OnError|uafx/fxserver\.LogOptions\.OnStoreError|\(\*monitor\.NodeMonitor\)\.SetErrorHandler param|pubsub\.KeyCredential\.OnAttempt)`, catObservational, "", "error and attempt reports"),
	r(`^opcua\.WithConnStateHandler param|^opcua\.WithDeliveryHandler param|^opcua\.WithSubscriptionRecoveryHandler param|^server\.WithServerStateChange param|^opcua\.MonitorServerState param|^opcua\.Watch(Endpoints|Servers) param`, catNotification, "state order", "state-change notification"),

	// Model and data notifications.
	r(`^server\.EventHistoryProvider\.RecordEvent`, catNotification, "event order (commit sequence)", "event history recording during event dispatch; a mandatory AuditEvent must not be dropped"),
	r(`^server\.(EventAccessController|EventSourceAccessController)\.`, catAuthorization, "per event delivery", "access check during event delivery"),
	r(`^server\.PubSubConfigurationHook\.PubSubConfigurationChanged|^server\.PubSubConfigurationRestorer\.|^\(\*server\.Server\)\.ChangePubSubConfigurationThen param 1|^\(\*server\.Server\)\.UndoPubSubConfiguration param 1|^\(\*server\.PubSubChange\)\.Unsettled param`, catNotification, "configuration version order", "PubSub configuration change notification"),
	r(`^server\.FileConfig\.OnChange|^server\.TrustListConfig\.Update|^server\.PushManagement\.OnReset|^\(\*server\.FileObject\)\.CloseAndTake param 2|^pubsub/sks\.Config\.OnUpdate|^\(\*pubsub/security\.(KeyService|KeyPusher)\)\.OnChange param`, catNotification, "change order", "change notification"),
	r(`^server\.ConditionConfig\.On`, catAuthorization, "per Condition", "Condition method callback (Acknowledge, Confirm, Shelve, ...): decides the method result"),
	r(`^\(\*monitor\.NodeMonitor\)\.Subscribe param|^pubsub\.EventSource\.SubscribeEvents$|^pubsub\.WithDataSetHandler param|^pubsub\.WithEventHandler param|^pubsub\.TargetWriter\.|^pubsub\.MirrorWriter\.|^pubsub/transport\.Connection\.Subscribe result|^\(\*pubsub/transport/[a-z]+\.Conn\)\.Subscribe param|^pubsub\.EventSource\.SubscribeEvents result|^pubsub\.AuditEventSource\.SubscribeAuditEvents( result|$)`, catNotification, "message order per reader", "received DataSetMessages, events and targets"),

	// Authorization and validation.
	r(`^server\.(AccessController|AttributeAccessController|HistoryAccessController|MethodAccessController|NodeManagementAccessController|Guard|OperationGuard|SessionEndGuard)\.`, catAuthorization, "per operation", ""),
	r(`^server\.With(UsernameValidator|X509UserValidator|IssuedTokenValidator|IssuedTokenOwner|IssuedTokenExpiry|ClientCertificateValidator|RoleMapper|PubSubAuthorizer|ManagedKeyCredentials) param|^server\.WithX509UserValidator\.|^server\.RegisterCertificateValidator param|^server\.(SKSAuthorizer|SKSConfiguration) param|^server\.(PushManagement|RoleManagement|TrustListConfig|FileConfig|FileDirectoryConfig)\.Authorize|^server\.PushManagement\.Authorizer|^server\.RoleManagement\.Authorizer|^\(\*server\.Server\)\.SetCallPrivilege param|^pubsub/security\.(Authorize|WithAuthorizer) param|^uafx/fxserver\.(ConnectionManagerOptions\.Authorizer|ConnectionOptions\.(AssetVerifier|ControlAuthorizer))|^uasc\.Config\.(ClientCertificateValidator|RenewalCertificateValidator|OpenSecureChannelHook|OpenSecureChannelAdmission|DecodeAdmission)|^opcua\.OnUntrustedCertificate param|^uacp\.ReverseListenerConfig\.Filter|^pubsub/uadp\.DecodeOptions\.Accept|^gds/gdsserver\.Config\.SelfAdmin|^server\.PubSubComponentOwner\.|^server\.PubSubConfigurationHook\.HeldPubSubIDs|^crypto/tls\.Config\.(VerifyPeerCertificate|VerifyConnection)`, catAuthorization, "per request", ""),

	// Persistence.
	r(`^server\.(RoleSetStore|PubSubConfigurationStore|CertificateStore|CertificateBatchStore|CertificateDeleteStore|CertificateGroupStore|CertificateLoadStore)\.|^pubsub/security\.(SecurityGroupStore|PushTargetStore)\.|^gds/gdsserver\.Store\.|^uafx/fxstore\.(Store|Durable)\.|^interface\{Durability\(\)|^uafx/fxstore/storetest|^uafx/fxserver\.ConnectionOptions\.ApplyStoredValue|^\(\*server\.Server\)\.(ChangePubSubConfiguration|ChangePubSubConfigurationThen|UndoPubSubConfiguration) param 0`, catPersistence, "write order; generation", ""),

	// Transport.
	r(`^net\.(Conn|Listener|Addr)\.|^io\.(ReadCloser|Reader|Writer)\.(Read|Write|Close)$|^crypto/tls\.|^net\.(Dialer|Resolver)\.|^net/http\.|^pubsub/transport\.(Connection|QoSLimiter)\.|^pubsub/transport\.Register param|^interface\{Unicast\(\) bool\}|^pubsub\.WithTransportConfig param|^pubsub\.WithKeyCredentials param|^pubsub/sks\.(Config|PullerOptions|EndpointDialer|PushDialer)\.|^pubsub/security\.(KeyPusherConfig\.Dial|PushSession\.)|^uafx/fxcm\.(Dialer|Session|IdentifiedSession|ClientDialer)\.|^\(\*uacp\.(Dialer|ReverseListener|Listener)\)\.|^opcua\.(DiscoverServers|FindServers|FindServersOnNetwork|GetEndpoints) param|^opcua\.AuthIssuedTokenSource param|^\(\*opcua\.Client\)\.Impersonate param|^server\.(WithLocalDiscoveryServer|WithMulticastDiscovery|WithDiscoveryRegistration|WithReverseConnect) param|^\(\*server\.Server\)\.AddReverseConnect param|^server\.LDSRegistrationCallback param|^pubsub\.DiscoveryOptions\.|^pubsub/security\.KeyRequester\.|^uafx/fxcm\.(SecurityKeyServer|SecurityKeyPushServer|SecurityGroupOptions)\.|^internal/credentials\.Channel\.`, catTransport, "per connection", ""),

	// Data providers: values, history, methods, files, keys, clocks, randomness, codecs.
	r(`^server\.(HistoryProvider|AnnotationHistoryProvider|AtTimeHistoryReader|AtTimeHistoryDeleter|EventHistoryDeleter|EventHistoryFields|EventHistoryUpdater|HistoryDataUpdater|ModifiedHistoryReader|ProcessedHistoryReader|ProcessedIntervalReader|RawHistoryDeleter|UserHistoryProvider|AggregateConfigProvider|AggregateFunctionLister|EventHistoryProvider)\.|^\(\*server\.Historian\)\.ReadEvents param`, catData, "per request", "historian"),
	r(`^\(\*server\.Server\)\.(RegisterMethod|RegisterSerialMethod|RegisterAuditedMethod|RegisterHandler) param|^\(\*server\.FileObject\)\.RegisterFileMethod param|^uamethod\.Caller\.|^pubsub\.(WithActionHandler|WithActionMethodCaller) param|^\(\*pubsub\.PubSub\)\.SetActionHandler param`, catData, "per call; RegisterSerialMethod: serial", "Method handler (side effects: a timeout leaves the outcome uncertain)"),
	r(`^\(\*server\.Node\)\.(SetValueFunc|SetValueWriter) param|^server\.NewNode param|^\(\*server\.Server\)\.UpdateValue param|^server\.ConditionProperty\.Value|^server\.NameSpace\.|^interface\{AddNode\(|^server\.nodeEnumerator\.|^pubsub\.DataSource\.|^pubsub\.FieldMetaDataResolver\.|^pubsub\.WithNamespaceArray param|^pubsub\.versioned\.|^ua\.DataTypeEncodings\.|^pubsub/(uadp|jsonmsg)\.(DecodeOptions|EncodeOptions)\.(MetaData|Layout|Security|NextNonceSequence|NextNonceSequenceForToken)|^pubsub/sksstore\.Options\.Namespaces|^filetransfer\.ObjectFunc param`, catData, "per read or write", "value, node or metadata provider"),
	r(`^server\.(FileBackend|FileContent|DirectoryBackend|FileModTimer|SnapshotFile)\.|^server\.SnapshotFile\.Content|^server\.TrustListConfig\.Load`, catData, "per file handle", "file content provider"),
	r(`^pubsub/security\.(KeySource|Policy)\.|^pubsub\.WithKeySourceLookup param|^pubsub\.WithDefaultSecurityKeyServices param|^interface\{(Ring|TimeToNextKey)\(|^crypto\.Signer\.|^crypto/elliptic\.Curve\.|^\(\*uapolicy\.EphemeralKey\)\.DecryptSecret param|^server\.PushManagement\.PFXPassword|^uasc\.Config\.LocalIdentity`, catData, "per message or key operation", "keys, signing and security policies (an HSM signer may block)"),
	r(`^hash\.Hash\.`, catData, "per message", "hash state of a message authentication code"),
	r(`^server\.Clock\.|^pubsub/security\.WithClock param|^gds/gdsserver\.Config\.Now`, catData, "monotonic per source", "time source"),
	r(`^opcua\.RetryPolicy\.`, catData, "per request", "retry decision"),
	r(`^encoding/xml\.Decoder\.CharsetReader|^ua\.(BinaryEncoder|Request|Response|IdentityToken)\.|^interface\{Encode\(\) \(\[\]byte, error\)\}\.Encode$|^[\w./]+\.\w+\.Encode$|^ua\.(DecodeJSON|DecodeXML|EncodeJSON|EncodeXML|WithDynamicTypes) param|^uasc\.Config\.JSONTypes|^\(\*opcua\.Client\)\.Send param|^\(\*uasc\.SecureChannel\)\.(SendRequest|SendRequestWithTimeout) param|^\(\*uamethod\.Method\)\.ArgumentsFor param`, catData, "per message", "codec and request/response values supplied by the application"),

	// Construction-time options.
	r(`^opcua\.(ApplyConfig|NewClient) param|^server\.New param|^server\.WithPubSub param|^pubsub\.New param|^pubsub/security\.(NewKeyRing|NewKeyService|OpenKeyService) param|^server\.RegisterEventHandler param|^server\.(EnableSecurityKeyPush|EnableSecurityKeyService) param|^\(\*server\.Server\)\.(EnableSecurityKeyPush|EnableSecurityKeyService) param`, catConfiguration, "", "option function"),
}

func classifyKind(k string) (kindRule, bool) {
	for _, r := range kindRules {
		if r.re.MatchString(k) {
			return r, true
		}
	}
	return kindRule{}, false
}

// kindOf is the key of a kind in the kind table.
func kindOf(k string) string { return k }

func kindTable(m map[string]int) []KindEntry {
	var out []KindEntry
	for _, k := range sortedKeys(m) {
		e := KindEntry{Kind: k, Sites: m[k]}
		if r, ok := classifyKind(k); ok {
			e.Category, e.Model, e.Ordering, e.Notes = r.category, r.model, r.ordering, r.notes
		} else {
			e.Category = "unclassified"
		}
		out = append(out, e)
	}
	return out
}

// categoryRank orders categories: a site that can reach several kinds
// takes the most demanding one.
var categoryRank = map[string]int{
	catAuthorization: 7, catPersistence: 6, catData: 5, catNotification: 4,
	catTransport: 3, catObservational: 2, catConfiguration: 1,
}

// essentialWorkers are the goroutines that serve more than one operation:
// receive and accept loops, dispatchers, publish loops, reapers, key and
// connection monitors. Application code that blocks there stalls
// unrelated work (requirement 2). Matched on the started function.
var essentialWorkers = map[string]string{
	"(*uasc.SecureChannel).dispatcher":            "client secure channel receive dispatcher",
	"(*uasc.SecureChannel).scheduleRenewal":       "secure channel renewal",
	"(*server.Server).serveConn":                  "server connection receive loop",
	"(*server.Server).acceptAndRegister":          "server accept loop",
	"(*server.Server).superviseMonitor":           "server request dispatcher (handles requests inline with WithParallelSessions(false))",
	"(*server.Server).reapSessions":               "server session reaper",
	"(*server.Subscription).run":                  "server subscription publish loop",
	"(*server.channelWriter).run":                 "server channel writer",
	"(*server.channelBroker).spawn$1":             "server channel broker",
	"(*server.discoveryManager).registrationLoop": "server LDS registration loop",
	"(*server.discoveryManager).cleanupLoop":      "server discovery cleanup loop",
	"(*server.ReverseConnect).run":                "server reverse connect loop",
	"(*server.certAlarms).run":                    "server certificate expiry alarms",
	"(*server.wssJSONServer).serve$3":             "server WebSocket JSON receive loop",
	"(*uacp.Listener).handshake":                  "uacp listener handshake",
	"(*uacp.ReverseListener).acceptLoop":          "uacp reverse accept loop",
	"(*uacp.ReverseListener).handshake":           "uacp reverse handshake",
	"(*opcua.Client).monitor":                     "client connection monitor (reconnect, recovery)",
	"(*opcua.Client).monitorSubscriptions":        "client publish loop",
	"(*opcua.Client).monitorSubscriptions$2":      "client publish loop",
	"(*opcua.Client).goWorker$1":                  "client keep-alive, server-state and delivery workers",
	"(*opcua.Client).watchPeer$1":                 "client peer watch",
	"(*monitor.Subscription).pump":                "monitor delivery pump",
	"(*pubsub.PubSub).runConnection":              "PubSub connection loop",
	"(*pubsub.PubSub).runWriterGroup":             "PubSub publish loop (WriterGroup)",
	"(*pubsub.PubSub).runReceiver":                "PubSub receive loop",
	"(*pubsub.PubSub).runLink":                    "PubSub broker link loop",
	"(*pubsub.PubSub).acknowledge":                "PubSub Action acknowledgement loop",
	"(*pubsub.PubSub).watchReaderKeys":            "PubSub reader key watch",
	"(*pubsub.PubSub).Start$1":                    "PubSub runtime supervisor",
	"(*pubsub/transport/udp.Conn).receive":        "UDP transport receive loop",
	"(*pubsub/transport/eth.Conn).receive":        "Ethernet transport receive loop",
	"(*internal/mqtt.Client).deliverLoop":         "MQTT delivery loop",
	"(*internal/mqtt.Client).run":                 "MQTT connection loop",
	"(*internal/amqp.Client).deliverLoop":         "AMQP delivery loop",
	"(*internal/amqp.Client).run":                 "AMQP connection loop",
	"(*internal/amqp.Client).writer":              "AMQP writer",
	"(*internal/mdns.Node).run":                   "mDNS loop",
	"(*pubsub/security.KeyPusher).run":            "SKS key push loop",
	"(*pubsub/sks.Puller).run":                    "SKS key pull loop",
	"(*pubsub/sks.KeySource).run":                 "SKS key source loop",
	"(*uafx/fxserver.Connections).monitor":        "UAFX connection monitor",
	"(*uafx/fxserver.logStore).run":               "UAFX log store writer",
	"(*uafx/fxcm.Manager).verifyLoop$1":           "UAFX connection manager verify loop",
	"external: time.goFunc":                       "",
}

// frames are functions whose activation retains a resource other than a
// tracked lock; a site reached through one retains it while the
// application code runs.
var frames = map[string]string{
	"(*server.Server).serve":                    "server request: the session's request-order slot (later requests of the session wait) and the global in-flight admission slot (inflight_limits.go), until the response",
	"(*server.MonitoredItemService).runSampler": "the MonitoredItemService's single sampling timer (server-wide)",
	"(*opcua.tokenSource).token":                "issued-token source reservation (busy: one call at a time)",
	"(*opcua.Client).deliverReceived":           "client delivery order (deliverMu, also needed by republish)",
	"(*pubsub.PubSub).receiveOn":                "the transport's receive goroutine",
	"(*server.Server).runValueWriters$2":        "a counted ValueWriter (Server.Close waits for it at most writersCloseBound)",
}

// ioLocks serialise one connection's I/O and guard no protocol state; a
// transport call under one is bounded by the connection's deadlines.
var ioLocks = map[string]bool{
	"uasc.SecureChannel.sendGate":  false, // also orders renewal: state
	"internal/websocket.Conn.wmu":  true,
	"internal/websocket.Conn.dlmu": true,
	"server.wssJSONConn.wmu":       true,
	"uacp.Conn.openMu":             false,
}

func essentialWorker(root string) string {
	name := strings.SplitN(root, " (go statement", 2)[0]
	if d, ok := essentialWorkers[name]; ok && d != "" {
		return d
	}
	return ""
}

// classify sets category, remediation and violations of a site.
func classify(s *Site) {
	best := -1
	for _, k := range s.Kinds {
		r, ok := classifyKind(k)
		if !ok {
			s.Category = "unclassified"
			continue
		}
		if categoryRank[r.category] > best {
			best = categoryRank[r.category]
			s.Category = r.category
			s.Remediation = remedies[r.category]
		}
	}
	s.Hand = "category: kind table (kinds.go)"
	if len(s.Goroutines.Essential) > 0 {
		s.Hand += "; essential workers: kinds.go"
	}
	if len(s.Resources) > 0 {
		s.Hand += "; resources: kinds.go frames"
	}
	s.Workstream = workstream(s)

	r1, r1maybe, r2 := false, false, false
	var state []string
	r1maybe = len(s.PossibleLocks) > 0
	for _, l := range s.Locks {
		if ioLocks[l.Lock] {
			if l.Confidence != levelNames[levelValue] {
				r2 = true
			}
			continue
		}
		if l.Confidence == levelNames[levelValue] {
			r1maybe = true
			continue
		}
		r1 = true
		state = append(state, l.Lock)
	}
	if s.EssentialConfidence != "" && s.EssentialConfidence != levelNames[levelValue] {
		r2 = true
	}
	if len(s.Resources) > 0 {
		r2 = true
	}
	if r1 {
		r2 = true // waiting for the application while holding state others need
	}
	possible := s.Reach == "possible"
	switch {
	case r1 && !possible:
		s.Violates = append(s.Violates, "R1")
	case r1 || r1maybe:
		s.Violates = append(s.Violates, "R1?")
	}
	if r2 && s.Category != catConfiguration {
		if possible {
			s.Violates = append(s.Violates, "R2?")
		} else {
			s.Violates = append(s.Violates, "R2")
		}
	}
	if r1 {
		s.MoveOutOf = uniq(state)
		s.Remediation = "move out of lock; " + s.Remediation
	}
	if len(s.Violates) > 0 {
		s.Review = reviewOf(s)
	}
}

// workstream assigns a site to the workstream that owns its file, so that
// the PRs of workstreams 2 to 7 do not edit the same files (see the PR
// plan in docs/design/callback-isolation.md).
func workstream(s *Site) int {
	f := s.File
	base := f[strings.LastIndex(f, "/")+1:]
	has := func(prefix string) bool { return strings.HasPrefix(f, prefix) }
	switch {
	case has("server/") && ws2Files[base]:
		return 2
	case ws6Files[f]:
		return 6
	case has("uafx/fxstore/"), has("server/pushstore/"), has("server/pubsubstore/"), has("server/rolestore/"), has("pubsub/sksstore/"):
		return 6
	case s.Category == catObservational && strings.HasPrefix(firstKind(s), "log/slog.Handler"):
		return 3
	case has("server/"), has("gds/gdsserver/"), has("uafx/fxserver/"):
		return 4
	case has("pubsub/"):
		return 5
	}
	return 7
}

func firstKind(s *Site) string {
	if len(s.Kinds) == 0 {
		return ""
	}
	return s.Kinds[0]
}

// ws2Files are the server files of model-change and event dispatch.
var ws2Files = map[string]bool{
	"model_change.go": true, "event_changes.go": true, "view_events.go": true, "configuration_version.go": true,
	"event_monitor.go": true, "event_queue.go": true, "event_emitter.go": true, "event_budget.go": true,
	"audit.go": true, "audit_values.go": true, "alarms.go": true, "alarms_branches.go": true, "alarms_methods.go": true,
	"alarms_methods105.go": true, "alarms_timing.go": true, "alarms_groups.go": true, "namespace_map.go": true,
	"pubsub_model.go": true, "history_processed.go": true,
}

// ws6Files are the files that call application stores.
var ws6Files = map[string]bool{
	"pubsub/security/store.go": true, "pubsub/security/update.go": true, "pubsub/security/keyservice.go": true,
	"pubsub/security/keypusher.go": true, "server/pubsub_store.go": true, "server/push_store.go": true,
	"server/push.go": true, "server/roleset_store.go": true, "gds/gdsserver/certdir.go": true,
	"gds/gdsserver/directory.go": true, "uafx/fxserver/persist.go": true, "uafx/fxcm/store.go": true,
}
