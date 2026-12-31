// SPDX-License-Identifier: MIT

// Package server implements an OPC UA server with configurable namespaces, security, and services.
package server

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	stderrors "errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/modulechange"
	"github.com/otfabric/go-opcua/internal/modulemethod"
	"github.com/otfabric/go-opcua/internal/nodeset"
	"github.com/otfabric/go-opcua/internal/schema"
	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

const defaultListenAddr = "opc.tcp://localhost:0"

var (
	builtinNodeSetOnce sync.Once
	builtinNodeSet     *nodeset.Set
	// builtinNodeSetValues holds the decoded <Value> of the variables of
	// the built-in node set (nil if it cannot be decoded). It is written
	// once, under builtinNodeSetOnce. The Variants are prototypes: they
	// tell which values decode and are never handed to a server, see
	// importVariableValue.
	builtinNodeSetValues map[*nodeset.Value]*ua.Variant
	builtinNodeSetErr    error
)

// Server is a high-level OPC-UA server.
//
// It manages the full server lifecycle: listening for TCP connections,
// establishing secure channels, creating sessions, dispatching service
// requests to handlers, and managing subscriptions.
//
// The server automatically populates namespace 0 with the standard OPC-UA
// address space. Custom namespaces can be added with [Server.AddNamespace]
// or by creating a [NodeNameSpace] or [MapNamespace].
//
// Create a Server with [New], configure it with [Option] functions, and
// start it with [Server.Start]. Call [Server.Close] to shut down.
type Server struct {
	// laterChanges are the changes notifyLater announces.
	laterChanges laterChanges
	// journal is the commit journal of model changes (model_journal.go).
	journal     *modelJournal
	journalOnce sync.Once
	// cbExec runs the application code of the authorization stages.
	// It is made at first use and again after Close (cbMu).
	cbMu   sync.Mutex
	cbExec *callback.Executor
	// callsClosed is set by Close and cleared by Start: between them
	// callbacks and dataCalls give a closed executor, which refuses, rather
	// than make one that nothing would close.
	callsClosed atomic.Bool
	// wdExec runs the decisions asked off the sampling and publishing
	// workers (decision_worker.go), made at first use and after a restart.
	wdMu   sync.Mutex
	wdExec *callback.Executor

	url string

	cfg *serverConfig

	// publishFaulted, when set, is told about every queued Publish request
	// the server answers with a ServiceFault (tests).
	publishFaulted func(pr PubReq, status ua.StatusCode)

	mu     sync.Mutex
	status *ua.ServerStatusDataType

	// running is set from Start to Close; guarded by mu.
	running bool
	// starting is set while Start runs, and closing is the Close that runs,
	// nil for none; guarded by mu.
	starting bool
	closing  *closeRun
	// shutdownAt is when a shutdown SetServerState announced takes place,
	// from which Status counts SecondsTillShutdown down; zero for none.
	// estimatedReturnTime is the EstimatedReturnTime Property of the
	// Server Object. Guarded by mu.
	shutdownAt          time.Time
	estimatedReturnTime time.Time

	endpoints  []*ua.EndpointDescription
	namespaces []NameSpace
	// nsView is the namespaces for readers that do not take mu (Node):
	// AddNamespace publishes a new slice, it never changes one in place.
	// It holds the namespaces as the library asks them: the server's own,
	// and an appSpace for each of the application (spaceOf); namespaces
	// are the NameSpaces as they were added, for Namespace and Namespaces.
	nsView atomic.Pointer[[]NameSpace]
	// dcMu guards dcExec, the executor of the NameSpaces of the
	// application (dataCalls).
	dcMu   sync.Mutex
	dcExec *callback.Executor
	// dcSlots are the calls of each NameSpace of the application that may
	// run at a time (spaceSlots); spaceAt the index each NameSpace gave
	// when it was added (introduce), with mu; spaceWarned when a NameSpace
	// that did not answer was last logged.
	dcSlots     map[string]chan struct{}
	spaceAt     map[int]uint16
	spaceWarned atomic.Int64
	// nsURIs are the names of namespaces, asked of each NameSpace once,
	// when it is added, without a lock of the server; uriView is them for
	// readers that do not take mu. They change with namespaces.
	nsURIs  []string
	uriView atomic.Pointer[[]string]
	// nsAdding is set while a NameSpace is asked for its name and given its
	// index without mu: an addition waits on nsAdded (whose lock is mu) for
	// the one before it, so that the index it was given stays its own.
	nsAdding bool
	nsAdded  *sync.Cond
	// namespacesPlanned, when set, is called by a NodeSet import once it
	// has planned the indexes of the namespaces of the document: a test
	// adds namespaces there, as a program may meanwhile.
	namespacesPlanned func()
	// appSpaces is set once a NameSpace of the application is added: the
	// checks of access then ask it for Nodes (outsideAccess).
	appSpaces atomic.Bool
	// permGen is the generation of the permissions that decisions are bound
	// to (decision_binding.go).
	permGen atomic.Uint64
	// types are the subtypes of the types.
	types typeIndex

	l  *uacp.Listener
	wl *uacp.Listener // opc.wss, nil without WebSocket endpoints
	hs *httpsServer   // opc.https, nil without HTTPS endpoints
	wj *wssJSONServer // opc.wss with opcua+uajson, nil without EnableUAJSON
	cb *channelBroker
	sb *sessionBroker

	// nextSecureChannelID uint32

	// Service Handlers are methods called to respond to service requests from clients
	// All services should have a method here.
	handlers map[uint16]Handler

	// methods stores registered server-side method handlers keyed by "objectID\x00methodID".
	methods map[string]MethodHandler
	// methodKinds holds how the handler of each key of methods is called
	// (methodKind), and methodBusy the keys of the serial Methods whose
	// handler runs: the reservation of the Method, taken when its call is
	// admitted and released when the handler returned. Guarded by mu.
	methodKinds map[string]methodKind
	methodBusy  map[string]bool
	// methodGens holds, by the key of methods, the generation of the
	// registration of each handler: a new one when the handler is
	// registered or replaced (noteMethodLocked), none once it is
	// unregistered. The generations count up across servers, so a decision
	// made for a handler matches neither a later one nor none. A call is
	// carried out only by the handler its decision was made for. Guarded
	// by mu.
	methodGens map[string]uint64
	// refusedCalls are the reports of the audit events of refused calls and
	// refusedObservers those of ObserveRefusedCalls,
	// by the key of methods (AuditRefusedCalls).
	refusedCalls     map[string]RefusedCallReport
	refusedObservers map[string]RefusedCallReport
	// callPrivileges are those of SetCallPrivilege, by the key of methods.
	callPrivileges map[string]CallPrivilege
	// files are the FileObjects, whose handles end with their session.
	files fileRegistry
	// guards are the Guards of AddGuard: a slice AddGuard replaces, never
	// changes in place, so that requests read it without a lock.
	guards  atomic.Pointer[[]Guard]
	guardMu sync.Mutex

	cancelMonitor context.CancelFunc
	// writers counts the ValueWriter goroutines of this run (writerGroup);
	// Close waits for them, at most writersCloseBound, and Start gives the
	// next run a group of its own, so that a writer that did not return
	// never shares one with the writers after it.
	writers atomic.Pointer[sync.WaitGroup]
	// order orders the requests of each session, serviceMu is the lock
	// requests are handled with (request_order.go).
	order     requestOrder
	serviceMu sync.Mutex

	// clk is the state of the Clock of the application (clock.go).
	clk clockState
	// requests counts the requests read and not handled yet.
	requests atomic.Int64

	SubscriptionService  *SubscriptionService
	MonitoredItemService *MonitoredItemService
	// unstarted is set until Start has made the services, which what runs
	// beside it (a notification of the application, of a configuration
	// that is restored) may look for; see monitoredItems.
	unstarted atomic.Bool

	// view and query hold the Browse and Query continuation points, which
	// are released with their session (sessionRemoved).
	view  *ViewService
	query *QueryService
	// cpMemory is what the Browse and Query continuation points of all
	// sessions hold (WithMaxContinuationPointBytes).
	cpMemory cpMemory
	// qpool is the budget of the memory of the subscriptions
	// (WithMaxQueuedBytes).
	qpool *queuePool

	// eventItems tracks event-monitored-item filter state.
	eventItems *eventItemRegistry

	// alarms holds the conditions (Part 9).
	alarms *alarmManager
	// auditing tells whether the server reports audit events
	// (WithAuditing, SetAuditing).
	auditing atomic.Bool
	// eventsNotRecorded counts the events an EventHistoryProvider panicked
	// on or ended its goroutine for (recordEvent).
	eventsNotRecorded atomic.Uint64
	// events hands the events to the event history (eventRecorder), made at
	// the first use.
	events       *eventRecorder
	recorderOnce sync.Once
	// unauth is the budget of the audits of requests before authentication
	// (preauth_audit.go), made at the first use.
	unauth     *unauthAudits
	unauthOnce sync.Once
	// observerQ makes the calls of the SessionObserver.
	observerQ observerCalls
	// secq delivers the events of the SecurityObserver; nil without one.
	secq *secobs.Queue[SecurityEvent]

	// histMu guards historian and historyCPs, which SetHistorian replaces
	// while services and event reports use them. histSetMu orders the calls
	// of SetHistorian, which run application code; it is taken before
	// histMu.
	histMu    sync.RWMutex
	histSetMu sync.Mutex
	// historian provides optional HistoryRead support (nil = unsupported).
	historian HistoryProvider

	// historyCPs binds opaque HistoryRead continuation points to sessions.
	// historyCPsNow is the same registry for ResourceUsage, which does not
	// take histMu (setHistoryCPs).
	historyCPs    *historyCPRegistry
	historyCPsNow atomic.Pointer[historyCPRegistry]

	// limits counts the limits the server reached (ResourceUsage).
	limits *limitCounters
	// sessionEnds tells the SessionEndGuards.
	sessionEnds lazyLane[sessionEnd]
	// metrics calls the ServerMetrics, off the requests, from Start (nil
	// without).
	metrics lazyLane[metricEvent]
	// inflight bounds the requests in flight over all transports
	// (WithMaxRequestsInFlight, WithMaxRequestBytesInFlight).
	inflight *inflightLimiter
	// auditPending counts the native audit records committed to the journal
	// and not yet handed to the event queues (audit_capacity.go).
	auditPending atomic.Int64
	// auditState is the auditing state (AuditingStatus).
	auditState auditingStatus

	// handshakes is the token bucket of WithHandshakeRate.
	handshakes *handshakeLimiter

	// histEventsAll marks the notifiers whose event history stores whole
	// events (EnableEventHistory without a filter), keyed by NodeID.String().
	histEventsAll sync.Map
	// histEventsSince holds the position of the journal when the event
	// history of a notifier was enabled (string → uint64).
	histEventsSince sync.Map

	// overTLS has the channelsec.Security of the virtual channels
	// (newVirtualChannels) by their *uasc.SecureChannel, as long as they are
	// open. Nothing else enters it: no header, no URL and no option of the
	// application.
	overTLS sync.Map

	// rcMu guards the reverse connect targets. rcCtx is the context of the
	// running server (nil when none runs) and rcClosed is set by Close. rcAdded of
	// the configured targets are added.
	rcMu            sync.Mutex
	reverseConnects []*ReverseConnect
	rcCtx           context.Context
	rcClosed        bool
	rcAdded         int
	// remoteServers are the URIs of the server table after that of this
	// server (serverIndex).
	remoteServersMu sync.Mutex
	remoteServers   []string
	// urisVersion is the UrisVersion of the Server Object
	// (server_object.go).
	urisVersion atomic.Uint32

	// disc holds the discovery state: registered servers, the mDNS node and
	// the registration loops towards other discovery servers.
	disc *discoveryManager

	// ps is the PubSub runtime and its information model (pubsub.go).
	ps pubsubState
	// nsMeta: NamespaceMetadata Objects and namespace defaults.
	nsMeta namespaceMeta
	// importing is set while a NodeSet is imported: the imports run one
	// after the other, and one waits on imported (whose lock is mu) for the
	// one before it, which calls NameSpaces of the application without a
	// lock of the server.
	importing bool
	imported  *sync.Cond
	// viewTracker has the content of the Views (view_events.go).
	viewTracker viewTracker

	// diag holds the server diagnostics (diagnostics.go).
	diag *serverDiagnostics
	// push is the push certificate management (push.go), nil without
	// WithPushManagement.
	push *pushManager
	// roleSet is the managed RoleSet (roleset.go), nil without
	// WithRoleManagement.
	roleSet *RoleSet
}

// stopAt calls testStop, which only tests set.
func (s *serverConfig) stopAt(what string, n *ua.NodeID) {
	if s.testStop != nil {
		s.testStop(what, n)
	}
}

type serverConfig struct {
	addrSpace addressSpaceConfig // model change and namespace defaults
	// serialRequests: WithParallelSessions(false).
	serialRequests bool
	// defaultCert: WithDefaultCertificate.
	defaultCert *defaultCertificate
	// idMu guards privateKey, certificate and identities, which push
	// certificate management replaces at run time (push_methods.go).
	idMu           sync.RWMutex
	privateKey     *rsa.PrivateKey
	certificate    []byte
	applicationURI string
	// applicationURISet tells that applicationURI was set with the
	// ApplicationURI option and is not to be replaced by the certificate's.
	applicationURISet bool

	// reverseConnects are the targets configured with WithReverseConnect.
	reverseConnects []reverseConnectSpec

	// identities are the application instance certificates added with
	// ApplicationIdentity, in the order they were given.
	identities []applicationIdentity

	// sendIssuers: IssuerCertificates was given, with issuers. trustIssuers
	// returns the CA certificates of the trust list of the
	// DefaultApplicationGroup, nil without push management.
	sendIssuers  bool
	issuers      []*x509.Certificate
	trustIssuers func() []*x509.Certificate

	endpoints  []string
	listenAddr string // overrides endpoints[0] for TCP bind

	applicationName  string
	manufacturerName string
	productName      string
	softwareVersion  string

	enabledSec []security
	// allowNoSecurity records InsecureNoSecurity: without it Start refuses
	// a server that offers security policy None.
	allowNoSecurity bool
	enabledAuth     []authMode

	cap ServerCapabilities

	accessController           AccessController
	nodeManagement             bool // EnableNodeManagement
	roleMapper                 RoleMapper
	roleMgmt                   *RoleManagement // WithRoleManagement
	roleSetStore               RoleSetStore    // WithRoleSetStore
	storeWait                  time.Duration   // WithStoreWait
	usernameValidator          UsernameValidator
	x509UserValidator          X509UserValidator
	issuedTokenValidator       IssuedTokenValidator
	issuedTokenOwner           IssuedTokenOwner
	issuedTokenExpiry          IssuedTokenExpiry
	identityExpiryDelay        time.Duration // WithIdentityExpiryDelay
	issuedTokenType            string        // WithIssuedTokenPolicy
	issuerEndpointURL          string        // WithIssuedTokenPolicy
	clientCertificateValidator ClientCertificateValidator
	clientCheck                func(der []byte) certCheck // of a trust list, nil with another validator
	clientTrust                *clientTrust               // WithClientTrustList
	acceptUntrustedClients     bool                       // WithInsecureAcceptUntrustedClientCertificates
	trustListOptions           trustlist.Options          // WithTrustListValidation
	clientCAFlag               CAFlagPolicy               // WithClientCertificateCAFlag
	strictClientUsage          bool                       // WithStrictClientCertificateUsage
	clientUsageSet             bool                       // either of the two
	allowUsernameOnNone        bool
	invalidTokenPadding        bool
	eccSignLegacyKeyLength     bool
	uajson                     bool
	metrics                    ServerMetrics
	sessionObserver            SessionObserver
	securityObserver           SecurityObserver        // WithSecurityObserver
	securityOptions            SecurityObserverOptions // WithSecurityObserver

	// unauthAuditRate and unauthAuditShare are those of
	// WithUnauthenticatedAuditRate; zero for the default.
	unauthAuditRate, unauthAuditShare int

	// lds, multicast and registrations configure the discovery roles of the
	// server (discovery_lds.go, discovery_mdns.go, discovery_register.go).
	lds           ldsConfig
	multicast     multicastConfig
	registrations []*registrationConfig

	// responseWriteTimeout and maxPendingResponses configure the per-channel
	// response writers. Zero selects the default.
	responseWriteTimeout time.Duration
	maxPendingResponses  int

	// maxRequestsInFlight and maxRequestBytesInFlight are the limits of
	// inflight_limits.go. Zero selects the default.
	maxRequestsInFlight     int
	maxRequestBytesInFlight int64
	// testStop, set by the tests only (export_test.go), is called where a
	// test holds an operation: "browse request" before the References of a
	// Node are read.
	testStop          func(what string, n *ua.NodeID)
	maxAuditsInFlight int64

	// maxConnections is the limit of WithMaxConnections.
	maxConnections int

	// handshakeRate and handshakeBurst are those of WithHandshakeRate. Zero
	// selects the default.
	handshakeRate  float64
	handshakeBurst int

	// maxSessions, maxSubscriptions and maxSubscriptionsPerSession are the
	// limits of session_limits.go. Zero selects the default.
	maxSessions int
	// maxSessionsPerSource and maxConnectionsPerSource are those of
	// WithMaxSessionsPerSource and WithMaxConnectionsPerSource, 0 for the
	// default share.
	maxSessionsPerSource, maxConnectionsPerSource int
	// The shares of a source of what its sessions keep (source_limits.go), 0
	// for the default share.
	maxSubscriptionsPerSource, maxMonitoredItemsPerSource, maxContinuationPointBytesPerSource int
	maxQueuedBytesPerSource                                                                   int64
	maxSubscriptions                                                                          int
	maxSubscriptionsPerSession                                                                int
	// maxUnactivatedSessionsPerChannel is the limit of
	// WithMaxUnactivatedSessionsPerChannel. Zero selects the default.
	maxUnactivatedSessionsPerChannel int
	// maxSubscriptionLifetime is the limit of WithMaxSubscriptionLifetime
	// (session_limits.go). Zero or negative selects the default.
	maxSubscriptionLifetime time.Duration

	// The monitored item and continuation point limits of
	// monitored_item_limits.go and continuation_points.go. Zero selects the
	// default.
	maxMonitoredItems                int
	maxMonitoredItemsPerSession      int
	maxQueuedPerSession              int
	maxQueuedBytes                   int64
	maxMonitoredItemsPerSubscription int
	maxTriggeringLinksPerSub         int
	maxBrowseContinuationPoints      int
	maxQueryContinuationPoints       int
	maxContinuationPointBytes        int
	maxContinuationPointBytesSession int

	// query enables the Query service set (WithQuery).
	query bool

	logger *callback.Logger

	// wss and https are the WebSocket and HTTPS transports (transport.go).
	wss transportConfig
	// wssOrigins are those of WebSocketOrigins.
	wssOrigins []string
	https      transportConfig
	// tlsConfig is the TLS configuration of both; nil means the RSA
	// application instance certificate is the TLS certificate.
	tlsConfig *tls.Config

	// pubsub is the PubSub configuration of WithPubSub (nil: no PubSub).
	pubsub *pubsubConfig
	// pubsubAuth authorises the PubSub configuration methods.
	pubsubAuth PubSubAuthorizer
	// pubsubStore persists the PubSub configuration (WithPubSubStore).
	pubsubStore PubSubConfigurationStore
	// pubsubTop are the top-level fields of the PubSub configuration
	// (WithPubSubDefaultSecurityKeyServices, WithPubSubConfigurationProperties).
	pubsubTop pubsubTop
	// keyCredentials are those of WithKeyCredentials.
	keyCredentials *keyCredentials

	// diagnosticsOff starts the server with EnabledFlag false
	// (WithServerDiagnostics).
	diagnosticsOff bool
	// auditing turns the audit events on (WithAuditing).
	auditing bool
	// changeAuditOff: WithChangeAuditing(false), no audit events of Write,
	// HistoryUpdate and the NodeManagement services.
	changeAuditOff bool
	// alarmClock is the clock of the alarm timers (WithAlarmClock).
	alarmClock Clock
	// settleClock is the clock of the retries that settle the PubSub store
	// (settlePubSubLater); nil is the system clock. Only tests set it.
	settleClock Clock
	// push is the configuration of WithPushManagement (nil: none).
	push *PushManagement
	// durable are the limits of durable subscriptions
	// (WithDurableSubscriptions).
	durable DurableSubscriptions
	// stateChange carries out RequestServerStateChange
	// (WithServerStateChange); nil refuses it.
	stateChange ServerStateChangeFunc
	// serverProfiles is the ServerProfileArray (WithServerProfiles).
	serverProfiles []string
	// conformanceUnits is the ConformanceUnits Property
	// (WithConformanceUnits); nil: computed.
	conformanceUnits []*ua.QualifiedName
	// localeIDs is the LocaleIdArray (WithLocaleIDs); empty: ["en"].
	localeIDs []string
}

var capabilities = ServerCapabilities{
	OperationalLimits: OperationalLimits{
		MaxNodesPerRead:                          32,
		MaxNodesPerWrite:                         32,
		MaxNodesPerBrowse:                        32,
		MaxNodesPerMethodCall:                    32,
		MaxNodesPerRegisterNodes:                 32,
		MaxNodesPerTranslateBrowsePathsToNodeIDs: 32,
		MaxNodesPerNodeManagement:                32,
		MaxMonitoredItemsPerCall:                 32,
		MaxNodesPerHistoryReadData:               32,
		MaxNodesPerHistoryReadEvents:             32,
		MaxNodesPerHistoryUpdateData:             32,
		MaxNodesPerHistoryUpdateEvents:           32,
	},
}

type ServerCapabilities struct {
	OperationalLimits OperationalLimits
}

type OperationalLimits struct {
	MaxNodesPerRead                          uint32
	MaxNodesPerWrite                         uint32
	MaxNodesPerBrowse                        uint32
	MaxNodesPerMethodCall                    uint32
	MaxNodesPerRegisterNodes                 uint32
	MaxNodesPerTranslateBrowsePathsToNodeIDs uint32
	MaxNodesPerNodeManagement                uint32
	MaxMonitoredItemsPerCall                 uint32
	MaxNodesPerHistoryReadData               uint32
	MaxNodesPerHistoryReadEvents             uint32
	MaxNodesPerHistoryUpdateData             uint32
	MaxNodesPerHistoryUpdateEvents           uint32
}

type authMode struct {
	tokenType ua.UserTokenType
}

type security struct {
	secPolicy string
	secMode   ua.MessageSecurityMode
}

// New creates and initializes a new OPC-UA server.
//
// The server is configured with the given options. Namespace 0 is
// automatically populated with the standard OPC-UA node set, including
// Server status, capabilities, and current time nodes.
//
// Call [Server.Start] to begin accepting connections.
func New(opts ...Option) (*Server, error) {
	cfg := &serverConfig{
		storeWait:        DefaultStoreWait,
		cap:              capabilities,
		applicationName:  "GOPCUA",                 // override with the ServerName option
		manufacturerName: "otfabric",               // override with the ManufacturerName option
		productName:      "otfabric OPC/UA Server", // override with the ProductName option
		softwareVersion:  "0.0.0-dev",              // override with the SoftwareVersion option
		logger:           silentLogger(),
	}
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	if err := cfg.checkSourceShares(); err != nil {
		return nil, err
	}
	if err := cfg.applyDefaultCertificate(); err != nil {
		return nil, err
	}
	if cfg.accessController == nil {
		cfg.accessController = DefaultAccessController{}
	}
	if cfg.pubsubStore != nil && cfg.pubsub == nil {
		return nil, stderrors.New("server: WithPubSubStore needs WithPubSub")
	}
	if len(cfg.pubsubTop.services)+len(cfg.pubsubTop.props) > 0 && cfg.pubsub == nil {
		return nil, stderrors.New("server: WithPubSubDefaultSecurityKeyServices and WithPubSubConfigurationProperties need WithPubSub")
	}
	if cfg.pubsub != nil {
		if err := checkKeyServiceUses(cfg.pubsub.cfg, cfg.pubsubTop.services); err != nil {
			return nil, fmt.Errorf("server: WithPubSub with WithPubSubDefaultSecurityKeyServices: %w", err)
		}
	}
	if cfg.keyCredentials != nil && cfg.pubsub == nil {
		return nil, stderrors.New("server: WithKeyCredentials or WithManagedKeyCredentials needs WithPubSub")
	}
	if cfg.roleSetStore != nil && cfg.roleMgmt == nil {
		return nil, stderrors.New("server: WithRoleSetStore needs WithRoleManagement")
	}
	if err := cfg.applyClientTrustDefault(); err != nil {
		return nil, err
	}
	if err := cfg.checkClientUsageOptions(); err != nil {
		return nil, err
	}
	var push *pushManager
	if cfg.push != nil {
		if cfg.clientCertificateValidator != nil {
			return nil, fmt.Errorf("server: WithPushManagement validates client certificates against its trust list; pass the trusted certificates in PushManagement.TrustList instead of WithClientTrustList, WithClientCertificateTrustList or WithClientCertificateValidator")
		}
		push = newPushManager(cfg.push, cfg)
		cfg.trustIssuers = push.caCertificates
		cfg.clientCheck, cfg.clientCertificateValidator = push.checkClient, push.validateClient
		// X.509 user tokens are validated against the trust list of the
		// DefaultUserTokenGroup, then by the validator of the application.
		cfg.x509UserValidator = push.userValidator(cfg.x509UserValidator)
	}
	cfg.warnUnvalidatedAuthModes()
	// listenAddr controls where the server binds (TCP).  It defaults to the
	// first endpoint URL, but can be overridden with ListenOn() so that the
	// server can listen on 0.0.0.0 without advertising that address.
	listenURL := ""
	if cfg.listenAddr != "" {
		listenURL = cfg.listenAddr
	} else if len(cfg.endpoints) != 0 {
		listenURL = cfg.endpoints[0]
	}

	s := &Server{
		url:              listenURL,
		cfg:              cfg,
		cb:               newServerChannelBroker(cfg, listenURL),
		sb:               newSessionBroker(cfg.logger),
		handlers:         make(map[uint16]Handler),
		methods:          make(map[string]MethodHandler),
		refusedCalls:     make(map[string]RefusedCallReport),
		refusedObservers: make(map[string]RefusedCallReport),
		callPrivileges:   make(map[string]CallPrivilege),
		eventItems:       newEventItemRegistry(),
		alarms:           newAlarmManager(),
		namespaces: []NameSpace{
			NewNameSpace(uaNamespaceURI), // ns:0
		},
		nsURIs: []string{uaNamespaceURI},
		status: &ua.ServerStatusDataType{
			StartTime:   time.Now(),
			CurrentTime: time.Now(),
			State:       ua.ServerStateSuspended,
			BuildInfo: &ua.BuildInfo{
				ProductURI:       "https://github.com/otfabric/go-opcua",
				ManufacturerName: cfg.manufacturerName,
				ProductName:      cfg.productName,
				SoftwareVersion:  cfg.softwareVersion, // honour the SoftwareVersion option
				BuildNumber:      "",
				BuildDate:        time.Time{},
			},
			SecondsTillShutdown: 0,
			ShutdownReason:      &ua.LocalizedText{},
		},
	}
	s.unstarted.Store(true)

	s.publishNamespaces()
	s.limits = newLimitCounters(cfg.metrics, cfg.logger)
	s.inflight = newInflightLimiter(cfg, &s.auditPending, &s.auditing, func(transport string) { s.limitHit(limRequestBackpressure, transport, 1) })
	s.handshakes = newHandshakeLimiter(cfg, systemClock{})
	s.setHistoryCPs(nil)
	s.disc = newDiscoveryManager(s)
	s.ps.defaultPub = cfg.pubsubPublisherID()
	s.registerAlarmMethods()
	s.registerServerMethods()
	if push != nil {
		push.s = s
		push.initFiles()
		if err := push.restore(context.Background()); err != nil {
			return nil, err
		}
		s.push = push
	}

	builtinNodeSetOnce.Do(func() {
		builtinNodeSet, builtinNodeSetErr = nodeset.Parse(schema.OpcUaNodeSet2)
		if builtinNodeSetErr != nil {
			return
		}
		// The values of the standard node set are decoded once, to know
		// which of them a server can serve. A server does not get these
		// Variants themselves: importVariableValue gives every node a
		// copy of its own.
		builtinNodeSetValues = make(map[*nodeset.Value]*ua.Variant)
		for _, class := range []nodeset.NodeClass{nodeset.Variable, nodeset.VariableType} {
			for _, v := range builtinNodeSet.OfClass(class) {
				if v.Value != nil {
					builtinNodeSetValues[v.Value] = decodeNodeSetValue(v.Value)
				}
			}
		}
	})
	if builtinNodeSetErr != nil {
		return nil, fmt.Errorf("server: unmarshal built-in node set: %w", builtinNodeSetErr)
	}

	n0, ok := s.namespaces[0].(*NodeNameSpace)
	if !ok {
		return nil, fmt.Errorf("server: namespace 0 is not a NodeNameSpace")
	}
	n0.srv = s

	// An RBACAccessController needs the server whose address space it guards,
	// but options are evaluated before the server exists. Bind a controller
	// that was created without one, so that
	//
	//	server.New(server.WithAccessController(server.NewRBACAccessController(nil)), ...)
	//
	// works, also for one that another type embeds; before, RBAC could not be
	// enabled through the public API at all.
	if ac, ok := cfg.accessController.(interface{ rbac() *RBACAccessController }); ok {
		if rbac := ac.rbac(); rbac != nil && rbac.srv == nil {
			rbac.srv = s
		}
	}
	if err := s.importNodeSet(builtinNodeSet); err != nil {
		return nil, fmt.Errorf("server: import built-in node set: %w", err)
	}

	standard := []*Node{CurrentTimeNode(), NamespacesNode(s)}
	standard = append(standard, ServerStatusNodes(s, s.namespaces[0].Node(ua.NewNumericNodeID(0, id.Server)))...)
	standard = append(standard, ServerCapabilitiesNodes(s)...)
	for _, n := range standard {
		// Those of the standard NodeSet (Part 3 §5.2.9).
		n.rolePermissions = resolveRolePermissions(nil, n.ID())
		n.setMinimum()
		s.namespaces[0].AddNode(n)
	}
	if err := s.buildPushModel(); err != nil {
		return nil, err
	}
	s.bindRoleSet()
	s.bindAuditing()
	s.bindHistoryCapabilities()
	s.bindAggregateFunctions()
	s.bindSessionCapabilities()
	s.bindMonitoredItemCapabilities()
	s.bindContinuationPointCapabilities()
	s.bindEstimatedReturnTime()
	s.bindServerObject()
	s.bindServerCapabilities()
	s.bindModellingRules()

	s.diag = newServerDiagnostics(s, !cfg.diagnosticsOff)
	s.diag.bind()
	s.sb.idNamespace = s.diag.sessionNamespace
	s.sb.removed = s.sessionRemoved
	s.sb.limitHit = s.limitHit
	s.qpool = newServerQueuePool(cfg)
	s.sb.publishQueue = publishQueueSize(cfg.subscriptionsPerSessionLimit())

	if cfg.pubsub != nil && s.PubSub() == nil {
		return nil, fmt.Errorf("server: WithPubSub: %w", s.ps.err)
	}
	s.startSecurityObserver()
	s.enterClock() // the first reading of a Clock of the application
	return s, nil
}

// newServerNoNS creates a Server with all cfg/cb/sb fields initialized but with
// an empty namespaces slice.  It is used by the test helper to avoid re-running
// the expensive nodeset import for every test; the caller is responsible for
// installing a pre-populated ns-0 NodeNameSpace.
func newServerNoNS(opts ...Option) (*Server, error) {
	cfg := &serverConfig{
		storeWait:        DefaultStoreWait,
		cap:              capabilities,
		applicationName:  "GOPCUA",
		manufacturerName: "otfabric",
		productName:      "otfabric OPC/UA Server",
		softwareVersion:  "0.0.0-dev",
		logger:           silentLogger(),
	}
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	if cfg.accessController == nil {
		cfg.accessController = DefaultAccessController{}
	}
	listenURL := ""
	if cfg.listenAddr != "" {
		listenURL = cfg.listenAddr
	} else if len(cfg.endpoints) != 0 {
		listenURL = cfg.endpoints[0]
	}

	s := &Server{
		url:              listenURL,
		cfg:              cfg,
		cb:               newServerChannelBroker(cfg, listenURL),
		sb:               newSessionBroker(cfg.logger),
		handlers:         make(map[uint16]Handler),
		methods:          make(map[string]MethodHandler),
		refusedCalls:     make(map[string]RefusedCallReport),
		refusedObservers: make(map[string]RefusedCallReport),
		callPrivileges:   make(map[string]CallPrivilege),
		eventItems:       newEventItemRegistry(),
		alarms:           newAlarmManager(),
		namespaces:       nil, // caller fills this in
		status: &ua.ServerStatusDataType{
			StartTime:      time.Now(),
			CurrentTime:    time.Now(),
			State:          ua.ServerStateSuspended,
			ShutdownReason: &ua.LocalizedText{},
		},
	}
	s.limits = newLimitCounters(cfg.metrics, cfg.logger)
	s.inflight = newInflightLimiter(cfg, &s.auditPending, &s.auditing, func(transport string) { s.limitHit(limRequestBackpressure, transport, 1) })
	s.handshakes = newHandshakeLimiter(cfg, systemClock{})
	s.setHistoryCPs(nil)
	s.disc = newDiscoveryManager(s)
	s.ps.defaultPub = cfg.pubsubPublisherID()
	s.registerAlarmMethods()
	s.registerServerMethods()
	s.auditing.Store(cfg.auditing)
	s.diag = newServerDiagnostics(s, !cfg.diagnosticsOff)
	s.sb.removed = s.sessionRemoved
	s.sb.limitHit = s.limitHit
	s.qpool = newServerQueuePool(cfg)
	return s, nil
}

// Session returns the session whose AuthenticationToken hdr carries, nil if
// there is none: no header, no token or no live session with that token.
func (s *Server) Session(hdr *ua.RequestHeader) *Session {
	return s.session(hdr).handle()
}

// session is the session whose AuthenticationToken hdr carries, or nil.
func (s *Server) session(hdr *ua.RequestHeader) *session {
	if hdr == nil {
		return nil
	}
	return s.sb.Session(hdr.AuthenticationToken)
}

// sessionOn is session for the request with the RequestId reqID on sc: a
// token that names no session is logged with them, not with the token.
func (s *Server) sessionOn(hdr *ua.RequestHeader, sc *uasc.SecureChannel, reqID uint32) *session {
	if hdr == nil {
		return nil
	}
	return s.sb.lookup(hdr.AuthenticationToken, sc, reqID)
}

func (s *Server) Namespace(id int) (NameSpace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id < len(s.namespaces) {
		return s.namespaces[id], nil
	}
	return nil, fmt.Errorf("opcua: namespace %d not found", id)
}

// space is Namespace as the library asks it: an appSpace for a NameSpace of
// the application.
func (s *Server) space(id int) (NameSpace, error) {
	if v := s.nsView.Load(); v != nil && id >= 0 && id < len(*v) {
		return (*v)[id], nil
	}
	return nil, fmt.Errorf("opcua: namespace %d not found", id)
}

// spaceList is Namespaces as the library asks them.
func (s *Server) spaceList() []NameSpace {
	if v := s.nsView.Load(); v != nil {
		return *v
	}
	return nil
}

func (s *Server) Namespaces() []NameSpace {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.namespaces
}

// NamespaceURIs returns the NamespaceArray of the server: the name of each
// namespace, by its index, as its NameSpace gave it when it was added. It
// calls no NameSpace.
func (s *Server) NamespaceURIs() []string {
	v := s.uriView.Load()
	if v == nil {
		return nil
	}
	return slices.Clone(*v)
}

// namespaceURI returns the name of the namespace idx, as its NameSpace gave
// it when it was added, and whether there is one.
func (s *Server) namespaceURI(idx int) (string, bool) {
	v := s.uriView.Load()
	if v == nil || idx < 0 || idx >= len(*v) {
		return "", false
	}
	return (*v)[idx], true
}

// ChangeNotification tells the server that the Value of the node n changed:
// the MonitoredItems of it sample it. It is how a value from a data source (a
// [ValueFunc], [Node.SetValueFunc]) reaches the MonitoredItems. The
// MonitoredItems sample the node before ChangeNotification returns, on the
// goroutine of the caller, which must not hold a lock the application code
// the samples call (the AccessController, the NameSpaces, the value
// functions) waits for. The server announces the changes of its own Nodes
// later, on another goroutine.
//
// For a Property with the SemanticChange bit of its AccessLevel the server
// also compares the Value with the one it last saw (from SetAttribute, a
// client's Write or the previous ChangeNotification) and, when it differs or
// there is none to compare with, reports a semantic change: a
// SemanticChangeEvent and the SemanticsChanged bit on the next data change
// Notification of each MonitoredItem of the Value of the parent node (Part 3
// §5.6.2, §9.33; Part 4 §7.38.1). See [WithModelChangeEvents]. In the same
// way it changes the ConfigurationVersion of the namespace for a Variable
// with the Constant bit of its AccessLevelEx (Part 3 §8.58).
func (s *Server) ChangeNotification(n *ua.NodeID) {
	if n != nil && s.monitoredItems() != nil {
		if ns, err := s.space(int(n.Namespace())); err == nil {
			if m, ok := ns.(*MapNamespace); ok && m.announceLater(n) {
				return
			}
		}
	}
	s.changeNotification(n)
}

// changeNotification is ChangeNotification for a Node whose value can be read.
func (s *Server) changeNotification(n *ua.NodeID) {
	m := s.monitoredItems()
	if m == nil {
		// Service not yet initialized (called before Start()).
		return
	}
	s.cfg.stopAt("change notification", n)
	s.sourceChange(n)
	m.ChangeNotification(n)
}

// monitoredItems returns the MonitoredItemService, nil before Start has made
// it. It may be called beside Start.
func (s *Server) monitoredItems() *MonitoredItemService {
	if s.unstarted.Load() {
		return nil
	}
	return s.MonitoredItemService
}

// RegisterMethod registers a handler for a server-side method call.
// The handler is invoked when a client calls the specified method on the given object.
//
// The handler may be called concurrently for different sessions, and while
// requests of other sessions are handled, so a slow Method holds up only the
// session that called it: "a long running operation shall not block another
// Session" (ConformanceUnit Session Multiple, OPC 10000-7). See
// [Server.RegisterSerialMethod] and [WithParallelSessions].
func (s *Server) RegisterMethod(objectID, methodID *ua.NodeID, handler MethodHandler) {
	s.registerMethod(objectID, methodID, handler, methodParallel)
}

// RegisterSerialMethod is RegisterMethod for a handler of which one call at
// a time runs. A call that comes while the handler runs, also one the
// handler makes itself, is refused at once with Bad_TooManyOperations; it is
// not queued. The handler is called, like that of RegisterMethod, while the
// requests of other sessions and the calls of other Methods are handled: it
// holds up only the session that called it. The reservation is the
// Method's: while a call runs, also one of a handler since replaced, other
// calls of the Method are refused.
func (s *Server) RegisterSerialMethod(objectID, methodID *ua.NodeID, handler MethodHandler) {
	s.registerMethod(objectID, methodID, handler, methodSerial)
}

func init() {
	modulechange.NotifyLater = func(srv any, n *ua.NodeID) { srv.(*Server).notifyLater(n) }
	modulemethod.Register = func(srv any, objectID, methodID *ua.NodeID, h modulemethod.Handler) {
		srv.(*Server).registerModuleMethod(objectID, methodID, h)
	}
	modulemethod.RegisterFile = func(file any, objectID, methodID *ua.NodeID, name string, h modulemethod.Handler) {
		file.(*FileObject).registerFileMethod(objectID, methodID, name, h, methodModule)
	}
	modulemethod.Outside = outside
	modulemethod.RegisterAudited = func(srv any, objectID, methodID *ua.NodeID, h modulemethod.Handler, redact func([]*ua.Variant) []*ua.Variant) {
		srv.(*Server).registerAuditedModuleMethod(objectID, methodID, h, redact)
	}
}

// registerModuleMethod registers a Method of a module of this package: its
// handler is called with the lock of the requests held, as the module
// relies on (request_order.go).
func (s *Server) registerModuleMethod(objectID, methodID *ua.NodeID, handler MethodHandler) {
	s.registerMethod(objectID, methodID, handler, methodModule)
}

func (s *Server) registerMethod(objectID, methodID *ua.NodeID, handler MethodHandler, kind methodKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.methods[methodKey(objectID, methodID)] = handler
	if s.methodKinds == nil {
		s.methodKinds = map[string]methodKind{}
	}
	s.methodKinds[methodKey(objectID, methodID)] = kind
	s.noteMethodLocked(methodKey(objectID, methodID))
	delete(s.refusedCalls, methodKey(objectID, methodID))
	delete(s.refusedObservers, methodKey(objectID, methodID))
	delete(s.callPrivileges, methodKey(objectID, methodID))
}

func methodKey(objectID, methodID *ua.NodeID) string {
	return objectID.String() + "\x00" + methodID.String()
}

// maxNamespaces is the number of namespace indexes: a NamespaceIndex is a
// UInt16 (Part 3 §8.2.2).
const maxNamespaces = math.MaxUint16 + 1

// AddNamespace registers a namespace with the server and assigns it a namespace index.
//
// If the namespace is already registered, its existing index is returned.
// When the server already has 65536 namespaces, the most a UInt16
// NamespaceIndex can address, the namespace is not registered, its ID is not
// set, an error is logged and AddNamespace returns -1.
// Use [NewNodeNameSpace] or [NewMapNamespace] which call this automatically.
//
// AddNamespace returns -1, and does not add ns, when the server has 65536
// namespaces, or when ns, a NameSpace of the application, does not answer
// Name, SetID or ID within 5 s, panics or ends its goroutine; a SetID that
// answers late then may still run. The server asks a NameSpace of the
// application outside a request on a goroutine of its own with that limit;
// a request asks it on the request's goroutine, without its lock.
//
// Once the server has started, a namespace added raises the UrisVersion of
// the Server Object (OPC 10000-5 §6.3.1).
func (s *Server) AddNamespace(ns NameSpace) int {
	idx, added := s.addNamespace(ns)
	if added {
		s.urisChanged(id.ServerNamespaceArray)
	}
	return idx
}

// addNamespace is AddNamespace without the notification of the change; it
// reports whether ns was added. The NameSpace is asked for its name, given
// its index and asked for it without a lock of the server, one of the
// application on the data executor (introduce): one that fails is not added
// (-1). One addition is made at a time (nsAdding), so that the index it was
// given is its own.
func (s *Server) addNamespace(ns NameSpace) (int, bool) {
	s.mu.Lock()
	if s.nsAdded == nil {
		s.nsAdded = sync.NewCond(&s.mu)
	}
	for s.nsAdding {
		s.nsAdded.Wait()
	}
	if idx := slices.Index(s.namespaces, ns); idx >= 0 {
		s.mu.Unlock()
		return idx, false
	}
	idx := len(s.namespaces)
	full := idx >= maxNamespaces
	s.nsAdding = !full
	s.mu.Unlock()
	sp := s.spaceOf(ns, idx)
	if full {
		s.cfg.logger.Error("server: too many namespaces, namespace not added", "name", sp.Name(), "max", maxNamespaces)
		return -1, false
	}
	added := false
	defer func() {
		if !added { // the NameSpace panicked or ended the goroutine
			s.mu.Lock()
			s.nsAdding = false
			s.nsAdded.Broadcast()
			s.mu.Unlock()
		}
	}()
	name, at, ok := introduce(sp, idx)
	if !ok {
		s.cfg.logger.Error("server: a NameSpace of the application did not give its name, namespace not added", "index", idx)
		return -1, false
	}

	s.mu.Lock()
	s.nsAdding, added = false, true
	s.nsAdded.Broadcast()
	if !ownNamespace(ns) {
		s.appSpaces.Store(true)
	}
	s.namespaces = append(slices.Clip(s.namespaces), ns)
	if s.spaceAt == nil {
		s.spaceAt = map[int]uint16{}
	}
	s.spaceAt[idx] = at
	s.nsURIs = append(slices.Clip(s.nsURIs), name)
	s.publishNamespaces()
	s.raiseUrisVersion()

	// Give NodeNameSpace instances their server back-reference so that
	// Browse, ChangeNotification and SetAttribute can call s.cfg.logger,
	// s.Node, etc. without panicking.
	if nns, ok := ns.(*NodeNameSpace); ok && nns.srv == nil {
		nns.srv = s
	}
	s.mu.Unlock()

	// A NameSpace that keeps the index 0 is reported at 0.
	if at == 0 {
		return 0, true
	}
	return idx, true
}

func (s *Server) Endpoints() []*ua.EndpointDescription {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.endpoints)
}

// Status returns the current server status.
func (s *Server) Status() *ua.ServerStatusDataType {
	status := new(ua.ServerStatusDataType)
	now := time.Now()
	s.mu.Lock()
	*status = *s.status
	status.SecondsTillShutdown = s.secondsTillShutdownLocked(now)
	s.mu.Unlock()
	status.CurrentTime = now
	return status
}

// URLs returns opc endpoint that the server is listening on.
//
// The opc.tcp endpoints come first, then the opc.wss and the opc.https ones.
func (s *Server) URLs() []string {
	if len(s.cfg.wss.endpoints) == 0 && len(s.cfg.https.endpoints) == 0 {
		return s.cfg.endpoints
	}
	urls := slices.Clone(s.cfg.endpoints)
	urls = append(urls, s.cfg.wss.endpoints...)
	return append(urls, s.cfg.https.endpoints...)
}

// ApplicationURI returns the ApplicationUri of the server, from the
// [ApplicationURI] option or the URI of its certificate; "" when neither
// gives one.
func (s *Server) ApplicationURI() string {
	return s.cfg.applicationURI
}

// Port returns the TCP port the server is bound to after [Server.Start], or 0
// if the server is not listening. Useful when ListenOn used port 0.
func (s *Server) Port() int {
	if s == nil || s.l == nil {
		return 0
	}
	tcp, ok := s.l.Addr().(*net.TCPAddr)
	if !ok || tcp == nil {
		return 0
	}
	return tcp.Port
}

// applyBoundPort rewrites listen and endpoint URLs that used port 0 (or were
// missing a port) to the concrete OS-assigned port.
func (s *Server) applyBoundPort(port int) {
	if port <= 0 {
		return
	}
	s.url = rewriteOPCURLPort(s.url, port)
	if s.cfg.listenAddr != "" {
		s.cfg.listenAddr = rewriteOPCURLPort(s.cfg.listenAddr, port)
	}
	for i, ep := range s.cfg.endpoints {
		s.cfg.endpoints[i] = rewriteOPCURLPort(ep, port)
	}
}

func rewriteOPCURLPort(raw string, port int) string {
	if raw == "" || port <= 0 {
		return raw
	}
	prefix := ""
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		prefix = raw[:i+3]
		rest = raw[i+3:]
	}
	path := ""
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		path = rest[j:]
		rest = rest[:j]
	}
	h, p, err := net.SplitHostPort(rest)
	if err != nil {
		// No port present (e.g. "opc.tcp://localhost").
		return prefix + net.JoinHostPort(rest, strconv.Itoa(port)) + path
	}
	if p != "0" && p != "" {
		return raw // already concrete
	}
	return prefix + net.JoinHostPort(h, strconv.Itoa(port)) + path
}

// Start initializes and starts a Server listening on addr
// If s was not initialized with NewServer(), addr defaults
// to localhost:0 to let the OS select a random port.
//
// Start while the server runs, or while another Start does, fails with
// ua.StatusBadInvalidState. Start during a [Server.Close] waits until that has
// ended, or for ctx, whose error it then returns. A Start that
// failed may be repeated, and a server that was closed may be started again: it
// listens on the same ports, with the address space it had and without the Sessions
// and the Subscriptions. A server with PubSub ([WithPubSub]) cannot: its runtime ends
// with Close.
func (s *Server) Start(ctx context.Context) error {
	var err error

	if err := s.beginStart(ctx); err != nil {
		return err
	}
	defer s.endStart()
	if s.ps.closed.Load() {
		return fmt.Errorf("opcua: cannot start server: %w", pubsub.ErrClosed)
	}
	// The lanes closed by a Close before are made again.
	s.callsClosed.Store(false)
	s.writers.Store(new(sync.WaitGroup))
	s.metrics.open()
	s.sessionEnds.open()

	if len(s.cfg.endpoints) == 0 {
		return fmt.Errorf("opcua: cannot start server: no endpoints defined")
	}
	if err := s.cfg.checkMessageSecurity(); err != nil {
		return err
	}
	s.cfg.warnUntrustedClients()
	if err := s.checkRegistrations(); err != nil {
		return err
	}
	if rs := s.roleSet; rs != nil {
		if err := rs.restore(); err != nil {
			return err
		}
	}

	if err := s.addReverseConnects(); err != nil {
		return err
	}

	// An ECC endpoint without an ECC certificate cannot work, and unlike an
	// RSA endpoint it cannot fall back on the server's RSA certificate.
	for _, sec := range s.cfg.enabledSec {
		if !uapolicy.IsECC(sec.secPolicy) {
			continue
		}
		if _, _, ok := s.cfg.identityFor(sec.secPolicy); !ok {
			return fmt.Errorf("opcua: cannot start server: security policy %s needs an ECC application instance certificate (see ApplicationIdentity)", sec.secPolicy)
		}
	}

	// Register all service handlers
	s.initHandlers()
	s.startUrisVersion()
	s.startNamespaceMetadata()
	s.startViews()

	if s.url == "" {
		s.url = defaultListenAddr
	}
	s.l, err = uacp.Listen(ctx, s.url, nil)
	if err != nil {
		return err
	}
	// When ListenOn/EndPoint used port 0, rewrite advertised URLs with the OS-assigned port
	// before building EndpointDescriptions (avoids freePort TOCTOU races in tests).
	if tcp, ok := s.l.Addr().(*net.TCPAddr); ok {
		s.applyBoundPort(tcp.Port)
	}
	// The opc.wss and opc.https listeners, next to opc.tcp.
	if err := s.listenTransports(ctx); err != nil {
		_ = s.l.Close()
		return err
	}
	s.cfg.logger.Info("started listening", "urls", s.URLs())

	s.initEndpoints()
	s.setServerState(ua.ServerStateRunning)

	if s.cb == nil {
		s.cb = newServerChannelBroker(s.cfg, s.url)
	} else {
		s.cb.endpointURL = s.url
		s.cb.reopen()
	}
	s.cb.localIdentity = s.cfg.localIdentity
	if s.cfg.clientCertificateValidator != nil && s.cfg.clientCheck == nil {
		s.cb.checkClient = s.decideClientCertificate
	}
	s.cb.onRequest = func(sc *uasc.SecureChannel, hdr *ua.RequestHeader) { s.sb.touchToken(hdr.AuthenticationToken, sc) }
	s.cb.maxChannels, s.cb.assigned = s.cfg.connectionLimit(), s.sb.assignedChannels
	s.cb.sourceShare = s.cfg.connectionSourceShare()
	s.cb.limits = s.limits
	s.cb.checkTLSPeer = func(c *uacp.Conn) error { return s.push.checkTLSPeer(c.PeerCertificates()) }
	s.cb.channelOpened = s.channelOpened
	s.cb.channelClosed = s.channelClosed
	if s.secq != nil {
		s.cb.channelSecurity, s.cb.channelEndedSecurity = s.securityChannel, s.securityChannelClosed
		if s.cfg.securityOptions.Responses {
			s.cb.responseSent = s.securityResponseSent
		}
	}
	s.cb.admit = s.admitHandshake
	s.cb.writeTimeout = s.cfg.responseWriteTimeout
	s.cb.maxPending = s.cfg.maxPendingResponses
	s.cb.inflight = s.inflight

	// Discovery: the mDNS responder, the cleanup of registered servers and
	// the registration with other discovery servers. Only the multicast
	// sockets can fail here; a discovery server that is down cannot.
	if err := s.disc.start(ctx); err != nil {
		_ = s.l.Close()
		s.closeTransports()
		s.setServerState(ua.ServerStateFailed)
		return err
	}

	s.sb.reopen()
	s.reopenAuditSummaries()
	if s.SubscriptionService != nil {
		s.SubscriptionService.reopen()
	}

	mctx, cancel := context.WithCancel(ctx)
	s.cancelMonitor = cancel

	go s.acceptAndRegister(withTransport(mctx, transportTCP), s.l)
	s.serveTransports(mctx)
	if s.push != nil && s.push.alarms != nil {
		s.push.alarms.start()
	}
	go s.superviseMonitor(mctx)
	go s.reapSessions(mctx)

	if err := s.startPubSub(mctx); err != nil {
		cancel()
		s.disc.stop()
		if s.push != nil && s.push.alarms != nil {
			s.push.alarms.stop()
		}
		_ = s.l.Close()
		s.closeTransports()
		s.setServerState(ua.ServerStateFailed)
		return err
	}

	s.startReverseConnects(mctx)
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	return nil
}

func (s *Server) setServerState(state ua.ServerState) {
	s.mu.Lock()
	s.status.State = state
	s.mu.Unlock()
}

// closeRun is a Close that runs: done is closed when it has ended with err.
type closeRun struct {
	done chan struct{}
	err  error
}

// beginStart waits until no Close runs and claims the start of the server.
func (s *Server) beginStart(ctx context.Context) error {
	for {
		s.mu.Lock()
		run := s.closing
		if run == nil {
			defer s.mu.Unlock()
			if s.running || s.starting {
				return fmt.Errorf("opcua: cannot start server: it runs: %w", ua.StatusBadInvalidState)
			}
			s.starting = true
			return nil
		}
		s.mu.Unlock()
		select {
		case <-run.done:
		case <-ctx.Done():
			return fmt.Errorf("opcua: cannot start server: it is being closed: %w", ctx.Err())
		}
	}
}

func (s *Server) endStart() {
	s.mu.Lock()
	s.starting = false
	s.mu.Unlock()
}

// Close gracefully shuts the server down by closing all open connections,
// and stops listening on all endpoints. It cancels the context of the
// requests still being handled and of the ValueWriters still running, and
// waits for the ValueWriters. Close during a Close waits for that one and
// returns its result.
//
// Every step is bounded, there is no bound for all of them together. Close
// returns at once when no application code runs and the peers take what is sent
// to them. Application code that does not return, and discovery servers that do
// not answer, each cost up to their bound: 10 s for each registration with a
// discovery server, 10 s for the connections, 5 s for the ValueWriters, 5 s
// each for the files, the changes of the address space and the event history,
// 10 s each for a PubSub configuration store ([WithStoreWait]) and for the
// calls of a SecurityObserver, a SessionObserver and a ServerMetrics, and the
// CloseTimeout of PubSub. In practice one slow piece costs its own bound. The
// process may exit without waiting.
//
// Close must not be called while Start runs. Called by application code that
// Close waits for, it returns once that wait has reached its bound.
func (s *Server) Close() error {
	s.mu.Lock()
	if run := s.closing; run != nil {
		s.mu.Unlock()
		<-run.done
		return run.err
	}
	run := &closeRun{done: make(chan struct{})}
	s.closing = run
	s.status.State, s.running = ua.ServerStateShutdown, false
	s.mu.Unlock()
	// Also when application code ends the goroutine (runtime.Goexit).
	defer func() {
		s.mu.Lock()
		s.closing = nil
		s.mu.Unlock()
		close(run.done)
	}()
	run.err = s.close()
	return run.err
}

// close is Close once no other runs.
func (s *Server) close() error {
	s.laterChanges.close()

	// Leave the discovery servers and the network first, while the server
	// can still be reached: unregister (IsOnline false) and say goodbye on
	// mDNS.
	s.disc.stop()

	// Stop publishing and subscribing before the address space goes away.
	s.closePubSub()
	if s.push != nil && s.push.alarms != nil {
		s.push.alarms.stop()
	}
	s.alarms.close()

	if s.cancelMonitor != nil {
		s.cancelMonitor()
	}

	// Close the listener, preventing new sessions from starting
	if s.l != nil {
		_ = s.l.Close()
	}
	// The same for opc.wss; HTTPS requests in flight are ended here.
	s.closeTransports()

	// Shut down all secure channels and UACP connections
	err := s.cb.Close(context.Background())

	// The ValueWriters still running were told by their context (the
	// monitor's); their answers go nowhere now. Close waits for them at
	// most writersCloseBound: one that does not return then is the
	// application's, and keeps only its own goroutine.
	if !waitBounded(s.writerGroup(), writersCloseBound) {
		s.cfg.logger.Warn("server: ValueWriters did not return within the bound of Close", "bound", writersCloseBound)
	}

	// Stop connecting to reverse connect clients and wait for what was
	// started for them.
	s.closeReverseConnects()

	// Nothing can reach the subscriptions and sessions any more. Stop the
	// subscription goroutines (they would otherwise keep ticking until their
	// lifetime expires) and drop the sessions. A request the dispatcher is
	// still handling can no longer add one: both refuse from here on.
	if s.SubscriptionService != nil {
		s.SubscriptionService.deleteAll()
	}
	s.sb.closeAll()

	// The model changes committed until here reach the event history.
	// The summaries of the audits not generated one by one are audits
	// too: reported before the journal closes.
	s.closeAuditSummaries()
	s.closeModelEvents()

	// What the server did until here reaches the SecurityObserver, the
	// event history and the SessionObserver.
	s.secq.Close()
	s.closeEvents()
	s.endObserverCalls()
	s.metrics.close() // at most callback.DefaultShutdownBound
	s.sessionEnds.close()
	s.cfg.logger.Settle()
	return err
}

// MetricsDropped returns the number of ServerMetrics calls dropped because
// too many waited for one that did not return.
func (s *Server) MetricsDropped() uint64 { return s.metrics.droppedCount() }

// sessionRemoved is called by the session broker after it forgot a session.
//
// What ends with the session is ended before application code is told, and
// each piece of application code is called also when one before it ended
// the goroutine (runtime.Goexit): the deferred calls run then too.
//
// Every step is taken, also when one before it panics or ends the goroutine
// (runtime.Goexit): they are deferred, in the reverse order of the order in
// which they run, and a panic of one is logged and ends that step only. The
// SessionEndGuards so release what the session held (the locks of OPC 10000-81)
// whatever happened before them.
func (s *Server) sessionRemoved(sess *session, reason SessionCloseReason) {
	defer s.sessionStep("telling the SessionObserver", func() { s.observeSessionClosed(sess, reason) })
	defer s.sessionStep("telling the SessionEndGuards", func() { s.guardSessionEnded(sess) })
	// OPC 10000-20 §4.2.2: so is a fileHandle.
	defer s.sessionStep("closing the files", func() { s.files.sessionEnded(sess.ID) })
	defer s.sessionStep("reporting the security event", func() { s.securitySessionClosed(sess, reason) })
	defer s.sessionStep("auditing the end", func() { s.auditSessionEnd(sess, reason) })
	// OPC 10000-12 §7.10.2: the push transaction is valid in its session
	// only.
	defer s.sessionStep("ending the push transaction", func() { s.push.sessionEnded(sess.ID) })
	defer s.sessionStep("updating the diagnostics", func() { s.diag.sessionRemoved(sess, reason == SessionTimedOut) })
	defer s.sessionStep("releasing the continuation points", func() { s.releaseContinuationPoints(sess) })
}

// sessionStep is a step of sessionRemoved: a panic of f is logged and ends f
// only.
func (s *Server) sessionStep(what string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "ending a session: "+what, r)
		}
	}()
	f()
}

// releaseContinuationPoints frees the continuation points of a session, which
// end with it (Part 4 §7.9).
func (s *Server) releaseContinuationPoints(sess *session) {
	if s.view != nil {
		s.view.store().releaseSession(sessionKey(sess))
	}
	if s.query != nil {
		s.query.store().releaseSession(sessionKey(sess))
	}
	_, cps := s.history()
	cps.releaseSession(sessionKey(sess))
}

// releaseOfEnded frees the continuation points of a session that ended while
// a request of it was handled.
func (s *Server) releaseOfEnded(sess *session) {
	if sess != nil && !s.sb.has(sess) {
		s.releaseContinuationPoints(sess)
	}
}

// sessionReapInterval is how often the server looks for timed-out sessions.
const sessionReapInterval = 250 * time.Millisecond

// reapSessions closes sessions whose timeout has elapsed, takes the identity
// from those whose user identity token expired (identity_expiry.go), and has
// the application certificates validated that no SecureChannel renewal is for
// (recheckApplications), until ctx is done.
//
// The subscriptions of a timed-out session are not deleted with it: Part 4
// §5.14.1.1 keeps them alive until their own lifetime expires so that the
// client can still transfer them to a new session.
//
// Application code it calls (a SessionObserver, a RoleMapper, a
// SessionEndGuard) that ends the goroutine (runtime.Goexit) does not end the
// reaping: another goroutine takes over, and the sessions that were reaped
// and not reported yet are reported by it.
func (s *Server) reapSessions(ctx context.Context) {
	t := time.NewTicker(sessionReapInterval)
	defer t.Stop()
	returned := false
	defer func() {
		if !returned && ctx.Err() == nil {
			s.cfg.logger.Error("application code ended the goroutine that reaps sessions (runtime.Goexit); it is started again")
			go s.reapSessions(ctx)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			returned = true
			return
		case now := <-t.C:
			s.reapStep("reaping the sessions that timed out", func() {
				for _, sess := range s.sb.reapExpired(now) {
					s.cfg.logger.Info("session timed out", "session_id", sess.ID)
				}
			})
			s.reapStep("ending the user identities that expired", func() { s.expireIdentities(time.Now()) })
			s.reapStep("checking the application certificates again", func() { s.recheckApplications(time.Now()) })
		}
	}
}

// reapStep is a step of reapSessions: a panic of f is logged and ends f only.
// The goroutine goes on; what f did not get to is taken up at the next tick
// (the sessions that sessionBroker.reapExpired took out wait in its reaped).
func (s *Server) reapStep(what string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, what, r)
		}
	}()
	f()
}

func (s *Server) acceptAndRegister(ctx context.Context, l *uacp.Listener) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
			c, err := l.Accept(ctx)
			if err != nil {
				// Only a closed listener (or a cancelled context) ends the
				// accept loop. Everything else is the failure of a single
				// connection, typically a peer that reset the connection or
				// sent garbage during the HEL/ACK handshake. Such an error
				// can be a *net.OpError too, so the error's type says nothing
				// about the listener: treating it as "listener closed" let
				// one misbehaving peer stop the server from accepting
				// connections for good.
				if ctx.Err() != nil || stderrors.Is(err, net.ErrClosed) {
					s.cfg.logger.Debug("listener closed", "error", err)
					return
				}
				s.cfg.logger.Warn("error accepting connection", "error", err)
				continue
			}

			go s.serveConn(ctx, c)
			s.cfg.logger.Info("registered connection", "remote_addr", c.RemoteAddr())
		}
	}
}

// serveConn serves a connection that completed the HEL/ACK handshake until
// it ends. Accepted and reverse connections are served alike.
func (s *Server) serveConn(ctx context.Context, c *uacp.Conn) {
	// Last line of defence for this connection's goroutine: the connection
	// is lost, the server is not. Application code that ends the goroutine
	// (runtime.Goexit), which recover does not see, loses it too.
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "serving a connection", r)
			_ = c.Close()
		} else if !returned {
			s.cfg.logger.Error("application code ended the goroutine serving a connection (runtime.Goexit): the connection is closed",
				"remote_addr", c.RemoteAddr())
			_ = c.Close()
		}
	}()
	remote, opened := c.RemoteAddr(), time.Now()
	if s.secq != nil {
		s.securityConnection(SecurityConnectionAccepted, c.ID(), remote, transportOf(ctx))
		defer s.securityConnection(SecurityConnectionClosed, c.ID(), remote, transportOf(ctx))
	}
	s.observeConnectionOpened(remote)
	defer s.observeConnectionClosed(remote, opened)

	cert, key := s.cfg.primaryIdentity()
	cert = s.cfg.withIssuers(cert)
	_ = s.cb.RegisterConn(ctx, c, cert, key)
	returned = true
}

// monitorConnections reads messages off the secure channel connection and
// sends the message to the service handler.
func (s *Server) monitorConnections(ctx context.Context) {
	for ctx.Err() == nil {
		in, ok := s.cb.ReadMessage(ctx)
		if !ok {
			continue // ctx is likely done, ctx.Err will be non-nil
		}
		s.cfg.logger.Debug("monitorConnections: received message", "type", fmt.Sprintf("%T", in.req))
		if s.cfg.serialRequests {
			// WithParallelSessions(false): the requests of every session
			// are handled here, one at a time.
			s.handleRequest(ctx, in)
			continue
		}
		s.dispatch(ctx, in)
	}
}

// handleRequest handles one request and queues its response. What must not
// happen here is waiting for a client, so the response is only queued on
// the channel's writer.
func (s *Server) handleRequest(ctx context.Context, in inbound) {
	if in.w.waiting != nil && !in.w.waiting(in.reqID) {
		// The HTTP request ended before its turn came.
		in.w.park(in.reqID)
		return
	}
	l := &later{srv: s, sc: in.sc, w: in.w, reqID: in.reqID}
	rctx := context.WithValue(context.WithValue(ctx, secureChannelIDKey{}, in.secureChannelID), laterKey{}, l)
	// Application code that ends the goroutine (runtime.Goexit) skips what
	// follows serve: the request is answered here with what serve left,
	// which releases its in-flight slot.
	returned := false
	defer func() {
		if !returned && !l.kept && l.exit != nil {
			if err := in.w.send(in.reqID, l.exit); err != nil {
				s.cfg.logger.Debug("response dropped", "error", err)
			}
		}
	}()
	resp := s.serve(rctx, in.sc, in.reqID, in.req)
	returned = true
	if resp == nil {
		if l.kept {
			// answered later by the handler (a Write a ValueWriter
			// takes): the request keeps its slot until then
			return
		}
		// answered later (Publish): the request is no longer in flight
		in.w.park(in.reqID)
		return
	}
	if err := in.w.send(in.reqID, resp); err != nil {
		s.cfg.logger.Debug("response dropped", "error", err)
	}
}

// initEndpoints builds the endpoint list from the server's configuration.
func (s *Server) initEndpoints() {
	var endpoints []*ua.EndpointDescription
	// The opc.tcp endpoints first, then those of opc.wss and opc.https.
	httpsModes := s.httpsModes()
	for _, t := range s.transportEndpoints() {
		isHTTPS := t.profile == ua.TransportProfileHTTPS || t.profile == ua.TransportProfileHTTPSJSON
		for _, sec := range s.cfg.enabledSec {
			// HTTPS offers a security policy once, with the mode it has
			// there, and only a policy that needs no secure conversation
			// (Part 6 §7.4.1).
			if isHTTPS {
				if mode, ok := httpsModes[sec.secPolicy]; !ok || mode != sec.secMode {
					continue
				}
			}
			// opcua+uajson has no way to name a policy: None only.
			if t.profile == ua.TransportProfileWSSJSON && (sec.secPolicy != ua.SecurityPolicyURINone || sec.secMode != ua.MessageSecurityModeNone) {
				continue
			}
			for _, url := range t.urls {
				endpoints = append(endpoints, s.endpointDescription(url, t.profile, sec))
			}
		}
	}

	s.mu.Lock()
	s.endpoints = endpoints
	s.mu.Unlock()
}

// endpointDescription describes the endpoint at url with transport profile
// profile and security sec.
func (s *Server) endpointDescription(url, profile string, sec security) *ua.EndpointDescription {
	secLevel := uapolicy.SecurityLevel(sec.secPolicy, sec.secMode)

	ep := &ua.EndpointDescription{
		EndpointURL:         url,
		SecurityLevel:       secLevel,
		Server:              s.applicationDescription(),
		ServerCertificate:   s.cfg.certificateFor(sec.secPolicy),
		SecurityMode:        sec.secMode,
		SecurityPolicyURI:   sec.secPolicy,
		TransportProfileURI: profile,
	}

	for _, auth := range s.cfg.enabledAuth {
		// Each endpoint's UserIdentityToken policies are scoped to the
		// endpoint's own security level.  Advertising cross-policy token
		// policies (e.g. username_basic256sha256 on a None/None endpoint)
		// confuses clients that try to encrypt the password using the
		// "wrong" key material for that channel.
		//
		// Anonymous always uses SecurityPolicyURI=None.
		// Non-anonymous tokens use the endpoint's security policy, with
		// a special exemption: AllowUsernameOnNone lets UserName appear on
		// None endpoints (password sent plaintext over the unencrypted channel).
		authSecPolicy := sec.secPolicy
		if auth.tokenType == ua.UserTokenTypeAnonymous {
			authSecPolicy = "http://opcfoundation.org/UA/SecurityPolicy#None"
		}

		// Over HTTPS and opcua+uajson, which have no secure
		// conversation, TLS encrypts the token whatever the policy.
		if auth.tokenType != ua.UserTokenTypeAnonymous &&
			authSecPolicy == "http://opcfoundation.org/UA/SecurityPolicy#None" &&
			!s.cfg.allowUsernameOnNone && !tlsOnly(profile) {
			continue
		}

		// The token policy names its SecurityPolicy only where the
		// channel does not decide it (see tokenPolicyOverTLS).
		tokenPolicyURI := ""
		if auth.tokenType == ua.UserTokenTypeUserName ||
			(auth.tokenType == ua.UserTokenTypeIssuedToken && sec.secPolicy != ua.SecurityPolicyURINone) {
			if p := s.tokenPolicyOverTLS(profile, sec.secPolicy, ep.ServerCertificate); p != "" {
				authSecPolicy, tokenPolicyURI = p, p
			}
		}
		// "The Server shall specify a SecurityPolicy for the
		// UserTokenPolicy if the SecureChannel has a SecurityPolicy other
		// than None and the MessageSecurityMode is not SIGNANDENCRYPT"
		// (Part 4 §7.40.4): that of the endpoint, which a null one selects
		// too (Table 189). §7.40.6 does not ask it for an issued token.
		if auth.tokenType == ua.UserTokenTypeUserName && sec.secPolicy != ua.SecurityPolicyURINone &&
			sec.secMode != ua.MessageSecurityModeSignAndEncrypt {
			tokenPolicyURI = sec.secPolicy
		}

		// A certificate token on a None endpoint names a real
		// SecurityPolicy, so the client proves with a UserTokenSignature
		// that it holds the key of the certificate: "Servers should
		// specify a SecurityPolicy for the UserTokenPolicy if the
		// SecureChannel has a SecurityPolicy of None" (Part 4 §7.40.5).
		// Without an enabled policy to name, none is offered.
		if auth.tokenType == ua.UserTokenTypeCertificate && authSecPolicy == ua.SecurityPolicyURINone {
			p := s.certificateTokenPolicy()
			if p == "" {
				continue
			}
			authSecPolicy, tokenPolicyURI = p, p
		}

		policyID := strings.ToLower(
			strings.TrimPrefix(auth.tokenType.String(), "UserTokenType") +
				"_" +
				strings.TrimPrefix(authSecPolicy, "http://opcfoundation.org/UA/SecurityPolicy#"),
		)

		var dup bool
		for _, uit := range ep.UserIdentityTokens {
			if uit.PolicyID == policyID {
				dup = true
				break
			}
		}

		if dup {
			continue
		}
		// Per OPC UA Part 4 §7.41: SecurityPolicyURI in the token
		// policy specifies how the credential is encrypted.  An empty
		// string means "inherit from the SecureChannel's policy",
		// which is the most interoperable choice.  Using the explicit
		// None URI here can confuse some clients (e.g. open62541 v1.5)
		// that treat the explicit None differently from the empty string.
		tok := &ua.UserTokenPolicy{
			PolicyID:          policyID,
			TokenType:         auth.tokenType,
			SecurityPolicyURI: tokenPolicyURI,
		}
		// IssuedTokenType "may only be specified if TokenType is
		// ISSUEDTOKEN" (Part 4 §7.41); IssuerEndpointUrl belongs to it.
		if auth.tokenType == ua.UserTokenTypeIssuedToken {
			tok.IssuedTokenType = s.cfg.issuedTokenType
			tok.IssuerEndpointURL = s.cfg.issuerEndpointURL
		}

		ep.UserIdentityTokens = append(ep.UserIdentityTokens, tok)
	}
	return ep
}

// tokenPolicyOverTLS returns the SecurityPolicy a UserName token policy of
// an endpoint with transport profile profile and security policy policy
// names, "" to leave it to the SecureChannel. An IssuedToken policy of a
// secured endpoint names the same; on a None endpoint the token stays in
// clear text inside TLS.
//
//   - opc.https: "If a UserIdentityToken is to be encrypted, it shall be
//     explicitly specified in the UserTokenPolicy" (Part 6 §7.4.1). A
//     secured endpoint names its own policy.
//   - opc.https and opc.wss with SecurityPolicy None: the password is
//     encrypted with an RSA policy, which Part 4 §7.41 allows with
//     SecurityMode None: the enabled RSA policy with the highest
//     SecurityLevel whose certificate is serverCert. Clients such as
//     UA-.NETStandard do not send a password unencrypted on an endpoint that
//     is not SignAndEncrypt, TLS or not. Without such a policy the password
//     stays in clear text inside TLS.
//
// The None endpoints of opc.tcp are left as they are: they offer UserName only
// with AllowUsernameOnNone, which asks for the clear text. The secured ones of
// opc.tcp and opc.wss do not depend on TLS: see endpointDescription.
func (s *Server) tokenPolicyOverTLS(profile, policy string, serverCert []byte) string {
	if profile == ua.TransportProfileUATCP || ua.TransportProfileScheme(profile) == "" {
		return ""
	}
	if policy != ua.SecurityPolicyURINone {
		if tlsOnly(profile) {
			return policy
		}
		return ""
	}
	if len(serverCert) == 0 {
		return ""
	}
	best, level := "", uint8(0)
	for _, sec := range s.cfg.enabledSec {
		p := sec.secPolicy
		if p == ua.SecurityPolicyURINone || uapolicy.IsECC(p) || !uapolicy.IsSupported(p) ||
			!bytes.Equal(s.cfg.certificateFor(p), serverCert) {
			continue
		}
		if l := uapolicy.SecurityLevel(p, ua.MessageSecurityModeSignAndEncrypt); best == "" || l > level {
			best, level = p, l
		}
	}
	return best
}

// certificateTokenPolicy returns the SecurityPolicy that an X.509 user token
// policy of a None endpoint names: the enabled RSA policy with the highest
// SecurityLevel, or the highest ECC one if no RSA policy is enabled, "" if
// only None is enabled.
func (s *Server) certificateTokenPolicy() string {
	var rsa, ecc string
	var rsaLevel, eccLevel uint8
	for _, sec := range s.cfg.enabledSec {
		p := sec.secPolicy
		if p == ua.SecurityPolicyURINone || !uapolicy.IsSupported(p) {
			continue
		}
		l := uapolicy.SecurityLevel(p, ua.MessageSecurityModeSignAndEncrypt)
		if uapolicy.IsECC(p) {
			if ecc == "" || l > eccLevel {
				ecc, eccLevel = p, l
			}
			continue
		}
		if rsa == "" || l > rsaLevel {
			rsa, rsaLevel = p, l
		}
	}
	if rsa != "" {
		return rsa
	}
	return ecc
}

// publishNamespaces makes s.namespaces the view of Node. It is called with
// mu held, or before the server is shared.
func (s *Server) publishNamespaces() {
	// The spaces follow the namespaces, which a constructor may set.
	view := make([]NameSpace, len(s.namespaces))
	for i, ns := range s.namespaces {
		view[i] = s.spaceOf(ns, i)
	}
	s.nsView.Store(&view)
	uris := s.nsURIs
	s.uriView.Store(&uris)
	nodeIncarnations.Add(1) // the Nodes of a NodeId may be others now
	s.noteTypes()
}

// ns0 returns namespace 0, the NodeNameSpace of the server, without
// taking mu: no NameSpace of the application is at index 0.
func (s *Server) ns0() *NodeNameSpace {
	n, _ := (*s.nsView.Load())[0].(*NodeNameSpace)
	return n
}

func (s *Server) Node(nid *ua.NodeID) *Node {
	if nid == nil {
		return nil
	}
	v := s.nsView.Load()
	if v == nil {
		return nil
	}
	namespaces := *v
	ns := int(nid.Namespace())
	if ns < len(namespaces) {
		return namespaces[ns].Node(nid)
	}
	return nil
}
