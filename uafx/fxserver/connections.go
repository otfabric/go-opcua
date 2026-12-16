// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/modulemethod"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/sks"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// ErrConnections reports that the connection Methods cannot be served.
var ErrConnections = errors.New("fxserver: connections")

// AssetVerifier verifies an Asset as its VerifyAsset Method does (Part 81
// §6.3.3): it compares the expected values with those of the Asset in the
// verification mode and returns the VerificationResult, the errors of the
// two lists (one StatusCode per element, Tables 33 and 34) and the status
// of the call (Good, Uncertain, Bad_InvalidArgument or Bad_NotSupported,
// Table 32). Which values make an Asset compatible is the Asset's to say.
type AssetVerifier func(ctx context.Context, asset *ua.NodeID, mode uafx.AssetVerificationMode, expected []*ua.KeyValuePair, additional []*uafx.NodeIDValuePair) (uafx.AssetVerificationResult, []ua.StatusCode, []ua.StatusCode, ua.StatusCode)

// ConnectionOptions configure [EnableConnections].
type ConnectionOptions struct {
	// AssetVerifier runs the VerifyAssetCmd of EstablishConnections. Without
	// it the command fails with Bad_NotSupported.
	AssetVerifier AssetVerifier
	// MaxConnections limits the ConnectionEndpoints of the server; 0 is no
	// limit. A ConnectionEndpoint over the limit fails with
	// Bad_ResourceUnavailable (Part 81 Table 12).
	MaxConnections uint32
	// MaxConnectionsPerCall limits the ConnectionEndpointConfigurations of
	// one EstablishConnections call; 0 is no limit. A call over the limit
	// fails with Bad_TooManyOperations (Part 81 Table 9).
	MaxConnectionsPerCall uint32
	// CommandBundleRequired makes EstablishConnections require the bundled
	// commands of Part 81 §6.2.4.3.1 in one call.
	CommandBundleRequired bool
	// UDPPort is the UDP port of unicast PubSub reception, which
	// ReserveCommunicationIds returns as TransportSpecificInfo for
	// UDP-UADP (Part 81 §6.2.4.3.4.2); 0 is 4840, the default port of
	// UADP (Part 14 §7.3.2.2).
	UDPPort uint16
	// Interval is how often the Status of the ConnectionEndpoints follows
	// their DataSetReaders and DataSetWriters; 0 is 100 ms.
	Interval time.Duration
	// MaxInactiveLockTime is the MaxInactiveLockTime of the server (OPC
	// 10000-100 §7.4), after which an inactive Lock of a ControlGroup is
	// released; the Property of ServerCapabilities gets it. 0 takes the
	// value of that Property, or one minute when it has none. A
	// MaxInactiveLockTime of a ControlItemFolder has precedence (Part 81
	// §6.5.6).
	MaxInactiveLockTime time.Duration
	// ControlAuthorizer decides who establishes, releases and reassigns
	// the control of a ControlGroup, with its Methods or the commands of
	// EstablishConnections, who takes a Lock of one that is not controlled
	// with InitLock, who breaks a Lock of one, who removes a
	// ConnectionEndpoint that controls one with CloseConnections, and who
	// writes through the Lock of a ConnectionEndpoint with
	// SetConfigurationDataCmd (see ControlOperation). nil allows the
	// sessions with the well-known Role ConnectionAdmin
	// ([Namespaces.ConnectionAdmin]) only, as Part 81 §6.5.3 to §6.5.5
	// recommend; the others get Bad_UserAccessDenied. InitLock of a Lock of
	// a controlled ControlGroup is its controller's (Part 81 §6.5.2), and
	// RenewLock and ExitLock are the owner's (OPC 10000-100 §7.6, §7.7):
	// it is not asked about them. A ControlAuthorizer that allows
	// ControlInitLock to every caller restores the InitLock of v1.53.0 and
	// earlier, which only the AccessController decided. The
	// ClientApplicationURI of the Caller is what the client sent: only with
	// ClientTrusted did the server validate a certificate for it.
	//
	// It is a delegated decision: it replaces that default, the Role
	// ConnectionAdmin, and nothing else. It is asked only for the calls the
	// native checks of the Call service allow (the RolePermissions of the
	// Object and the Method, AccessRestrictions, the AccessController and
	// the Guards), and the other checks of the operation apply whatever it
	// answers.
	ControlAuthorizer ControlAuthorizer
	// LegacyConnectionPermissions restores the access to EstablishConnections
	// and CloseConnections of v1.49.0 and earlier, for deployments that need
	// time to grant ConnectionAdmin: the Methods get no RolePermissions from
	// the library, so where neither the NodeSet nor the application gives
	// them any and their namespace has no DefaultRolePermissions, every
	// session that the AccessController, the AccessRestrictions and the
	// Guards admit may call them. Only that fallback changes: the native
	// checks of the Call service, the ControlAuthorizer, the rights of the
	// PubSub effects and the other checks of the Methods apply as without
	// it. EnableConnections logs a warning when it is set. Without it
	// EnableConnections gives each Method that has no RolePermissions, and
	// whose namespace has no DefaultRolePermissions, RolePermissions that let
	// the Role ConnectionAdmin call it and every session browse it, as Part
	// 81 §6.2.4.1 and §6.2.5.1 recommend (see
	// [server.Server.SetRolePermissionsUnlessConfigured]).
	LegacyConnectionPermissions bool
	// Store makes the AutomationComponents of the server support persistent
	// ConnectionEndpoints (Part 81 §5.5.5, §6.6.2): SupportsPersistence
	// becomes TRUE, an EstablishConnections with IsPersistent TRUE stores
	// the endpoint, its control and the PubSub components it references,
	// and EnableConnections restores them (design
	// docs/design/uafx-persistent-connections.md §4). A store that cannot
	// be opened, has another owner or a newer format fails
	// EnableConnections. nil: IsPersistent TRUE fails with
	// Bad_NotSupported.
	//
	// The application owns the Store: it opens it, and it closes it after
	// Connections.Close returns, which is when nothing writes it any more.
	Store fxstore.Store
	// StoreTimeout bounds each store operation; 0 is 10 s. The store
	// calls run with a context of their own, bounded by StoreTimeout, not
	// with the context of the Method call that causes them (a record must
	// not be cut off half-way by a client that goes away). They run in the
	// PubSub configuration transaction of the server or under the lock of
	// the connection Methods: a slow store holds up every change of the
	// PubSub configuration (CloseAndUpdate, the PubSub Methods,
	// ChangePubSubConfiguration) and the connection Methods for up to
	// StoreTimeout each.
	StoreTimeout time.Duration
	// CallWait bounds how long EstablishConnections, CloseConnections, the
	// storage Methods, RetryRestore, Discard and Close wait for another of
	// them in progress; 0 is 10 s. Then the Methods return
	// Bad_ServerTooBusy, RetryRestore and Discard ErrBusy, and Close goes
	// on without it (and returns ErrBusy). The context of a Method ends its
	// wait earlier (Bad_Timeout). The monitor and the end of a session do
	// not wait: they act once the call in progress returned.
	CallWait time.Duration
	// StrictNotPersisted enforces the persisted check of
	// SetCommunicationConfigurationCmd for non-persistent endpoints (Part 81
	// §6.2.4.3.9.2): their DataSetReader or DataSetWriter needs
	// 0:NotPersisted TRUE (Part 14 §6.2.2 Table 4), else Bad_InvalidState.
	// It is off by default, a documented deviation (LIMITATIONS.md): a
	// component without the property is persisted by Part 14's default,
	// which few configurations state. The check for persistent endpoints
	// (no NotPersisted TRUE on the component or its parents) always runs.
	// It applies with a Store only.
	StrictNotPersisted bool
	// ApplyStoredValue, when set, takes the stored value of a configuration
	// Variable that has a ValueWriter, in place of the node, when
	// EnableConnections applies the stored values (Part 81 §6.4.6.3). The
	// ValueWriter itself is not called: it takes the Write of a session,
	// and there is none. A status other than Good leaves the record not
	// applied (Connections.StoredNotApplied). EnableConnections waits for
	// it. nil: the value is written to the node.
	ApplyStoredValue func(variable *ua.NodeID, value *ua.Variant) ua.StatusCode
	// SecurityKeys makes the server pull the keys of its secured PubSub
	// groups from the SKS their SecurityKeyServices name (Part 81 E.5, the
	// pull model; OPC 10000-14 §5.4.5.3, §6.2.5.4), such as those a
	// ConnectionManager with a SecurityKeyServer configures: an
	// sks.Puller on the PubSub runtime, every Interval unless
	// SecurityKeys.Interval is set, stopped by Close. A SecurityGroup the
	// runtime has keys for from another source is left to it. nil: the
	// application supplies the keys (pubsub.WithKeySource).
	SecurityKeys *sks.PullerOptions
	// Log adds the AutomationComponentLog of every AutomationComponent
	// (Part 81 §6.2.2), a LogObject of OPC 10000-26, or completes the one
	// its instance has: a record for every EstablishConnections and
	// CloseConnections call and every cleanup of a ConnectionEndpoint
	// (§6.6.2), and the ConditionClassId LogEntryConditionClassType on the
	// audit events of §8.2 to §8.4. nil: no log (Table 5: Optional).
	Log *LogOptions
	// maxControlled replaces maxControlled in tests; 0 is maxControlled.
	maxControlled int
	// failCapabilities, set by tests, makes setSupportsPersistence fail
	// with it.
	failCapabilities error
	// failListEncode, set by tests, makes the encoding of a stored value in
	// ListStoredVariables fail with it.
	failListEncode error
	// Logger logs what the connections do; nil is slog.Default().
	Logger *slog.Logger
}

// Connections serves the connection Methods of the AutomationComponents of a
// server: EstablishConnections (Part 81 §6.2.4) and CloseConnections
// (§6.2.5) with the PubSub communication model, the Status of the
// PubSubConnectionEndpoints (§6.6.3) and the CommHealth and
// OperationalHealth they make up (§6.4.8, §10.34, §9.1.2).
//
// It serves the ControlGroups of the FunctionalEntities (§6.5): their
// Methods EstablishControl, ReleaseControl and ReassignControl, the
// LockingServices of their ListToBlock and ListToRestrict (OPC 10000-100
// §7), EstablishControlCmd and ReassignControlCmd, and it rejects the
// writes and calls the Locks forbid with Bad_Locked, with a [server.Guard]
// that EnableConnections adds to the server when there are ControlGroups.
//
// With a Store (ConnectionOptions.Store) it supports persistent
// ConnectionEndpoints (IsPersistent, SupportsPersistence, Part 81 §5.5.5,
// §6.6.2): it stores them and restores them when EnableConnections runs
// again after a restart. Without one they fail with Bad_NotSupported.
type Connections struct {
	srv  *server.Server
	ns   Namespaces
	opts ConnectionOptions
	log  *callback.Logger

	// call serializes EstablishConnections and CloseConnections, which Part
	// 81 makes atomic (§6.2.4.3.9.1, §6.2.4.3.10.1, §6.2.5.2): a gate
	// whose wait is bounded (lockCall), since a call holds it while the
	// store runs.
	call chan struct{}
	// closed: Close ran; the Methods that write the store are refused.
	// Set with call held, or after CallWait without it (closeErr).
	closed atomic.Bool
	// closeErr is what Close returns, every time.
	closeErr error

	mu        sync.Mutex
	acs       []*automationComponent
	endpoints map[string]*endpoint // by NodeId
	nextID    uint32

	stop chan struct{}
	done chan struct{}
	once sync.Once

	ops pubsubOps
	// created are the PubSubConnections, groups and PublishedDataSets an
	// EstablishConnections call added (ElementAdd) for the DataSetReader or
	// DataSetWriter of an endpoint; CloseConnections with Remove removes
	// them once nothing uses them (Part 81 §6.2.5.2). Guarded by mu.
	created map[pubsub.ComponentID]bool
	// moves are the components the update of the call in progress replaced, with
	// what they are now. Guarded by mu.
	moves []server.PubSubComponentMove
	ctl   controls
	// health serializes refreshHealth, so that an older state of the
	// endpoints does not overwrite a newer one. It is taken before mu and
	// not held while the server is notified.
	health sync.Mutex
	// beforeHealth, when set by a test, runs in refreshHealth between
	// reading the state of the endpoints and writing it; guarded by mu.
	beforeHealth func()
	// beforeExpire, when set by a test, runs after the monitor found an
	// expired CleanupTimeout and before it takes c.call; guarded by mu.
	beforeExpire func()
	// beforeUpdate, when set by a test, runs in SetCommunicationConfigurationCmd
	// right before the PubSub configuration is applied; guarded by mu.
	beforeUpdate func()
	// afterChange, when set by a test, runs after each PubSub transaction
	// of change with its result, outside the transaction; guarded by mu.
	afterChange func(error)
	// retryCleanup is the shortest time after which a failed cleanup is
	// tried again; guarded by mu.
	retryCleanup time.Duration

	// pers keeps the persistent endpoints; nil without a Store.
	pers *persistence
	// keys pulls the keys of the secured groups; nil without
	// ConnectionOptions.SecurityKeys.
	keys *sks.Puller
	// logs is the Store of the logs; nil without LogOptions.Store.
	logs *logStore
	// crash, when set by a test, runs at the points of the persistence
	// protocols.
	crash atomic.Pointer[func(string)]
}

// pubsubOps are the operations of the PubSub runtime that close
// ConnectionEndpoints; tests replace them to inject failures.
type pubsubOps struct {
	disable, removeReader, removeWriter      func(pubsub.ComponentID) error
	removeGroup, removeConnection, removePDS func(pubsub.ComponentID) error
}

// automationComponent is an AutomationComponent of the server.
type automationComponent struct {
	id       *ua.NodeID
	health   *server.Node // AggregatedHealth, nil if absent
	feFolder *ua.NodeID   // FunctionalEntities
	assets   *ua.NodeID   // Assets
	log      *Log         // AutomationComponentLog, nil without ConnectionOptions.Log
}

// EnableConnections makes srv serve EstablishConnections and
// CloseConnections on every AutomationComponent below FxRoot. It needs the
// AC and Data models (ns, from AddModel), the instances of the
// AutomationComponents (ImportNodeSet) and a PubSub runtime with its
// information model ([server.WithPubSub]). It adopts the
// PubSubConnectionEndpoints the AutomationComponents have already: their
// Status follows the DataSetReader and DataSetWriter their ToDataSetReader
// and ToDataSetWriter References point to.
//
// Call it before the server starts; Close stops the Status updates.
func EnableConnections(srv *server.Server, ns Namespaces, opts ConnectionOptions) (*Connections, error) {
	if ns.AC == 0 || ns.Data == 0 {
		return nil, fmt.Errorf("%w: the server has no UAFX AC model", ErrConnections)
	}
	if srv.PubSub() == nil {
		return nil, fmt.Errorf("%w: the server has no PubSub runtime (server.WithPubSub)", ErrConnections)
	}
	if opts.SecurityKeys != nil && opts.SecurityKeys.Dial == nil {
		return nil, fmt.Errorf("%w: SecurityKeys without a Dial", ErrConnections)
	}
	if opts.Log != nil {
		if err := opts.Log.check(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrConnections, err)
		}
	}
	if opts.UDPPort == 0 {
		opts.UDPPort = 4840
	}
	if opts.Interval <= 0 {
		opts.Interval = 100 * time.Millisecond
	}
	if opts.CallWait <= 0 {
		opts.CallWait = defaultCallWait
	}
	c := &Connections{srv: srv, ns: ns, opts: opts, log: callback.NewLogger(opts.Logger), endpoints: map[string]*endpoint{},
		stop: make(chan struct{}), done: make(chan struct{}), call: make(chan struct{}, 1)}
	if c.log == nil {
		c.log = callback.DefaultLogger()
	}
	c.retryCleanup = time.Second
	rt := srv.PubSub()
	c.ops = pubsubOps{disable: rt.Disable, removeReader: rt.RemoveDataSetReader, removeWriter: rt.RemoveDataSetWriter,
		removeGroup: rt.RemoveGroup, removeConnection: rt.RemoveConnection, removePDS: rt.RemovePublishedDataSet}
	c.created = map[pubsub.ComponentID]bool{}
	// The PubSub configuration store of the server leaves the components
	// the calls create to the connections (owner.go), with a Store or
	// without: before the restore, which adds them again.
	srv.SetPubSubComponentOwner(c)
	enabled := false
	defer func() {
		if !enabled {
			srv.SetPubSubComponentOwner(nil)
		}
	}()
	// The PubSub configuration store of the server restores first: the
	// endpoints adopt, and restore onto, what it holds. Nothing without
	// one.
	if err := srv.PersistPubSubConfiguration(context.Background()); err != nil {
		return nil, fmt.Errorf("%w: the PubSub configuration store of the server: %w", ErrConnections, err)
	}
	if opts.Store != nil {
		// Before any node is created: the records reserve their NodeIds.
		if err := c.openPersistence(); err != nil {
			return nil, err
		}
	}
	for _, ref := range c.children(ua.NewNumericNodeID(ns.Data, fxRootID), id.Organizes) {
		n := ref.NodeID.NodeID
		if !c.isA(n, fxacid.AutomationComponentType) {
			continue
		}
		ac := &automationComponent{id: n,
			feFolder: c.childID(n, "FunctionalEntities"),
			assets:   c.childID(n, "Assets")}
		if h := c.childID(n, "AggregatedHealth"); h != nil {
			ac.health = c.node(h)
		}
		est, closeID := c.childID(n, "EstablishConnections"), c.childID(n, "CloseConnections")
		if est == nil || closeID == nil {
			return nil, fmt.Errorf("%w: the AutomationComponent %v has no EstablishConnections or CloseConnections Method", ErrConnections, n)
		}
		for _, m := range []struct {
			id   *ua.NodeID
			decl uint32
		}{{est, fxacid.AutomationComponentTypeEstablishConnections}, {closeID, fxacid.AutomationComponentTypeCloseConnections}} {
			if err := c.ensureArguments(m.id, m.decl); err != nil {
				return nil, err
			}
		}
		if !opts.LegacyConnectionPermissions {
			for _, m := range []*ua.NodeID{est, closeID} {
				srv.SetRolePermissionsUnlessConfigured(m, connectionPermissions(ns))
			}
		}
		modulemethod.Register(srv, n, est, c.establishHandler(ac))
		modulemethod.Register(srv, n, closeID, c.closeHandler(ac))
		for _, m := range []*ua.NodeID{est, closeID} {
			srv.AuditRefusedCalls(n, m, func(ctx context.Context, _, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
				c.auditCall(ctx, ac, method, args, nil, sc)
			})
		}
		c.acs = append(c.acs, ac)
	}
	if len(c.acs) == 0 {
		return nil, fmt.Errorf("%w: the server has no AutomationComponent below FxRoot", ErrConnections)
	}
	if opts.LegacyConnectionPermissions {
		c.log.Warn("fxserver: LegacyConnectionPermissions: EstablishConnections and CloseConnections without RolePermissions of their own are open to every session the AccessController admits; grant ConnectionAdmin and remove the option")
	}
	if opts.Log != nil {
		// Its goroutine starts when nothing can fail any more.
		var err error
		if c.logs, err = openLogStore(opts.Log, "aclog", srv, c.log, opts.Store); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrConnections, err)
		}
		for _, ac := range c.acs {
			l := newLog(*opts.Log)
			if _, err := logNodes(srv, ac.id, &ua.QualifiedName{NamespaceIndex: ns.AC, Name: "AutomationComponentLog"}, "uafx-log:"+ac.id.String(), l, ns.ConnectionAdmin()); err != nil {
				return nil, fmt.Errorf("%w: AutomationComponentLog of %v: %w", ErrConnections, ac.id, err)
			}
			c.logs.attach(l, ac.id)
			ac.log = l
			// §6.2.2: "LogRecords for all calls".
			for _, name := range []string{"EstablishConnections", "CloseConnections"} {
				srv.ObserveRefusedCalls(ac.id, c.childID(ac.id, name), func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant, sc ua.StatusCode) {
					c.logCall(ctx, ac, name, sc)
				})
			}
		}
	}
	for _, ac := range c.acs {
		// The notifiers of their events, with the Server Object: the audit
		// events of the calls (Part 81 §8.4) and the overflow of the log, the
		// cleanups of the FunctionalEntities (§8.3).
		makeNotifier(c.node(ac.id))
		for _, fe := range c.functionalEntities(ac) {
			makeNotifier(c.node(fe))
			c.adopt(ac, fe)
		}
	}
	if err := c.setupControls(); err != nil {
		return nil, err
	}
	if c.pers != nil {
		// The storage of the ConfigurationData (Part 81 §6.4.6): its
		// Methods, and the stored values applied before any endpoint
		// communicates again.
		if err := c.setupStorage(); err != nil {
			return nil, err
		}
		c.applyStored()
		// Restore, then announce SupportsPersistence, then follow the
		// other configuration mechanisms (design §4.1, §4.5).
		release := c.hold()
		c.restoreAll()
		if err := c.setSupportsPersistence(); err != nil {
			// Nothing owns what the restore brought back: it goes, the
			// records stay for the next start.
			c.undoRestoreAll()
			release(false)
			return nil, fmt.Errorf("%w: SupportsPersistence: %w", ErrConnections, err)
		}
		srv.SetPubSubConfigurationHook(c.pers)
		release(true)
	}
	if k := opts.SecurityKeys; k != nil {
		po := *k
		if po.Interval <= 0 {
			po.Interval = opts.Interval
		}
		if po.DefaultSecurityKeyServices == nil {
			po.DefaultSecurityKeyServices = srv.PubSubDefaultSecurityKeyServices
		}
		// NewPuller fails only without a runtime or a Dial, both
		// checked above.
		c.keys, _ = sks.NewPuller(rt, po)
	}
	c.refreshAll()
	c.logs.start()
	go c.monitor()
	enabled = true
	return c, nil
}

// connectionPermissions are the RolePermissions EnableConnections gives
// EstablishConnections and CloseConnections where nothing decides the access to
// them: the Role ConnectionAdmin may call them, as Part 81 §6.2.4.1 and §6.2.5.1
// recommend ("It is recommended that this Method be restricted to Client
// connections that have the well-known Role ConnectionAdmin"), and every
// session may browse them.
func connectionPermissions(ns Namespaces) []*ua.RolePermissionType {
	const call = ua.PermissionTypeBrowse | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeCall
	return []*ua.RolePermissionType{
		{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse},
		{RoleID: ns.ConnectionAdmin(), Permissions: call},
	}
}

// ensureArguments gives the Method m the InputArguments and
// OutputArguments Properties of its declaration decl in the AC namespace
// when it has none: Part 81 Tables 7 and 25 make them mandatory, and the
// Call service checks the arguments against them (Part 4 §5.12.2), but a
// NodeSet may leave them to the type.
func (c *Connections) ensureArguments(m *ua.NodeID, decl uint32) error {
	return c.ensureArgumentsIn(m, ua.NewNumericNodeID(c.ns.AC, decl))
}

// ensureArgumentsIn is ensureArguments with the declaration decl in any
// namespace.
func (c *Connections) ensureArgumentsIn(m, decl *ua.NodeID) error {
	mn := c.node(m)
	ns, err := namespaceOf(c.srv, int(m.Namespace()))
	if mn == nil || err != nil {
		return fmt.Errorf("%w: no Method %v", ErrConnections, m)
	}
	have := map[string]bool{}
	for _, r := range c.children(m, id.HasProperty) {
		if r.BrowseName != nil {
			have[r.BrowseName.Name] = true
		}
	}
	for _, r := range c.children(decl, id.HasProperty) {
		name := r.BrowseName.Name
		if have[name] || name != "InputArguments" && name != "OutputArguments" {
			continue
		}
		v := c.value(r.NodeID.NodeID)
		if v == nil {
			return fmt.Errorf("%w: the declaration of %v has no %s", ErrConnections, m, name)
		}
		p := server.NewVariableNode(c.newNodeID(m.Namespace()), name, v.Value())
		if err := setAttrs(p, map[ua.AttributeID]any{
			ua.AttributeIDBrowseName: &ua.QualifiedName{Name: name},
			ua.AttributeIDDataType:   ua.NewNumericExpandedNodeID(0, id.Argument),
			ua.AttributeIDValueRank:  int32(1),
		}); err != nil {
			return fmt.Errorf("%w: %s of %v: %w", ErrConnections, name, m, err)
		}
		ns.AddNode(p)
		mn.AddReference(p, ua.NewNumericNodeID(0, id.HasProperty), true)
		if pt := c.node(ua.NewNumericNodeID(0, id.PropertyType)); pt != nil {
			p.AddReference(pt, ua.NewNumericNodeID(0, id.HasTypeDefinition), true)
		}
	}
	return nil
}

// fxRootID is FxRoot (Part 81 §12.2) in the Data namespace.
const fxRootID = 71

// Close stops the Status updates, the CleanupTimeout of the endpoints and
// the settling of the store, and removes the PubSub configuration hook.
// The Methods stay registered, but once Close returns EstablishConnections
// and CloseConnections fail with Bad_InvalidState (Part 81 Table 9: the
// AutomationComponent cannot process them in its current state), and
// RetryRestore and Discard return an error: nothing writes the Store
// afterwards. It writes the records of the logs that are not in their Store
// (LogOptions.Store) yet, if the Store takes them; a record added afterwards
// is in memory only. A call that runs when Close starts finishes first, if
// it does within CallWait; otherwise Close goes on and returns ErrBusy: the
// call may still write the Store until it returns. The application owns
// the Store and closes it after Close returns.
func (c *Connections) Close() error {
	c.once.Do(func() {
		close(c.stop)
		<-c.done
		// After the calls that run: the monitor is gone, so taking call
		// cannot wait on it.
		held := c.waitCall(context.Background()) == nil
		c.closed.Store(true)
		if held {
			c.unlockCall()
		} else {
			c.closeErr = fmt.Errorf("%w: Close did not wait for it", ErrBusy)
			c.log.Warn("uafx: Close: a call of the connection Methods is still in progress", "wait", c.opts.CallWait)
		}
		if c.pers != nil {
			c.srv.SetPubSubConfigurationHook(nil)
		}
		if c.keys != nil {
			_ = c.keys.Close()
		}
		c.logs.close()
	})
	<-c.done
	return c.closeErr
}

// defaultCallWait is the ConnectionOptions.CallWait of 0.
const defaultCallWait = 10 * time.Second

// ErrBusy is the error of RetryRestore, Discard and Close when another
// call of the connection Methods did not end within
// ConnectionOptions.CallWait.
var ErrBusy = errors.New("fxserver: another call of the connection Methods is in progress")

// waitCall takes call: it waits until ctx ends, with its error, and at most
// CallWait, with ErrBusy.
func (c *Connections) waitCall(ctx context.Context) error {
	select {
	case c.call <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(c.opts.CallWait)
	defer t.Stop()
	select {
	case c.call <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return ErrBusy
	}
}

// lockCall is waitCall for a Method: Bad_Timeout when its context ended,
// Bad_ServerTooBusy after CallWait.
func (c *Connections) lockCall(ctx context.Context) ua.StatusCode {
	switch err := c.waitCall(ctx); {
	case err == nil:
		return ua.StatusOK
	case errors.Is(err, ErrBusy):
		return ua.StatusBadServerTooBusy
	default:
		return ua.StatusBadTimeout
	}
}

// tryCall takes call if it is free.
func (c *Connections) tryCall() bool {
	select {
	case c.call <- struct{}{}:
		return true
	default:
		return false
	}
}

// unlockCall releases call.
func (c *Connections) unlockCall() { <-c.call }

// Endpoints returns the NodeIds of the ConnectionEndpoints the connections
// manage.
func (c *Connections) Endpoints() []*ua.NodeID {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*ua.NodeID, 0, len(c.endpoints))
	for _, e := range c.endpoints {
		out = append(out, e.id)
	}
	return out
}

// Status returns the Status of the ConnectionEndpoint endpoint, and false
// if the connections do not manage it.
func (c *Connections) Status(endpoint *ua.NodeID) (uafx.ConnectionEndpointStatus, bool) {
	c.mu.Lock()
	e := c.endpoints[endpoint.String()]
	c.mu.Unlock()
	if e == nil {
		return 0, false
	}
	return e.Status(), true
}

// Log returns the AutomationComponentLog of the AutomationComponent ac
// (Part 81 §6.2.2), nil without ConnectionOptions.Log or for a node that is
// not one of its AutomationComponents. The application may add its own
// records ("LogObject records can also be generated without the generation
// of an Event", §6.2.2).
func (c *Connections) Log(ac *ua.NodeID) *Log {
	for _, a := range c.acs {
		if a.id.Equal(ac) {
			return a.log
		}
	}
	return nil
}

// RefreshHealth recomputes the AggregatedOperationalHealth of every
// AutomationComponent (Part 81 §9.1.2) from the OperationalHealth of its
// top-level FunctionalEntities. Call it after changing the bits of an
// OperationalHealth the connections do not own (16 to 31), or the
// FunctionalEntities: between calls of the Methods the health follows
// changes of the Status of the endpoints only.
func (c *Connections) RefreshHealth() { c.refreshAll() }

// --- address space -------------------------------------------------------

// children returns the targets of the forward references of n of the type
// refType or its subtypes.
func (c *Connections) children(n *ua.NodeID, refType uint32) []*ua.ReferenceDescription {
	return c.browse(n, ua.NewNumericNodeID(0, refType), ua.BrowseDirectionForward)
}

// browse returns the references of n of the type refType or its subtypes in
// the direction dir.
func (c *Connections) browse(n, refType *ua.NodeID, dir ua.BrowseDirection) []*ua.ReferenceDescription {
	if n == nil {
		return nil
	}
	ns, err := namespaceOf(c.srv, int(n.Namespace()))
	if err != nil {
		return nil
	}
	res := ns.Browse(&ua.BrowseDescription{NodeID: n, BrowseDirection: dir, ReferenceTypeID: refType,
		IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)})
	if res == nil || res.StatusCode != ua.StatusOK {
		return nil
	}
	var out []*ua.ReferenceDescription
	for _, r := range res.References {
		if r.NodeID != nil && r.NodeID.NodeID != nil && r.NodeID.NamespaceURI == "" && r.NodeID.ServerIndex == 0 {
			out = append(out, r)
		}
	}
	return out
}

// child returns the reference to the hierarchical child of n with the
// BrowseName name in the AC namespace.
func (c *Connections) child(n *ua.NodeID, name string) *ua.ReferenceDescription {
	return c.childIn(n, c.ns.AC, name)
}

// childIn returns the reference to the hierarchical child of n with the
// BrowseName name in the namespace ns.
func (c *Connections) childIn(n *ua.NodeID, ns uint16, name string) *ua.ReferenceDescription {
	for _, r := range c.children(n, id.HierarchicalReferences) {
		if r.BrowseName != nil && r.BrowseName.Name == name && r.BrowseName.NamespaceIndex == ns {
			return r
		}
	}
	return nil
}

// diChild is childID for a child with a BrowseName in the DI namespace.
func (c *Connections) diChild(n *ua.NodeID, name string) *ua.NodeID {
	if c.ns.DI == 0 {
		return nil
	}
	if r := c.childIn(n, c.ns.DI, name); r != nil {
		return r.NodeID.NodeID
	}
	return nil
}

// childID is child as a NodeId, nil if n has no such child.
func (c *Connections) childID(n *ua.NodeID, name string) *ua.NodeID {
	if r := c.child(n, name); r != nil {
		return r.NodeID.NodeID
	}
	return nil
}

// typeOf returns the TypeDefinition of n.
func (c *Connections) typeOf(n *ua.NodeID) *ua.NodeID {
	for _, r := range c.children(n, id.HasTypeDefinition) {
		return r.NodeID.NodeID
	}
	return nil
}

// isA reports whether n is an instance of the AC type typ or a subtype.
func (c *Connections) isA(n *ua.NodeID, typ uint32) bool {
	return c.isSubtype(c.typeOf(n), ua.NewNumericNodeID(c.ns.AC, typ))
}

// isSubtype reports whether t is base or a subtype of it.
func (c *Connections) isSubtype(t, base *ua.NodeID) bool {
	for range 64 { // a type hierarchy deeper than this is broken
		if t == nil {
			return false
		}
		if t.Equal(base) {
			return true
		}
		var super *ua.NodeID
		for _, r := range c.browse(t, ua.NewNumericNodeID(0, id.HasSubtype), ua.BrowseDirectionInverse) {
			super = r.NodeID.NodeID
		}
		t = super
	}
	return false
}

// node returns the node n of the server, nil for a nil n or a node the
// server does not have.
func (c *Connections) node(n *ua.NodeID) *server.Node {
	if n == nil {
		return nil
	}
	return c.srv.Node(n)
}

// value returns the value of the Variable n, nil if it has none.
func (c *Connections) value(n *ua.NodeID) *ua.Variant {
	node := c.node(n)
	if node == nil {
		return nil
	}
	dv := node.Value()
	if dv == nil || dv.Status != ua.StatusOK {
		return nil
	}
	return dv.Value
}

// functionalEntities returns the FunctionalEntities of ac with their
// SubFunctionalEntities.
func (c *Connections) functionalEntities(ac *automationComponent) []*ua.NodeID {
	var out []*ua.NodeID
	seen := map[string]bool{}
	var walk func(n *ua.NodeID, depth int)
	walk = func(n *ua.NodeID, depth int) {
		if depth > 16 {
			return
		}
		for _, r := range c.children(n, id.HierarchicalReferences) {
			x := r.NodeID.NodeID
			if seen[x.String()] || !c.isA(x, fxacid.FunctionalEntityType) {
				continue
			}
			seen[x.String()] = true
			out = append(out, x)
			walk(x, depth+1)
		}
	}
	walk(ac.feFolder, 0)
	return out
}

// below collects the Variables in the hierarchy below n (Organizes,
// HasComponent, ...), at most 4096.
func (c *Connections) below(n *ua.NodeID, into map[string]bool) {
	var walk func(n *ua.NodeID, depth int)
	walk = func(n *ua.NodeID, depth int) {
		if n == nil || depth > 16 || len(into) >= 4096 {
			return
		}
		for _, r := range c.children(n, id.HierarchicalReferences) {
			x := r.NodeID.NodeID
			if into[x.String()] {
				continue
			}
			if r.NodeClass == ua.NodeClassVariable {
				into[x.String()] = true
			}
			walk(x, depth+1)
		}
	}
	walk(n, 0)
}

// feScope returns fe and its SubFunctionalEntities.
func (c *Connections) feScope(fe *ua.NodeID) []*ua.NodeID {
	out := []*ua.NodeID{fe}
	seen := map[string]bool{fe.String(): true}
	for i := 0; i < len(out) && i < 256; i++ {
		for _, r := range c.children(out[i], id.HierarchicalReferences) {
			x := r.NodeID.NodeID
			if !seen[x.String()] && c.isA(x, fxacid.FunctionalEntityType) {
				seen[x.String()] = true
				out = append(out, x)
			}
		}
	}
	return out
}

// folderVariables returns the Variables in the folder name (InputData,
// OutputData, ConfigurationData) of fe and its SubFunctionalEntities.
func (c *Connections) folderVariables(fe *ua.NodeID, name string) map[string]bool {
	vars := map[string]bool{}
	for _, x := range c.feScope(fe) {
		c.below(c.childID(x, name), vars)
	}
	return vars
}

// newNodeID returns a NodeId for a new node in the namespace ns.
func (c *Connections) newNodeID(ns uint16) *ua.NodeID {
	for {
		c.mu.Lock()
		c.nextID++
		n := ua.NewStringNodeID(ns, fmt.Sprintf("uafx-ce-%d", c.nextID))
		c.mu.Unlock()
		// A NodeId a persistent record holds is not taken (design §4.7).
		if c.node(n) == nil && (c.pers == nil || !c.pers.reserved(n, nil, "")) {
			return n
		}
	}
}
