// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"crypto/rand"
	"expvar"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/internal/stats"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// FindServers returns the servers known to a server or discovery server.
func FindServers(ctx context.Context, endpoint string, opts ...Option) ([]*ua.ApplicationDescription, error) {
	opts = append(slices.Clip(opts), AutoReconnect(false), discoveryNoSecurity())
	c, err := NewClient(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	if err := c.Dial(ctx); err != nil {
		return nil, err
	}
	defer func() { _ = c.Close(ctx) }()
	res, err := c.FindServers(ctx)
	if err != nil {
		return nil, err
	}
	return res.Servers, nil
}

// FindServersOnNetwork returns the servers known to a server or discovery server. Unlike FindServers, this service is only implemented by discovery servers.
func FindServersOnNetwork(ctx context.Context, endpoint string, opts ...Option) ([]*ua.ServerOnNetwork, error) {
	opts = append(slices.Clip(opts), AutoReconnect(false), discoveryNoSecurity())
	c, err := NewClient(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	if err := c.Dial(ctx); err != nil {
		return nil, err
	}
	defer func() { _ = c.Close(ctx) }()
	res, err := c.FindServersOnNetwork(ctx)
	if err != nil {
		return nil, err
	}
	return res.Servers, nil
}

// GetEndpoints returns the available endpoint descriptions for the server.
//
// A client configured with [SecurityFromEndpoint] from one of the returned
// endpoints compares the whole list with the endpoints of its CreateSession
// response (see [DiscoveredEndpoints]).
func GetEndpoints(ctx context.Context, endpoint string, opts ...Option) ([]*ua.EndpointDescription, error) {
	opts = append(slices.Clip(opts), AutoReconnect(false), discoveryNoSecurity())
	c, err := NewClient(endpoint, opts...)
	if err != nil {
		return nil, err
	}
	if err := c.Dial(ctx); err != nil {
		return nil, err
	}
	defer func() { _ = c.Close(ctx) }()
	res, err := c.GetEndpoints(ctx)
	if err != nil {
		return nil, err
	}
	return res.Endpoints, nil
}

// Client is a high-level client for an OPC-UA server.
//
// It manages the full connection lifecycle: establishing a TCP connection
// via UACP, opening a secure channel (UASC) with encryption and signing,
// creating and activating a session, and managing subscriptions.
//
// The Client supports automatic reconnection when AutoReconnect is enabled.
// On connection loss it will attempt progressive recovery: recreating the
// secure channel, restoring or recreating the session, and transferring
// subscriptions.
//
// Create a Client with [NewClient] and connect with [Client.Connect].
// Always call [Client.Close] when done to release resources.
//
// The Client is safe for concurrent use from multiple goroutines.
type Client struct {
	// endpointURL is the endpoint URL the client connects to.
	endpointURL string

	// secq delivers the events of the ClientSecurityObserver, nil without
	// one.
	secq *secobs.Queue[ClientSecurityEvent]

	// cfg is the configuration for the client.
	cfg *Config

	// conn is the open connection
	connMu sync.Mutex
	conn   *uacp.Conn

	// activeEndpoint is the endpoint URL of the current connection if it
	// differs from endpointURL and ownListener is the reverse connect
	// listener the client opened for itself. See reverse.go. Guarded by
	// connMu.
	activeEndpoint string
	ownListener    *uacp.ReverseListener

	// sechan is the open secure channel.
	atomicSechan atomic.Value // *uasc.SecureChannel
	// peer is the PeerCertificate of the channel it names, recorded when
	// the client validated it (PeerCertificate).
	peer atomic.Pointer[channelPeer]
	// trustMu keeps SetTrustList from replacing the trust list between the
	// check of a server certificate and the recording of its result, and the
	// channel of opc.https it is for becoming that of the client.
	trustMu sync.RWMutex

	// decide runs the decisions of the UntrustedCertificateHandler, see
	// askUntrusted; created on first use.
	decideMu     sync.Mutex
	decide       *callback.Executor
	decideClosed bool

	// sechanErr receives the errors of the current secure channel. Every
	// secure channel gets its own channel (see Dial) so that an error of a
	// channel that has already been replaced cannot be mistaken for an error
	// of its successor. Guarded by connMu.
	sechanErr chan error

	// atomicSession is the active atomicSession.
	atomicSession atomic.Value // *Session

	// leaving is the session ActivateSession is replacing: from the moment
	// it is being closed, faults of its requests are those of a session
	// the client has left, although it is still the active one until the
	// new session is set.
	leaving atomic.Pointer[Session]

	// dyn is the registry of DataTypes read from the server for dynamic
	// decoding (client_datatypes.go), made once by dynamic().
	dynOnce sync.Once
	dyn     *dynamicTypes

	// subMux guards subs and pendingAcks.
	subMux sync.RWMutex

	// subs is the set of active subscriptions by id.
	subs map[uint32]*Subscription

	// subGen counts the subscriptions registered so far; a Publish fault
	// for a request sent before the last registration is stale (see
	// markSubscriptionsBrokenSince). Guarded by subMux.
	subGen uint64

	// pendingAcks contains the pending subscription acknowledgements
	// for all active subscriptions.
	pendingAcks []*ua.SubscriptionAcknowledgement

	// ackRetries counts how often an acknowledgement the server refused was
	// tried again. Guarded by subMux.
	ackRetries map[*ua.SubscriptionAcknowledgement]int

	// subCreating counts the CreateSubscription requests of Subscribe whose
	// subscription is not registered yet, and subCreatesLost those requests
	// that failed without telling whether the server created the
	// subscription. See createSubscription.
	subCreating    atomic.Int32
	subCreatesLost atomic.Int32

	// beforeRegister, set by a test, runs in recreateCreate with subMux
	// held, before the recreated subscription is registered.
	beforeRegister func()

	// namespacesOf is the session the cached NamespaceArray was read in.
	namespacesOf atomic.Pointer[Session]

	// registered are the NodeIds RegisterNodes returned in place of others,
	// by their text. Guarded by registeredMu.
	registered   map[string]registeredNode
	registeredMu sync.Mutex

	// lastPublishResponse is when the last Publish response arrived (unix
	// nanoseconds), see markSilentSubscriptions.
	lastPublishResponse atomic.Int64

	// lastSessionRequest is when the client last sent a request in its
	// session (since keepAliveEpoch), see keepAliveStep.
	lastSessionRequest atomic.Int64

	// openKeepAlives is how many keep-alives have no response yet.
	openKeepAlives atomic.Int32

	// pausech pauses the subscription publish loop
	pausech chan struct{}

	// resumech resumes subscription publish loop
	resumech chan struct{}

	// publishPaused is the desired state of the publish loop and publishGen
	// counts how often it was resumed. See setPublishPaused.
	publishMu         sync.Mutex
	publishPaused     bool
	publishRecovering bool
	publishGen        uint64

	// publishOutstanding counts the Publish requests sent and not answered
	// yet, publishLimit the bound a server set by answering
	// Bad_TooManyPublishRequests in its session. See publishRequestTarget.
	publishOutstanding atomic.Int32
	publishLimit       atomic.Pointer[sessionPublishLimit]
	// publishFaults counts the Publish requests in a row that failed
	// without a pause of the publish loop.
	publishFaults atomic.Uint32
	// subRecoveries counts the recoveries in a row that the server asked for
	// by answering a Publish request with Bad_SubscriptionIdInvalid, without
	// a Publish request that succeeded in between. See paceSubscriptionRecovery.
	subRecoveries atomic.Uint32

	// subRecoverCh wakes the connection monitor when a subscription was
	// found to have ended on the server while the connection is fine. See
	// recoverBrokenSubscriptions.
	subRecoverCh chan struct{}

	// deliverMu serialises the delivery of live PublishResponses with the
	// republishing done during a connection recovery.
	deliverMu sync.Mutex

	// deliveries are the delivery queues of the subscriptions whose
	// goroutine was started, and deliveryClosed is set by Close: no more
	// are started. Guarded by deliveryMu. See startDelivery.
	deliveryMu     sync.Mutex
	deliveries     map[*deliveryQueue]struct{}
	deliveryClosed bool

	// gaps are the gaps in sequence numbers being filled, by subscription.
	// Guarded by deliverMu.
	gaps map[uint32]*subscriptionGap

	// receivedMu guards received, the Publish responses received and not
	// processed yet, in the order they were received. It is held for moments
	// only: the secure channel takes it as it receives a response.
	receivedMu sync.Mutex
	received   []*receivedPublish

	// mctx is the context of the connection monitor and the publish loop;
	// mcancel stops them. Both are created with the client so that Close and
	// Connect can be called concurrently.
	mctx    context.Context
	mcancel func()

	// monitorDone is closed when the connection monitor has stopped;
	// monitorStarted tells whether it was ever started, closeDone that Close
	// has finished. See Close. The monitor runs no handler of the
	// application: they run on the observer.
	monitorDone    chan struct{}
	monitorStarted atomic.Bool
	closeDone      atomic.Bool

	// timeout for sending PublishRequests
	atomicPublishTimeout atomic.Value // time.Duration

	// atomicState of the client
	atomicState atomic.Value // ConnState

	// stateCh is an optional channel for connection state changes. May be nil.
	stateCh chan<- ConnState

	// stateFunc is an optional func for connection state changes. May be nil.
	stateFunc func(ConnState)

	// obs runs stateFunc, stateCh, recoveryFunc and the handler of
	// MonitorServerState on a goroutine of its own; observerStop, closed by
	// Close once it delivered Closed, ends a send to stateCh that nobody
	// receives.
	obs          *observer
	observerStop chan struct{}
	stopObserver sync.Once

	// recoveryFunc is an optional func called after each subscription recovery
	// attempt during automatic reconnect. May be nil.
	recoveryFunc func(SubscriptionRecoveryEvent)

	// list of cached atomicNamespaces on the server
	atomicNamespaces atomic.Value // []string

	// userMu guards resumeUser, and Session.user of the client's session
	// against the loss of that session (setUser, dropSession).
	userMu sync.Mutex
	// resumeUser is the identity that Impersonate gave the session the
	// client has lost; a recovery creates the next session with it.
	resumeUser *sessionUser

	// renewTokens is closed when Impersonate brings the first
	// IssuedTokenSource: the token renewal waits for it.
	renewTokens     chan struct{}
	renewTokensOnce sync.Once

	// monitorOnce ensures only one connection monitor is running
	monitorOnce sync.Once

	// opLimits are the OperationLimits of the server, read in the session
	// they name. See operationLimits.
	opLimits atomic.Pointer[sessionOperationLimits]

	// discoveredEndpoints is the endpoint list the client selected its
	// endpoint from (DiscoveredEndpoints, or the GetEndpoints response of
	// the endpoint given to SecurityFromEndpoint); CreateSession compares it
	// with the endpoints of its response. Nil when the client does not know
	// the list or InsecureSkipDiscoveredEndpointsCheck is set.
	discoveredEndpoints atomic.Pointer[endpointList]

	// serverStates are the states of the server read for the connection
	// monitor (MonitorServerState). serverState is the last one it saw and
	// returnAt when the server is expected back (WaitForEstimatedReturnTime),
	// pause what holds back its reconnect; only the monitor uses these.
	serverStates chan serverStateRead
	serverState  ua.ServerState
	returnAt     time.Time
	pause        reconnectPause

	// trusted is set while the client connects with security information it
	// fetched again after a security failure and no CreateSession has
	// verified (useRefetched): what to go back to. Only the monitor uses it.
	trusted *securityInfo
}

// NewClient creates a new Client.
//
// When no options are provided the new client is created from
// DefaultClientConfig() and DefaultSessionConfig(). If no authentication method
// is configured, a UserIdentityToken for anonymous authentication will be set.
// See #Client.CreateSession for details.
//
// To modify configuration you can provide any number of Options as opts. See
// #Option for details.
//
// https://godoc.org/github.com/otfabric/go-opcua#Option
func NewClient(endpoint string, opts ...Option) (*Client, error) {
	cfg, err := ApplyConfig(opts...)
	if err != nil {
		return nil, err
	}
	if err := cfg.applyDefaultCertificate(); err != nil {
		return nil, err
	}
	if err := cfg.applyIssuers(); err != nil {
		return nil, err
	}
	if err := cfg.checkMessageSecurity(endpoint); err != nil {
		return nil, err
	}
	if err := cfg.checkObsoletePolicies(); err != nil {
		return nil, err
	}
	// Propagate logger to sub-components.
	cfg.dialer.Logger = cfg.logger.Slog()
	cfg.sechan.Logger = cfg.logger.Slog()

	mctx, mcancel := context.WithCancel(context.Background())
	c := Client{
		endpointURL:  endpoint,
		cfg:          cfg,
		mctx:         mctx,
		mcancel:      mcancel,
		monitorDone:  make(chan struct{}),
		subRecoverCh: make(chan struct{}, 1),
		serverStates: make(chan serverStateRead),
		renewTokens:  make(chan struct{}),
		sechanErr:    make(chan error, 1),
		gaps:         make(map[uint32]*subscriptionGap),
		subs:         make(map[uint32]*Subscription),
		pendingAcks:  make([]*ua.SubscriptionAcknowledgement, 0),
		ackRetries:   make(map[*ua.SubscriptionAcknowledgement]int),
		pausech:      make(chan struct{}, 2),
		resumech:     make(chan struct{}, 2),
		stateCh:      cfg.stateCh,
		stateFunc:    cfg.stateFunc,
		recoveryFunc: cfg.recoveryFunc,
		observerStop: make(chan struct{}),
	}
	c.obs = newObserver(&c)
	// The certificate of the server is validated again whenever the
	// SecurityToken is renewed (OPC 10000-4 §6.1.7).
	cfg.sechan.RenewalCertificateValidator = func(der []byte) error { return c.recheckPeer(c.mctx, der) }
	cfg.sechan.JSONEncodings = jsonEncodings{&c}
	if cfg.dynamicTypes {
		cfg.sechan.JSONTypes = c.jsonTypes
	}
	c.startSecurityObserver()
	c.pauseSubscriptions(context.Background())
	c.setPublishTimeout(uasc.MaxTimeout)
	// cannot use setState here since it would trigger the stateCh
	c.atomicState.Store(Closed)
	c.setSecureChannel(nil)
	c.setSession(nil)
	c.setNamespaces([]string{})
	if !cfg.skipDiscoveredEndpoints {
		l := cfg.discoveredEndpoints
		if l == nil {
			l = discoveredList(cfg.discoveredEndpoint)
		}
		if l != nil {
			c.discoveredEndpoints.Store(&l)
		}
	}
	return &c, nil
}

// reconnectAction is a list of actions for the client reconnection logic.
type reconnectAction uint8

const (
	none reconnectAction = iota // no reconnection action

	leaveServer           // close the session of a server that shuts down
	createSecureChannel   // recreate secure channel action
	restoreSession        // ask the server to repair session
	recreateSession       // ask the client to repair session
	restoreSubscriptions  // republish or recreate subscriptions
	transferSubscriptions // move subscriptions from one session to another
	abortReconnect        // the reconnecting is not possible
)

// Connect establishes a secure channel and creates a new session.
//
// It performs the full OPC-UA connection sequence:
//  1. Opens a TCP connection to the server (UACP)
//  2. Opens a secure channel with the configured security policy
//  3. Creates a session with the configured parameters
//  4. Activates the session with the configured authentication
//
// If AutoReconnect is enabled, Connect also starts a background goroutine
// that monitors the connection and attempts recovery on failure.
//
// Connect must be called exactly once. Call [Client.Close] to disconnect.
//
// A function of the application that Connect calls and that ends the
// goroutine of the caller (runtime.Goexit) leaves nothing open: the client
// is closed as with [Client.Close].
func (c *Client) Connect(ctx context.Context) error {
	returned := false
	defer c.connectExited(&returned)
	err := c.connect(ctx)
	// The state handler has seen the state Connect leaves the client in
	// when it returns, unless ctx ended first.
	c.drainObserver(ctx)
	returned = true
	return err
}

// connectExited closes the client when Connect did not return.
func (c *Client) connectExited(returned *bool) {
	if *returned {
		return
	}
	c.cfg.logger.Error("connect did not return, closing the client", "error", errors.ErrCallbackExited)
	_ = c.Close(context.Background())
}

func (c *Client) connect(ctx context.Context) error {
	// During reconnection the secure channel is temporarily nil. This check
	// is safe because Connect is only called by the user (never by the
	// reconnect loop), so SecureChannel being nil here means first connect.
	if c.SecureChannel() != nil {
		return errors.ErrAlreadyConnected
	}

	c.setState(Connecting)
	if err := c.Dial(ctx); err != nil {
		stats.RecordError(err)
		// nothing was established: do not leave the state at Connecting
		c.setState(Closed)

		return err
	}

	// Before CreateSession: a source that takes its time must not cost the
	// session, which the server closes when it is not activated.
	token, err := c.sessionToken(ctx, c.cfg.tokenSource)
	if err != nil {
		_ = c.Close(ctx)
		stats.RecordError(err)

		return err
	}

	s, err := c.CreateSession(ctx, c.cfg.session)
	if err != nil {
		_ = c.Close(ctx)
		stats.RecordError(err)

		return err
	}

	if _, err := c.activateSessionWith(ctx, s, nil, token); err != nil {
		c.discardSession(s)
		_ = c.Close(ctx)
		stats.RecordError(err)

		return err
	}
	c.setState(Connected)

	// Update the client's namespace table from the server, before the
	// connection monitor starts: its reads of the server state could
	// otherwise leave the session while Connect still reads in it.
	// See https://github.com/otfabric/go-opcua/pull/512 for discussion.
	if !c.cfg.skipNamespaceUpdate {
		if err := c.UpdateNamespaces(ctx); err != nil {
			_ = c.Close(ctx)
			stats.RecordError(err)

			return err
		}
	}

	c.monitorOnce.Do(func() {
		c.monitorStarted.Store(true)
		go c.monitor(c.mctx)
		go c.monitorSubscriptions(c.mctx)
	})

	// Close may have run while the connection was being established. It
	// could then not see (and close) what Connect has set up since, so
	// tear it down here instead of returning a client that looks connected.
	if c.mctx.Err() != nil {
		_ = c.Close(ctx)
		return ua.StatusBadConnectionClosed
	}

	return nil
}

// monitor manages connection alteration.
func (c *Client) monitor(ctx context.Context) {
	c.cfg.logger.Debug("monitor: start")
	defer c.cfg.logger.Debug("monitor: done")

	// Runs last: Close waits for it.
	defer close(c.monitorDone)
	defer c.mcancel()
	defer c.setState(Closed)
	// Before Closed is reported: a monitor that did not return closes the
	// connection.
	returned := false
	defer c.monitorExited(&returned)
	defer func() {
		// Close normally waits for the monitor to stop before it closes the
		// session and the secure channel. It cannot wait when it is called
		// from a handler the monitor itself is running; a secure channel
		// that a reconnect attempt installs after such a Close has finished
		// would stay open forever, so close it here.
		if !c.closeDone.Load() {
			return
		}
		if sc := c.SecureChannel(); sc != nil {
			_ = sc.Close()
			c.setSecureChannel(nil)
		}
	}()
	// The session keep-alive, the reads of the server state and the renewal
	// of the issued token stop first, before the monitor is done.
	defer c.startKeepAlive(ctx)()
	defer c.startServerStateReads(ctx)()
	defer c.startTokenRenewal(ctx)()

	c.monitorConnection(ctx)
	returned = true
}

// monitorConnection watches the connection and recovers it, until ctx is
// done or the client gives up.
func (c *Client) monitorConnection(ctx context.Context) {
	// retryBroken fires when subscriptions that could not be recreated are
	// to be tried again. A recreation can fail although the connection is
	// fine (a request that timed out on a busy server, for example); without
	// another attempt the subscription would stay without its monitored
	// items, silently, until the connection is lost the next time.
	var retryBroken <-chan time.Time
	armRetry := func() {
		retryBroken = nil
		if !c.cfg.sechan.AutoReconnect || ctx.Err() != nil {
			return
		}
		if _, broken := c.partitionSubscriptions(); len(broken) > 0 {
			retryBroken = time.After(c.cfg.sechan.ReconnectInterval)
		}
	}

	// silence is the clock of the check for subscriptions the server has
	// stopped serving, see markSilentSubscriptions.
	var silence <-chan time.Time
	if c.cfg.sechan.AutoReconnect {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		silence = t.C
	}

	var (
		action  reconnectAction
		refetch bool // fetch the certificate of the server before the next Dial
	)
	for {
		select {
		case <-ctx.Done():
			return

		case <-silence:
			if c.State() == Connected && c.markSilentSubscriptions() > 0 {
				c.recoverBrokenSubscriptions(ctx)
				armRetry()
			}

		case r := <-c.serverStates:
			c.serverStateChanged(ctx, r)

		case <-c.subRecoverCh:
			c.recoverBrokenSubscriptions(ctx)
			armRetry()

		case <-retryBroken:
			c.recoverBrokenSubscriptions(ctx)
			armRetry()

		case err, ok := <-c.secureChannelErrors():
			stats.RecordError(err)

			// return if channel or connection is closed
			if !ok || errors.Is(err, io.EOF) && c.State() == Closed {
				c.cfg.logger.Debug("monitor: closed")
				return
			}

			// A fault of a request sent in a session the client has left
			// (the application activated another one, or a reconnect
			// replaced it) says nothing about the session it uses now.
			var fault *uasc.RequestFault
			if errors.As(err, &fault) && c.leftSession(fault.AuthToken) {
				c.cfg.logger.Debug("monitor: fault of a session the client has left, ignoring", "error", err)
				continue
			}

			// tell the handler the connection is disconnected
			c.setState(Disconnected)
			c.cfg.logger.Debug("monitor: disconnected")

			if !c.cfg.sechan.AutoReconnect {
				c.cfg.logger.Debug("monitor: auto-reconnect disabled")
				if errors.Is(err, errServerShutdown) {
					c.leaveServerForGood(ctx)
				}
				return
			}

			c.cfg.logger.Debug("monitor: auto-reconnecting")

			c.pauseUntilReturn()
			switch {
			case errors.Is(err, errServerShutdown):
				// the server shuts down
				action = leaveServer

			case errors.Is(err, io.EOF):
				// the connection has been closed
				action = createSecureChannel

			case errors.Is(err, syscall.ECONNREFUSED):
				// the connection has been refused by the server
				action = abortReconnect

			case errors.Is(err, ua.StatusBadSecureChannelIDInvalid):
				// the secure channel has been rejected by the server
				action = createSecureChannel

			case errors.Is(err, ua.StatusBadSessionIDInvalid):
				// the session has been rejected by the server
				action = recreateSession

			case errors.Is(err, ua.StatusBadSubscriptionIDInvalid):
				// the subscription has been rejected by the server
				action = transferSubscriptions
				if !c.paceSubscriptionRecovery(ctx) {
					return
				}

			default:
				// Unknown error has occurred, or a security failure: the
				// server may have a new certificate.
				refetch = c.refetchAfter(err)
				action = createSecureChannel
			}

			// Hold the publish loop for the whole recovery. Missed notifications
			// are republished below, and a live PublishResponse delivered at
			// the same time would break their order.
			c.setPublishRecovering(true)

			var (
				subsToRepublish []uint32                         // subscription ids for which to send republish requests
				subsToRecreate  []uint32                         // subscription ids which need to be recreated as new subscriptions
				rec             recovery                         // what outlasts another loss of the connection
				activeSubs      int                              // number of active subscriptions to resume/recreate
				fullDelay       = c.cfg.sechan.ReconnectInterval // wait after Bad_TooManySessions
			)

			for action != none {

				select {
				case <-ctx.Done():
					return

				default:
					switch action {

					case none:
						// no action needed

					case leaveServer:
						c.cfg.logger.Debug("monitor: action: leaveServer")
						c.leaveServer(ctx, false)
						action = createSecureChannel

					case createSecureChannel:
						c.cfg.logger.Debug("monitor: action: createSecureChannel")

						// recreate a secure channel by brute forcing
						// a reconnection to the server

						// Close the previous secure channel. The secure channel owns
						// the underlying UACP connection so closing it is sufficient.
						// Only close the raw connection as a fallback when no secure
						// channel exists.
						if sc := c.SecureChannel(); sc != nil {
							_ = sc.Close()
							c.setSecureChannel(nil)
						} else {
							c.connMu.Lock()
							if c.conn != nil {
								_ = c.conn.Close()
							}
							c.connMu.Unlock()
						}

						c.setState(Reconnecting)

						// Not while the server shuts down, nor before it is
						// expected back.
						if !c.waitPause(ctx) {
							return
						}

						c.cfg.logger.Debug("monitor: trying to recreate secure channel")
						for {
							c.dropCandidate()
							if refetch {
								c.refetchServerCertificate(ctx)
							}
							if err := c.Dial(ctx); err != nil {
								refetch = c.refetchAfter(err)
								select {
								case <-ctx.Done():
									return
								case <-time.After(c.retryInterval()):
									c.cfg.logger.Debug("monitor: trying to recreate secure channel")
									continue
								}
							}
							break
						}
						c.cfg.logger.Debug("monitor: secure channel recreated")
						refetch = false
						action = restoreSession

					case restoreSession:
						c.cfg.logger.Debug("monitor: action: restoreSession")

						c.setState(Reconnecting)

						s := c.Session()
						if s == nil {
							c.cfg.logger.Debug("monitor: no session to restore")
							action = recreateSession
							continue
						}
						// What activates a session is for the certificate
						// the server had when it created it. A server that
						// has another one now gets a new session.
						if sc := c.SecureChannel(); sc != nil && !sentChannelCertificate(sc, s.serverCertificate) {
							c.cfg.logger.Debug("monitor: the server has another certificate than the session")
							action = recreateSession
							continue
						}

						// A token source that fails says nothing about the
						// session.
						user := s.user.Load()
						token, err := c.backgroundToken(ctx, s.source(user))
						if err != nil {
							c.cfg.logger.Debug("monitor: no issued token to restore the session with", "error", err)
							c.waitReconnectInterval(ctx)
							continue
						}

						c.cfg.logger.Debug("monitor: trying to restore session")
						if _, err := c.activateSessionWith(ctx, s, user, token); err != nil {
							if errors.Is(err, errUserChanged) {
								c.cfg.logger.Debug("monitor: the identity of the session changed meanwhile")
								continue
							}
							if rec.activationInterrupted(ctx, err) {
								c.cfg.logger.Debug("monitor: restore session interrupted, starting over", "error", err)
								action = c.retryReconnect(ctx)
								continue
							}
							c.cfg.logger.Debug("monitor: restore session failed", "error", err)
							action = recreateSession
							continue
						}
						rec.activateAttempts = 0
						c.cfg.logger.Debug("monitor: session restored")

						c.cfg.logger.Debug("monitor: trying to update namespaces")
						if !c.cfg.skipNamespaceUpdate {
							if err := c.UpdateNamespaces(ctx); err != nil {
								c.cfg.logger.Debug("monitor: updating namespaces failed", "error", err)
								action = c.retryReconnect(ctx)
								continue
							}
						}
						c.cfg.logger.Debug("monitor: namespaces updated")

						// The connection was lost again after the session was
						// replaced and before the server answered
						// TransferSubscriptions: the subscriptions may still
						// belong to the previous session.
						if rec.transfer {
							action = transferSubscriptions
							continue
						}

						// The session survived, and with it its subscriptions.
						// Fetch the notifications that were sent while the
						// connection was down and resume publishing.
						subsToRepublish, subsToRecreate = c.partitionSubscriptions()

						action = restoreSubscriptions

					case recreateSession:
						c.cfg.logger.Debug("monitor: action: recreateSession")

						c.setState(Reconnecting)

						// The client gives up on its session. Close it if the
						// server still has it, or it occupies a place there
						// until it times out; a server cannot tell that a
						// session on a transport without connections (opc.https,
						// opc.wss with UA JSON) was abandoned. Its
						// subscriptions stay for the transfer below
						// (Part 4 §5.7.4).
						if old := c.Session(); old != nil {
							c.abandonSession(old)
							c.dropSession(old)
						}
						rec.transfer = true

						user := c.lostUser()
						token, err := c.backgroundToken(ctx, c.sourceOf(user))
						if err != nil {
							c.cfg.logger.Debug("monitor: no issued token for a new session", "error", err)
							c.waitReconnectInterval(ctx)
							continue
						}

						c.cfg.logger.Debug("monitor: trying to recreate session")
						s, err := c.createSessionFor(ctx, user)
						if errors.Is(err, ua.StatusBadTooManySessions) {
							// The server is full. Ask again later, less often
							// each time, rather than adding to the load of a
							// server in trouble.
							c.cfg.logger.Debug("monitor: server has too many sessions", "retry_in", fullDelay)
							select {
							case <-ctx.Done():
								return
							case <-time.After(fullDelay):
							}
							fullDelay = nextFullDelay(fullDelay)
							action = createSecureChannel
							continue
						}
						if err != nil {
							c.cfg.logger.Debug("monitor: recreate session failed", "error", err)
							refetch = c.refetchAfter(err)
							action = c.retryReconnect(ctx)
							continue
						}
						fullDelay = c.cfg.sechan.ReconnectInterval
						c.keepCandidate()
						if _, err := c.activateSessionWith(ctx, s, user, token); err != nil {
							c.cfg.logger.Debug("monitor: reactivate session failed", "error", err)
							c.discardSession(s)
							action = c.retryReconnect(ctx)
							continue
						}
						c.cfg.logger.Debug("monitor: session recreated")

						if c.stillShutDown(ctx) {
							c.cfg.logger.Debug("monitor: the server still shuts down")
							action = leaveServer
							continue
						}

						c.cfg.logger.Debug("monitor: trying to update namespaces")
						if !c.cfg.skipNamespaceUpdate {
							if err := c.UpdateNamespaces(ctx); err != nil {
								c.cfg.logger.Debug("monitor: updating namespaces failed", "error", err)
								action = c.retryReconnect(ctx)
								continue
							}
						}
						c.cfg.logger.Debug("monitor: namespaces updated")

						action = transferSubscriptions

					case transferSubscriptions:
						c.cfg.logger.Debug("monitor: action: transferSubscriptions")

						// Subscriptions whose last recreation failed do not exist
						// on the server in a usable form; transferring them is
						// pointless, they have to be recreated.
						subIDs, broken := c.partitionSubscriptions()

						subsToRecreate = nil
						subsToRepublish = nil

						var (
							res *ua.TransferSubscriptionsResponse
							err error
						)
						if len(subIDs) > 0 {
							res, err = c.transferSubscriptions(ctx, subIDs)
						}
						if err != nil && c.recoveryInterrupted(ctx, err) {
							// Not an answer: the server may have transferred
							// the subscriptions or not.
							c.cfg.logger.Debug("monitor: transfer subscriptions interrupted, starting over", "error", err)
							rec.transfer = true
							c.transferInterrupted(&rec, subIDs, err)
							action = c.retryReconnect(ctx)
							continue
						}
						rec.transfer = false
						rec.available = map[uint32][]uint32{}
						rec.refused = nil
						switch {

						case len(subIDs) == 0:
							// nothing to transfer

						case errors.Is(err, ua.StatusBadServiceUnsupported):
							c.cfg.logger.Debug("monitor: transfer subscriptions not supported, recreating all subscriptions", "error", err)
							subsToRepublish = nil
							subsToRecreate = subIDs

						case err != nil:
							c.cfg.logger.Debug("monitor: transfer subscriptions failed, recreating all subscriptions", "error", err)
							subsToRepublish = nil
							subsToRecreate = subIDs

						default:
							for i, subID := range subIDs {
								// a subscription without a result was not transferred
								if i >= len(res.Results) || res.Results[i] == nil {
									subsToRecreate = append(subsToRecreate, subID)
									continue
								}
								transferResult := res.Results[i]
								// Bad_NothingToDo: "the Subscription is already owned by
								// the Session" (Part 4 §5.14.7.4), the answer to an
								// earlier request was lost.
								switch st := transferResult.StatusCode; {
								case st&0x80000000 != 0 && st != ua.StatusBadNothingToDo:
									// For instance Bad_UserAccessDenied, for an
									// anonymous user without message security.
									c.cfg.logger.Info("monitor: transfer subscription refused, recreating it", "sub_id", subID, "status", st)
									subsToRecreate = append(subsToRecreate, subID)
									rec.refuse(subID, st)

								default:
									subsToRepublish = append(subsToRepublish, subID)
									rec.available[subID] = transferResult.AvailableSequenceNumbers
								}
							}
						}
						subsToRecreate = append(subsToRecreate, broken...)

						action = restoreSubscriptions

					case restoreSubscriptions:
						c.cfg.logger.Debug("monitor: action: restoreSubscriptions")

						activeSubs = len(subsToRepublish)
						refused, ok := c.republishSubscriptions(ctx, &rec, subsToRepublish)
						if !ok {
							c.cfg.logger.Debug("monitor: connection or session lost while republishing, starting over")
							action = c.retryReconnect(ctx)
							continue
						}
						subsToRecreate = append(subsToRecreate, refused...)

						for _, subID := range subsToRecreate {
							missing, err := c.recreateSubscription(ctx, subID)
							if err != nil {
								c.cfg.logger.Debug("monitor: recreate subscriptions failed", "error", err)
								// The subscription stays registered so that the
								// next recovery tries again; its consumer knows.
								continue
							}
							c.notifyRecovery(recreatedEvent(subID, rec.recreatedDetail(subID), missing))
							activeSubs++
						}

						// Errors reported up to here belong to the recovery
						// itself (requests failing while the session was
						// being replaced) and are obsolete now.
						c.drainSecureChannelErrors()

						// The connection may have been lost again while the
						// recovery was in progress. Its error has just been
						// discarded, and the secure channel reports only
						// once, so check explicitly: declaring the client
						// Connected on a dead channel would leave it stuck
						// there for good.
						if c.secureChannelLost() {
							c.cfg.logger.Debug("monitor: connection lost during recovery, starting over")
							action = c.retryReconnect(ctx)
							continue
						}

						c.pause, c.returnAt = reconnectPause{}, time.Time{}
						c.setState(Connected)
						action = none

					case abortReconnect:
						c.cfg.logger.Debug("monitor: action: abortReconnect")

						c.cfg.logger.Warn("monitor: reconnection not recoverable")
						return
					}
				}
			}

			c.setPublishRecovering(false)

			switch {
			case activeSubs > 0 || len(c.SubscriptionIDs()) > 0:
				c.cfg.logger.Debug("monitor: resuming subscriptions", "count", activeSubs)
				c.touchSubscriptions()
				c.resumeSubscriptions(ctx)
				c.cfg.logger.Debug("monitor: resumed subscriptions", "count", activeSubs)
			default:
				c.cfg.logger.Debug("monitor: no subscriptions to resume")
			}
			armRetry()
		}
	}
}

// Dial establishes a secure channel.
func (c *Client) Dial(ctx context.Context) error {
	stats.Client().Add("Dial", 1)

	if c.SecureChannel() != nil {
		return errors.ErrAlreadyConnected
	}
	for _, p := range c.cfg.obsoletePolicies() {
		c.cfg.logger.Warn("using an obsolete security policy", "policy", p, "endpoint", c.endpointURL)
	}

	// connMu must not be held while dialing: the dial can take as long as
	// its timeout and Close needs the mutex.
	var (
		conn     *uacp.Conn
		endpoint = c.endpointURL
		err      error
	)
	switch {
	case c.cfg.reverse != nil:
		// reverse connect: wait for the server to connect to us
		conn, endpoint, err = c.acceptReverse(ctx)
	case ua.IsJSONTransportProfile(c.cfg.transportProfile):
		return c.dialJSON(ctx)
	case uasc.IsHTTPSEndpoint(c.endpointURL):
		return c.dialHTTPS(ctx)
	default:
		d := c.cfg.dialer
		if uacp.IsWebSocketEndpoint(c.endpointURL) && d.TLSConfig == nil && c.cfg.tlsConfig != nil {
			withTLS := *d
			withTLS.TLSConfig = c.cfg.tlsConfig
			d = &withTLS
		}
		conn, err = d.Dial(ctx, c.endpointURL)
	}
	if err != nil {
		return err
	}
	// The request to open the channel is encrypted for this certificate.
	if c.cfg.sechan.SecurityMode != ua.MessageSecurityModeNone && len(c.cfg.sechan.RemoteCertificate) == 0 {
		_ = conn.Close()
		return fmt.Errorf("%w: the server certificate is unknown, see SecurityFromEndpoint and RemoteCertificate", errors.ErrNoCertificate)
	}

	c.connMu.Lock()
	c.conn = conn
	c.activeEndpoint = endpoint
	c.connMu.Unlock()

	errCh := make(chan error, 1)
	sc, err := uasc.NewSecureChannel(endpoint, conn, c.cfg.sechan, errCh)
	if err != nil {
		_ = conn.Close()
		return err
	}

	if err := sc.Open(ctx); err != nil {
		c.observeChannelRefused(sc, err)
		// closing the secure channel also stops its dispatcher
		_ = sc.Close()
		_ = conn.Close()
		return err
	}
	if err := c.installChannel(ctx, sc, errCh); err != nil {
		_ = sc.Close()
		_ = conn.Close()
		c.setSecureChannel(nil)
		return err
	}
	return nil
}

// installChannel validates the server certificate configured with
// SecurityFromEndpoint or RemoteCertificate and makes sc the channel of the
// client. No request is sent on a channel whose server is not accepted: a
// client that reconnects still has its session. SetTrustList either changes the
// list before the check or finds sc to be the channel of the client.
func (c *Client) installChannel(ctx context.Context, sc *uasc.SecureChannel, errCh chan error) error {
	var verified bool
	return c.withTrustList(func() (err error) {
		verified, err = c.checkPeer(ctx)
		return err
	}, func() {
		c.recordPeer(sc, errCh, verified)
		c.connMu.Lock()
		c.sechanErr = errCh
		c.connMu.Unlock()
		c.setSecureChannel(sc)
	})
}

// dialHTTPS sets up the channel to an opc.https endpoint (Part 6 §7.4).
// Nothing goes over the network: HTTPS has no connection or secure
// conversation to establish, each request is posted on its own.
func (c *Client) dialHTTPS(ctx context.Context) error {
	errCh := make(chan error, 1)
	sc, err := uasc.NewHTTPSChannel(c.endpointURL, c.httpsClient(), c.cfg.sechan, errCh)
	if err != nil {
		return err
	}
	return c.useDirectChannel(ctx, sc, errCh)
}

// httpsClient returns the HTTP client of opc.https endpoints.
func (c *Client) httpsClient() *http.Client {
	if c.cfg.httpClient != nil {
		return c.cfg.httpClient
	}
	return uasc.NewHTTPSClient(c.cfg.tlsConfig)
}

// dialJSON sets up the channel to an endpoint with the transport profile
// https-uajson (Part 6 §7.4.5) or wss-uajson (Part 6 §7.5.2). As for HTTPS
// nothing goes over the network yet: the WebSockets of wss-uajson are
// opened by the requests that need them.
func (c *Client) dialJSON(ctx context.Context) error {
	profile := c.cfg.transportProfile
	scheme, _, _ := strings.Cut(c.endpointURL, "://")
	want := ua.TransportProfileScheme(profile)
	httpsAlias := want == uasc.SchemeHTTPS && strings.EqualFold(scheme, "https")
	if !strings.EqualFold(scheme, want) && !httpsAlias {
		return fmt.Errorf("%w: transport profile %s needs an %s endpoint, not %s", errors.ErrInvalidEndpoint, profile, want, c.endpointURL)
	}
	errCh := make(chan error, 1)
	var (
		sc  *uasc.SecureChannel
		err error
	)
	if profile == ua.TransportProfileHTTPSJSON {
		sc, err = uasc.NewHTTPSJSONChannel(c.endpointURL, c.httpsClient(), c.cfg.sechan, errCh)
	} else {
		d := c.cfg.dialer
		if d.TLSConfig == nil && c.cfg.tlsConfig != nil {
			withTLS := *d
			withTLS.TLSConfig = c.cfg.tlsConfig
			d = &withTLS
		}
		sc, err = uasc.NewWebSocketJSONChannel(c.endpointURL, d, c.cfg.sechan, errCh)
	}
	if err != nil {
		return err
	}
	// The NamespaceArray read on an earlier connection, until the session
	// reads it again.
	sc.SetNamespaces(c.Namespaces())
	return c.useDirectChannel(ctx, sc, errCh)
}

// useDirectChannel makes sc, a channel without UACP connection and secure
// conversation, the channel of the client.
func (c *Client) useDirectChannel(ctx context.Context, sc *uasc.SecureChannel, errCh chan error) error {
	if err := c.installDirectChannel(ctx, sc, errCh); err != nil {
		_ = sc.Close()
		return err
	}
	c.watchPeer(sc)
	return nil
}

// installDirectChannel checks the server certificates of sc and makes it the
// channel of the client. SetTrustList either changes the list before the
// checks or finds sc to be the channel of the client.
func (c *Client) installDirectChannel(ctx context.Context, sc *uasc.SecureChannel, errCh chan error) error {
	var verified bool
	var session sessionCheck
	return c.withTrustList(func() (err error) {
		if verified, err = c.checkPeer(ctx); err != nil {
			return err
		}
		session = c.checkSession(ctx)
		return nil
	}, func() {
		c.recordPeer(sc, errCh, verified)
		c.applySessionCheck(session, sc, errCh)
		c.connMu.Lock()
		c.conn = nil
		c.activeEndpoint = c.endpointURL
		c.sechanErr = errCh
		c.connMu.Unlock()
		c.setSecureChannel(sc)
	})
}

// useRefetchedEndpoints makes eps, the endpoints the client fetched again
// after a server certificate change, the list the next CreateSession is
// compared with, if the client compares one: they carry the server's new
// certificate. An empty answer keeps the list.
func (c *Client) useRefetchedEndpoints(eps []*ua.EndpointDescription) {
	if l := newEndpointList(eps); l != nil && c.discoveredEndpoints.Load() != nil {
		c.discoveredEndpoints.Store(&l)
	}
}

// refetchEndpoints asks the server for its endpoints on a connection of its
// own, the way the client itself connects.
func (c *Client) refetchEndpoints(ctx context.Context) ([]*ua.EndpointDescription, error) {
	opts, err := c.reverseOptions(ctx)
	if err != nil {
		return nil, err
	}
	return GetEndpoints(ctx, c.endpointURL, opts...)
}

// secureChannelErrors returns the channel on which the current secure channel
// reports its errors.
func (c *Client) secureChannelErrors() chan error {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	return c.sechanErr
}

// drainSecureChannelErrors discards the pending errors of the current secure
// channel.
func (c *Client) drainSecureChannelErrors() {
	ch := c.secureChannelErrors()
	for {
		select {
		case _, ok := <-ch:
			// The channel is never closed (see Close), but a closed one
			// would make this loop spin forever.
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// secureChannelLost reports whether the client has no secure channel or its
// connection is gone.
func (c *Client) secureChannelLost() bool {
	sc := c.SecureChannel()
	if sc == nil {
		return true
	}
	select {
	case <-sc.Disconnected():
		return true
	default:
		return false
	}
}

// retryReconnect waits for the reconnect interval and returns the action
// that starts the recovery over with a new secure channel. The wait keeps a
// recovery that fails immediately from spinning.
func (c *Client) retryReconnect(ctx context.Context) reconnectAction {
	c.waitReconnectInterval(ctx)
	return createSecureChannel
}

// waitReconnectInterval waits for the reconnect interval or the end of ctx.
func (c *Client) waitReconnectInterval(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(c.retryInterval()):
	}
}

// Close closes the session, secure channel, and underlying TCP connection.
//
// It attempts to gracefully close the session on the server, then closes the
// secure channel and connection. Errors during session close are ignored to
// ensure cleanup completes.
//
// Close is safe to call multiple times. After Close returns, the Client
// cannot be reused.
func (c *Client) Close(ctx context.Context) error {
	stats.Client().Add("Close", 1)

	// Stop the connection monitor and the publish loop first and wait until
	// the monitor is gone. As long as it runs, the reconnect logic reacts to
	// the session being closed below (requests of other goroutines fail
	// with BadSessionIdInvalid) by creating a new session, which nobody
	// would ever close, and may replace the secure channel behind our back.
	if c.mcancel != nil {
		c.mcancel()
	}
	c.waitForMonitor(ctx)
	// The delivery queues of the subscriptions end with the context of the
	// publish loop; their notifications are discarded.
	c.closeDeliveries(ctx)

	// try to close the session but ignore any error
	// so that we close the underlying channel and connection.
	_ = c.CloseSession(ctx)
	// Closed is reported below, once nothing is open any more.
	c.atomicState.Store(Closed)

	if sc := c.SecureChannel(); sc != nil {
		_ = sc.Close()
		c.setSecureChannel(nil)
	}

	// https://github.com/otfabric/go-opcua/pull/462
	//
	// do not close the c.sechanErr channel since it leads to
	// race conditions and it gets garbage collected anyway.
	// There is nothing we can do with this error while
	// shutting down the client so I think it is safe to ignore
	// them.

	// close the connection but ignore the error since there isn't
	// anything we can do about it anyway
	c.connMu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.connMu.Unlock()

	// stop listening for reverse connections
	c.closeReverseListener()

	c.closeDone.Store(true)

	// Last: Closed means that nothing is left open, and a state handler
	// that ends the goroutine (runtime.Goexit) skips nothing. The security
	// events are delivered then too.
	if c.cfg != nil {
		defer c.cfg.logger.Settle()
	}
	defer c.secq.Close()
	c.setState(Closed)
	// The handlers have seen Closed when Close returns, unless ctx ended
	// first; a send to the ConnStateChan that nobody receives ends then.
	c.drainObserver(ctx)
	c.closeDecisions(ctx)
	if c.observerStop != nil {
		c.stopObserver.Do(func() { close(c.observerStop) })
	}

	return nil
}

// waitForMonitor waits until the connection monitor has stopped, or ctx is
// done. It returns immediately if the monitor was never started. A handler
// of the application may call it: the monitor never waits for one.
func (c *Client) waitForMonitor(ctx context.Context) {
	if !c.monitorStarted.Load() {
		return
	}
	select {
	case <-c.monitorDone:
	case <-ctx.Done():
	}
}

// discardSession closes a session that was created on the server but could
// not be activated. Such a session is not the client's session, so nothing
// else would close it and it would occupy the server until its timeout
// expires. This is best effort and does not wait for the response.
func (c *Client) discardSession(s *Session) {
	sc := c.SecureChannel()
	if sc == nil || s == nil || s.resp == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.sechan.RequestTimeout)
	defer cancel()
	_ = sc.SendRequest(ctx, &ua.CloseSessionRequest{DeleteSubscriptions: true}, s.resp.AuthenticationToken, nil)
}

// abandonSession closes the session s that the client gives up on, keeping
// its subscriptions for a transfer to the next session (Part 4 §5.7.4). This
// is best effort: the server may have lost the session already.
func (c *Client) abandonSession(s *Session) {
	sc := c.SecureChannel()
	if sc == nil || s.resp == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.sechan.RequestTimeout)
	defer cancel()
	_ = sc.SendRequest(ctx, &ua.CloseSessionRequest{DeleteSubscriptions: false}, s.resp.AuthenticationToken, nil)
}

// maxFullDelay bounds the wait between the CreateSession requests of a
// client that a full server refuses (Bad_TooManySessions).
const maxFullDelay = 30 * time.Second

// nextFullDelay doubles the wait d after Bad_TooManySessions, up to
// maxFullDelay.
func nextFullDelay(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	if d >= maxFullDelay/2 {
		return maxFullDelay
	}
	return 2 * d
}

// State returns the current connection state.
func (c *Client) State() ConnState {
	return c.atomicState.Load().(ConnState)
}

// setState sets the state and queues it for the ConnStateHandler and the
// ConnStateChan. It does not wait for them.
func (c *Client) setState(s ConnState) {
	c.atomicState.Store(s)
	c.obs.push(observerEvent{state: &s})
	n := new(expvar.Int)
	n.Set(int64(s))
	stats.Client().Set("State", n)
}

// notifyRecovery queues a SubscriptionRecoveryEvent for the registered
// handler, if any. It does not wait for it.
func (c *Client) notifyRecovery(ev SubscriptionRecoveryEvent) {
	c.obs.push(observerEvent{recovery: &ev})
}

// Namespaces returns the currently cached list of namespaces.
func (c *Client) Namespaces() []string {
	return c.atomicNamespaces.Load().([]string)
}

func (c *Client) setNamespaces(ns []string) {
	c.atomicNamespaces.Store(ns)
	// The JSON encoding writes NodeIds with their namespace URI.
	if sc := c.SecureChannel(); sc != nil {
		sc.SetNamespaces(ns)
	}
}

func (c *Client) publishTimeout() time.Duration {
	return c.atomicPublishTimeout.Load().(time.Duration)
}

func (c *Client) setPublishTimeout(d time.Duration) {
	c.atomicPublishTimeout.Store(d)
}

// SecureChannel returns the active secure channel.
// During reconnect this value can change.
// Make sure to capture the value in a method before using it.
func (c *Client) SecureChannel() *uasc.SecureChannel {
	s, ok := c.atomicSechan.Load().(*uasc.SecureChannel)
	if !ok {
		return nil
	}
	return s
}

// PeerCertificate is the server certificate of a secure channel of a
// Client as the client checked it when it opened that channel.
type PeerCertificate struct {
	// Certificate is the DER certificate the channel was opened with:
	// the server proved it holds its private key by signing the
	// OpenSecureChannel response (OPC 10000-6 §6.7.4). Nil without
	// message security.
	Certificate []byte
	// SecurityMode and SecurityPolicyURI are those of the channel.
	SecurityMode      ua.MessageSecurityMode
	SecurityPolicyURI string
	// Verified: the client validated Certificate when it opened the
	// channel, renewed its SecurityToken or got a new trust list, whichever
	// came last (trust list, validity, key usage, OPC 10000-4 §6.1.3);
	// false with InsecureSkipVerify, for a certificate that is not trusted
	// but accepted (OnUntrustedCertificate), or without message security.
	Verified bool
	// ApplicationURI is the ApplicationUri the client verified the URI
	// SAN of Certificate against (OPC 10000-6 §6.2.2), from the endpoint
	// of SecurityFromEndpoint; empty when it checked none.
	ApplicationURI string
}

type channelPeer struct {
	sc   *uasc.SecureChannel
	errs chan error // on which sc reports its errors
	pc   PeerCertificate
}

// recordPeer records the PeerCertificate of sc, whose server certificate
// the client has just validated; verified tells whether against its trust
// list.
func (c *Client) recordPeer(sc *uasc.SecureChannel, errs chan error, verified bool) {
	c.peer.Store(&channelPeer{sc: sc, errs: errs, pc: c.peerCertificate(c.cfg.sechan.RemoteCertificate, verified)})
}

// peerCertificate is the PeerCertificate of a channel to a server with the
// certificate der.
func (c *Client) peerCertificate(der []byte, verified bool) PeerCertificate {
	pc := PeerCertificate{
		SecurityMode:      c.cfg.sechan.SecurityMode,
		SecurityPolicyURI: c.cfg.sechan.SecurityPolicyURI,
	}
	if pc.SecurityMode != ua.MessageSecurityModeNone && pc.SecurityMode != ua.MessageSecurityModeInvalid {
		pc.Certificate = slices.Clone(der)
		pc.Verified = verified && len(pc.Certificate) > 0
		if pc.Verified {
			pc.ApplicationURI = c.cfg.certValidator.serverApplicationURI
		}
	}
	return pc
}

// PeerCertificate returns the PeerCertificate of the active secure channel
// (SecureChannel), and false while there is none: before Connect, during a
// reconnect, after Close. A reconnect opens a new channel, validated anew,
// possibly with a new certificate of the server; read it again for each
// use.
func (c *Client) PeerCertificate() (PeerCertificate, bool) {
	p := c.peer.Load()
	sc := c.SecureChannel()
	if p == nil || sc == nil || p.sc != sc {
		return PeerCertificate{}, false
	}
	pc := p.pc
	pc.Certificate = slices.Clone(pc.Certificate)
	return pc, true
}

func (c *Client) setSecureChannel(sc *uasc.SecureChannel) {
	c.atomicSechan.Store(sc)
	stats.Client().Add("SecureChannel", 1)
}

// leftSession reports whether authToken is that of a session the client no
// longer uses. A nil token is a request outside any session.
func (c *Client) leftSession(authToken *ua.NodeID) bool {
	if authToken == nil {
		return false
	}
	if l := c.leaving.Load(); l != nil && l.resp.AuthenticationToken.Equal(authToken) {
		return true
	}
	s := c.Session()
	return s == nil || !s.resp.AuthenticationToken.Equal(authToken)
}

// Session returns the active session.
// During reconnect this value can change.
// Make sure to capture the value in a method before using it.
func (c *Client) Session() *Session {
	s, ok := c.atomicSession.Load().(*Session)
	if !ok {
		return nil
	}
	return s
}

func (c *Client) setSession(s *Session) {
	c.atomicSession.Store(s)
	if s != nil {
		c.leaving.CompareAndSwap(s, nil)
	}
	stats.Client().Add("Session", 1)
}

// Session is a OPC/UA session as described in Part 4, 5.7.
type Session struct {
	cfg *uasc.SessionConfig

	// obsID identifies the session in the security events
	// (ClientSecurityKeys.Session).
	obsID uint64

	// activation serializes the ActivateSession calls of the session: the
	// reconnect logic and the application can activate it at the same time,
	// and each activation uses the nonce and the ephemeral key the previous
	// one brought. It is held across the request, and waited for only as
	// long as the context of the activation allows.
	activation ctxGate

	// keyMu guards serverEphemeralKey and ephemeralKeyPolicy, which are
	// read outside an activation (lacksEphemeralKey).
	keyMu sync.Mutex

	// resp is the response to the CreateSession request which contains all
	// necessary parameters to activate the session.
	resp *ua.CreateSessionResponse

	// serverCertificate is the certificate used to generate the signatures for
	// the ActivateSessionRequest methods
	serverCertificate []byte

	// serverNonce is the secret nonce received from the server during Create and Activate
	// Session response. Used to generate the signatures for the ActivateSessionRequest
	// and User Authorization
	serverNonce []byte

	// clientNonce is the nonce sent in the CreateSession request. The channel
	// bound signatures of ActivateSession cover it.
	clientNonce []byte

	// serverEphemeralKey is the ephemeral public key the server handed out
	// most recently, for user identity tokens that are protected with an ECC
	// security policy. A key is used for one ActivateSession only; every
	// response brings the key for the next one.
	serverEphemeralKey []byte

	// revisedTimeout is the actual maximum time that a Session shall remain open without activity.
	revisedTimeout time.Duration

	// ephemeralKeyPolicy is the security policy of serverEphemeralKey.
	ephemeralKeyPolicy string

	// tokenSource is where the tokens of the session come from, nil without
	// an IssuedTokenSource. renewal is the token the session was activated
	// with and when to ask for the next one.
	tokenSource *tokenSource
	renewal     atomic.Pointer[tokenRenewal]

	// user is the identity that Impersonate gave the session, nil for the
	// one it was created with (cfg, tokenSource).
	user atomic.Pointer[sessionUser]
}

// RevisedTimeout return actual maximum time that a Session shall remain open without activity.
// This value is provided by the server in response to CreateSession.
func (s *Session) RevisedTimeout() time.Duration {
	return s.revisedTimeout
}

// SessionID returns the server-assigned session identifier.
func (s *Session) SessionID() *ua.NodeID {
	if s.resp == nil {
		return nil
	}
	return s.resp.SessionID
}

// ServerEndpoints returns the endpoints provided by the server during
// session creation.
func (s *Session) ServerEndpoints() []*ua.EndpointDescription {
	if s.resp == nil {
		return nil
	}
	return s.resp.ServerEndpoints
}

// MaxRequestMessageSize returns the maximum request message size negotiated
// during session creation.
func (s *Session) MaxRequestMessageSize() uint32 {
	if s.resp == nil {
		return 0
	}
	return s.resp.MaxRequestMessageSize
}

// CreateSession creates a new session which is not yet activated and not
// associated with the client. Call ActivateSession to both activate and
// associate the session with the client.
//
// If no UserIdentityToken is given explicitly before calling CreateSesion,
// it automatically sets anonymous identity token with the same PolicyID
// that the server sent in Create Session Response. The default PolicyID
// "Anonymous" wii be set if it's missing in response.
//
// See Part 4, 5.7.2.
func (c *Client) CreateSession(ctx context.Context, cfg *uasc.SessionConfig) (*Session, error) {
	sc := c.SecureChannel()
	if sc == nil {
		return nil, ua.StatusBadServerNotConnected
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	name := cfg.SessionName
	if name == "" {
		name = fmt.Sprintf("otfabric-opcua-%d", time.Now().UnixNano())
	}

	req := &ua.CreateSessionRequest{
		ClientDescription:       cfg.ClientDescription,
		EndpointURL:             c.endpoint(),
		SessionName:             name,
		ClientNonce:             nonce,
		ClientCertificate:       c.cfg.sechan.Certificate,
		RequestedSessionTimeout: float64(cfg.SessionTimeout / time.Millisecond),
	}

	// A user identity token that is protected with an ECC security policy
	// needs an ephemeral key of the server. Ask for it.
	if err := checkTokenPolicy(sc, cfg); err != nil {
		return nil, err
	}
	ecdhPolicy := ecdhPolicyFor(sc, cfg)
	if ecdhPolicy != "" {
		req.RequestHeader = &ua.RequestHeader{AdditionalHeader: uasc.NewECDHPolicyHeader(ecdhPolicy)}
	}

	var s *Session
	var mismatch *ua.NodeID // the token of a session to close
	// for the CreateSessionRequest the authToken is always nil.
	// use sc.SendRequest() to enforce this.
	err := sc.SendRequest(ctx, req, nil, func(v ua.Response) error {
		if hdr := v.Header(); hdr != nil && isBadStatus(hdr.ServiceResult) {
			c.observeRefused(SecurityEventSessionRefused, "CreateSession", sc, nil, hdr)
		}
		var res *ua.CreateSessionResponse
		if err := assign(v, &res); err != nil {
			return err
		}

		var serverSignature []byte
		if res.ServerSignature != nil {
			serverSignature = res.ServerSignature.Signature
		}
		err := sc.VerifyCreateSessionSignature(res.ServerCertificate, nonce, res.ServerNonce, serverSignature)
		if err != nil {
			return fmt.Errorf("opcua: verify session signature: %w", err)
		}

		// "For SecureChannels that use the ApplicationInstanceCertificate
		// the Client shall verify that this Certificate is the same as the
		// one it used to create the SecureChannel" (Part 4 §5.7.2.2).
		if !sentChannelCertificate(sc, res.ServerCertificate) {
			mismatch = res.AuthenticationToken
			return fmt.Errorf("opcua: the server certificate of CreateSession is not the one of the secure channel: %w", ua.StatusBadSecurityChecksFailed)
		}

		if err := checkServerNonce(sc, res.ServerNonce); err != nil {
			mismatch = res.AuthenticationToken
			return err
		}

		// Validate the server certificate from the CreateSession response.
		if err := c.checkSessionPeer(ctx, sc, res.ServerCertificate); err != nil {
			mismatch = res.AuthenticationToken
			return err
		}

		// "The Client shall check that the ApplicationUri specified in the
		// Server Certificate matches the ApplicationUri provided in the
		// EndpointDescription returned by the CreateSession response. If it
		// does not match, the Client shall close the Session" (Part 4
		// §5.7.2.1).
		if err := c.verifyServerApplicationURI(sc, res); err != nil {
			mismatch = res.AuthenticationToken
			return err
		}

		// "The Client shall verify this list with the list from a
		// DiscoveryEndpoint if it used a DiscoveryEndpoint to fetch the
		// EndpointDescriptions" (Part 4 §5.7.2.2): the endpoint the client
		// chose came over an unsecured channel, the response did not.
		if err := verifyServerEndpoints(c.cfg.discoveredEndpoint, sc, res.ServerEndpoints); err != nil {
			mismatch = res.AuthenticationToken
			return err
		}
		// The same for the whole list the endpoint was selected from, when
		// the client knows it: its endpoints of the transport profile of
		// the channel.
		if l := c.discoveredEndpoints.Load(); l != nil {
			if err := verifyEndpointList(*l, res.ServerEndpoints, c.channelTransport()); err != nil {
				mismatch = res.AuthenticationToken
				return err
			}
		}

		// Ensure we have a valid identity token that the server will accept before trying to activate a session
		if c.cfg.session.UserIdentityToken == nil {
			opt := AuthAnonymous()
			_ = opt(c.cfg) // cannot fail for AuthAnonymous
		}

		// For anonymous tokens without a PolicyID, look up the correct one
		// from the server's advertised user token policies. This handles
		// the common case where AuthAnonymous() was called explicitly
		// (e.g. via CLI --auth anonymous) which creates the token before
		// the server's endpoints are known.
		if tok, ok := c.cfg.session.UserIdentityToken.(*ua.AnonymousIdentityToken); ok && tok.PolicyID == "" {
			p := anonymousPolicyID(res.ServerEndpoints)
			tok.PolicyID = p
		}

		s = &Session{
			obsID:             clientSessionObsIDs.Add(1),
			cfg:               cfg,
			tokenSource:       c.tokenSourceOf(cfg),
			resp:              res,
			serverNonce:       res.ServerNonce,
			clientNonce:       nonce,
			serverCertificate: res.ServerCertificate,
			revisedTimeout:    time.Duration(res.RevisedSessionTimeout) * time.Millisecond,
		}

		if ecdhPolicy != "" {
			key, err := serverEphemeralKey(sc, ecdhPolicy, res.ResponseHeader, res.ServerCertificate)
			if err != nil {
				return fmt.Errorf("opcua: server ephemeral key: %w", err)
			}
			s.serverEphemeralKey, s.ephemeralKeyPolicy = key, ecdhPolicy
		}

		c.recordApplication(res.ServerCertificate)
		return nil
	})
	if mismatch != nil {
		// "the Client shall close the Session and report an error"
		// (Part 4 §5.7.2.2). Best effort: the error stands either way.
		_ = sc.SendRequest(ctx, &ua.CloseSessionRequest{DeleteSubscriptions: true}, mismatch, func(ua.Response) error { return nil })
	}
	return s, err
}

// verifyServerApplicationURI compares the ApplicationUri of the server
// certificate with the one of the endpoints of the CreateSession response
// that have the security policy and mode of the channel. A client that skips
// the validation of the server certificate skips this as well.
func (c *Client) verifyServerApplicationURI(sc *uasc.SecureChannel, res *ua.CreateSessionResponse) error {
	if sc.SecurityPolicyURI() == ua.SecurityPolicyURINone || c.cfg.certValidator.insecureSkipVerify {
		return nil
	}
	i := slices.IndexFunc(res.ServerEndpoints, func(ep *ua.EndpointDescription) bool {
		return ep != nil && ep.Server != nil && ep.SecurityPolicyURI == sc.SecurityPolicyURI() && ep.SecurityMode == sc.SecurityMode()
	})
	if i < 0 {
		return nil
	}
	uri := res.ServerEndpoints[i].Server.ApplicationURI
	cert, err := uapolicy.LeafCertificate(res.ServerCertificate)
	if err == nil && slices.ContainsFunc(cert.URIs, func(u *url.URL) bool { return u.String() == uri }) {
		return nil
	}
	return fmt.Errorf("opcua: the server certificate is not for the ApplicationUri %q of the endpoint of CreateSession: %w", uri, ua.StatusBadCertificateURIInvalid)
}

// verifyServerEndpoints compares the endpoint ep the client was configured
// with (SecurityFromEndpoint) with the endpoints of the CreateSession
// response. It compares the fields Part 4 §5.7.2.2 recommends a server to
// return, apart from the endpoint URL, which the client may have reached
// under another name: the application URI, security mode, security policy,
// user token policies, transport profile and security level. The endpoint is
// compared only if the channel uses its security policy and mode.
func verifyServerEndpoints(ep *ua.EndpointDescription, sc *uasc.SecureChannel, server []*ua.EndpointDescription) error {
	if ep == nil || sc == nil || ep.SecurityPolicyURI != sc.SecurityPolicyURI() || ep.SecurityMode != sc.SecurityMode() {
		return nil
	}
	for _, se := range server {
		if sameEndpointSecurity(ep, se) {
			return nil
		}
	}
	return fmt.Errorf("opcua: the server endpoints of CreateSession do not contain the selected endpoint (%s, %s): %w",
		ep.SecurityPolicyURI, ep.SecurityMode, ua.StatusBadSecurityChecksFailed)
}

// channelTransport returns the transport profile of the client's channel:
// the one of the endpoint it connects to, or else the one its URL implies.
// The endpoints of a client that dials a URL it cannot serve never reach
// CreateSession; UA TCP stands for that case.
func (c *Client) channelTransport() string {
	if p := c.cfg.transportProfile; p != "" {
		return p
	}
	if p := ua.TransportProfileForURL(c.endpointURL); p != "" {
		return p
	}
	return ua.TransportProfileUATCP
}

// sameEndpointSecurity reports whether the endpoints a and b agree in the
// fields verifyServerEndpoints compares.
func sameEndpointSecurity(a, b *ua.EndpointDescription) bool {
	if b == nil || a.SecurityPolicyURI != b.SecurityPolicyURI || a.SecurityMode != b.SecurityMode ||
		a.SecurityLevel != b.SecurityLevel || a.TransportProfileURI != b.TransportProfileURI {
		return false
	}
	if a.Server != nil && b.Server != nil && a.Server.ApplicationURI != b.Server.ApplicationURI {
		return false
	}
	if len(a.UserIdentityTokens) != len(b.UserIdentityTokens) {
		return false
	}
	for _, at := range a.UserIdentityTokens {
		if !slices.ContainsFunc(b.UserIdentityTokens, func(bt *ua.UserTokenPolicy) bool { return sameTokenPolicy(at, bt) }) {
			return false
		}
	}
	return true
}

func sameTokenPolicy(a, b *ua.UserTokenPolicy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.PolicyID == b.PolicyID && a.TokenType == b.TokenType && a.IssuedTokenType == b.IssuedTokenType &&
		a.IssuerEndpointURL == b.IssuerEndpointURL && a.SecurityPolicyURI == b.SecurityPolicyURI
}

// ecdhPolicyFor returns the ECC security policy that protects the secret of
// the session's user identity token, or "" if the token has no secret or is
// protected otherwise. Tokens with a secret are the user name token (its
// password) and the issued token (its token data).
func ecdhPolicyFor(sc *uasc.SecureChannel, cfg *uasc.SessionConfig) string {
	switch cfg.UserIdentityToken.(type) {
	case *ua.UserNameIdentityToken, *ua.IssuedIdentityToken:
	default:
		return ""
	}
	if !sc.UserTokenPolicyIsECC(cfg.AuthPolicyURI) {
		return ""
	}
	if cfg.AuthPolicyURI != "" {
		return cfg.AuthPolicyURI
	}
	return sc.SecurityPolicyURI()
}

// serverEphemeralKey extracts the ephemeral key from the AdditionalHeader of
// a CreateSession or ActivateSession response and verifies that it was signed
// with the server's application instance key. It returns nil if the response
// carries no key.
func serverEphemeralKey(sc *uasc.SecureChannel, policyURI string, hdr *ua.ResponseHeader, serverCertificate []byte) ([]byte, error) {
	if hdr == nil {
		return nil, nil
	}
	key, err := uasc.ECDHKeyFromHeader(hdr.AdditionalHeader)
	if err != nil || key == nil {
		return nil, err
	}
	if uri, ok := uasc.ECDHPolicyFromHeader(hdr.AdditionalHeader); ok && uri != policyURI {
		return nil, fmt.Errorf("%w: key is for %s, not %s", ua.StatusBadSecurityPolicyRejected, uri, policyURI)
	}
	// An unsigned key could have been put there by anyone who can modify the
	// response; the secret would then be encrypted for them.
	if err := sc.VerifyEphemeralKeySignature(policyURI, serverCertificate, key.PublicKey, key.Signature); err != nil {
		return nil, fmt.Errorf("%w: %w", ua.StatusBadSecurityChecksFailed, err)
	}
	return key.PublicKey, nil
}

// setServerEphemeralKey keeps key, the server's ephemeral key for the
// security policy policyURI, for the next activation.
func (s *Session) setServerEphemeralKey(key []byte, policyURI string) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	s.serverEphemeralKey, s.ephemeralKeyPolicy = key, policyURI
}

// takeServerEphemeralKey returns the server's ephemeral key for the security
// policy policyURI, nil without one, and forgets it: a key protects a single
// secret.
func (s *Session) takeServerEphemeralKey(policyURI string) []byte {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.ephemeralKeyPolicy != policyURI {
		return nil
	}
	key := s.serverEphemeralKey
	s.serverEphemeralKey = nil
	return key
}

const defaultAnonymousPolicyID = "Anonymous"

func anonymousPolicyID(endpoints []*ua.EndpointDescription) string {
	for _, e := range endpoints {
		if e.SecurityMode != ua.MessageSecurityModeNone || e.SecurityPolicyURI != ua.SecurityPolicyURINone {
			continue
		}

		for _, t := range e.UserIdentityTokens {
			if t.TokenType == ua.UserTokenTypeAnonymous {
				return t.PolicyID
			}
		}
	}

	return defaultAnonymousPolicyID
}

// ActivateSession activates the session and associates it with the client. If
// the client already has a session it will be closed. To retain the current
// session call DetachSession.
//
// See Part 4, 5.7.3.
func (c *Client) ActivateSession(ctx context.Context, s *Session) error {
	replaced, err := c.activateSession(ctx, s)
	if err != nil {
		return err
	}
	// The subscriptions of the client lived in the session it had before.
	// That session has just been closed, and its subscriptions with it, or
	// (after DetachSession) it stays behind with them. Either way they are
	// not in the session the client publishes in from now on: have them
	// recreated there. Without this the client would keep subscriptions
	// that never deliver again.
	if replaced && c.cfg.sechan.AutoReconnect && c.markSubscriptionsBroken() > 0 {
		c.requestSubscriptionRecovery()
	}
	return nil
}

// activateSession is ActivateSession without moving the subscriptions. It
// reports whether s replaced another session, or none, of the client. The
// reconnect logic uses it: it moves the subscriptions itself.
func (c *Client) activateSession(ctx context.Context, s *Session) (replaced bool, err error) {
	for {
		user := s.user.Load()
		token, err := c.sessionToken(ctx, s.source(user))
		if err != nil {
			return false, err
		}
		replaced, err := c.activateSessionWith(ctx, s, user, token)
		if !errors.Is(err, errUserChanged) {
			return replaced, err
		}
	}
}

// activateSessionWith is activateSession with the identity user of the session
// and the token of its IssuedTokenSource, nil without one. It fails with
// errUserChanged if the session has another identity meanwhile.
func (c *Client) activateSessionWith(ctx context.Context, s *Session, user *sessionUser, token *issuedToken) (replaced bool, err error) {
	err = c.doActivateSession(ctx, s, activation{user: user, token: token, replaced: &replaced})
	return replaced, err
}

// activation is what an ActivateSession is for.
type activation struct {
	// user is the identity the session has, as Session.user, when the
	// activation was prepared: errUserChanged if it has another one by now.
	user *sessionUser
	// to is the identity the session is to have from now on, nil to leave
	// it as it is.
	to *sessionUser
	// keyPolicy is the security policy of the ephemeral key to ask for, ""
	// for the one that protects the secret of the identity.
	keyPolicy string
	// token is the token of the IssuedTokenSource, nil without one.
	token *issuedToken
	// renewal: the session gets a new token and nothing else changes. It
	// does not become the session of the client again if the client has
	// another one, or none, by the time of the response.
	renewal bool
	// replaced is set when the session replaces another one, or none, of
	// the client. Not used for a renewal.
	replaced *bool
}

// activationOutcome is what the client knows of the identity of a session
// after an ActivateSession.
type activationOutcome uint8

const (
	// activationNotSent: the server was not asked, the session is as it was.
	activationNotSent activationOutcome = iota
	// activationUnanswered: there is no response.
	activationUnanswered
	// activationRefused: the server refused it and left the session as it
	// was.
	activationRefused
	// activationUnknown: the client has a response it cannot use.
	activationUnknown
	// activationDone: the session has the identity of the request.
	activationDone
)

func (c *Client) doActivateSession(ctx context.Context, s *Session, act activation) error {
	_, err := c.sendActivateSession(ctx, s, act)
	return err
}

// sendActivateSession activates the session s. outcome tells what became of
// its identity on the server when there is an error.
func (c *Client) sendActivateSession(ctx context.Context, s *Session, act activation) (outcome activationOutcome, err error) {
	if err := s.activation.acquire(ctx); err != nil {
		return activationNotSent, err
	}
	defer s.activation.release()
	if s.user.Load() != act.user {
		return activationNotSent, errUserChanged
	}
	user := act.user
	if act.to != nil {
		user = act.to
	}
	cfg := s.config(user)
	sc := c.SecureChannel()
	if sc == nil {
		return activationNotSent, ua.StatusBadServerNotConnected
	}
	// The secret of the identity is protected for the certificate the server
	// had when it created the session.
	if !sentChannelCertificate(sc, s.serverCertificate) {
		return activationNotSent, fmt.Errorf("%w: the server has another certificate than the session", ua.StatusBadSecurityChecksFailed)
	}
	if err := checkTokenNonce(sc, cfg, s.serverNonce); err != nil {
		return activationNotSent, err
	}
	stats.Client().Add("ActivateSession", 1)
	sig, sigAlg, err := sc.NewActivateSessionSignature(s.serverCertificate, s.serverNonce, s.clientNonce)
	if err != nil {
		return activationNotSent, fmt.Errorf("opcua: create session signature: %w", err)
	}

	// identity is the token as it is sent. Protecting a token (encrypting the
	// password, signing with the user certificate) never changes the
	// configured one: the configuration is shared by every session of the
	// client, and the client's reconnect may activate a session while the
	// application activates another one.
	identity := cfg.UserIdentityToken
	tokenSignature := cfg.UserTokenSignature
	ecdhPolicy := ecdhPolicyFor(sc, cfg)
	keyPolicy := act.keyPolicy
	if keyPolicy == "" {
		keyPolicy = ecdhPolicy
	}

	switch tok := cfg.UserIdentityToken.(type) {
	case *ua.AnonymousIdentityToken:
		// nothing to do

	case *ua.UserNameIdentityToken:
		if ecdhPolicy != "" {
			// ECC: the password travels in an EccEncryptedSecret. Its
			// format is fixed by the security policy, so there is no
			// encryption algorithm to name.
			pass, err := sc.EncryptUserSecret(ecdhPolicy, []byte(cfg.AuthPassword), s.takeServerEphemeralKey(ecdhPolicy), s.serverNonce)
			if err != nil {
				c.cfg.logger.Warn("error encrypting user password", "error", err)
				return activationNotSent, err
			}
			protected := *tok
			protected.Password = pass
			protected.EncryptionAlgorithm = ""
			identity = &protected
			break
		}
		pass, passAlg, err := sc.EncryptUserPassword(cfg.AuthPolicyURI, cfg.AuthPassword, s.serverCertificate, s.serverNonce)
		if err != nil {
			c.cfg.logger.Warn("error encrypting user password", "error", err)
			return activationNotSent, err
		}
		protected := *tok
		protected.Password = pass
		protected.EncryptionAlgorithm = passAlg
		identity = &protected

	case *ua.X509IdentityToken:
		sign := sc.NewSessionUserTokenSignature
		if user != nil {
			sign = func(policyURI string, serverCertificate, serverNonce, clientNonce []byte) ([]byte, string, error) {
				return sc.NewSessionUserTokenSignatureWithKey(user.key, policyURI, serverCertificate, serverNonce, clientNonce)
			}
		}
		tokSig, tokSigAlg, err := sign(cfg.AuthPolicyURI, s.serverCertificate, s.serverNonce, s.clientNonce)
		if err != nil {
			c.cfg.logger.Warn("error creating session signature", "error", err)
			return activationNotSent, err
		}
		tokenSignature = &ua.SignatureData{
			Algorithm: tokSigAlg,
			Signature: tokSig,
		}

	case *ua.IssuedIdentityToken:
		protected := *tok
		protected.EncryptionAlgorithm = ""
		identity = &protected
		tokenData := tok.TokenData
		if act.token != nil {
			tokenData = act.token.data
		}
		if ecdhPolicy != "" {
			data, err := sc.EncryptUserSecret(ecdhPolicy, tokenData, s.takeServerEphemeralKey(ecdhPolicy), s.serverNonce)
			if err != nil {
				c.cfg.logger.Warn("error encrypting issued token", "error", err)
				return activationNotSent, err
			}
			protected.TokenData = data
			break
		}
		data, err := sc.EncryptIssuedToken(cfg.AuthPolicyURI, tokenData, s.serverCertificate, s.serverNonce)
		if err != nil {
			c.cfg.logger.Warn("error encrypting issued token", "error", err)
			return activationNotSent, err
		}
		protected.TokenData = data
	}

	req := &ua.ActivateSessionRequest{
		ClientSignature: &ua.SignatureData{
			Algorithm: sigAlg,
			Signature: sig,
		},
		ClientSoftwareCertificates: nil,
		LocaleIDs:                  cfg.LocaleIDs,
		UserIdentityToken:          ua.NewExtensionObject(identity),
		UserTokenSignature:         tokenSignature,
	}
	if keyPolicy != "" {
		// The key of this activation is spent. Ask for the next one: the
		// session is activated again when the client reconnects or a new
		// password or token replaces a refused one.
		req.RequestHeader = &ua.RequestHeader{AdditionalHeader: uasc.NewECDHPolicyHeader(keyPolicy)}
	}
	outcome = activationUnanswered
	err = sc.SendRequest(ctx, req, s.resp.AuthenticationToken, func(v ua.Response) error {
		outcome = activationUnknown
		if hdr := v.Header(); hdr != nil && hdr.ServiceResult&0x80000000 != 0 {
			outcome = activationRefused
			c.observeRefused(SecurityEventActivateSessionRefused, "ActivateSession", sc, s, hdr)
			// The response to a refused secret may bring the next key
			// (Part 6 §6.8.2).
			if keyPolicy != "" {
				if key, err := serverEphemeralKey(sc, keyPolicy, hdr, s.serverCertificate); err == nil && key != nil {
					s.setServerEphemeralKey(key, keyPolicy)
				}
			}
			return hdr.ServiceResult
		}
		var res *ua.ActivateSessionResponse
		if err := assign(v, &res); err != nil {
			return err
		}

		if err := checkServerNonce(sc, res.ServerNonce); err != nil {
			return err
		}
		// save the nonce for the next request
		s.serverNonce = res.ServerNonce

		if keyPolicy != "" {
			key, err := serverEphemeralKey(sc, keyPolicy, res.ResponseHeader, s.serverCertificate)
			if err != nil {
				return fmt.Errorf("opcua: server ephemeral key: %w", err)
			}
			if key != nil {
				s.setServerEphemeralKey(key, keyPolicy)
			}
		}

		if act.to != nil && !c.setUser(s, act.to) {
			return errSessionReplaced
		}
		if act.token != nil {
			s.renewal.Store(newTokenRenewal(act.token, time.Now()))
		} else if act.to != nil {
			s.renewal.Store(nil)
		}
		outcome = activationDone

		if act.renewal {
			return nil
		}

		// close the previous session
		//
		// https://github.com/otfabric/go-opcua/issues/474
		//
		// We decided not to check the error of CloseSession() since we
		// can't do much about it anyway and it creates a race in the
		// re-connection logic.
		//
		// When the session being activated is the client's current one
		// (re-activation on a new secure channel after a reconnect) there
		// is no previous session: closing "it" would close the session
		// that was just activated and delete all of its subscriptions.
		//
		// The previous session is closed while it still is the client's
		// session (the request is sent in it). Taking it away first would
		// leave the client without a session for a moment, in which every
		// request of another goroutine, the publish loop included, fails
		// with BadSessionIdInvalid and sets off the reconnect logic.
		if prev := c.Session(); prev != s {
			*act.replaced = true
			c.leaving.Store(prev)
			stats.Client().Add("CloseSession", 1)
			_ = c.closeSession(ctx, prev)
		}

		c.adoptSession(s)
		return nil
	})
	return outcome, err
}

// CloseSession closes the current session.
//
// See Part 4, 5.7.4.
func (c *Client) CloseSession(ctx context.Context) error {
	stats.Client().Add("CloseSession", 1)
	if err := c.closeSession(ctx, c.Session()); err != nil {
		return err
	}
	c.setSession(nil)
	return nil
}

// closeSession closes the given session.
func (c *Client) closeSession(ctx context.Context, s *Session) error {
	if s == nil {
		return nil
	}
	req := &ua.CloseSessionRequest{DeleteSubscriptions: true}
	_, err := send[ua.CloseSessionResponse](ctx, c, req)
	return err
}

// DetachSession removes the session from the client without closing it. The
// caller is responsible to close or re-activate the session. If the client
// does not have an active session the function returns no error.
func (c *Client) DetachSession(ctx context.Context) (*Session, error) {
	stats.Client().Add("DetachSession", 1)
	s := c.Session()
	c.setSession(nil)
	return s, nil
}

// Send sends the request via the secure channel and registers a handler for
// the response. If the client has an active session it injects the
// authentication token.
//
// When a [RetryPolicy] is configured via [WithRetryPolicy], failed requests
// are retried according to the policy. Between retries the method sleeps for
// the policy-specified delay while respecting context cancellation. A request
// that changes something at the server and that the server may have carried
// out is not sent again, see [WithRetryPolicy]; its error matches
// [errors.ErrOutcomeUnknown], with or without a policy.
func (c *Client) Send(ctx context.Context, req ua.Request, h func(ua.Response) error) error {
	stats.Client().Add("Send", 1)
	applyAuditEntryID(ctx, req)
	applySpanContext(ctx, req)

	var rh *ua.ResponseHeader
	if c.wantsDiagnostics(req) {
		h, rh = c.prepareDiagnostics(req, h)
	}
	unknown, err := c.sendRetry(ctx, req, h)
	err = serviceError(err, rh)
	if unknown {
		return unknownOutcome(err)
	}
	return err
}

// sendRetry sends the request and retries it per the RetryPolicy. unknown tells,
// for a request that failed, whether the server may have carried out the request, which
// is always false for a repeatable one.
func (c *Client) sendRetry(ctx context.Context, req ua.Request, h func(ua.Response) error) (unknown bool, err error) {
	repeat := repeatable(req) || c.cfg.retryUnknown
	for i := 0; ; i++ {
		result := notCarriedOut
		if repeatable(req) {
			err = c.doSend(ctx, req, h)
		} else {
			var a attempt
			actx, ah := a.follow(ctx, h)
			if err = c.doSend(actx, req, ah); err != nil {
				result = a.outcome(err)
			}
		}
		if err == nil {
			return false, nil
		}
		// An earlier attempt may have been carried out, whatever became of
		// the last one.
		unknown = unknown || result == outcomeUnknown

		p := c.cfg.retryPolicy
		if p == nil || result != notCarriedOut && !repeat || wasCancelled(ctx, err) {
			return unknown, err
		}
		retry, delay := c.callShouldRetry(p, i, err)
		if !retry {
			return unknown, err
		}
		select {
		case <-ctx.Done():
			return unknown, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// doSend performs a single send attempt with metrics instrumentation.
func (c *Client) doSend(ctx context.Context, req ua.Request, h func(ua.Response) error) error {
	if c.secq != nil && h != nil {
		h = c.watchRefusals(req, h)
	}
	m := c.cfg.metrics
	if m != nil {
		svc := serviceName(req)
		c.metricRequest(m, svc)
		start := time.Now()
		err := c.sendWithTimeout(ctx, req, c.cfg.sechan.RequestTimeout, h)
		stats.RecordError(err)
		d := time.Since(start)
		if err != nil {
			if errors.Is(err, ua.StatusBadTimeout) {
				c.metricTimeout(m, svc, d)
			} else {
				c.metricError(m, svc, d, err)
			}
		} else {
			c.metricResponse(m, svc, d)
		}
		return err
	}

	err := c.sendWithTimeout(ctx, req, c.cfg.sechan.RequestTimeout, h)
	stats.RecordError(err)
	return err
}

// sendWithTimeout sends the request via the secure channel with a custom timeout and registers a handler for
// the response. If the client has an active session it injects the
// authentication token.
func (c *Client) sendWithTimeout(ctx context.Context, req ua.Request, timeout time.Duration, h uasc.ResponseHandler) error {
	sc := c.SecureChannel()
	if sc == nil {
		return ua.StatusBadServerNotConnected
	}
	var authToken *ua.NodeID
	s := c.Session()
	if s != nil {
		authToken = s.resp.AuthenticationToken
		c.noteSessionRequest()
	}
	if in, ok := ctx.Value(sentInKey{}).(*atomic.Pointer[Session]); ok {
		in.Store(s)
	}
	return sc.SendRequestWithTimeout(ctx, req, authToken, timeout, h)
}

// sentInKey is the context key of withSentIn.
type sentInKey struct{}

// withSentIn returns a context for a request whose session matters: once the
// request is sent, in holds the session it was sent in (the last one, if it
// was sent again). Asking for the session of the client before or after the
// request does not tell: the application or the reconnect logic may activate
// another one at any time. in starts as the session the client has now, for
// a request that is not sent at all.
func (c *Client) withSentIn(ctx context.Context) (_ context.Context, in *atomic.Pointer[Session]) {
	in = new(atomic.Pointer[Session])
	in.Store(c.Session())
	return context.WithValue(ctx, sentInKey{}, in), in
}

// Node returns a node object which accesses its attributes
// through this client connection.
func (c *Client) Node(id *ua.NodeID) *Node {
	return &Node{ID: id, c: c}
}

// NodeFromExpandedNodeID returns a node object which accesses its attributes
// through this client connection. This is usually needed when working with node ids returned
// from browse responses by the server.
//
// The namespace index of an id with a NamespaceURI is that of the URI in
// [Client.Namespaces] (OPC 10000-6 §5.2.2.10). For a URI that is not there, and
// for a node of another server (ServerIndex), the node has the NodeID as it is.
func (c *Client) NodeFromExpandedNodeID(id *ua.ExpandedNodeID) *Node {
	if n, ok := c.localNodeID(id); ok {
		id = ua.NewExpandedNodeID(n, "", 0)
	}
	return &Node{ID: ua.NewNodeIDFromExpandedNodeID(id), c: c}
}

// NodeFromPath resolves a dot-separated browse path to a Node.
//
// Start node: server's Objects folder (i=85).
// Namespace: all path segments are interpreted in namespace 0.
// Path format: dot-separated browse names (e.g. "Server.ServerStatus").
// Error behavior: returns (nil, err) if the path does not resolve, the TranslateBrowsePathsToNodeIDs
// service fails, or the client is not connected. Use NodeFromPathInNamespace for a different namespace;
// use Node().TranslateBrowsePathInNamespaceToNodeID when starting from a custom node.
//
// Example: NodeFromPath(ctx, "Server.ServerStatus") returns the ServerStatus node.
func (c *Client) NodeFromPath(ctx context.Context, path string) (*Node, error) {
	root := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
	nodeID, err := root.TranslateBrowsePathInNamespaceToNodeID(ctx, 0, path)
	if err != nil {
		return nil, err
	}
	return c.Node(nodeID), nil
}

// NodeFromPathInNamespace resolves a dot-separated browse path to a Node using a single namespace for all segments.
//
// Start node: server's Objects folder (i=85).
// Namespace: all path segments use the given namespace index ns.
// Path format: dot-separated browse names (e.g. "MyFolder.Sensor1.Temperature").
// Error behavior: returns (nil, err) if the path does not resolve, the service fails, or the client is not connected.
// For paths in namespace 0 from Objects folder, NodeFromPath is equivalent. For a custom start node, use
// Node().TranslateBrowsePathInNamespaceToNodeID.
//
// Example: NodeFromPathInNamespace(ctx, 1, "Objects.IntVar") for a custom namespace 1.
func (c *Client) NodeFromPathInNamespace(ctx context.Context, ns uint16, path string) (*Node, error) {
	root := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
	nodeID, err := root.TranslateBrowsePathInNamespaceToNodeID(ctx, ns, path)
	if err != nil {
		return nil, err
	}
	return c.Node(nodeID), nil
}

// NodeFromQualifiedPath resolves a namespace-qualified path to a Node.
//
// Path format: dot-separated segments, each of the form "ns:name" where ns is a decimal
// namespace index (0-65535) and name is the browse name (e.g. "0:Server.0:ServerStatus" or
// "2:DeviceSet.4:PLC_Name"). Parsing is protocol-level and uses TranslateBrowsePathsToNodeIDs
// with per-segment namespace indices.
//
// Start node: server's Objects folder (i=85).
// Namespace: each segment specifies its own namespace via the "ns:" prefix.
// Error behavior: returns (nil, err) if the path is invalid (e.g. segment missing "ns:" or ns not numeric),
// the path does not resolve, the service fails, or the client is not connected.
func (c *Client) NodeFromQualifiedPath(ctx context.Context, path string) (*Node, error) {
	pathNames, err := parseQualifiedPath(path)
	if err != nil {
		return nil, err
	}
	if len(pathNames) == 0 {
		return nil, fmt.Errorf("opcua: qualified path has no segments: %q", path)
	}
	root := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
	nodeID, err := root.TranslateBrowsePathsToNodeIDs(ctx, pathNames)
	if err != nil {
		return nil, err
	}
	return c.Node(nodeID), nil
}

// parseQualifiedPath parses "ns1:name1.ns2:name2" into a slice of QualifiedName.
// Each segment must contain at least one ":"; the part before the first ":" is the namespace index (decimal).
func parseQualifiedPath(path string) ([]*ua.QualifiedName, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("opcua: qualified path is empty")
	}
	var out []*ua.QualifiedName
	for i, seg := range strings.Split(path, ".") {
		seg = strings.TrimSpace(seg)
		colon := strings.Index(seg, ":")
		if colon < 0 {
			return nil, fmt.Errorf("opcua: qualified path segment %d %q missing namespace prefix (expected ns:name)", i+1, seg)
		}
		nsStr, name := seg[:colon], strings.TrimSpace(seg[colon+1:])
		if name == "" {
			return nil, fmt.Errorf("opcua: qualified path segment %d has empty name after namespace", i+1)
		}
		// The namespace index is a UInt16 (Part 6 §5.2.2.13); parsing it with
		// 16 bits rejects a larger index instead of truncating it.
		ns64, err := strconv.ParseUint(strings.TrimSpace(nsStr), 10, 16)
		if err != nil {
			return nil, fmt.Errorf("opcua: qualified path segment %d namespace %q: %w", i+1, nsStr, err)
		}
		out = append(out, &ua.QualifiedName{NamespaceIndex: uint16(ns64), Name: name})
	}
	return out, nil
}

// FindServers finds the servers available at an endpoint.
func (c *Client) FindServers(ctx context.Context) (*ua.FindServersResponse, error) {
	stats.Client().Add("FindServers", 1)

	req := &ua.FindServersRequest{
		EndpointURL: c.endpoint(),
	}
	return send[ua.FindServersResponse](ctx, c, req)
}

// FindServersOnNetwork finds the servers available at an endpoint.
func (c *Client) FindServersOnNetwork(ctx context.Context) (*ua.FindServersOnNetworkResponse, error) {
	stats.Client().Add("FindServersOnNetwork", 1)

	req := &ua.FindServersOnNetworkRequest{}
	return send[ua.FindServersOnNetworkResponse](ctx, c, req)
}

// GetEndpoints returns the list of available endpoints of the server.
//
// A client configured with [SecurityFromEndpoint] from one of the returned
// endpoints compares the whole list with the endpoints of its CreateSession
// response (see [DiscoveredEndpoints]).
func (c *Client) GetEndpoints(ctx context.Context) (*ua.GetEndpointsResponse, error) {
	stats.Client().Add("GetEndpoints", 1)

	req := &ua.GetEndpointsRequest{
		EndpointURL: c.endpoint(),
	}
	res, err := send[ua.GetEndpointsResponse](ctx, c, req)
	if err == nil && res != nil {
		rememberEndpoints(res.Endpoints)
	}
	return res, err
}

func cloneReadRequest(req *ua.ReadRequest) *ua.ReadRequest {
	rvs := make([]*ua.ReadValueID, len(req.NodesToRead))
	for i, rv := range req.NodesToRead {
		rc := &ua.ReadValueID{}
		*rc = *rv
		if rc.AttributeID == 0 {
			rc.AttributeID = ua.AttributeIDValue
		}
		if rc.DataEncoding == nil {
			rc.DataEncoding = &ua.QualifiedName{}
		}
		rvs[i] = rc
	}
	return &ua.ReadRequest{
		RequestHeader:      req.RequestHeader,
		MaxAge:             req.MaxAge,
		TimestampsToReturn: req.TimestampsToReturn,
		NodesToRead:        rvs,
	}
}

// Read executes a synchronous read request.
//
// By default, the function requests the value of the nodes
// in the default encoding of the server.
//
// A request with more nodes than the MaxNodesPerRead of the server (OPC
// 10000-5 §6.3.11) is sent as several Read requests of at most that many
// nodes, one after the other, and their results are returned as one
// response, in the order of the nodes; see [Client.Write] for how the
// limits are read and how the responses are joined.
func (c *Client) Read(ctx context.Context, req *ua.ReadRequest) (*ua.ReadResponse, error) {
	stats.Client().Add("Read", 1)
	stats.Client().Add("NodesToRead", int64(len(req.NodesToRead)))

	// clone the request and the ReadValueIDs to set defaults without
	// manipulating them in-place.
	req = cloneReadRequest(req)

	if b := chunks(len(req.NodesToRead), c.operationLimits(ctx, len(req.NodesToRead)).read); len(b) > 1 {
		return c.readChunks(req, b, func(part *ua.ReadRequest) (*ua.ReadResponse, error) { return c.read(ctx, part) })
	}
	return c.read(ctx, req)
}

// read sends a Read request that is within the OperationLimits.
func (c *Client) read(ctx context.Context, req *ua.ReadRequest) (*ua.ReadResponse, error) {
	var res *ua.ReadResponse
	// The status of each value the client may still decode with the
	// DynamicTypeDecoding option.
	var undecoded map[int]ua.StatusCode
	err := c.Send(ctx, req, func(v ua.Response) error {
		if err := assign(v, &res); err != nil {
			return err
		}

		// If the client cannot decode an extension object then its
		// value will be nil. However, since the EO was known to the
		// server the StatusCode for that data value will be OK. We
		// therefore check for extension objects with nil values and set
		// the status code to StatusBadDataTypeIDUnknown.
		for i, dv := range res.Results {
			if dv.Value == nil {
				continue
			}
			val := dv.Value.Value()
			if eo, ok := val.(*ua.ExtensionObject); ok && eo.Value == nil {
				if c.cfg.dynamicTypes {
					if undecoded == nil {
						undecoded = map[int]ua.StatusCode{}
					}
					undecoded[i] = dv.Status
				}
				dv.Status = ua.StatusBadDataTypeIDUnknown
			}
		}
		return nil
	})
	if err != nil || res == nil {
		return res, err
	}
	// The decoding runs after Send: it may send requests itself.
	c.decodeResponse(ctx, res.Results, true)
	for i, status := range undecoded {
		if eo, ok := res.Results[i].Value.Value().(*ua.ExtensionObject); ok && eo.Value != nil {
			res.Results[i].Status = status
		}
	}
	return res, nil
}

// Write executes a synchronous write request.
//
// The client honours the OperationLimits of the server (OPC 10000-5
// §6.3.11; the ConformanceUnit Base Info Client Honour Operation Limits of
// OPC 10000-7), in every service they apply to. The first request of a
// session with more than one operation reads them. A request with more
// operations than its limit is sent as several requests of at most that
// many, one after the other. The results come back as one response, in the
// order of the operations; its header is that of the first response, with
// the string tables of all of them, and the DiagnosticInfos refer to that
// table. When one of the requests fails, the call fails with its error, and
// the operations of the requests before it have been carried out: for Write,
// those values are written, and the error matches [errors.ErrOutcomeUnknown]
// whatever became of the request that failed; RegisterNodes, Browse, HistoryRead and
// [Subscription.Monitor] undo, best effort, what the caller does not get. A
// response with another number of results than its request fails the call
// with [ua.StatusBadUnknownResponse]. A server that exposes no limit, or
// whose limits cannot be read, gets the request whole.
func (c *Client) Write(ctx context.Context, req *ua.WriteRequest) (*ua.WriteResponse, error) {
	stats.Client().Add("Write", 1)
	stats.Client().Add("NodesToWrite", int64(len(req.NodesToWrite)))

	if b := chunks(len(req.NodesToWrite), c.operationLimits(ctx, len(req.NodesToWrite)).write); len(b) > 1 {
		return c.writeChunks(ctx, req, b)
	}
	return send[ua.WriteResponse](ctx, c, req)
}

func cloneBrowseRequest(req *ua.BrowseRequest) *ua.BrowseRequest {
	descs := make([]*ua.BrowseDescription, len(req.NodesToBrowse))
	for i, d := range req.NodesToBrowse {
		dc := &ua.BrowseDescription{}
		*dc = *d
		if dc.ReferenceTypeID == nil {
			dc.ReferenceTypeID = ua.NewNumericNodeID(0, id.References)
		}
		descs[i] = dc
	}
	reqc := &ua.BrowseRequest{
		RequestHeader:                 req.RequestHeader,
		View:                          req.View,
		RequestedMaxReferencesPerNode: req.RequestedMaxReferencesPerNode,
		NodesToBrowse:                 descs,
	}
	if reqc.View == nil {
		reqc.View = &ua.ViewDescription{}
	}
	if reqc.View.ViewID == nil {
		reqc.View.ViewID = ua.NewTwoByteNodeID(0)
	}
	return reqc
}

// Browse executes a synchronous browse request.
//
// A request with more nodes than the MaxNodesPerBrowse of the server (OPC
// 10000-5 §6.3.11) is sent as several Browse requests, see [Client.Write].
//
// A NodeID or TypeDefinition of a reference that has the NamespaceURI of a
// namespace in [Client.Namespaces] is returned with the index of that namespace
// and without the URI; [Client.BrowseNext] and
// [Client.TranslateBrowsePathsToNodeIDs] do the same. "If it is specified, then
// the NamespaceIndex inside the NodeId shall be ignored" (OPC 10000-6
// §5.2.2.10). An id of another server (ServerIndex) or with another URI is
// returned as the server sent it.
func (c *Client) Browse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	stats.Client().Add("Browse", 1)
	stats.Client().Add("NodesToBrowse", int64(len(req.NodesToBrowse)))

	// clone the request and the NodesToBrowse to set defaults without
	// manipulating them in-place.
	req = cloneBrowseRequest(req)

	if b := chunks(len(req.NodesToBrowse), c.operationLimits(ctx, len(req.NodesToBrowse)).browse); len(b) > 1 {
		return c.browseChunks(ctx, req, b)
	}
	return c.sendBrowse(ctx, req)
}

// sendBrowse sends a Browse request and localizes the references.
func (c *Client) sendBrowse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	res, err := send[ua.BrowseResponse](ctx, c, req)
	if err == nil {
		c.localizeReferences(res.Results)
	}
	return res, err
}

// Call executes a synchronous call request for a single method.
//
// The CallRequest carries this one Method, which is within any
// MaxNodesPerMethodCall of the server (OPC 10000-5 §6.3.11).
func (c *Client) Call(ctx context.Context, req *ua.CallMethodRequest) (*ua.CallMethodResult, error) {
	stats.Client().Add("Call", 1)

	creq := &ua.CallRequest{
		MethodsToCall: []*ua.CallMethodRequest{req},
	}
	res, err := send[ua.CallResponse](ctx, c, creq)
	if err != nil {
		return nil, err
	}
	if len(res.Results) != 1 {
		return nil, unknownOutcome(ua.StatusBadUnknownResponse)
	}
	c.decodeResponse(ctx, res.Results[0], true)
	return res.Results[0], nil
}

// BrowseNext executes a synchronous browse request.
//
// A request with more continuation points than the MaxNodesPerBrowse of the
// server (OPC 10000-5 §6.3.11: it limits "the continuationPoints array when
// a Client calls the BrowseNext Service") is sent as several BrowseNext
// requests, see [Client.Write].
func (c *Client) BrowseNext(ctx context.Context, req *ua.BrowseNextRequest) (*ua.BrowseNextResponse, error) {
	stats.Client().Add("BrowseNext", 1)

	if b := chunks(len(req.ContinuationPoints), c.operationLimits(ctx, len(req.ContinuationPoints)).browse); len(b) > 1 {
		return c.browseNextChunks(ctx, req, b)
	}
	return c.sendBrowseNext(ctx, req)
}

// sendBrowseNext sends a BrowseNext request and localizes the references.
func (c *Client) sendBrowseNext(ctx context.Context, req *ua.BrowseNextRequest) (*ua.BrowseNextResponse, error) {
	res, err := send[ua.BrowseNextResponse](ctx, c, req)
	if err == nil {
		c.localizeReferences(res.Results)
	}
	return res, err
}

// TranslateBrowsePathsToNodeIDs executes a synchronous
// TranslateBrowsePathsToNodeIds request (Part 4 §5.9.4), with one result per
// browse path. [Node.TranslateBrowsePathsToNodeIDs] resolves one path.
//
// A request with more paths than the
// MaxNodesPerTranslateBrowsePathsToNodeIds of the server (OPC 10000-5
// §6.3.11) is sent as several requests, see [Client.Write].
func (c *Client) TranslateBrowsePathsToNodeIDs(ctx context.Context, req *ua.TranslateBrowsePathsToNodeIDsRequest) (*ua.TranslateBrowsePathsToNodeIDsResponse, error) {
	stats.Client().Add("TranslateBrowsePathsToNodeIDs", 1)
	stats.Client().Add("BrowsePaths", int64(len(req.BrowsePaths)))

	if b := chunks(len(req.BrowsePaths), c.operationLimits(ctx, len(req.BrowsePaths)).translate); len(b) > 1 {
		return c.translateChunks(ctx, req, b)
	}
	return c.sendTranslate(ctx, req)
}

// sendTranslate sends a TranslateBrowsePathsToNodeIds request and localizes
// the targets.
func (c *Client) sendTranslate(ctx context.Context, req *ua.TranslateBrowsePathsToNodeIDsRequest) (*ua.TranslateBrowsePathsToNodeIDsResponse, error) {
	res, err := send[ua.TranslateBrowsePathsToNodeIDsResponse](ctx, c, req)
	if err == nil {
		c.localizeTargets(res.Results)
	}
	return res, err
}

// RegisterNodes registers node ids for more efficient reads.
//
// "Registered NodeIds are only guaranteed to be valid within the current
// Session" (Part 4 §5.9.5.1): the application registers the nodes again after
// the client created a new one. The client does so for no request, but it
// creates the monitored items of a subscription again with the NodeIds that
// were registered.
//
// Part 4, Section 5.9.5.
func (c *Client) RegisterNodes(ctx context.Context, req *ua.RegisterNodesRequest) (*ua.RegisterNodesResponse, error) {
	stats.Client().Add("RegisterNodes", 1)
	stats.Client().Add("NodesToRegister", int64(len(req.NodesToRegister)))

	if b := chunks(len(req.NodesToRegister), c.operationLimits(ctx, len(req.NodesToRegister)).registerNodes); len(b) > 1 {
		return c.registerChunks(ctx, req, b)
	}
	return c.sendRegister(ctx, req)
}

// UnregisterNodes unregisters node ids previously registered with RegisterNodes.
//
// Part 4, Section 5.9.6.
func (c *Client) UnregisterNodes(ctx context.Context, req *ua.UnregisterNodesRequest) (*ua.UnregisterNodesResponse, error) {
	stats.Client().Add("UnregisterNodes", 1)
	stats.Client().Add("NodesToUnregister", int64(len(req.NodesToUnregister)))

	if b := chunks(len(req.NodesToUnregister), c.operationLimits(ctx, len(req.NodesToUnregister)).registerNodes); len(b) > 1 {
		return c.unregisterChunks(ctx, req, b)
	}
	return c.sendUnregister(ctx, req)
}

// SetPublishingMode enables or disables publishing of notification messages
// for one or more subscriptions.
//
// Part 4, Section 5.14.4.
func (c *Client) SetPublishingMode(ctx context.Context, publishingEnabled bool, subscriptionIDs ...uint32) (*ua.SetPublishingModeResponse, error) {
	stats.Client().Add("SetPublishingMode", 1)

	req := &ua.SetPublishingModeRequest{
		PublishingEnabled: publishingEnabled,
		SubscriptionIDs:   subscriptionIDs,
	}

	// The requests of the client for each of its subscriptions go one at a
	// time (Subscription.modeGate), taken in the order of the ids.
	subs := c.subscriptionsOf(subscriptionIDs)
	for i, sub := range subs {
		if err := sub.modeGate.acquire(ctx); err != nil {
			for _, held := range subs[:i] {
				held.modeGate.release()
			}
			return nil, err
		}
	}
	defer func() {
		for _, sub := range subs {
			sub.modeGate.release()
		}
	}()
	res, err := send[ua.SetPublishingModeResponse](ctx, c, req)
	if err != nil {
		return nil, err
	}
	// A subscription of this client that the server switched keeps the
	// mode when it is recreated after a reconnect.
	for i, id := range subscriptionIDs {
		if i < len(res.Results) && res.Results[i] == ua.StatusOK {
			for _, sub := range subs {
				if sub.id() == id {
					sub.setPublishingEnabled(id, publishingEnabled)
				}
			}
		}
	}
	return res, nil
}

// subscriptionsOf returns the subscriptions of the client among ids, each
// once, in the order of their ids.
func (c *Client) subscriptionsOf(ids []uint32) []*Subscription {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	c.subMux.RLock()
	defer c.subMux.RUnlock()
	var subs []*Subscription
	for _, id := range ids {
		if sub, ok := c.subs[id]; ok {
			subs = append(subs, sub)
		}
	}
	return subs
}

// AddNodes adds one or more nodes to the server address space.
//
// Part 4, Section 5.8.2.
func (c *Client) AddNodes(ctx context.Context, req *ua.AddNodesRequest) (*ua.AddNodesResponse, error) {
	stats.Client().Add("AddNodes", 1)
	stats.Client().Add("NodesToAdd", int64(len(req.NodesToAdd)))

	if b := chunks(len(req.NodesToAdd), c.operationLimits(ctx, len(req.NodesToAdd)).nodeManagement); len(b) > 1 {
		return c.addNodesChunks(ctx, req, b)
	}
	return send[ua.AddNodesResponse](ctx, c, req)
}

// DeleteNodes deletes one or more nodes from the server address space.
//
// Part 4, Section 5.8.4.
func (c *Client) DeleteNodes(ctx context.Context, req *ua.DeleteNodesRequest) (*ua.DeleteNodesResponse, error) {
	stats.Client().Add("DeleteNodes", 1)
	stats.Client().Add("NodesToDelete", int64(len(req.NodesToDelete)))

	if b := chunks(len(req.NodesToDelete), c.operationLimits(ctx, len(req.NodesToDelete)).nodeManagement); len(b) > 1 {
		return c.deleteNodesChunks(ctx, req, b)
	}
	return send[ua.DeleteNodesResponse](ctx, c, req)
}

// AddReferences adds one or more references to one or more nodes.
//
// Part 4, Section 5.8.3.
func (c *Client) AddReferences(ctx context.Context, req *ua.AddReferencesRequest) (*ua.AddReferencesResponse, error) {
	stats.Client().Add("AddReferences", 1)
	stats.Client().Add("ReferencesToAdd", int64(len(req.ReferencesToAdd)))

	if b := chunks(len(req.ReferencesToAdd), c.operationLimits(ctx, len(req.ReferencesToAdd)).nodeManagement); len(b) > 1 {
		return c.addReferencesChunks(ctx, req, b)
	}
	return send[ua.AddReferencesResponse](ctx, c, req)
}

// DeleteReferences deletes one or more references from one or more nodes.
//
// Part 4, Section 5.8.5.
func (c *Client) DeleteReferences(ctx context.Context, req *ua.DeleteReferencesRequest) (*ua.DeleteReferencesResponse, error) {
	stats.Client().Add("DeleteReferences", 1)
	stats.Client().Add("ReferencesToDelete", int64(len(req.ReferencesToDelete)))

	if b := chunks(len(req.ReferencesToDelete), c.operationLimits(ctx, len(req.ReferencesToDelete)).nodeManagement); len(b) > 1 {
		return c.deleteReferencesChunks(ctx, req, b)
	}
	return send[ua.DeleteReferencesResponse](ctx, c, req)
}

func (c *Client) HistoryReadEvent(ctx context.Context, nodes []*ua.HistoryReadValueID, details *ua.ReadEventDetails) (*ua.HistoryReadResponse, error) {
	stats.Client().Add("HistoryReadEvent", 1)
	stats.Client().Add("HistoryReadValueID", int64(len(nodes)))

	// Part 4, 5.11.3 HistoryRead
	req := &ua.HistoryReadRequest{
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		NodesToRead:        nodes,
		// Part 11, 6.5 HistoryReadDetails parameters
		HistoryReadDetails: &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.ReadEventDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        details,
		},
	}

	return c.historyRead(ctx, req)
}

func (c *Client) HistoryReadRawModified(ctx context.Context, nodes []*ua.HistoryReadValueID, details *ua.ReadRawModifiedDetails) (*ua.HistoryReadResponse, error) {
	stats.Client().Add("HistoryReadRawModified", 1)
	stats.Client().Add("HistoryReadValueID", int64(len(nodes)))

	// Part 4, 5.11.3 HistoryRead
	req := &ua.HistoryReadRequest{
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		NodesToRead:        nodes,
		// Part 11, 6.5 HistoryReadDetails parameters
		HistoryReadDetails: &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.ReadRawModifiedDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        details,
		},
	}

	return c.historyRead(ctx, req)
}

// HistoryReadProcessed reads Aggregates of the history of nodes (Part 11
// §6.5.4): details.AggregateType holds one Aggregate per node, in the order
// of nodes. It asks for source timestamps (Part 13 §5.4.3.1).
func (c *Client) HistoryReadProcessed(ctx context.Context, nodes []*ua.HistoryReadValueID, details *ua.ReadProcessedDetails) (*ua.HistoryReadResponse, error) {
	stats.Client().Add("HistoryReadProcessed", 1)
	stats.Client().Add("HistoryReadValueID", int64(len(nodes)))

	// Part 4, 5.11.3 HistoryRead. Processed values have source timestamps
	// only: "If a requested timestamp is set to anything but the source
	// timestamp the operation shall return the Bad_TimestampToReturnInvalid
	// StatusCode" (Part 13 §5.4.3.1).
	req := &ua.HistoryReadRequest{
		TimestampsToReturn: ua.TimestampsToReturnSource,
		NodesToRead:        nodes,
		// Part 11, 6.5 HistoryReadDetails parameters
		HistoryReadDetails: &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.ReadProcessedDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        details,
		},
	}

	return c.historyRead(ctx, req)
}

func (c *Client) HistoryReadAtTime(ctx context.Context, nodes []*ua.HistoryReadValueID, details *ua.ReadAtTimeDetails) (*ua.HistoryReadResponse, error) {
	stats.Client().Add("HistoryReadAtTime", 1)
	stats.Client().Add("HistoryReadValueID", int64(len(nodes)))

	// Part 4, 5.11.3 HistoryRead
	req := &ua.HistoryReadRequest{
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		NodesToRead:        nodes,
		// Part 11, 6.5.5 ReadAtTimeDetails parameters
		HistoryReadDetails: &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.ReadAtTimeDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        details,
		},
	}

	return c.historyRead(ctx, req)
}

// historyRead sends a HistoryRead request and decodes, with the
// DynamicTypeDecoding option, the values and events of its results.
func (c *Client) historyRead(ctx context.Context, req *ua.HistoryReadRequest) (*ua.HistoryReadResponse, error) {
	res, err := c.sendHistoryRead(ctx, req)
	if err != nil || res == nil {
		return res, err
	}
	for _, r := range res.Results {
		if r != nil {
			c.decodeResponse(ctx, r.HistoryData, true)
		}
	}
	return res, nil
}

// HistoryUpdateData updates historical data values for one or more nodes.
//
// Part 4, Section 5.11.5 / Part 11, Section 6.9.2.
func (c *Client) HistoryUpdateData(ctx context.Context, details ...*ua.UpdateDataDetails) (*ua.HistoryUpdateResponse, error) {
	stats.Client().Add("HistoryUpdateData", 1)

	eos := make([]*ua.ExtensionObject, len(details))
	for i, d := range details {
		eos[i] = &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.UpdateDataDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        d,
		}
	}

	return c.sendHistoryUpdate(ctx, eos, historyUpdateDataLimit)
}

// HistoryUpdateEvents updates historical events for one or more nodes.
//
// Part 4, Section 5.11.5 / Part 11, Section 6.9.4.
func (c *Client) HistoryUpdateEvents(ctx context.Context, details ...*ua.UpdateEventDetails) (*ua.HistoryUpdateResponse, error) {
	stats.Client().Add("HistoryUpdateEvents", 1)

	eos := make([]*ua.ExtensionObject, len(details))
	for i, d := range details {
		eos[i] = &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.UpdateEventDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        d,
		}
	}

	return c.sendHistoryUpdate(ctx, eos, historyUpdateEventsLimit)
}

// HistoryDeleteRawModified deletes raw or modified historical data within a time range.
//
// Part 4, Section 5.11.5 / Part 11, Section 6.9.5.
func (c *Client) HistoryDeleteRawModified(ctx context.Context, details ...*ua.DeleteRawModifiedDetails) (*ua.HistoryUpdateResponse, error) {
	stats.Client().Add("HistoryDeleteRawModified", 1)

	eos := make([]*ua.ExtensionObject, len(details))
	for i, d := range details {
		eos[i] = &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.DeleteRawModifiedDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        d,
		}
	}

	return c.sendHistoryUpdate(ctx, eos, historyUpdateDataLimit)
}

// HistoryDeleteAtTime deletes historical data values at specific timestamps.
//
// Part 4, Section 5.11.5 / Part 11, Section 6.9.6.
func (c *Client) HistoryDeleteAtTime(ctx context.Context, details ...*ua.DeleteAtTimeDetails) (*ua.HistoryUpdateResponse, error) {
	stats.Client().Add("HistoryDeleteAtTime", 1)

	eos := make([]*ua.ExtensionObject, len(details))
	for i, d := range details {
		eos[i] = &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.DeleteAtTimeDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        d,
		}
	}

	return c.sendHistoryUpdate(ctx, eos, historyUpdateDataLimit)
}

// HistoryDeleteEvents deletes historical events matching specific event IDs.
//
// Part 4, Section 5.11.5 / Part 11, Section 6.9.7.
func (c *Client) HistoryDeleteEvents(ctx context.Context, details ...*ua.DeleteEventDetails) (*ua.HistoryUpdateResponse, error) {
	stats.Client().Add("HistoryDeleteEvents", 1)

	eos := make([]*ua.ExtensionObject, len(details))
	for i, d := range details {
		eos[i] = &ua.ExtensionObject{
			TypeID:       ua.NewFourByteExpandedNodeID(0, id.DeleteEventDetailsEncodingDefaultBinary),
			EncodingMask: ua.ExtensionObjectBinary,
			Value:        d,
		}
	}

	return c.sendHistoryUpdate(ctx, eos, historyUpdateEventsLimit)
}

// NamespaceArray returns the list of namespaces registered on the server.
func (c *Client) NamespaceArray(ctx context.Context) ([]string, error) {
	stats.Client().Add("NamespaceArray", 1)
	node := c.Node(ua.NewNumericNodeID(0, id.ServerNamespaceArray))
	v, err := node.Value(ctx)
	if err != nil {
		return nil, err
	}

	ns, ok := v.Value().([]string)
	if !ok {
		return nil, fmt.Errorf("%w: id=%d type=%T", errors.ErrInvalidNamespaceType, v.Type(), v.Value())
	}
	return ns, nil
}

// FindNamespace returns the id of the namespace with the given name.
func (c *Client) FindNamespace(ctx context.Context, name string) (uint16, error) {
	stats.Client().Add("FindNamespace", 1)
	nsa, err := c.NamespaceArray(ctx)
	if err != nil {
		return 0, err
	}
	for i, ns := range nsa {
		if ns == name {
			return uint16(i), nil
		}
	}
	return 0, fmt.Errorf("%w: name=%s", errors.ErrNamespaceNotFound, name)
}

// UpdateNamespaces updates the list of cached namespaces from the server.
func (c *Client) UpdateNamespaces(ctx context.Context) error {
	stats.Client().Add("UpdateNamespaces", 1)
	ctx, in := c.withSentIn(ctx)
	ns, err := c.NamespaceArray(ctx)
	if err != nil {
		return err
	}
	c.setNamespaces(ns)
	c.namespacesOf.Store(in.Load())
	return nil
}

// assign performs a type-safe assignment from a ua.Response to a typed pointer
// using generics instead of reflection.
func assign[T any](v ua.Response, res **T) error {
	r, ok := any(v).(*T)
	if !ok {
		return &InvalidResponseTypeError{Got: fmt.Sprintf("%T", v), Want: fmt.Sprintf("%T", (*T)(nil))}
	}
	*res = r
	return nil
}

// send sends a request and returns the typed response.
func send[T any](ctx context.Context, c *Client, req ua.Request) (*T, error) {
	var res *T
	err := c.Send(ctx, req, func(v ua.Response) error {
		return assign(v, &res)
	})
	return res, err
}

// InvalidResponseTypeError reports that the server answered a request with a
// response of another service type than the request expects. Got and Want are
// the Go types of the received and the expected response. It matches
// [errors.ErrInvalidResponseType] with errors.Is.
type InvalidResponseTypeError struct {
	Got  string // the Go type of the response received
	Want string // the Go type of the response the request expects
}

// Error returns the message, naming both response types.
func (e *InvalidResponseTypeError) Error() string {
	return fmt.Sprintf("opcua: invalid response: got %s want %s", e.Got, e.Want)
}

// Is reports whether target is [errors.ErrInvalidResponseType].
func (e *InvalidResponseTypeError) Is(target error) bool {
	return target == errors.ErrInvalidResponseType
}

// ReadValue reads the Value attribute of a single node.
//
// This is a convenience wrapper around [Client.Read] for the common case
// of reading one node's value. It returns timestamps from both source and server.
//
// For reading multiple nodes in one round-trip, use [Client.ReadValues].
// For reading attributes other than Value, use [Client.Read] directly.
func (c *Client) ReadValue(ctx context.Context, nodeID *ua.NodeID) (*ua.DataValue, error) {
	resp, err := c.Read(ctx, &ua.ReadRequest{
		NodesToRead: []*ua.ReadValueID{
			{NodeID: nodeID, AttributeID: ua.AttributeIDValue},
		},
		TimestampsToReturn: ua.TimestampsToReturnBoth,
	})
	if err != nil {
		return nil, err
	}
	if len(resp.Results) != 1 || resp.Results[0] == nil {
		return nil, ua.StatusBadUnknownResponse
	}
	return resp.Results[0], nil
}

// ReadValues reads the Value attribute of multiple nodes in a single request.
//
// This is more efficient than calling [Client.ReadValue] in a loop because
// all nodes are read in a single OPC-UA Read service call.
// Results are returned in the same order as the input node IDs, one per
// node: a response with another number of results fails with
// [ua.StatusBadUnknownResponse].
func (c *Client) ReadValues(ctx context.Context, nodeIDs ...*ua.NodeID) ([]*ua.DataValue, error) {
	items := make([]*ua.ReadValueID, len(nodeIDs))
	for i, nid := range nodeIDs {
		items[i] = &ua.ReadValueID{NodeID: nid, AttributeID: ua.AttributeIDValue}
	}
	resp, err := c.Read(ctx, &ua.ReadRequest{
		NodesToRead:        items,
		TimestampsToReturn: ua.TimestampsToReturnBoth,
	})
	if err != nil {
		return nil, err
	}
	if err := resultCount(len(resp.Results), len(items), "nodes to read"); err != nil {
		return nil, err
	}
	return resp.Results, nil
}

// resultCount checks that a response holds one result per operation of its
// request: the size and order of the results of Read and Write match those
// of the operations of the request (Part 4 §5.11.2, §5.11.4). It returns an
// error matching [ua.StatusBadUnknownResponse] otherwise.
func resultCount(got, want int, what string) error {
	if got != want {
		return fmt.Errorf("opcua: %d results for %d %s: %w", got, want, what, ua.StatusBadUnknownResponse)
	}
	return nil
}

// ReadItem specifies one node/attribute to read in a batch.
type ReadItem struct {
	NodeID      *ua.NodeID
	AttributeID ua.AttributeID
	IndexRange  string // optional; empty means entire value
}

// ReadResult holds the result of one read in a batch. StatusCode is the
// per-item status from the server; DataValue may be nil if the read failed.
type ReadResult struct {
	DataValue  *ua.DataValue
	StatusCode ua.StatusCode
}

// DefaultReadMultiChunkSize is the default max items per Read request when
// using ReadMulti, to stay under typical server MaxNodesPerRead limits.
const DefaultReadMultiChunkSize = 32

// ReadMulti performs a batch read of N nodes × attributes in one or more
// OPC UA Read calls, chunking by DefaultReadMultiChunkSize (or chunkSize if
// provided via [ReadMultiWithChunkSize]). Results are in the same order as
// items. Each result's StatusCode reflects the server's status for that
// item; a failed overall request returns (nil, err). A Read response that
// does not hold one result per item of its chunk fails the batch with an
// error matching [ua.StatusBadUnknownResponse].
func (c *Client) ReadMulti(ctx context.Context, items []ReadItem, opts ...ReadMultiOption) ([]ReadResult, error) {
	if len(items) == 0 {
		return nil, nil
	}
	chunkSize := int(DefaultReadMultiChunkSize)
	for _, o := range opts {
		if o.chunkSize > 0 {
			chunkSize = int(o.chunkSize)
		}
	}
	results := make([]ReadResult, len(items))
	for i := 0; i < len(items); i += chunkSize {
		end := i + chunkSize
		if end > len(items) {
			end = len(items)
		}
		chunk := items[i:end]
		rvs := make([]*ua.ReadValueID, len(chunk))
		for j, it := range chunk {
			attrID := it.AttributeID
			if attrID == 0 {
				attrID = ua.AttributeIDValue
			}
			rvs[j] = &ua.ReadValueID{
				NodeID:      it.NodeID,
				AttributeID: attrID,
				IndexRange:  it.IndexRange,
			}
		}
		req := &ua.ReadRequest{
			NodesToRead:        rvs,
			TimestampsToReturn: ua.TimestampsToReturnBoth,
		}
		resp, err := c.Read(ctx, req)
		if err != nil {
			return nil, err
		}
		if err := resultCount(len(resp.Results), len(chunk), "nodes to read"); err != nil {
			return nil, err
		}
		for k, dv := range resp.Results {
			idx := i + k
			results[idx] = ReadResult{DataValue: dv, StatusCode: dv.Status}
		}
	}
	return results, nil
}

// ReadMultiOption configures [Client.ReadMulti].
type ReadMultiOption struct{ chunkSize uint32 }

// ReadMultiWithChunkSize sets the max number of items per Read request.
// If 0 or unset, [DefaultReadMultiChunkSize] is used.
func ReadMultiWithChunkSize(n uint32) ReadMultiOption {
	return ReadMultiOption{chunkSize: n}
}

// WriteValue writes a DataValue to a single node's Value attribute.
//
// Returns the status code from the server indicating success or failure.
// For writing multiple nodes in one round-trip, use [Client.WriteValues].
func (c *Client) WriteValue(ctx context.Context, nodeID *ua.NodeID, value *ua.DataValue) (ua.StatusCode, error) {
	resp, err := c.Write(ctx, &ua.WriteRequest{
		NodesToWrite: []*ua.WriteValue{
			{
				NodeID:      nodeID,
				AttributeID: ua.AttributeIDValue,
				Value:       value,
			},
		},
	})
	if err != nil {
		return ua.StatusBad, err
	}
	if len(resp.Results) != 1 {
		return ua.StatusBad, unknownOutcome(ua.StatusBadUnknownResponse)
	}
	return resp.Results[0], nil
}

// WriteValues writes multiple values in a single request. The status codes
// are in the order of writes, one per write: a response with another number
// of results fails with [ua.StatusBadUnknownResponse].
func (c *Client) WriteValues(ctx context.Context, writes ...*ua.WriteValue) ([]ua.StatusCode, error) {
	resp, err := c.Write(ctx, &ua.WriteRequest{
		NodesToWrite: writes,
	})
	if err != nil {
		return nil, err
	}
	if err := resultCount(len(resp.Results), len(writes), "nodes to write"); err != nil {
		return nil, unknownOutcome(err)
	}
	return resp.Results, nil
}

// BrowseAll collects all hierarchical forward references for a node.
//
// It automatically follows continuation points until all references are
// retrieved. Results are accumulated in memory and returned as a slice; more
// than 1048576 references are an error that matches ua.StatusBadResponseTooLarge.
//
// For streaming results without accumulating in memory, use
// [Node.BrowseAll] which returns an [iter.Seq2] iterator.
func (c *Client) BrowseAll(ctx context.Context, nodeID *ua.NodeID) ([]*ua.ReferenceDescription, error) {
	return collectReferences(c.Node(nodeID).BrowseAll(ctx, id.HierarchicalReferences, ua.BrowseDirectionForward, ua.NodeClassAll, true), maxReferences)
}

// CallMethod calls a method on a server object.
//
// This is a convenience wrapper around [Client.Call] that automatically
// wraps the variadic args into [ua.Variant] values. For full control
// over the request, use [Client.Call] directly.
//
// objectID is the NodeID of the object that owns the method.
// methodID is the NodeID of the method to call.
func (c *Client) CallMethod(ctx context.Context, objectID, methodID *ua.NodeID, args ...any) (*ua.CallMethodResult, error) {
	variants := make([]*ua.Variant, len(args))
	for i, a := range args {
		v, err := ua.NewVariant(a)
		if err != nil {
			return nil, fmt.Errorf("opcua: call method arg %d: %w", i, err)
		}
		variants[i] = v
	}
	return c.Call(ctx, &ua.CallMethodRequest{
		ObjectID:       objectID,
		MethodID:       methodID,
		InputArguments: variants,
	})
}

// ServerStatus reads the server's ServerStatusDataType from node i=2256.
func (c *Client) ServerStatus(ctx context.Context) (*ua.ServerStatusDataType, error) {
	node := c.Node(ua.NewNumericNodeID(0, id.ServerServerStatus))
	v, err := node.Value(ctx)
	if err != nil {
		return nil, err
	}
	eo, ok := v.Value().(*ua.ExtensionObject)
	if !ok {
		return nil, fmt.Errorf("opcua: server status: expected ExtensionObject, got %T", v.Value())
	}
	ss, ok := eo.Value.(*ua.ServerStatusDataType)
	if !ok {
		return nil, fmt.Errorf("opcua: server status: expected *ServerStatusDataType, got %T", eo.Value)
	}
	return ss, nil
}

// QueryFirst executes a QueryFirst service call. As in the results of Browse,
// the index of a NamespaceUri that the client knows ([Client.Namespaces]) takes
// its place in the ExpandedNodeIds of the data sets.
func (c *Client) QueryFirst(ctx context.Context, req *ua.QueryFirstRequest) (*ua.QueryFirstResponse, error) {
	stats.Client().Add("QueryFirst", 1)
	res, err := send[ua.QueryFirstResponse](ctx, c, req)
	if err == nil {
		c.localizeDataSets(res.QueryDataSets)
	}
	return res, err
}

// QueryNext executes a QueryNext service call to continue a previous query. Its
// data sets have the ExpandedNodeIds that those of QueryFirst have.
func (c *Client) QueryNext(ctx context.Context, req *ua.QueryNextRequest) (*ua.QueryNextResponse, error) {
	stats.Client().Add("QueryNext", 1)
	res, err := send[ua.QueryNextResponse](ctx, c, req)
	if err == nil {
		c.localizeDataSets(res.QueryDataSets)
	}
	return res, err
}

// MethodArguments reads the InputArguments and OutputArguments properties
// of a method node. Returns nil slices for methods without declared arguments
// and the Bad StatusCode of the Browse (Bad_NodeIdUnknown) for an unknown method.
func (c *Client) MethodArguments(ctx context.Context, objectID, methodID *ua.NodeID) (inputs, outputs []*ua.Argument, err error) {
	methodNode := c.Node(methodID)
	refs, err := methodNode.References(ctx, id.HasProperty, ua.BrowseDirectionForward, ua.NodeClassVariable, true)
	if err != nil {
		return nil, nil, err
	}

	for _, ref := range refs {
		name := ref.BrowseName.Name
		arg := localTarget(ref.NodeID)
		if name != "InputArguments" && name != "OutputArguments" || arg == nil {
			continue
		}

		v, err := c.Node(arg).Value(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("opcua: method arguments: read %s: %w", name, err)
		}
		args, err := extractArguments(v)
		if err != nil {
			return nil, nil, fmt.Errorf("opcua: method arguments: decode %s: %w", name, err)
		}
		if name == "InputArguments" {
			inputs = args
		} else {
			outputs = args
		}
	}
	return inputs, outputs, nil
}

// extractArguments decodes an array of ExtensionObject-wrapped Argument structs
// from a Variant.
func extractArguments(v *ua.Variant) ([]*ua.Argument, error) {
	if v == nil || v.Value() == nil {
		return nil, nil
	}
	eos, ok := v.Value().([]*ua.ExtensionObject)
	if !ok {
		return nil, fmt.Errorf("opcua: expected []*ExtensionObject, got %T", v.Value())
	}
	var args []*ua.Argument
	for _, eo := range eos {
		arg, ok := eo.Value.(*ua.Argument)
		if !ok {
			return nil, fmt.Errorf("opcua: expected *Argument, got %T", eo.Value)
		}
		args = append(args, arg)
	}
	return args, nil
}

// ReadHistory reads raw historical values for a single node within a time range.
// It returns up to maxValues results. Use maxValues=0 for all values in the range.
//
// ReadHistory follows continuation points until it has maxValues values or
// the history is exhausted, and releases the continuation point a server
// still holds for a truncated read. A node with Good_NoData returns no
// values and no error; a Bad status of the node is returned as the error (a
// [ua.StatusCode]).
func (c *Client) ReadHistory(ctx context.Context, nodeID *ua.NodeID, start, end time.Time, maxValues uint32) ([]*ua.DataValue, error) {
	return collectHistory(c.dataHistory(ctx, nodeID, start, end, maxValues, maxValues))
}

// SecurityPolicy returns the security policy URI of the active secure channel.
func (c *Client) SecurityPolicy() string {
	return c.cfg.sechan.SecurityPolicyURI
}

// SecurityMode returns the message security mode of the active secure channel.
func (c *Client) SecurityMode() ua.MessageSecurityMode {
	return c.cfg.sechan.SecurityMode
}

// ChannelEncrypted reports whether the messages of the active secure channel are
// encrypted, for what is not to be sent over another one: its mode is SignAndEncrypt,
// or it is one of opc.https, which TLS encrypts, with a SecurityPolicy other than
// None (a server may ask for more: that the policy has SignAndEncrypt enabled). It is
// false without a channel. The calls of this module that carry credentials ask it
// before they send them (uamethod.ErrNotEncrypted).
func (c *Client) ChannelEncrypted() bool {
	sc := c.SecureChannel()
	switch {
	case sc == nil:
		return false
	case sc.IsHTTPS():
		return sc.SecurityPolicyURI() != ua.SecurityPolicyURINone
	}
	return sc.SecurityMode() == ua.MessageSecurityModeSignAndEncrypt
}

// NamespaceURI returns the namespace URI for the given namespace index.
// Returns an error if the index is out of bounds.
func (c *Client) NamespaceURI(ctx context.Context, idx uint16) (string, error) {
	ns, err := c.NamespaceArray(ctx)
	if err != nil {
		return "", err
	}
	if int(idx) >= len(ns) {
		return "", fmt.Errorf("opcua: namespace index %d out of range (max %d)", idx, len(ns)-1)
	}
	return ns[idx], nil
}

// WriteAttribute writes a single attribute value to a node.
func (c *Client) WriteAttribute(ctx context.Context, nodeID *ua.NodeID, attrID ua.AttributeID, value *ua.DataValue) (ua.StatusCode, error) {
	resp, err := c.Write(ctx, &ua.WriteRequest{
		NodesToWrite: []*ua.WriteValue{
			{
				NodeID:      nodeID,
				AttributeID: attrID,
				Value:       value,
			},
		},
	})
	if err != nil {
		return ua.StatusBad, err
	}
	if len(resp.Results) != 1 {
		return ua.StatusBad, unknownOutcome(ua.StatusBadUnknownResponse)
	}
	return resp.Results[0], nil
}

// ReadHistoryAll returns an iterator that reads all historical data values for a node
// within the given time range, automatically following continuation points.
//
// When the consumer stops early, or ctx is done, while the server holds a
// continuation point for the read, the iterator releases it. A done ctx
// ends the iteration with ctx.Err().
func (c *Client) ReadHistoryAll(ctx context.Context, nodeID *ua.NodeID, start, end time.Time) iter.Seq2[*ua.DataValue, error] {
	return c.dataHistory(ctx, nodeID, start, end, 0, 0)
}

// WriteNodeValue writes a Go value to the Value attribute of a node.
// The value is wrapped in a Variant using NewVariant, which auto-detects
// the OPC-UA type from the Go type.
func (c *Client) WriteNodeValue(ctx context.Context, nodeID *ua.NodeID, value any) (ua.StatusCode, error) {
	v, err := ua.NewVariant(value)
	if err != nil {
		return ua.StatusBad, fmt.Errorf("opcua: create variant: %w", err)
	}
	return c.WriteAttribute(ctx, nodeID, ua.AttributeIDValue, &ua.DataValue{
		EncodingMask: ua.DataValueValue,
		Value:        v,
	})
}
