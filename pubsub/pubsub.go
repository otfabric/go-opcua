// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

const defaultRetryInterval = 5 * time.Second

// PubSub is a PubSub runtime: the publishers and subscribers of one
// configuration. Create it with [New] and run it with [PubSub.Start].
//
// All methods are safe for concurrent use.
type PubSub struct {
	opts   options
	log    *callback.Logger
	codecs func(encoding) codec

	ksMu sync.RWMutex
	// keys runs the KeySources of the application (keyisolation.go).
	keys       keyCalls
	keySources map[string]security.KeySource
	// gates are the restart gates of SecurityGroups (GateSecurityGroup),
	// guarded by ksMu.
	gates map[string]*keyGate

	mu sync.Mutex
	// pending are the callbacks (events, handlers, target writes, event
	// subscriptions) collected under mu; unlock runs them after releasing
	// it, in order.
	pending []func()
	// asked are the answers of the options the call that holds mu asked
	// before it took mu: application code.
	asked   asked
	enabled bool
	running bool
	closed  bool
	// waiting is set before Close waits for wg: wg.Add is allowed only
	// before (closeTransportLocked).
	waiting bool
	// closeDone is closed when the first Close ends, with closeErr its
	// result.
	closeDone chan struct{}
	closeErr  error
	// closing is set with closed: the delivery lanes stop.
	closing atomic.Bool
	root    base
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	nextID  ComponentID
	conns   []*connection
	pdss    []*publishedDataSet
	comps   map[ComponentID]component
	seqs    sequenceRecords
	// requestRecords are the MessageNonces of the ActionRequests that
	// connections which were removed received.
	requestRecords requestRecords
	// defaultPub is the default PublisherId of the application, whose
	// announcements appSeq numbers; probes are the probes for them that were
	// received lately, removed has the announcements of connections that were
	// removed, and callMu guards the calls of Application and Endpoints of the
	// DiscoveryOptions.
	defaultPub message.PublisherID
	// epoch is the start of the intervals of the cyclic announcements.
	epoch   time.Time
	appSeq  *atomic.Uint32
	probes  map[probeKey]*probeCopies
	removed *discoveryLimiter
	callMu  sync.Mutex
	// versions are the GroupVersions of the groups that were removed.
	// changes counts the changes in progress (BeginChange), undos those that
	// undo one; updating are the versions of the groups there were, and
	// released is closed when the groups that are held back publish.
	versions       versionRecords
	changes, undos int
	updating       []*groupVersions
	released       chan struct{}
	// standing is the configuration before the changes, nil without one that
	// is in progress or did not publish.
	standing *ua.PubSubConfigurationDataType
	// reqSeq numbers the RequestIds of CallAction (guarded by mu);
	// actNonces the secured action requests, which actMu sends in the
	// order of their nonces.
	reqSeq    uint16
	actNonces requestNonces
	actMu     chanMutex
	// actSeq numbers the chunked action messages (their
	// MessageSequenceNumber).
	actSeq atomic.Uint32
	// panics is Counters.Panics of the runtime: protect counts without mu,
	// which the caller may hold. exits is Counters.CallbackExits.
	panics atomic.Uint64
	exits  atomic.Uint64

	// sec delivers the events of the SecurityObserver and tally counts
	// what the receive path drops for it; both nil without one. secStop
	// ends the goroutine that reports the counts, which closes secDone.
	sec *secobs.Queue[SecurityEvent]
	// evDropped and evAuditDropped count the events of PublishedEvents
	// that the queue of a DataSetWriter lost (event_queue.go).
	evDropped, evAuditDropped atomic.Uint64
	tally                     *secobs.Tally[tallied]
	secStop, secDone          chan struct{}
}

// component is implemented by all components.
type component interface {
	b() *base
}

// base is the part every component shares. It is guarded by PubSub.mu.
type base struct {
	id      ComponentID
	kind    ComponentKind
	name    string
	parent  ComponentID
	enabled bool
	state   ua.PubSubState
	err     error
	ctr     Counters
	diag    diagState
}

func (b *base) b() *base { return b }

func (b *base) info() ComponentInfo {
	return ComponentInfo{ID: b.id, Kind: b.kind, Name: b.name, Parent: b.parent, Enabled: b.enabled, State: b.state}
}

// New creates a runtime for a configuration. cfg may be nil for an empty,
// enabled runtime to which components are added later. The configuration is
// copied; later changes to cfg have no effect.
func New(cfg *ua.PubSubConfigurationDataType, opts ...Option) (*PubSub, error) {
	if cfg == nil {
		cfg = &ua.PubSubConfigurationDataType{Enabled: true}
	}
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	p := &PubSub{
		comps:      map[ComponentID]component{},
		keySources: map[string]security.KeySource{},
		appSeq:     new(atomic.Uint32),
		probes:     map[probeKey]*probeCopies{},
		removed:    newDiscoveryLimiter(),
		epoch:      time.Now(),
	}
	for _, o := range opts {
		o(&p.opts)
	}
	// The runtime logs while it holds its locks: through the lane of a
	// library logger, which runs no code of the application.
	p.log = callback.NewLogger(p.opts.logger)
	codecs := p.opts.codecs
	if codecs == nil {
		codecs = p.defaultCodecs
	}
	p.codecs = func(e encoding) codec { return safeCodec{p: p, c: codecs(e)} }
	if p.opts.retryInterval <= 0 {
		p.opts.retryInterval = defaultRetryInterval
	}
	p.opts.discovery = p.opts.discovery.normalized()
	p.opts.actions = p.opts.actions.normalized()
	ifs, _ := net.Interfaces()
	p.defaultPub = message.NewPublisherID(message.PublisherIDUInt64, defaultPublisherID(p.opts.defaultPublisherID, ifs))
	for k, v := range p.opts.keySources {
		p.keySources[k] = v
	}
	p.actMu.init()
	p.root = base{id: Root, kind: KindPubSub, name: "PublishSubscribe", enabled: cfg.Enabled, state: ua.PubSubStateDisabled}
	p.enabled = cfg.Enabled

	// The options are application code: asked before the lock.
	fields := make([][]*ua.FieldMetaData, len(cfg.PublishedDataSets))
	for i, pds := range cfg.PublishedDataSets {
		fields[i] = p.resolveFields(pds)
	}
	ks := p.defaultKeyServices()
	p.lock()
	defer p.unlock()
	p.asked = asked{keyDefaults: ks}
	defer func() { p.asked = asked{} }()
	for i, pds := range cfg.PublishedDataSets {
		p.asked.fields = fields[i]
		if _, err := p.addPublishedDataSetLocked(pds); err != nil {
			return nil, err
		}
	}
	for _, c := range cfg.Connections {
		if _, err := p.addConnectionLocked(c); err != nil {
			return nil, err
		}
	}
	p.reconcileLocked()
	p.startSecurityObserver()
	return p, nil
}

// lock and unlock guard the runtime. unlock runs the callbacks collected
// while the lock was held.
func (p *PubSub) lock() { p.mu.Lock() }

func (p *PubSub) unlock() {
	fns := p.pending
	p.pending = nil
	p.mu.Unlock()
	if len(fns) > 0 {
		p.runCallbacks(fns)
	}
}

// runCallbacks runs the callbacks collected under p.mu, in order. When one
// ends the goroutine (runtime.Goexit), the others still run before it ends.
func (p *PubSub) runCallbacks(fns []func()) {
	i := 0
	defer func() {
		if i < len(fns) {
			p.runCallbacks(fns[i+1:])
		}
	}()
	for ; i < len(fns); i++ {
		p.protect("callback", fns[i])
	}
}

// protect runs f, which may call application code, and turns a panic into a
// logged and counted error instead of a crash of the program (a server with
// WithPubSub in particular). It reports whether f panicked. p.mu may be held,
// unless f takes it; a caller that holds it releases it with a deferred
// unlock, so that it is released when f ends its goroutine.
//
// recover does not see runtime.Goexit: application code that ends its
// goroutine ends the goroutine of the runtime that called it. protect counts
// it (Counters.CallbackExits) and logs it; the goroutines of the runtime
// recover their state when it happens (exit.go).
func (p *PubSub) protect(what string, f func()) (panicked bool) {
	returned := false
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			p.panics.Add(1)
			p.log.Error("pubsub: recovered from a panic", "in", what, "panic", r, "stack", string(debug.Stack()))
		} else if !returned {
			p.exits.Add(1)
			p.log.Error("pubsub: application code ended its goroutine (runtime.Goexit)", "in", what)
		}
	}()
	f()
	returned = true
	return false
}

// ErrCallbackExited is the error ([Status.LastError], [Event.Err]) of a
// connection or a writer group whose goroutine application code ended with
// runtime.Goexit, which recover does not see: an event handler, a
// KeySource, a transport or a hook of the options. The
// component is in Error for the RetryInterval ([WithRetryInterval]) and then
// starts again, with a new transport; what it held (pending Action
// responses, chunks being reassembled) is dropped.
// Counters.CallbackExits counts these ends.
var ErrCallbackExited = errors.New("pubsub: application code ended a goroutine of the runtime (runtime.Goexit)")

// ErrCloseTimeout is returned by [PubSub.Close] when goroutines of the
// runtime did not end within the close timeout ([WithCloseTimeout]):
// application code holds them up, and they end when it returns.
var ErrCloseTimeout = errors.New("pubsub: goroutines of the runtime did not end within the close timeout")

// DefaultCloseTimeout is how long [PubSub.Close] waits for the goroutines of
// the runtime without [WithCloseTimeout].
const DefaultCloseTimeout = 10 * time.Second

// waitGoroutines waits for wg, at most d; it reports whether they ended.
func (p *PubSub) waitGoroutines(d time.Duration) bool {
	return runWithin(d, p.wg.Wait)
}

// runWithin runs f on a goroutine of its own and waits for it at most d; it
// reports whether f returned.
func runWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() {
		f()
		close(done)
	}()
	t := time.NewTimer(max(d, 0))
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

func (p *PubSub) closeTimeout() time.Duration {
	if d := p.opts.closeTimeout; d > 0 {
		return d
	}
	return DefaultCloseTimeout
}

// closeTransportLocked closes tc on a goroutine of its own: a transport
// whose Close blocks holds up nothing else. Close waits for it until it
// waits for the goroutines. p.mu is held.
func (p *PubSub) closeTransportLocked(tc transport.Connection) {
	tracked := !p.waiting
	if tracked {
		p.wg.Add(1)
	}
	go func() {
		if tracked {
			defer p.wg.Done()
		}
		_ = tc.Close()
	}()
}

// withLock runs f with p.mu held, released by a deferred unlock: f may call
// application code that ends its goroutine.
func (p *PubSub) withLock(f func()) {
	p.lock()
	defer p.unlock()
	f()
}

// goApp runs f, application code that p.mu or the locks of the caller must
// not wait for, on a goroutine of the runtime that Close waits for.
func (p *PubSub) goApp(what string, f func()) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.protect(what, f)
	}()
}

// goWriterEvents runs f, a call of the EventSource for w, on a goroutine of
// the runtime once the calls for w before it have returned: a cancel never
// overtakes its subscription, nor a subscription the cancel before it.
// Caller holds p.mu.
func (p *PubSub) goWriterEvents(w *dataSetWriter, f func()) {
	prev, done := w.evTail, make(chan struct{})
	w.evTail = done
	p.goApp("EventSource", func() {
		defer close(done)
		if prev != nil {
			<-prev
		}
		f()
	})
}

// later queues f to run after the lock is released.
func (p *PubSub) later(f func()) { p.pending = append(p.pending, f) }

func (p *PubSub) emit(ev Event) {
	if len(p.opts.eventHandlers) == 0 {
		return
	}
	hs := p.opts.eventHandlers
	p.later(func() {
		for _, h := range hs {
			h(ev)
		}
	})
}

func (p *PubSub) setState(b *base, s ua.PubSubState, err error) {
	if s == ua.PubSubStateError {
		b.err = err
	}
	if b.state == s {
		return
	}
	old := b.state
	b.state = s
	b.ctr.StateChanges++
	p.countTransition(b, old, s)
	if s == ua.PubSubStateError {
		p.log.Warn("pubsub: state change", "kind", b.kind.String(), "name", b.name, "from", old.String(), "to", s.String(), "error", err)
	} else {
		p.log.Debug("pubsub: state change", "kind", b.kind.String(), "name", b.name, "from", old.String(), "to", s.String())
	}
	ev := Event{Type: EventStateChanged, Component: b.info(), OldState: old}
	if s == ua.PubSubStateError {
		ev.Err = err
	}
	p.emit(ev)
}

func (p *PubSub) newID() ComponentID {
	p.nextID++
	return p.nextID
}

// Start starts the runtime: connections open their transports, writer groups
// publish and readers subscribe. Cancelling ctx stops the runtime again (all
// components become Paused) until the next Start. Start on a running runtime
// does nothing; Start after Close returns [ErrClosed].
//
// The transports open in the background: Start returns before the readers
// can receive. [PubSub.Ready] waits for that.
func (p *PubSub) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	uris := p.namespaceArray()
	p.lock()
	defer p.unlock()
	if p.closed {
		return ErrClosed
	}
	if p.running {
		if p.ctx.Err() == nil {
			return nil
		}
		// The context of the previous run ended and the goroutine that
		// watches it has not stopped the runtime yet: stop it here, the
		// components of that run are already cancelled.
		p.running = false
		p.reconcileLocked()
	}
	p.fillAllNamespaces(uris)
	p.ctx, p.cancel = context.WithCancel(ctx)
	p.running = true
	runCtx := p.ctx
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		<-runCtx.Done()
		p.lock()
		defer p.unlock()
		if p.ctx == runCtx && p.running {
			p.running = false
			p.reconcileLocked()
		}
	}()
	p.reconcileLocked()
	return nil
}

// Ready waits until every running connection has opened its transport, and those
// of the queues with credentials of their own, and made its first subscriptions: those of its readers, its discovery
// listener and its Action requests and responses. A datagram or broker
// message sent to the runtime after Ready reaches it; one sent before may be
// lost. A subscription that failed is retried in the background and shows in
// the Status of the connection; Ready does not wait for the retry.
//
// Ready waits as long as a transport does not open (a broker that is not
// reachable): bound it with ctx. It returns an error if the runtime is not
// running or stops while waiting, or ctx ends.
func (p *PubSub) Ready(ctx context.Context) error {
	p.lock()
	if p.closed {
		p.unlock()
		return ErrClosed
	}
	if !p.running {
		p.unlock()
		return ErrNotRunning
	}
	run := p.ctx
	var conns, links []<-chan struct{}
	for _, c := range p.conns {
		if c.cancel != nil && c.ready != nil {
			conns = append(conns, c.ready)
		}
	}
	p.unlock()
	if err := p.waitReady(ctx, run, conns); err != nil {
		return err
	}
	// The transports of the queues open after that of the connection.
	p.lock()
	for _, c := range p.conns {
		for _, l := range c.links {
			links = append(links, l.ready)
		}
	}
	p.unlock()
	return p.waitReady(ctx, run, links)
}

// waitReady waits until ready are closed.
func (p *PubSub) waitReady(ctx, run context.Context, ready []<-chan struct{}) error {
	for _, ch := range ready {
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		case <-run.Done():
			if p.isClosed() {
				return ErrClosed
			}
			return ErrNotRunning
		}
	}
	return nil
}

// Close stops the runtime and waits for its goroutines, at most the close
// timeout ([WithCloseTimeout]). It closes all transports. Close is
// idempotent; the runtime cannot be started again.
//
// Goroutines that application code holds up (a callback, a transport that
// does not return) may outlive the timeout: Close then returns
// [ErrCloseTimeout], and they end when that code returns. The callbacks of
// the runtime (DataSetHandler, TargetWriter, event handlers, Action
// handlers, the SecurityObserver) run on its goroutines: Close called from
// one of them returns ErrCloseTimeout; start it in a goroutine of its own
// instead. A later call waits for the first and returns its result. The
// DataSets that wait for the DataSetHandlers are dropped.
func (p *PubSub) Close() (err error) {
	// The runtime stops even if application code that stopping calls
	// (reconcileLocked) ends this goroutine.
	first := false
	var done chan struct{}
	defer func() {
		if !first {
			if done != nil {
				// The result of the first call, when it ends.
				<-done
				err = p.closeErr
			}
			return
		}
		deadline := time.Now().Add(p.closeTimeout())
		p.withLock(func() { p.waiting = true })
		ok := p.waitGoroutines(time.Until(deadline))
		// The SecurityObserver is application code as well.
		ok = runWithin(time.Until(deadline), p.stopSecurityObserver) && ok
		ok = p.keys.close(max(time.Until(deadline), time.Nanosecond)) && ok
		if !ok {
			p.log.Warn("pubsub: goroutines of the runtime did not end within the close timeout", "timeout", p.closeTimeout())
			err = ErrCloseTimeout
		}
		p.log.Settle()
		p.closeErr = err
		close(p.closeDone)
	}()
	p.withLock(func() {
		if p.closed {
			done = p.closeDone
			return
		}
		first = true
		p.closeDone = make(chan struct{})
		p.closed = true
		p.closing.Store(true)
		p.running = false
		if p.cancel != nil {
			defer p.cancel()
		}
		p.reconcileLocked()
	})
	return nil
}

// Running reports whether the runtime was started and is not stopped.
func (p *PubSub) Running() bool {
	p.lock()
	defer p.unlock()
	return p.running
}

// SetKeySource sets (or, with nil, removes) the keys of a SecurityGroup at
// run time, for example when a Security Key Service pushes new keys. The
// restart gate of the SecurityGroup (GateSecurityGroup) stays; it forgets
// the future keys it saw from the old source.
func (p *PubSub) SetKeySource(securityGroupID string, ks security.KeySource) {
	p.ksMu.Lock()
	defer p.ksMu.Unlock()
	p.setKeySourceLocked(securityGroupID, ks)
}

// ReplaceKeySource is SetKeySource if the KeySource set for the SecurityGroup
// is before (nil: none is set), and reports whether it was: what supplies keys
// replaces or removes its own KeySource with it, and not one that was set
// meanwhile. before is compared with ==. The KeySourceLookups are not asked.
func (p *PubSub) ReplaceKeySource(securityGroupID string, before, ks security.KeySource) bool {
	p.ksMu.Lock()
	defer p.ksMu.Unlock()
	if p.keySources[securityGroupID] != before {
		return false
	}
	p.setKeySourceLocked(securityGroupID, ks)
	return true
}

// setKeySourceLocked does what SetKeySource does, under ksMu.
func (p *PubSub) setKeySourceLocked(securityGroupID string, ks security.KeySource) {
	if ks == nil {
		delete(p.keySources, securityGroupID)
	} else {
		p.keySources[securityGroupID] = ks
	}
	if g := p.gates[securityGroupID]; g != nil {
		// A new source: the future keys of the old one prove nothing,
		// and what is still observing it records nothing (under ksMu, so
		// that no KeySource is handed out with the new source and the
		// old generation).
		g.rebase()
	}
}

// KeySource returns the keys of a SecurityGroup, nil if none are known. The
// KeySource of a gated SecurityGroup (GateSecurityGroup) gives only the keys
// the gate allows.
func (p *PubSub) KeySource(securityGroupID string) security.KeySource {
	ks, g, gen := p.sourceOf(securityGroupID)
	if ks == nil {
		return nil
	}
	if g != nil {
		return &gatedSource{KeySource: p.isolated(ks, securityGroupID), g: g, gen: gen, group: securityGroupID}
	}
	return ks
}

// sourceOf returns the KeySource of a SecurityGroup without the gate, its
// gate (nil if none) and the generation of the gate the source belongs
// to, read together: SetKeySource changes both under ksMu.
func (p *PubSub) sourceOf(securityGroupID string) (security.KeySource, *keyGate, uint64) {
	p.ksMu.RLock()
	ks := p.keySources[securityGroupID]
	g := p.gates[securityGroupID]
	var gen uint64
	if g != nil {
		gen = g.generation()
	}
	p.ksMu.RUnlock()
	if ks != nil {
		return ks, g, gen
	}
	// The lookups are fixed for the life of the runtime; a source set
	// meanwhile starts a new generation, which refuses this one.
	for _, l := range p.opts.keyLookups {
		ks = p.lookupKeySource(l, securityGroupID)
		if ks != nil {
			return ks, g, gen
		}
	}
	return nil, g, gen
}

// reconcileLocked brings every component to the state its configuration and
// its parent call for, starting and stopping what has to run.
func (p *PubSub) reconcileLocked() {
	switch {
	case !p.enabled:
		p.setState(&p.root, ua.PubSubStateDisabled, nil)
	case !p.running:
		p.setState(&p.root, ua.PubSubStatePaused, nil)
	default:
		p.setState(&p.root, ua.PubSubStateOperational, nil)
	}
	op := p.root.state == ua.PubSubStateOperational
	for _, c := range p.conns {
		p.reconcileConnection(c, op)
	}
}

// Enable enables a component (or, with [Root], the runtime). Like the Enable
// method of the PubSubStatusType it fails with Bad_InvalidState if the
// component is not Disabled.
func (p *PubSub) Enable(id ComponentID) error { return p.setEnabled(id, true) }

// Disable disables a component (or, with [Root], the runtime). It fails with
// Bad_InvalidState if the component is already Disabled.
func (p *PubSub) Disable(id ComponentID) error { return p.setEnabled(id, false) }

func (p *PubSub) setEnabled(id ComponentID, on bool) error {
	p.lock()
	defer p.unlock()
	if p.closed {
		return ErrClosed
	}
	var b *base
	if id == Root {
		b = &p.root
	} else {
		c := p.comps[id]
		if c == nil {
			return fmt.Errorf("pubsub: no component with id %d: %w", id, ua.StatusBadNotFound)
		}
		b = c.b()
		if b.kind == KindPublishedDataSet {
			return fmt.Errorf("pubsub: a published data set has no state machine: %w", ua.StatusBadNotSupported)
		}
	}
	if b.enabled == on {
		if on {
			return fmt.Errorf("pubsub: %s %q is already enabled: %w", b.kind, b.name, ua.StatusBadInvalidState)
		}
		return fmt.Errorf("pubsub: %s %q is already disabled: %w", b.kind, b.name, ua.StatusBadInvalidState)
	}
	b.enabled = on
	if id == Root {
		p.enabled = on
	}
	// The transitions this causes count as caused by the method (Part 14
	// §9.1.11.2); one to Operational may only follow later, when the
	// transport is open.
	b.diag.enableReq, b.diag.disableReq = on, !on
	p.reconcileLocked()
	b.diag.disableReq = false
	return nil
}

// State returns the state of a component (or, with [Root], of the runtime).
func (p *PubSub) State(id ComponentID) (ua.PubSubState, error) {
	p.lock()
	defer p.unlock()
	if id == Root {
		return p.root.state, nil
	}
	c := p.comps[id]
	if c == nil {
		return ua.PubSubStateDisabled, fmt.Errorf("pubsub: no component with id %d: %w", id, ua.StatusBadNotFound)
	}
	return c.b().state, nil
}

// Status returns the state and the diagnostic counters of a component (or,
// with [Root], of the runtime). Counters are aggregated over the children.
func (p *PubSub) Status(id ComponentID) (Status, error) {
	p.lock()
	defer p.unlock()
	if id == Root {
		st := Status{ComponentInfo: p.root.info(), LastError: p.root.err}
		st.Counters = p.root.ctr
		st.Counters.Panics = p.panics.Load()
		st.Counters.CallbackExits = p.exits.Load()
		ls := p.log.Stats()
		st.Counters.LogRecordsDropped, st.Counters.LogHandlerFailures = ls.Dropped, ls.Panics+ls.Exits+ls.Failures
		for _, c := range p.conns {
			ctr := p.aggregate(c)
			st.Counters.add(&ctr)
		}
		return st, nil
	}
	c := p.comps[id]
	if c == nil {
		return Status{}, fmt.Errorf("pubsub: no component with id %d: %w", id, ua.StatusBadNotFound)
	}
	b := c.b()
	return Status{ComponentInfo: b.info(), LastError: b.err, Counters: p.aggregate(c)}, nil
}

func (p *PubSub) aggregate(c component) Counters {
	ctr := c.b().ctr
	switch x := c.(type) {
	case *connection:
		for _, g := range x.wgs {
			s := p.aggregate(g)
			ctr.add(&s)
		}
		for _, g := range x.rgs {
			s := p.aggregate(g)
			ctr.add(&s)
		}
	case *writerGroup:
		for _, w := range x.writers {
			ctr.add(&w.ctr)
		}
	case *readerGroup:
		for _, r := range x.readers {
			ctr.add(&r.ctr)
		}
	}
	return ctr
}

// Components lists the components of the runtime: connections, each followed
// by its writer groups with their writers and its reader groups with their
// readers, then the published data sets.
func (p *PubSub) Components() []ComponentInfo {
	p.lock()
	defer p.unlock()
	var out []ComponentInfo
	for _, c := range p.conns {
		out = append(out, c.info())
		for _, g := range c.wgs {
			out = append(out, g.info())
			for _, w := range g.writers {
				out = append(out, w.info())
			}
		}
		for _, g := range c.rgs {
			out = append(out, g.info())
			for _, r := range g.readers {
				out = append(out, r.info())
			}
		}
	}
	for _, d := range p.pdss {
		out = append(out, d.info())
	}
	return out
}

// Component returns the description of a component.
func (p *PubSub) Component(id ComponentID) (ComponentInfo, error) {
	p.lock()
	defer p.unlock()
	if id == Root {
		return p.root.info(), nil
	}
	c := p.comps[id]
	if c == nil {
		return ComponentInfo{}, fmt.Errorf("pubsub: no component with id %d: %w", id, ua.StatusBadNotFound)
	}
	return c.b().info(), nil
}

// Lookup returns the id of the component of the given kind and name below a
// parent ([Root] for connections and published data sets).
func (p *PubSub) Lookup(kind ComponentKind, parent ComponentID, name string) (ComponentID, bool) {
	p.lock()
	defer p.unlock()
	for id, c := range p.comps {
		b := c.b()
		if b.kind == kind && b.parent == parent && b.name == name {
			return id, true
		}
	}
	return 0, false
}

// Configuration returns the current configuration of the runtime, including
// the components added at run time and the DataSetMetaData readers learned
// from metadata messages.
func (p *PubSub) Configuration() *ua.PubSubConfigurationDataType {
	p.lock()
	defer p.unlock()
	p.useVersions(p.writerGroups()...)
	return p.configuration()
}

// StandingConfiguration is [PubSub.Configuration], but the one before a change
// that is in progress ([PubSub.BeginChange]) or that ended without publishing.
// The caller does not change it.
func (p *PubSub) StandingConfiguration() *ua.PubSubConfigurationDataType {
	p.lock()
	defer p.unlock()
	if p.standing != nil {
		return p.standing
	}
	p.useVersions(p.writerGroups()...)
	return p.configuration()
}

// configuration is Configuration. p.mu is held.
func (p *PubSub) configuration() *ua.PubSubConfigurationDataType {
	cfg := &ua.PubSubConfigurationDataType{Enabled: p.enabled}
	for _, d := range p.pdss {
		cfg.PublishedDataSets = append(cfg.PublishedDataSets, d.config())
	}
	for _, c := range p.conns {
		cfg.Connections = append(cfg.Connections, c.config())
	}
	return cfg
}
