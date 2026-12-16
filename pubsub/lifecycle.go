// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// openTimeout bounds one attempt to open a transport.
const openTimeout = 10 * time.Second

func newGUID() *ua.GUID { return ua.NewGUID(uuid.NewString()) }

// reconcileConnection runs or stops a connection and its groups. parentOp
// tells whether the runtime is Operational.
func (p *PubSub) reconcileConnection(c *connection, parentOp bool) {
	switch {
	case !c.enabled:
		p.stopConnection(c)
		p.setState(&c.base, ua.PubSubStateDisabled, nil)
	case !parentOp:
		p.stopConnection(c)
		p.setState(&c.base, ua.PubSubStatePaused, nil)
	case c.exited:
		p.stopConnection(c)
		p.setState(&c.base, ua.PubSubStateError, ErrCallbackExited)
	default:
		if c.cancel != nil && c.idle != c.unused() {
			p.stopConnection(c)
		}
		if c.cancel == nil {
			p.startConnection(c)
		}
	}
	p.updateLinks(c)
	op := c.state == ua.PubSubStateOperational
	for _, g := range c.wgs {
		p.reconcileWriterGroup(g, op)
	}
	for _, g := range c.rgs {
		p.reconcileReaderGroup(g, op)
	}
	p.updateTopics(c)
	p.updateReceivers(c)
}

// updateTopics brings the subscriptions a running connection should have up
// to date and wakes its goroutine if they changed.
func (p *PubSub) updateTopics(c *connection) {
	if c.cancel == nil {
		return
	}
	for _, l := range c.links {
		l.setTopics(p.wantTopics(c, l.auth))
	}
	want := p.wantTopics(c, brokerAuth{})
	if !maps.Equal(want, c.topics) {
		c.topics = want
		c.topicsSeq++
		signal(c.kick)
	}
}

// wantTopics returns the subscriptions a connection needs with the credentials
// auth: for a datagram
// transport the address (topic ""), for a broker the queues of the running
// readers, with their QoS. A publisher on a shared datagram address listens
// on it for discovery probes.
func (p *PubSub) wantTopics(c *connection, auth brokerAuth) map[string]byte {
	want := map[string]byte{}
	if p.listensForProbes(c) {
		want[""] = 0
	}
	p.actionTopics(c, auth, want)
	for _, g := range c.rgs {
		for _, r := range g.readers {
			if !r.running || r.auth != auth {
				continue
			}
			if !c.broker {
				// A shared address is that of the discovery too.
				if r.at == (receiveAddress{}) || c.shared {
					want[""] = 0
				}
				continue
			}
			if r.brokerTS == nil {
				continue
			}
			if r.brokerTS.QueueName != "" {
				q := qosOf(r.brokerTS.RequestedDeliveryGuarantee, 0)
				if q > want[r.brokerTS.QueueName] {
					want[r.brokerTS.QueueName] = q
				} else if _, ok := want[r.brokerTS.QueueName]; !ok {
					want[r.brokerTS.QueueName] = q
				}
			}
			if r.brokerTS.MetaDataQueueName != "" {
				if _, ok := want[r.brokerTS.MetaDataQueueName]; !ok {
					want[r.brokerTS.MetaDataQueueName] = 1
				}
			}
		}
	}
	return want
}

func (p *PubSub) startConnection(c *connection) {
	c.gen++
	ctx, cancel := context.WithCancel(p.ctx)
	c.cancel = cancel
	c.kick = make(chan struct{}, 1)
	c.topics = nil
	c.subsCh = make(chan struct{})
	c.subscribed = nil
	c.ready = make(chan struct{})
	c.idle = c.unused()
	p.setState(&c.base, ua.PubSubStatePreOperational, nil)
	gen, kick := c.gen, c.kick
	p.wg.Add(1)
	go p.runConnection(ctx, c, gen, kick)
}

func (p *PubSub) stopConnection(c *connection) {
	if c.cancel == nil {
		return
	}
	c.cancel()
	c.cancel = nil
	c.tc = nil
	c.tcUnicastKnown = false
	c.dtc = nil
	c.topics = nil
	c.gen++
	c.reasm.Reset()
	c.stopReceivers()
	c.stopLinks()
	p.handOver(c)
	c.dropAnswers()
	c.stopCyclic()
	p.stopActions(c)
	close(c.subsCh)
	c.subsCh, c.subscribed = nil, nil
}

// errTransportConfig is the error of a connection whose transport
// configuration is not complete: opened without, it could lack the security
// the hook sets up.
var errTransportConfig = errors.New("pubsub: the WithTransportConfig or WithKeyCredentials hook panicked")

// hookConfig is a copy of the configuration of a connection for the hooks of
// its transport configuration, which run without p.mu; nil if it cannot be
// copied. p.mu is held. It is copied for every attempt to open: a hook may
// change its copy.
func (c *connection) hookConfig() *ua.PubSubConnectionDataType {
	cc, _ := clone(c.cfg)
	return cc
}

// errNoConnectionConfig is the error of a connection whose configuration
// could not be copied for the hooks of its transport configuration.
var errNoConnectionConfig = errors.New("pubsub: the configuration of the connection could not be copied for its transport configuration")

// transportConfig builds the transport configuration of a connection, for its
// address or that of one of its writer groups, from cc, its hookConfig. It
// calls the hooks of the options, application code: p.mu is not held.
func (p *PubSub) transportConfig(cc *ua.PubSubConnectionDataType, url, iface string) (openConfig, error) {
	cfg, err := p.connectionConfig(cc, url, iface)
	if err != nil {
		return cfg, err
	}
	if auth := brokerAuthOf(cc.TransportSettings); auth.resource != "" && !hasCredentials(&cfg.Config) {
		if _, err := p.lookupCredential(auth, &cfg); err != nil {
			return cfg, err
		}
	}
	return cfg, checkCredentials(cc.TransportSettings, &cfg.Config)
}

// lookupCredential sets the KeyCredential auth selects in cfg and reports
// whether there is one. p.mu is not held.
func (p *PubSub) lookupCredential(auth brokerAuth, cfg *openConfig) (bool, error) {
	for _, f := range p.opts.keyCredentials {
		var creds []KeyCredential
		if p.protect("WithKeyCredentials", func() { creds = f(auth.resource) }) {
			return false, errTransportConfig
		}
		if useCredential(auth, creds, cfg) {
			return true, nil
		}
	}
	return false, nil
}

// connectionConfig is transportConfig without the KeyCredentials. p.mu is not
// held.
func (p *PubSub) connectionConfig(cc *ua.PubSubConnectionDataType, url, iface string) (openConfig, error) {
	if cc == nil {
		return openConfig{}, errNoConnectionConfig
	}
	// No ClientID: the name of a connection is not unique on a broker
	// (two applications with a connection "Connection1" would take over
	// each other's MQTT session again and again). The transport uses the
	// "client-id" connection property or a random identifier.
	cfg := openConfig{Config: transport.Config{
		ProfileURI: cc.TransportProfileURI,
		URL:        url,
		Interface:  iface,
		Logger:     p.log.Slog(),
	}}
	if len(cc.ConnectionProperties) > 0 {
		cfg.Properties = connectionProperties(cc.ConnectionProperties)
	}
	for _, f := range p.opts.transportConfig {
		if p.protect("WithTransportConfig", func() { f(cc, &cfg.Config) }) {
			return cfg, errTransportConfig
		}
	}
	return cfg, nil
}

// teardownTimeout bounds what ends with a transport: the unsubscriptions and the
// calls that wait for the broker.
const teardownTimeout = 2 * time.Second

// closeWith returns the function that closes tc. Once ctx ended tc is closed after
// teardownTimeout whatever still uses it, which ends its calls.
func (p *PubSub) closeWith(ctx context.Context, tc transport.Connection) func() {
	closeTC := sync.OnceFunc(func() { _ = tc.Close() })
	ended := make(chan struct{})
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		<-ctx.Done()
		t := time.NewTimer(teardownTimeout)
		defer t.Stop()
		select {
		case <-ended:
		case <-t.C:
			closeTC()
		}
	}()
	return func() {
		close(ended)
		closeTC()
	}
}

// runConnection opens the transport of a connection, retrying while it
// fails, and then keeps its subscriptions in line with the running readers
// until ctx ends.
func (p *PubSub) runConnection(ctx context.Context, c *connection, gen uint64, kick chan struct{}) {
	defer p.wg.Done()
	returned := false
	defer p.guardConnection(&returned, c, gen)
	p.runConnectionLoop(ctx, c, gen, kick)
	returned = true
}

func (p *PubSub) runConnectionLoop(ctx context.Context, c *connection, gen uint64, kick chan struct{}) {
	var tc transport.Connection
	var tcfg openConfig
	for configured := false; ; {
		var err error
		if !configured {
			var cc *ua.PubSubConnectionDataType
			var url, iface string
			p.withLock(func() {
				if c.idle && c.gen == gen {
					tc = idleConn{}
				} else {
					cc, url, iface = c.hookConfig(), c.url, c.iface
				}
			})
			if tc == nil {
				// The hooks of the configuration are application code.
				tcfg, err = p.transportConfig(cc, url, iface)
			}
			configured = err == nil
		}
		if configured && tc == nil {
			tc, err = p.open(ctx, tcfg)
		}
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		// The credentials may be others at the next attempt.
		configured = configured && len(p.opts.keyCredentials) == 0
		p.withLock(func() {
			if c.gen == gen {
				p.setState(&c.base, ua.PubSubStateError, err)
				p.reconcileLocked()
			}
		})
		t := time.NewTimer(p.opts.retryInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
	defer p.closeWith(ctx, tc)()
	dtc, stopDiscovery := p.openDiscovery(ctx, c, gen, tcfg.Config)
	defer stopDiscovery()

	uni, uniKnown := p.transportUnicast(tc)
	current := false
	p.withLock(func() {
		if c.gen != gen {
			return
		}
		current = true
		c.tc = tc
		c.tcUnicast, c.tcUnicastKnown = uni, uniKnown
		c.dtc = dtc
		c.setDomains(tcfg.Interface, tcfg.URL)
		p.armCyclic(c, time.Now())
		p.wg.Add(1)
		go p.watchReaderKeys(ctx, c, gen)
		p.setState(&c.base, ua.PubSubStateOperational, nil)
		p.reconcileLocked()
	})
	if !current {
		return
	}

	subs := p.newTopicSubs(c, tc, kick, p.connectionHandler(c, gen, func(m *transport.Message) { p.receive(c, gen, m) }))
	defer subs.close()
	sync := func() {
		p.lock()
		if c.gen != gen {
			p.unlock()
			return
		}
		want := maps.Clone(c.topics)
		seq := c.topicsSeq
		p.unlock()
		synced := subs.sync(ctx, want)
		// Tell the waiters (CallAction) which subscriptions are in place.
		p.withLock(func() {
			if !synced || c.gen != gen {
				return
			}
			c.syncedSeq = seq
			c.subscribed = make(map[string]bool, len(subs.subs))
			for topic := range subs.subs {
				c.subscribed[topic] = true
			}
			close(c.subsCh)
			c.subsCh = make(chan struct{})
			select {
			case <-c.ready:
			default:
				close(c.ready)
			}
			// Responder groups wait for their request queue.
			p.reconcileLocked()
		})
	}
	sync()
	// Incomplete chunked messages expire as chunks arrive; without
	// chunks the ticker releases them.
	expire := time.NewTicker(p.reassemblyTimeout())
	defer expire.Stop()
	limits, stop := p.limitTicker(tc)
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			sync()
		case <-limits:
			p.checkLimits(ctx)
		case now := <-expire.C:
			if n := c.reasm.Expire(now); n > 0 {
				p.lock()
				if c.gen == gen {
					c.ctr.ChunksDiscarded += uint64(n)
				}
				p.unlock()
			}
		}
	}
}

// signal wakes the goroutine that waits for kick, once for several signals.
func signal(kick chan struct{}) {
	select {
	case kick <- struct{}{}:
	default:
	}
}

// topicSubs are the subscriptions of a transport of a connection. kick is
// signalled when one that failed is to be tried again.
type topicSubs struct {
	p      *PubSub
	c      *connection
	tc     transport.Connection
	kick   chan struct{}
	handle transport.Handler
	subs   map[string]func() error
	qos    map[string]byte
	retry  *time.Timer
}

func (p *PubSub) newTopicSubs(c *connection, tc transport.Connection, kick chan struct{}, handle transport.Handler) *topicSubs {
	return &topicSubs{p: p, c: c, tc: tc, kick: kick, handle: handle, subs: map[string]func() error{}, qos: map[string]byte{}}
}

func (s *topicSubs) close() {
	if s.retry != nil {
		s.retry.Stop()
	}
	for _, cancel := range s.subs {
		_ = cancel()
	}
}

// sync brings the subscriptions to want. It returns false if ctx ended.
func (s *topicSubs) sync(ctx context.Context, want map[string]byte) bool {
	for topic, cancel := range s.subs {
		if _, ok := want[topic]; !ok {
			_ = cancel()
			delete(s.subs, topic)
		}
	}
	failed := false
	for topic, qos := range want {
		last, ok := s.subs[topic]
		if ok && s.qos[topic] >= qos {
			continue
		}
		handle := s.handle
		if ok {
			// A reader that needs a higher QoS.
			if limiter(s.tc) == nil {
				_ = last()
				delete(s.subs, topic)
				last = nil
			} else {
				handle = func(*transport.Message) {}
			}
		}
		cancel, err := s.tc.Subscribe(ctx, topic, qos, handle)
		if err != nil {
			if ctx.Err() != nil {
				return false
			}
			failed = true
			s.p.log.Warn("pubsub: subscribe failed", "connection", s.c.name, "topic", topic, "error", err)
			s.p.lock()
			s.c.err = err
			s.p.unlock()
			continue
		}
		s.subs[topic] = cancel
		if last != nil {
			s.subs[topic] = func() error { return errors.Join(last(), cancel()) }
		}
		s.qos[topic] = qos
	}
	if failed && s.retry == nil {
		s.retry = time.AfterFunc(s.p.opts.retryInterval, func() { signal(s.kick) })
	} else if failed {
		s.retry.Reset(s.p.opts.retryInterval)
	}
	return true
}

// reassemblyTimeout is how long an incomplete chunked message waits for its
// chunks.
func (p *PubSub) reassemblyTimeout() time.Duration {
	if o := p.opts.reassembly; o != nil && o.Timeout > 0 {
		return o.Timeout
	}
	return uadp.DefaultReassemblyTimeout
}

// reconcileWriterGroup runs or stops a writer group and its writers.
func (p *PubSub) reconcileWriterGroup(g *writerGroup, parentOp bool) {
	guarantee := g.guaranteeError()
	switch {
	case !g.enabled:
		p.stopWriterGroup(g)
		p.setState(&g.base, ua.PubSubStateDisabled, nil)
	case !parentOp:
		p.stopWriterGroup(g)
		p.setState(&g.base, ua.PubSubStatePaused, nil)
	case g.exited:
		p.stopWriterGroup(g)
		p.setState(&g.base, ua.PubSubStateError, ErrCallbackExited)
	case groupAddressError(g) != nil:
		p.stopWriterGroup(g)
		p.setState(&g.base, ua.PubSubStateError, groupAddressError(g))
	case guarantee != nil:
		p.stopWriterGroup(g)
		p.setState(&g.base, ua.PubSubStateError, guarantee)
	default:
		if g.cancel == nil {
			p.startWriterGroup(g)
		}
		open, err := g.conn.linkState(g.auth)
		switch {
		case err != nil:
			p.setState(&g.base, ua.PubSubStateError, err)
		case !open:
			p.setState(&g.base, ua.PubSubStatePreOperational, nil)
		case g.url != "" && g.tc == nil && g.openErr != nil:
			p.setState(&g.base, ua.PubSubStateError, g.openErr)
		case g.url != "" && g.tc == nil:
			p.setState(&g.base, ua.PubSubStatePreOperational, nil)
		case g.mode > ua.MessageSecurityModeNone && g.keysErr != nil:
			// Part 14 §6.2.12.2 Table 89, §5.4.5.3: "If the updates fail
			// and the PubSub components do not have up to date key
			// material, the state of the affected components change to
			// Error".
			p.setState(&g.base, ua.PubSubStateError, g.keysErr)
		case g.mode > ua.MessageSecurityModeNone && !g.keysOK:
			p.setState(&g.base, ua.PubSubStatePreOperational, nil)
		case !p.actionQueueReady(g):
			// A Responder is Operational once it hears requests.
			p.setState(&g.base, ua.PubSubStatePreOperational, nil)
		default:
			p.setState(&g.base, ua.PubSubStateOperational, nil)
		}
	}
	op := g.state == ua.PubSubStateOperational
	var actions []*dataSetWriter
	for _, w := range g.writers {
		ran := w.running
		p.reconcileWriter(w, op)
		if w.running && !ran && w.isAction() {
			actions = append(actions, w)
		}
	}
	// The Actions of the group that are newly available.
	p.announceActions(g, actions)
}

// actionQueueReady tells whether the transport of a writer group with
// Action writers is subscribed to where their requests arrive: the
// QueueName of the group on a broker, the connection address on a datagram
// transport. A group without Action writers is always ready. p.mu is held.
func (p *PubSub) actionQueueReady(g *writerGroup) bool {
	if !slices.ContainsFunc(g.writers, (*dataSetWriter).isAction) {
		return true
	}
	c := g.conn
	topic := ""
	if c.broker {
		if g.brokerTS == nil {
			return false
		}
		topic = g.brokerTS.QueueName
	}
	if l := c.links[g.auth]; l != nil {
		return l.subscribed[topic]
	}
	return c.subscribed[topic]
}

func (p *PubSub) startWriterGroup(g *writerGroup) {
	g.gen++
	g.keysOK, g.keysErr = false, nil
	g.openErr = nil
	ctx, cancel := context.WithCancel(p.ctx)
	g.cancel = cancel
	gen := g.gen
	p.wg.Add(1)
	go p.runWriterGroup(ctx, g, gen, g.conn.ready)
}

func (p *PubSub) stopWriterGroup(g *writerGroup) {
	if g.cancel == nil {
		return
	}
	g.cancel()
	g.cancel = nil
	g.gen++
	g.keysOK, g.keysErr = false, nil
	g.tc = nil
}

// groupTC is where the messages of a writer group are sent: the Address of
// the group or that of its connection, nil while it is not open. p.mu is
// held.
func groupTC(g *writerGroup) transport.Connection {
	if g.auth != (brokerAuth{}) {
		return g.conn.linkTC(g.auth)
	}
	if g.url != "" && g.conn.tc != nil {
		return g.tc
	}
	return g.conn.tc
}

// openGroup opens the Address of a writer group, retrying while it fails. It
// returns nil if ctx ends.
func (p *PubSub) openGroup(ctx context.Context, g *writerGroup, gen uint64) transport.Connection {
	// opened is the transport of an attempt until the group has it: it is
	// closed if the group does not, also when application code that
	// reconciling calls ends the goroutine.
	var opened transport.Connection
	defer func() {
		if opened != nil {
			_ = opened.Close()
		}
	}()
	for {
		var cc *ua.PubSubConnectionDataType
		var url, iface string
		p.withLock(func() { cc, url, iface = g.conn.hookConfig(), g.url, g.conn.iface })
		// "The NetworkInterface field in the Address is not required and
		// should be null or empty and shall be ignored" (Part 14 §7.3.2.3).
		cfg, err := p.transportConfig(cc, url, iface)
		cfg.URL = url
		var tc transport.Connection
		if err == nil {
			tc, err = p.open(ctx, cfg)
		}
		if err == nil {
			opened = tc
		}
		current := false
		p.withLock(func() {
			if g.gen != gen {
				return
			}
			current = true
			g.openErr = err
			if err == nil {
				g.tc = tc
			}
			p.reconcileLocked()
		})
		if !current {
			return nil
		}
		if err == nil {
			opened = nil
			return tc
		}
		t := time.NewTimer(p.opts.retryInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// open opens a transport.
func (p *PubSub) open(ctx context.Context, cfg openConfig) (transport.Connection, error) {
	// A broker transport keeps trying until its context ends: bound each
	// attempt so that a failure shows as the Error state.
	octx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	tc, err := p.openTransport(octx, cfg.Config)
	if cfg.attempt != nil && (err == nil || ctx.Err() == nil) {
		p.protect("KeyCredential.OnAttempt", func() { cfg.attempt(err) })
	}
	return tc, err
}

// reconcileWriter runs or stops a DataSetWriter.
func (p *PubSub) reconcileWriter(w *dataSetWriter, parentOp bool) {
	guarantee := w.guaranteeError()
	switch {
	case !w.enabled:
		p.stopWriter(w)
		p.setState(&w.base, ua.PubSubStateDisabled, nil)
	case !parentOp:
		p.stopWriter(w)
		p.setState(&w.base, ua.PubSubStatePaused, nil)
	case w.cfg.DataSetName != "" && (w.pds == nil || p.comps[w.pds.id] == nil):
		p.stopWriter(w)
		p.setState(&w.base, ua.PubSubStateError, notFound(KindPublishedDataSet, 0))
	case guarantee != nil:
		p.stopWriter(w)
		p.setState(&w.base, ua.PubSubStateError, guarantee)
	default:
		switch open, err := w.group.conn.linkState(w.auth); {
		case err != nil:
			p.stopWriter(w)
			p.setState(&w.base, ua.PubSubStateError, err)
		case !open:
			p.stopWriter(w)
			p.setState(&w.base, ua.PubSubStatePreOperational, nil)
		default:
			if !w.running {
				p.startWriter(w)
			}
			p.setState(&w.base, ua.PubSubStateOperational, nil)
		}
	}
}

func (p *PubSub) startWriter(w *dataSetWriter) {
	w.running = true
	w.needKey = true
	w.sinceKey = 0
	w.last = nil
	w.lastSent = time.Time{}
	// "The Publisher shall send this message without a corresponding
	// discovery probe if the DataSetMetaData changed for the DataSet" (Part
	// 14 §7.2.4.6.4): that of a writer added at run time is announced,
	// whatever the DiscoveryAnnounceRate, which is for the cyclic ones.
	w.metaPending = (w.brokerTS != nil && w.brokerTS.MetaDataQueueName != "") || p.announceRate(w.group) > 0 || (w.changed && p.announces(w.group))
	w.changed = false
	w.clearEvents()
	if w.pds == nil || w.pds.events == nil {
		return
	}
	es := p.opts.eventSource
	if es == nil {
		p.log.Warn("pubsub: writer publishes events but there is no event source", "writer", w.name)
		return
	}
	_, w.evMarked = es.(AuditEventSource)
	w.evGen++
	gen := w.evGen
	events := w.pds.events
	ctx := p.ctx
	// The EventSource is asked on a goroutine of the runtime, not where
	// p.mu is released: the caller may hold locks of its own. The calls of
	// one writer are made in order.
	p.goWriterEvents(w, func() {
		deliver := func(fields []*ua.Variant, audit bool) {
			p.lock()
			defer p.unlock()
			if w.evGen != gen || !w.running {
				return
			}
			p.queueEventLocked(w, writerEvent{fields: fields, audit: audit})
		}
		cancel, err := subscribeEvents(ctx, es, events, deliver)
		p.lock()
		defer p.unlock()
		if err != nil {
			if w.evGen == gen && w.running {
				p.setState(&w.base, ua.PubSubStateError, err)
			}
			return
		}
		if w.evGen != gen || !w.running {
			p.goWriterEvents(w, cancel)
			return
		}
		w.evCancel = cancel
	})
}

func (p *PubSub) stopWriter(w *dataSetWriter) {
	if !w.running {
		return
	}
	w.running = false
	w.evGen++
	w.clearEvents()
	if w.evCancel != nil {
		p.goWriterEvents(w, w.evCancel)
		w.evCancel = nil
	}
	// The requests of a stopped Action writer end: their handlers are
	// cancelled and nothing more is sent for them.
	c := w.group.conn
	for _, m := range []map[exchangeKey]*exchange{c.act.exchanges, c.act.tombs} {
		for k, ex := range m {
			if ex.w == w {
				delete(m, k)
				ex.stop()
			}
		}
	}
}

// reconcileReaderGroup runs or stops a reader group and its readers.
func (p *PubSub) reconcileReaderGroup(g *readerGroup, parentOp bool) {
	switch {
	case !g.enabled:
		p.setState(&g.base, ua.PubSubStateDisabled, nil)
	case !parentOp:
		p.setState(&g.base, ua.PubSubStatePaused, nil)
	default:
		p.setState(&g.base, ua.PubSubStateOperational, nil)
	}
	op := g.state == ua.PubSubStateOperational
	for _, r := range g.readers {
		p.reconcileReader(r, op)
	}
}

// reconcileReader runs or stops a DataSetReader. A running reader stays in
// its state (PreOperational until the first message, Operational, Error
// after a MessageReceiveTimeout).
func (p *PubSub) reconcileReader(r *dataSetReader, parentOp bool) {
	guarantee := r.guaranteeError()
	switch {
	case !r.enabled:
		p.stopReader(r, true)
		p.setState(&r.base, ua.PubSubStateDisabled, nil)
	case !parentOp:
		p.stopReader(r, true)
		p.setState(&r.base, ua.PubSubStatePaused, nil)
	case guarantee != nil:
		p.stopReader(r, true)
		p.setState(&r.base, ua.PubSubStateError, guarantee)
	case r.receiveError() != nil:
		p.stopReader(r, true)
		p.setState(&r.base, ua.PubSubStateError, r.receiveError())
	case r.held:
		// A change that is refused delivers nothing (Change).
		p.setState(&r.base, ua.PubSubStatePreOperational, nil)
	default:
		if !r.running {
			p.startReader(r)
		}
	}
}

func (p *PubSub) startReader(r *dataSetReader) {
	r.running = true
	r.streams = map[streamKey]*stream{}
	r.lastRecv = time.Now()
	r.needMeta, r.denied, r.wanted = false, nil, ua.ConfigurationVersionDataType{}
	r.layout.needed = false
	r.meta.wait, r.conf.wait = 0, 0
	r.heard, r.keysExpired = false, false
	p.setState(&r.base, ua.PubSubStatePreOperational, nil)
	p.armTimer(r)
}

// stopReader stops a reader. override applies the OverrideValueHandling of
// the target variables of a reader that was Operational.
func (p *PubSub) stopReader(r *dataSetReader, override bool) {
	if !r.running {
		return
	}
	r.running = false
	p.dropProcessing(r)
	if r.timer != nil {
		r.timer.t.Stop()
		r.timer = nil
	}
	r.meta.stop()
	r.conf.stop()
	if override && r.state == ua.PubSubStateOperational {
		p.applyOverrides(r)
	}
}

// armTimer starts the MessageReceiveTimeout of a reader.
func (p *PubSub) armTimer(r *dataSetReader) {
	if r.timeout <= 0 {
		return
	}
	if r.timer != nil {
		return
	}
	ref := &timerRef{}
	ref.t = time.AfterFunc(r.timeout, func() { p.readerTimeout(r, ref) })
	r.timer = ref
}

// timerRef identifies an armed MessageReceiveTimeout. Its timer is only read
// under PubSub.mu, after AfterFunc returned.
type timerRef struct{ t *time.Timer }

// readerTimeout handles the expiry of the MessageReceiveTimeout of a reader.
func (p *PubSub) readerTimeout(r *dataSetReader, ref *timerRef) {
	p.lock()
	defer p.unlock()
	if r.timer != ref || !r.running {
		return
	}
	if rest := r.timeout - time.Since(r.lastRecv); rest > 0 {
		ref.t.Reset(rest)
		return
	}
	r.timer = nil
	if r.state != ua.PubSubStateOperational && r.state != ua.PubSubStatePreOperational {
		return
	}
	r.ctr.Timeouts++
	p.failReader(r, ua.StatusBadTimeout)
}

// failReader puts a running reader into Error. p.mu is held.
func (p *PubSub) failReader(r *dataSetReader, err error) {
	// Drop the merged fields: a key frame starts the stream again. The
	// sequence numbers expire after two MessageReceiveTimeouts (Part 14
	// §7.2.3, see processDSM).
	for _, st := range r.streams {
		st.fields, st.key = nil, false
	}
	wasOp := r.state == ua.PubSubStateOperational
	p.setState(&r.base, ua.PubSubStateError, err)
	if wasOp {
		p.applyOverrides(r)
	}
}

// watchReaderKeys checks the keys of the secured readers of a connection
// until ctx ends.
func (p *PubSub) watchReaderKeys(ctx context.Context, c *connection, gen uint64) {
	defer p.wg.Done()
	returned := false
	defer p.guardConnection(&returned, c, gen)
	p.watchReaderKeysLoop(ctx, c, gen)
	returned = true
}

func (p *PubSub) watchReaderKeysLoop(ctx context.Context, c *connection, gen uint64) {
	t := time.NewTicker(keyCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.checkReaderKeys(c, gen)
		}
	}
}

// checkReaderKeys puts the secured readers of a connection whose keys
// expired into Error (Part 14 §5.4.5.3: "If the updates fail and the PubSub
// components do not have up to date key material, the state of the affected
// components change to Error") and back to PreOperational when there are keys
// again, until the first message secured with them. A reader that has no keys
// yet stays PreOperational.
func (p *PubSub) checkReaderKeys(c *connection, gen uint64) {
	expired := map[string]error{}
	p.lock()
	if c.gen == gen {
		for _, s := range p.snapshotReaders(c) {
			if s.mode > ua.MessageSecurityModeNone {
				expired[s.groupID] = nil
			}
		}
	}
	p.unlock()
	if len(expired) == 0 {
		return
	}
	ok := map[string]bool{}
	for id := range expired {
		ks := p.source(id)
		if ks == nil {
			continue
		}
		_, err := ks.CurrentKeys()
		ok[id] = err == nil
		if errors.Is(err, security.ErrKeyExpired) {
			expired[id] = err
		}
	}
	p.lock()
	defer p.unlock()
	if c.gen != gen {
		return
	}
	for _, s := range p.snapshotReaders(c) {
		r := s.r
		switch err := expired[s.groupID]; {
		case s.mode <= ua.MessageSecurityModeNone:
		case err != nil && (r.state == ua.PubSubStateOperational || r.state == ua.PubSubStatePreOperational):
			r.keysExpired = true
			p.failReader(r, err)
		case ok[s.groupID] && r.keysExpired:
			r.keysExpired = false
			if r.state == ua.PubSubStateError {
				r.lastRecv = time.Now()
				p.setState(&r.base, ua.PubSubStatePreOperational, nil)
				p.armTimer(r)
			}
		}
	}
}
