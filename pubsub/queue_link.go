// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"time"

	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/mqtt"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// queueLink is the transport of the queues of a connection with credentials of
// their own (Part 14 §6.4.2.3.2, §6.4.2.5.2, §6.4.2.6.2): a broker authenticates
// a transport once, for all its queues.
type queueLink struct {
	addressReceiver
	tc     transport.Connection
	kick   chan struct{}
	topics map[string]byte
	// subscribed are the subscriptions that are in place.
	subscribed map[string]bool
	// ready is closed once the first subscriptions are in place, or the link
	// ended.
	ready chan struct{}
}

// setTopics sets the subscriptions of the link. p.mu is held.
func (l *queueLink) setTopics(want map[string]byte) {
	if maps.Equal(want, l.topics) {
		return
	}
	l.topics = want
	signal(l.kick)
}

// linkState reports whether the transport of the queues with the credentials
// auth is open, or why not. p.mu is held.
func (c *connection) linkState(auth brokerAuth) (open bool, err error) {
	if auth == (brokerAuth{}) {
		return true, nil
	}
	l := c.links[auth]
	if l == nil {
		return false, nil
	}
	return l.tc != nil, l.err
}

// linkTC is the open transport of the queues with the credentials auth. p.mu is
// held.
func (c *connection) linkTC(auth brokerAuth) transport.Connection {
	if auth == (brokerAuth{}) {
		return c.tc
	}
	if l := c.links[auth]; l != nil {
		return l.tc
	}
	return nil
}

// tc is where the messages for the queues of the writer are sent. p.mu is held.
func (w *dataSetWriter) tc() transport.Connection { return w.group.conn.linkTC(w.auth) }

// unused reports whether nothing uses the transport of a connection: it has no
// authentication settings, and all that is below it has some ("no authentication
// or anonymous authentication shall be assumed as default unless authentication
// settings are provided on a subordinated WriterGroup or a DataSetWriter to
// authenticate access to individual queues", Part 14 §6.4.2.2.1). p.mu is held.
func (c *connection) unused() bool {
	if brokerAuthOf(c.cfg.TransportSettings) != (brokerAuth{}) {
		return false
	}
	none, own := brokerAuth{}, false
	for _, g := range c.wgs {
		plain := g.auth == none && len(g.writers) == 0
		for _, w := range g.writers {
			// The messages of a writer without a QueueName use that of the group,
			// and so do those of an Action.
			plain = plain || w.auth == none || g.auth == none && (w.isAction() || w.brokerTS.QueueName == "")
		}
		if plain {
			return false
		}
		own = true
	}
	for _, g := range c.rgs {
		for _, r := range g.readers {
			if r.auth == none {
				return false
			}
			own = true
		}
	}
	return own
}

// idleConn is the transport of an unused connection.
type idleConn struct{}

var errIdle = errors.New("pubsub: the connection is not open: all its queues have credentials of their own")

func (idleConn) Send(context.Context, []byte, transport.PublishOptions) error { return errIdle }

func (idleConn) Subscribe(context.Context, string, byte, transport.Handler) (func() error, error) {
	return nil, errIdle
}

func (idleConn) MaxMessageSize() int { return 0 }

func (idleConn) Close() error { return nil }

// updateLinks opens the transports of the enabled queues of a running connection
// with credentials of their own and closes the others. p.mu is held.
func (p *PubSub) updateLinks(c *connection) {
	want := map[brokerAuth]bool{}
	if c.state == ua.PubSubStateOperational {
		for _, g := range c.wgs {
			want[g.auth] = want[g.auth] || g.enabled
			for _, w := range g.writers {
				want[w.auth] = want[w.auth] || g.enabled && w.enabled
			}
		}
		for _, g := range c.rgs {
			for _, r := range g.readers {
				want[r.auth] = want[r.auth] || g.enabled && r.enabled
			}
		}
		delete(want, brokerAuth{})
	}
	for auth, l := range c.links {
		if !want[auth] {
			l.cancel()
			delete(c.links, auth)
		}
	}
	for auth, on := range want {
		if !on || c.links[auth] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(p.ctx)
		l := &queueLink{
			addressReceiver: addressReceiver{auth: auth, cancel: cancel, reasm: uadp.NewReassembler(p.opts.reassembly)},
			kick:            make(chan struct{}, 1),
			ready:           make(chan struct{}),
		}
		if c.links == nil {
			c.links = map[brokerAuth]*queueLink{}
		}
		c.links[auth] = l
		p.wg.Add(1)
		go p.runLink(ctx, c, c.gen, l)
	}
}

// stopLinks closes the transports of the queues. p.mu is held.
func (c *connection) stopLinks() {
	for _, l := range c.links {
		l.cancel()
	}
	c.links = nil
}

// linkConfig builds the transport configuration of the queues with the
// credentials auth, from cc, the hookConfig of the connection. p.mu is not
// held: the hooks of the options are application code.
func (p *PubSub) linkConfig(cc *ua.PubSubConnectionDataType, url, iface string, auth brokerAuth) (openConfig, error) {
	cfg, err := p.connectionConfig(cc, url, iface)
	if err != nil {
		return cfg, err
	}
	// The credentials of the connection are those of another user or queue.
	cfg.Username, cfg.Password = "", ""
	cfg.Properties = maps.Clone(cfg.Properties)
	delete(cfg.Properties, "username")
	delete(cfg.Properties, "password")
	// A broker has one MQTT session for a client identifier: a second one ends
	// the first.
	sum := sha256.Sum256([]byte(auth.resource + "\x00" + auth.profile))
	suffix := "-" + hex.EncodeToString(sum[:4])
	if cfg.ClientID != "" {
		cfg.ClientID += suffix
	}
	for _, name := range []string{"client-id", mqtt.PropClientID} {
		if v := cfg.Properties[name]; v != "" {
			cfg.Properties[name] = v + suffix
		}
	}
	ok := false
	if auth.resource != "" {
		ok, err = p.lookupCredential(auth, &cfg)
	}
	if err == nil && !ok {
		err = errNoCredentials
	}
	return cfg, err
}

// runLink opens the transport of a link, retrying while that fails, and keeps
// its subscriptions in line with the running readers until ctx ends.
func (p *PubSub) runLink(ctx context.Context, c *connection, gen uint64, l *queueLink) {
	defer p.wg.Done()
	returned := false
	defer p.guardConnection(&returned, c, gen)
	p.runLinkLoop(ctx, c, gen, l)
	returned = true
}

func (p *PubSub) runLinkLoop(ctx context.Context, c *connection, gen uint64, l *queueLink) {
	defer func() {
		select {
		case <-l.ready:
		default:
			close(l.ready)
		}
	}()
	retry := time.NewTicker(p.opts.retryInterval)
	defer retry.Stop()
	var tc transport.Connection
	for tc == nil {
		// The credentials may be others at the next attempt.
		var cc *ua.PubSubConnectionDataType
		var url, iface string
		p.withLock(func() { cc, url, iface = c.hookConfig(), c.url, c.iface })
		// A link stopped meanwhile fails to open with the ctx it ended.
		cfg, err := p.linkConfig(cc, url, iface, l.auth)
		if err == nil {
			tc, err = p.open(ctx, cfg)
		}
		if err == nil {
			// Also when application code that reconciling calls ends
			// the goroutine.
			defer p.closeWith(ctx, tc)()
		}
		p.withLock(func() {
			if ctx.Err() == nil {
				l.tc, l.err = tc, err
				p.reconcileLocked()
			}
		})
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
		}
	}
	subs := p.newTopicSubs(c, tc, l.kick, p.connectionHandler(c, gen, func(m *transport.Message) { p.receiveOn(c, gen, m, atAddress, &l.addressReceiver) }))
	defer subs.close()
	expire := time.NewTicker(p.reassemblyTimeout())
	defer expire.Stop()
	limits, stop := p.limitTicker(tc)
	defer stop()
	for first := true; ; first = false {
		p.lock()
		want := maps.Clone(l.topics)
		p.unlock()
		subs.sync(ctx, want)
		p.withLock(func() {
			if ctx.Err() == nil {
				l.subscribed = make(map[string]bool, len(subs.subs))
				for topic := range subs.subs {
					l.subscribed[topic] = true
				}
				// Responder groups wait for their request queue.
				p.reconcileLocked()
			}
		})
		if first {
			close(l.ready)
		}
		for wait := true; wait; {
			select {
			case <-ctx.Done():
				return
			case <-l.kick:
				wait = false
			case <-limits:
				p.checkLimits(ctx)
			case now := <-expire.C:
				n := l.reasm.Expire(now)
				p.lock()
				c.ctr.ChunksDiscarded += uint64(n)
				p.unlock()
			}
		}
	}
}
