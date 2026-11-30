// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// probeAnswer is what answers a probe, now or later: "A Publisher shall delay
// subsequent announcements for a combination of probe type and identifier like
// the DataSetWriterId for at least 500 ms" (Part 14 §7.2.4.6.12.2).
type probeAnswer struct {
	key discoveryKey
	// ids are the DataSetWriters the probe asked for, for the DataSetWriter
	// configuration, uris the TransportProfileUris of the PubSubConnections
	// (empty: all); groups and writers what it wants included.
	ids             []uint16
	uris            []string
	groups, writers bool
	// g is the writer group whose security applies, nil: unsecured.
	g *writerGroup
	// tc returns where the announcement goes (one of the application: to its
	// discovery domain), build the announcement; nil if there is nothing to
	// announce any more. They are called with p.mu held.
	tc    func() transport.Connection
	build func(a *probeAnswer) *message.Discovery
	// due is when a delayed announcement is sent.
	due time.Time
}

// merge adds what another probe asks for to a delayed announcement:
// "Duplicate probes, that have not yet been responded to, shall be discarded by
// the Publisher", and "If the Publisher receives discovery probes for different
// DataSetWriters in one WriterGroup, the Publisher shall send one aggregated
// discovery announcement" (§7.2.4.6.12.2).
func (a *probeAnswer) merge(b *probeAnswer) {
	for _, id := range b.ids {
		if !slices.Contains(a.ids, id) {
			a.ids = append(a.ids, id)
		}
	}
	if len(a.uris) > 0 && len(b.uris) > 0 {
		for _, uri := range b.uris {
			if !slices.Contains(a.uris, uri) {
				a.uris = append(a.uris, uri)
			}
		}
	} else {
		a.uris = nil
	}
	a.groups = a.groups || b.groups
	a.writers = a.writers || b.writers
}

// announce returns the announcement of an answer. p.mu is held.
func (p *PubSub) announce(c *connection, a *probeAnswer) (announcement, bool) {
	tc, d := a.channel(p, c), a.build(a)
	if tc == nil || d == nil {
		return announcement{}, false
	}
	d.Layout = a.key.layout
	pub, seq := c.pubID, c.annSeq
	var others []transport.Connection
	if a.ofApplication() {
		pub, seq = p.defaultPub, p.appSeq
		others = p.channelsOn(a.key.dom, c)
	}
	d.SequenceNumber = uint16(seq.Add(1) - 1)
	return announcement{g: a.g, tc: tc, others: others, nm: &message.NetworkMessage{
		Type:        message.NetworkMessageDiscoveryResponse,
		UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: pub,
		Discovery:   d,
	}}, true
}

// ofApplication tells whether an announcement is of the application and not of
// one of its connections.
func (a *probeAnswer) ofApplication() bool { return a.key.dom != discoveryDomain{} }

// answer returns the announcement that answers a probe, or delays it as far as
// the limiter wants. p.mu is held.
func (p *PubSub) answer(c *connection, a *probeAnswer, now time.Time) (announcement, bool) {
	for _, x := range p.limiting(c, a.key) {
		if d := x.delayed[a.key]; d != nil {
			d.merge(a)
			return announcement{}, false
		}
	}
	if !p.allow(c, a.key, now) {
		a.due = now.Add(p.retry(c, a.key, now))
		p.delay(c, a, now)
		return announcement{}, false
	}
	return p.announce(c, a)
}

// delay keeps an announcement that waits for the limiter. p.mu is held.
func (p *PubSub) delay(c *connection, a *probeAnswer, now time.Time) {
	if c.delayed == nil {
		c.delayed = map[discoveryKey]*probeAnswer{}
	}
	c.delayed[a.key] = a
	p.armAnswers(c, now)
}

// limiting are the connections whose limiters and delayed announcements an
// announcement of c has to regard: for one of the application all. p.mu is held.
func (p *PubSub) limiting(c *connection, k discoveryKey) []*connection {
	if k.dom == (discoveryDomain{}) {
		return []*connection{c}
	}
	return p.conns
}

// allow tells whether a connection may send an announcement now and records it.
// p.mu is held.
func (p *PubSub) allow(c *connection, k discoveryKey, now time.Time) bool {
	o := &p.opts.discovery
	for _, x := range p.limiting(c, k) {
		if x != c && x.limiter.sentLately(k, now, o) {
			return false
		}
	}
	return c.limiter.allow(k, now, o)
}

// retry returns how long an announcement that is not allowed now has to wait.
// p.mu is held.
func (p *PubSub) retry(c *connection, k discoveryKey, now time.Time) time.Duration {
	o := &p.opts.discovery
	d := c.limiter.retry(k, now, o)
	for _, x := range p.limiting(c, k) {
		if x.limiter.sentLately(k, now, o) {
			d = max(d, x.limiter.retry(k, now, o))
		}
	}
	return d
}

// armAnswers arms the timer of the next delayed announcement. p.mu is held.
func (p *PubSub) armAnswers(c *connection, now time.Time) {
	if c.answers != nil {
		c.answers.t.Stop()
		c.answers = nil
	}
	var next time.Time
	for _, a := range c.delayed {
		if next.IsZero() || a.due.Before(next) {
			next = a.due
		}
	}
	if next.IsZero() {
		return
	}
	ref := &timerRef{}
	ref.t = time.AfterFunc(next.Sub(now), func() { p.answerTimer(c, ref) })
	c.answers = ref
}

// answerTimer sends the delayed announcements of a connection that are due.
func (p *PubSub) answerTimer(c *connection, ref *timerRef) {
	p.lock()
	if c.answers != ref || p.closed {
		p.unlock()
		return
	}
	c.answers = nil
	now := time.Now()
	var out []announcement
	for k, a := range c.delayed {
		switch {
		case a.due.After(now):
		case !p.allow(c, k, now):
			a.due = now.Add(p.retry(c, k, now))
		default:
			delete(c.delayed, k)
			if x, ok := p.announce(c, a); ok {
				out = append(out, x)
			}
		}
	}
	p.armAnswers(c, now)
	gen, ctx := c.gen, p.ctx
	p.wg.Add(1)
	p.unlock()
	defer p.wg.Done()
	p.sendAnnouncements(ctx, c, gen, out)
}

// dropAnswers forgets the delayed announcements of a connection. p.mu is held.
func (c *connection) dropAnswers() {
	c.delayed = nil
	if c.answers != nil {
		c.answers.t.Stop()
		c.answers = nil
	}
}

// sendAnnouncements sends announcements and counts them.
func (p *PubSub) sendAnnouncements(ctx context.Context, c *connection, gen uint64, as []announcement) {
	var sent, chunks uint64
	for _, a := range as {
		if n, ok := p.sendAnnouncement(ctx, a, discoveryMaxSize(c, a.tc)); ok {
			sent++
			chunks += n
		}
	}
	p.lock()
	defer p.unlock()
	if c.gen == gen {
		c.ctr.DiscoveryResponsesSent += sent
		c.ctr.ChunksSent += chunks
	}
}

// retry returns how long an announcement that is not allowed now has to wait.
func (l *discoveryLimiter) retry(k discoveryKey, now time.Time, o *DiscoveryOptions) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := time.Duration(0)
	if l.tokens < 1 {
		d = time.Duration((1 - l.tokens) / o.Rate * float64(time.Second))
	}
	if t, ok := l.last[k]; ok {
		d = max(d, min(t.Add(o.MinInterval).Sub(now), o.MinInterval))
	}
	return max(d, time.Millisecond)
}
