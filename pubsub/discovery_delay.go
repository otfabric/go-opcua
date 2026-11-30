// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"slices"
	"sync/atomic"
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
	// probed tells that a probe asked for the PubSubConnections, cyclic are
	// those whose DiscoveryAnnounceRate is due.
	probed bool
	cyclic []ComponentID
	// g is the writer group whose security applies, nil: unsecured.
	g *writerGroup
	// tc returns where the announcement goes (one of the application: to its
	// discovery domain), build the announcement; nil if there is nothing to
	// announce any more. They are called with p.mu held.
	tc    func() transport.Connection
	build func(a *probeAnswer) *message.Discovery
	// call completes the announcement with what a function of the application
	// returns, nil: it is complete. It is called before the announcement is
	// sent, without p.mu, as the function may call the runtime.
	call func(d *message.Discovery)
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
	switch {
	case !b.probed:
	case !a.probed:
		a.probed, a.uris = true, b.uris
	case len(a.uris) > 0 && len(b.uris) > 0:
		for _, uri := range b.uris {
			if !slices.Contains(a.uris, uri) {
				a.uris = append(a.uris, uri)
			}
		}
	default:
		a.uris = nil
	}
	for _, id := range b.cyclic {
		if !slices.Contains(a.cyclic, id) {
			a.cyclic = append(a.cyclic, id)
		}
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
	if a.call == nil {
		d.SequenceNumber = nextAnnouncement(seq)
	}
	return announcement{g: a.g, tc: tc, others: others, call: a.call, seq: seq, nm: &message.NetworkMessage{
		Type:        message.NetworkMessageDiscoveryResponse,
		UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: pub,
		Discovery:   d,
	}}, true
}

// nextAnnouncement is the next SequenceNumber of announcements.
func nextAnnouncement(seq *atomic.Uint32) uint16 { return uint16(seq.Add(1) - 1) }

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
	if p.removed.sentLately(k, now, o) {
		return false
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
	return max(d, p.removed.left(k, now, o))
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

// sendAnnouncements sends announcements and counts them: those that are not
// complete after the others, which do not wait for the application.
func (p *PubSub) sendAnnouncements(ctx context.Context, c *connection, gen uint64, as []announcement) {
	var sent, chunks uint64
	slices.SortStableFunc(as, func(a, b announcement) int { return a.rank() - b.rank() })
	for _, a := range as {
		if a.call != nil {
			p.complete(a)
		}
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

// rank orders the announcements that are sent together.
func (a *announcement) rank() int {
	if a.call != nil {
		return 1
	}
	return 0
}

// complete calls the function of the application for an announcement, one at a
// time, and numbers the announcement, which is sent next.
func (p *PubSub) complete(a announcement) {
	p.callMu.Lock()
	defer p.callMu.Unlock()
	a.call(a.nm.Discovery)
	a.nm.Discovery.SequenceNumber = nextAnnouncement(a.seq)
}

// retry returns how long an announcement that is not allowed now has to wait.
func (l *discoveryLimiter) retry(k discoveryKey, now time.Time, o *DiscoveryOptions) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := time.Duration(0)
	if l.tokens < 1 {
		d = time.Duration((1 - l.tokens) / o.Rate * float64(time.Second))
	}
	return max(d, l.leftLocked(k, now, o), time.Millisecond)
}

// left returns what is left of the MinInterval of an announcement.
func (l *discoveryLimiter) left(k discoveryKey, now time.Time, o *DiscoveryOptions) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.leftLocked(k, now, o)
}

func (l *discoveryLimiter) leftLocked(k discoveryKey, now time.Time, o *DiscoveryOptions) time.Duration {
	t, ok := l.last[k]
	if !ok {
		return 0
	}
	return min(t.Add(o.MinInterval).Sub(now), o.MinInterval)
}
