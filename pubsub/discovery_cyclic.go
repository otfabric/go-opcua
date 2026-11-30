// SPDX-License-Identifier: MIT

package pubsub

import (
	"slices"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
)

// The cyclic PubSubConnection announcements: "A Publisher can also be configured to
// send the discovery announcement messages periodically" (Part 14 §7.2.4.6.1), with
// the DiscoveryAnnounceRate, "the interval in seconds used for cyclic sending of
// discovery announcement messages related to this connection", of which 0 "defines
// that discovery announcement messages are only sent as response to discovery probe
// messages" (§6.4.1.2.3).
//
// The PubSubConnection announcement is one of the application (§7.2.4.6.8), whose
// connections can have different rates; Part 14 does not say what one for several of
// them then is. The interpretation of this library follows the words "related to
// this connection": a connection is in the cyclic announcements at its own rate
// only, as it would be in one of its own, and never in one at the rate of another.
// Those of a discovery domain that are due together share one, which is why the
// intervals of all connections start with the runtime and not with each connection.
// The limiter, the delay and the merging are those of the answers to probes.

// armCyclic arms the timer of the next cyclic announcement of a running connection,
// the first one after t. p.mu is held.
func (p *PubSub) armCyclic(c *connection, t time.Time) {
	rate := c.disc.announce
	if rate <= 0 || p.opts.discovery.Disabled {
		return
	}
	c.due = t.Add(rate - t.Sub(p.epoch)%rate)
	ref := &timerRef{}
	ref.t = time.AfterFunc(time.Until(c.due), func() { p.cyclicTimer(c, ref) })
	c.cyclic = ref
}

// stopCyclic stops the cyclic announcements of a connection. p.mu is held.
func (c *connection) stopCyclic() {
	if c.cyclic != nil {
		c.cyclic.t.Stop()
		c.cyclic = nil
	}
}

// cyclicTimer announces the connections that are due in the discovery domain of one
// that is.
func (p *PubSub) cyclicTimer(c *connection, ref *timerRef) {
	p.lock()
	if c.cyclic != ref {
		p.unlock()
		return
	}
	c, out := p.cyclicLocked(c, time.Now())
	gen, ctx := c.gen, p.ctx
	p.wg.Add(1)
	p.unlock()
	defer p.wg.Done()
	p.sendAnnouncements(ctx, c, gen, out)
}

// cyclicLocked builds the cyclic announcements that are due in the discovery domain
// of c, as far as the limiter allows, and arms the next ones. It returns the
// connection that sends them: c, or the first one with a PublisherId, as the
// announcements "are sent from the Publisher" (§7.2.4.6.1). p.mu is held.
func (p *PubSub) cyclicLocked(c *connection, now time.Time) (*connection, []announcement) {
	dom, _ := p.answerDomain(c, false)
	var due []*connection
	for _, x := range p.conns {
		on, _ := p.answerDomain(x, false)
		if x != c && (x.cyclic == nil || x.due.After(now) || on != dom) {
			continue
		}
		t := now
		if x.due.After(now) {
			t = x.due
		}
		x.stopCyclic()
		p.armCyclic(x, t)
		due = append(due, x)
	}
	on := p.connectionsOn(dom)
	i := slices.IndexFunc(on, func(x *connection) bool { return x.hasPub })
	if i < 0 {
		return c, nil
	}
	if !c.hasPub {
		c = on[i]
	}
	var out []announcement
	add := func(a probeAnswer, conn ComponentID) {
		a.key = discoveryKey{info: message.InformationPubSubConnections, layout: p.opts.discovery.Layout, dom: dom, conn: conn}
		if x, ok := p.answer(c, &a, now); ok {
			out = append(out, x)
		}
	}
	if p.opts.discovery.Layout == message.DiscoveryLayoutDotNet {
		for _, x := range due {
			add(p.oneConnection(x, dom), x.id)
		}
		return c, out
	}
	a := probeAnswer{build: p.connectionAnnouncement}
	for _, x := range due {
		a.cyclic = append(a.cyclic, x.id)
	}
	add(a, 0)
	return c, out
}
