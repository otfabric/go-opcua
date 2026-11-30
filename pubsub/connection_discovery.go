// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// Discovery of PubSubConnections (Part 14 §7.2.4.6.8, Table 182 of
// §7.2.4.6.12.4) on the discovery channel of a UADP datagram connection.
//
// What is announced goes to the caller only: nothing of it changes the
// configuration or the state of a component, and no reader takes it. A
// Subscriber is "configured and/or use[s] discovery mechanisms" (§5.4.2.1);
// Part 14 says of no DataSetReader that it takes a PubSubConnection.

// maxConnectionAnnouncements bounds the announcements a DiscoverConnections
// call takes.
const maxConnectionAnnouncements = 16

// defaultConnectionTimeout is the timeout of a ConnectionProbe without one.
const defaultConnectionTimeout = 10 * time.Second

// ConnectionProbe is what [PubSub.DiscoverConnections] asks a Publisher for
// (Part 14 §7.2.4.6.12.4, Table 182).
type ConnectionProbe struct {
	// Connection is the name of the connection of this runtime whose
	// discovery channel is used.
	Connection string
	// PublisherID is the PublisherId of the Publisher: the default one of the
	// application, which the announcement of its PubSubConnections has
	// (§7.2.4.6.2), or that of one of the PubSubConnections announced.
	PublisherID any
	// TransportProfileURIs selects the PubSubConnections; empty: all.
	TransportProfileURIs []string
	// IncludeWriterGroups asks for the WriterGroups, IncludeDataSetWriters for
	// their DataSetWriters too. The latter "is ignored if IncludeWriterGroups
	// is false".
	IncludeWriterGroups   bool
	IncludeDataSetWriters bool
	// SecurityMode is the least security an announcement needs, with the keys
	// of SecurityGroupID. The zero value takes unsecured ones.
	SecurityMode    ua.MessageSecurityMode
	SecurityGroupID string
	// Timeout is how long to wait, by default until the deadline of the
	// context or 10 seconds.
	Timeout time.Duration
}

// connectionWaiter is the part of a discoveryWaiter for PubSubConnections.
type connectionWaiter struct {
	uris            []string
	groups, writers bool
	ch              chan connectionAnswer
	// taken counts the announcements put into ch; none: one had no
	// PubSubConnection at all.
	taken int
	none  bool
	// sent and seen are when this call and another subscriber last asked,
	// asked whether one of them has.
	sent, seen time.Time
	asked      bool
}

// connectionAnswer is an announcement, or the status that denies it.
type connectionAnswer struct {
	status ua.StatusCode
	conns  []*ua.PubSubConnectionDataType
	// bare tells that it may be a cyclic one.
	bare bool
}

// covers tells whether the answer to a probe answers the call.
func (w *connectionWaiter) covers(r *message.DiscoveryRequest) bool {
	for _, uri := range w.uris {
		if len(r.TransportProfileURIs) > 0 && !slices.Contains(r.TransportProfileURIs, uri) {
			return false
		}
	}
	return (len(w.uris) > 0 || len(r.TransportProfileURIs) == 0) &&
		(!w.groups || r.IncludeWriterGroups) && (!w.writers || r.IncludeDataSetWriters)
}

// pick returns copies of the PubSubConnections that were asked for, with what
// was asked for: without the ReaderGroups, which "shall be empty", and the
// properties, which "shall not be included" (§7.2.4.6.8).
func (w *connectionWaiter) pick(conns []*ua.PubSubConnectionDataType) []*ua.PubSubConnectionDataType {
	var out []*ua.PubSubConnectionDataType
	for _, c := range conns {
		if len(w.uris) > 0 && !slices.Contains(w.uris, c.TransportProfileURI) {
			continue
		}
		cp, err := clone(c)
		if err == nil {
			cp.ReaderGroups, cp.ConnectionProperties = nil, nil
			if !w.groups {
				cp.WriterGroups = nil
			}
			for _, g := range cp.WriterGroups {
				g.GroupProperties = nil
				if !w.writers {
					g.DataSetWriters = nil
				}
				for _, dw := range g.DataSetWriters {
					dw.DataSetWriterProperties = nil
				}
			}
			out = append(out, cp)
		}
	}
	return out
}

// detail is how much an announced PubSubConnection holds of what may be asked
// for: the number of its WriterGroups and DataSetWriters.
func detail(c *ua.PubSubConnectionDataType) int {
	n := len(c.WriterGroups)
	for _, g := range c.WriterGroups {
		n += len(g.DataSetWriters)
	}
	return n
}

// bare tells whether announced PubSubConnections have no WriterGroups: it may be
// a cyclic announcement, of some of the PubSubConnections.
func bare(conns []*ua.PubSubConnectionDataType) bool {
	return !slices.ContainsFunc(conns, func(c *ua.PubSubConnectionDataType) bool { return detail(c) > 0 })
}

// satisfies tells whether PubSubConnections announced without a probe of this
// call have all it asks for.
func (w *connectionWaiter) satisfies(conns []*ua.PubSubConnectionDataType) bool {
	for _, c := range conns {
		if n := detail(c); w.groups && n == 0 || w.writers && n == len(c.WriterGroups) {
			return false
		}
	}
	return len(w.uris) == 0
}

// take hands the PubSubConnections of an announcement to the call, if it can
// be an answer to it. It does not block. p.mu is held.
func (w *connectionWaiter) take(d *message.Discovery) bool {
	a := connectionAnswer{status: d.StatusCode}
	if isGood(d.StatusCode) {
		a.conns, a.bare = w.pick(d.Connections), bare(d.Connections)
		if len(a.conns) == 0 {
			// One with others only answers the probe of somebody else:
			// "only PubSubConnection with matching TransportProfileUri
			// shall be returned" (Table 182).
			none := w.asked && len(d.Connections) == 0
			w.none = w.none || none
			return none
		}
		if !w.asked && (a.bare || !w.satisfies(a.conns)) {
			return false
		}
	}
	if w.taken == cap(w.ch) {
		return false
	}
	w.taken++
	w.ch <- a
	return true
}

// mergeConnections adds announced PubSubConnections to those found: of two with a Name,
// which "shall be unique" (§6.2.7.5.1), the one that holds more counts, or the
// later one.
func mergeConnections(found, conns []*ua.PubSubConnectionDataType) []*ua.PubSubConnectionDataType {
	for _, c := range conns {
		i := slices.IndexFunc(found, func(f *ua.PubSubConnectionDataType) bool { return f.Name == c.Name })
		switch {
		case i < 0:
			found = append(found, c)
		case detail(c) >= detail(found[i]):
			found[i] = c
		}
	}
	return found
}

// connectionProbeSeen notes the probe of another subscriber for the calls it
// asks for, too: they wait for its announcement (§7.2.4.6.12.2). A probe of the
// call itself, which comes back on a shared address, does not count. p.mu is
// held.
func (p *PubSub) connectionProbeSeen(c *connection, nm *message.NetworkMessage, hasPub bool, now time.Time) {
	for dw := range c.act.waiters {
		w := dw.conns
		if w == nil || (hasPub && !samePublisher(nm.PublisherID, dw.pub, encUADP)) || !w.covers(nm.Request) {
			continue
		}
		if now.Sub(w.sent) >= p.opts.discovery.MinInterval {
			w.seen, w.asked = now, true
		}
	}
}

// announcesPublisher tells whether a PubSubConnection announcement is of the
// application with a PublisherId: its default one, which the announcement has
// (§7.2.4.6.2), or that of one of the PubSubConnections, which "are known from
// the payload of the PubSubConnection configuration announcement messages".
func announcesPublisher(nm *message.NetworkMessage, pub message.PublisherID) bool {
	return samePublisher(nm.PublisherID, pub, encUADP) || slices.ContainsFunc(nm.Discovery.Connections, func(c *ua.PubSubConnectionDataType) bool {
		id, ok, err := publisherIDOf(c.PublisherID)
		return ok && err == nil && samePublisher(id, pub, encUADP)
	})
}

// deliverConnections hands a PubSubConnection announcement to the calls it
// satisfies the security of. It reports whether one waits for its Publisher.
func (p *PubSub) deliverConnections(c *connection, gen uint64, waiters []*discoveryWaiter, nm *message.NetworkMessage, got ua.MessageSecurityMode, keyGroup string) bool {
	p.lock()
	defer p.unlock()
	ours, taken := false, false
	for _, w := range waiters {
		if w.conns == nil || !announcesPublisher(nm, w.pub) {
			continue
		}
		ours = true
		if securedFor(w.mode, w.groupID, got, keyGroup) && w.conns.take(nm.Discovery) {
			taken = true
		}
	}
	if taken && c.gen == gen {
		c.ctr.DiscoveryResponsesReceived++
	}
	return ours
}

// DiscoverConnections asks a Publisher for its PubSubConnections on the
// discovery channel of a UADP datagram connection (its DiscoveryAddress, a
// shared connection address or the default DiscoveryAddress of UDP) and returns
// those it announces (Part 14 §7.2.4.6.8): without ReaderGroups and properties,
// and with the WriterGroups and DataSetWriters only if asked for. It returns
// none, without an error, if an announcement without PubSubConnections was all
// that came.
//
// The probe is sent after a random delay of 100 to 500 ms unless another
// subscriber sent it meanwhile, and repeated at an interval that doubles from
// MinInterval to MaxProbeInterval (§7.2.4.6.12.2). The announcements of the
// MinInterval after the first one are merged by the Name of the
// PubSubConnection, as a Publisher may answer on several; 16 at most. It is
// twice the MinInterval if the first one has no WriterGroups, as a cyclic one, which
// may not have all and does not take the place of a probe. Without
// one the call fails with Bad_Timeout.
//
// The result is data from the network, with the security of the ConnectionProbe.
// The runtime applies nothing of it: no component is configured, no address
// opened and no security changed. Check it before its use in a configuration.
func (p *PubSub) DiscoverConnections(ctx context.Context, q ConnectionProbe) ([]*ua.PubSubConnectionDataType, error) {
	pub, mode, err := probedPublisher("ConnectionProbe", q.PublisherID, q.SecurityMode, q.SecurityGroupID)
	if err != nil {
		return nil, err
	}
	o := &p.opts.discovery
	w := &connectionWaiter{uris: slices.Clone(q.TransportProfileURIs), groups: q.IncludeWriterGroups, writers: q.IncludeWriterGroups && q.IncludeDataSetWriters,
		ch: make(chan connectionAnswer, maxConnectionAnnouncements)}
	probe, err := p.codecs(encUADP).Encode(&message.NetworkMessage{
		Type:        message.NetworkMessageDiscoveryRequest,
		UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: pub,
		Request: &message.DiscoveryRequest{
			ProbeType:             message.ProbePublisherInformation,
			InformationType:       message.InformationPubSubConnections,
			TransportProfileURIs:  w.uris,
			IncludeWriterGroups:   w.groups,
			IncludeDataSetWriters: w.writers,
			Layout:                o.Layout,
		},
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("pubsub: ConnectionProbe: %w: %w", err, ua.StatusBadNotSupported)
	}
	timeout := q.Timeout
	if timeout <= 0 {
		timeout = defaultConnectionTimeout
		if dl, ok := ctx.Deadline(); ok {
			timeout = time.Until(dl)
		}
	}

	p.lock()
	c, err := p.runningConnection(q.Connection)
	if err == nil {
		err = p.checkConnectionProbe(c)
	}
	if err != nil {
		p.unlock()
		return nil, err
	}
	dw := &discoveryWaiter{pub: pub, mode: mode, groupID: q.SecurityGroupID, conns: w}
	stop := p.addWaiter(c, dw, "", c.shared)
	gen, seq, run := c.gen, c.topicsSeq, p.ctx
	p.unlock()
	defer stop()

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fail := func(err error) ([]*ua.PubSubConnectionDataType, error) {
		return nil, p.discoveryError(ctx, err, fmt.Sprintf("no PubSubConnections of %v", pub))
	}
	if c.shared {
		if err := p.waitSubscribed(cctx, c, gen, seq, ""); err != nil {
			return fail(err)
		}
	}
	next := time.NewTimer(firstProbeDelay())
	defer next.Stop()
	var found []*ua.PubSubConnectionDataType
	var done <-chan time.Time
	state := &probing{}
	for {
		select {
		case a := <-w.ch:
			if !isGood(a.status) {
				return nil, fmt.Errorf("pubsub: %v denies its PubSubConnections: %w", pub, a.status)
			}
			found = mergeConnections(found, a.conns)
			if done == nil {
				next.Stop()
				d := o.MinInterval
				if a.bare {
					// The answer comes a MinInterval of the Publisher after
					// a cyclic announcement.
					d *= 2
				}
				end := time.NewTimer(d)
				defer end.Stop()
				done = end.C
			}
		case <-done:
			return found, nil
		case <-next.C:
			if err := p.probeConnections(cctx, c, gen, w, state, probe); err != nil {
				return fail(err)
			}
			next.Reset(state.wait)
		case <-run.Done():
			return fail(errConnectionStopped(c))
		case <-cctx.Done():
			p.lock()
			none := w.none
			p.unlock()
			if (len(found) > 0 || none) && errors.Is(cctx.Err(), context.DeadlineExceeded) {
				return found, nil
			}
			return fail(cctx.Err())
		}
	}
}

// checkConnectionProbe tells why a connection cannot discover
// PubSubConnections. p.mu is held.
func (p *PubSub) checkConnectionProbe(c *connection) error {
	switch {
	case c.broker || isJSONProfile(c.cfg.TransportProfileURI):
		// Probes "are limited to Message Oriented Middleware and protocol
		// mappings that support such a back channel" (§7.2.4.6.1).
		return fmt.Errorf("pubsub: connection %q: PubSubConnections are probed for with UADP on a datagram connection only: %w", c.name, ua.StatusBadInvalidArgument)
	case p.opts.discovery.Disabled:
		return fmt.Errorf("pubsub: discovery is disabled: %w", ua.StatusBadInvalidState)
	case c.disc.url == "" && !c.shared, c.disc.url != "" && !sharedAddress(c.disc.url):
		return fmt.Errorf("pubsub: connection %q has no shared DiscoveryAddress or address: %w", c.name, ua.StatusBadInvalidState)
	}
	return nil
}

// probeConnections sends a probe for PubSubConnections, unless another
// subscriber just did or the discovery channel is not open yet.
func (p *PubSub) probeConnections(ctx context.Context, c *connection, gen uint64, w *connectionWaiter, s *probing, probe []byte) error {
	p.lock()
	if c.gen != gen {
		p.unlock()
		return errConnectionStopped(c)
	}
	now := time.Now()
	ch := p.probeChannel(c, s.n)
	p.nextProbeWait(s)
	if ch == nil || now.Sub(w.seen) < p.opts.discovery.MinInterval {
		p.unlock()
		return nil
	}
	w.sent, w.asked = now, true
	s.n++
	c.ctr.DiscoveryRequestsSent++
	p.unlock()
	if err := ch.Send(ctx, probe, transport.PublishOptions{}); err != nil && ctx.Err() == nil {
		p.log.Debug("pubsub: discovery probe failed", "connection", c.name, "error", err)
	}
	return nil
}

func errConnectionStopped(c *connection) error {
	return fmt.Errorf("pubsub: connection %q stopped: %w", c.name, ua.StatusBadNotConnected)
}
