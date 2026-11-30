// SPDX-License-Identifier: MIT

package pubsub

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/eth"
	"github.com/otfabric/go-opcua/pubsub/transport/udp"
	"github.com/otfabric/go-opcua/ua"
)

// The announcements of the application: "Publishers shall use the default
// PublisherIds as defined in 6.2.7.1 for the following discovery messages. OPC UA
// Application information announcement, Publisher endpoint announcement,
// PubSubConnection configuration announcement" (Part 14 §7.2.4.6.2). They have the
// SequenceNumbers of that PublisherId (Table 168) and are sent once to a discovery
// domain, whichever of its connections the probe arrived on. They are not secured:
// no WriterGroup's keys are those of the application.

// discoveryDomain is the transport and address of discovery messages and the
// network interface they are of. A PubSubConnection announcement has the
// connections of its domain, a policy of this library: that of §7.2.4.6.8
// "contains an array of PubSubConnections configured in the OPC UA Application",
// of which nothing is told to another network.
type discoveryDomain struct{ address, iface string }

// discoveryDomainOf is the discovery domain of an address, whatever the notation of
// its URL, without resolving names. An empty interface, that of the system, is
// only an empty one, unless the URL has a zone.
func discoveryDomainOf(url, iface string) discoveryDomain {
	if host, port, err := udp.ParseURL(url); err == nil {
		if a, err := netip.ParseAddr(host); err == nil {
			host = a.Unmap().String()
		}
		_, zone, _ := strings.Cut(url, "%")
		if zone, _, _ = strings.Cut(zone, "]"); zone != "" && zone != iface {
			iface = strings.TrimPrefix(iface+"%"+zone, "%")
		}
		return discoveryDomain{fmt.Sprintf("%s://%s:%d", udp.Scheme, strings.ToLower(host), port), iface}
	}
	if a, err := eth.ParseURL(url); err == nil {
		// The priority of the frames is not part of it, and VID 0 is no VLAN.
		a.PCP, a.VLAN = 0, a.VID != 0
		return discoveryDomain{a.URL(), iface}
	}
	return discoveryDomain{url, iface}
}

// setDomains notes the discovery domains of a connection that was opened on an
// interface. p.mu is held.
func (c *connection) setDomains(iface, url string) {
	c.addr = discoveryDomainOf(url, iface)
	if c.disc.iface != "" {
		iface = c.disc.iface
	}
	c.daddr = discoveryDomainOf(c.disc.url, iface)
}

// answerDomain is the discovery domain the announcements of the application go to
// that answer a probe received on a connection, std: on the default
// DiscoveryAddress: where discoveryChannel sends. p.mu is held.
func (p *PubSub) answerDomain(c *connection, std bool) (discoveryDomain, bool) {
	dom := c.addr
	switch {
	case std && c.dtc == nil:
		return discoveryDomain{}, false
	case c.dtc != nil && (std || !c.disc.std), !c.shared:
		dom = c.daddr
	}
	return dom, channelOn(c, dom) != nil
}

// channelOn is the channel of a connection in a discovery domain, nil if it is not
// running, not open or not of the domain. p.mu is held.
func channelOn(c *connection, dom discoveryDomain) transport.Connection {
	switch {
	case c.cancel == nil || c.tc == nil || c.broker:
		return nil
	case c.dtc != nil && c.daddr == dom:
		return c.dtc
	case c.shared && (c.dtc == nil || c.disc.std) && c.addr == dom:
		return c.tc
	}
	return nil
}

// connectionsOn are the connections of a discovery domain. p.mu is held.
func (p *PubSub) connectionsOn(dom discoveryDomain) []*connection {
	var out []*connection
	for _, c := range p.conns {
		if channelOn(c, dom) != nil {
			out = append(out, c)
		}
	}
	return out
}

// channelsOn are the channels of the other connections of a discovery domain than
// but. p.mu is held.
func (p *PubSub) channelsOn(dom discoveryDomain, but *connection) []transport.Connection {
	var out []transport.Connection
	for _, c := range p.connectionsOn(dom) {
		if c != but {
			out = append(out, channelOn(c, dom))
		}
	}
	return out
}

// channel is where an announcement of c goes. p.mu is held.
func (a *probeAnswer) channel(p *PubSub, c *connection) transport.Connection {
	if a.ofApplication() {
		return channelOn(c, a.key.dom)
	}
	return a.tc()
}

// ofApplication tells whether a probe is for an announcement of the application.
func ofApplication(r *message.DiscoveryRequest) bool {
	return r.ProbeType == message.ProbeFindApplications ||
		r.ProbeType == message.ProbePublisherInformation &&
			(r.InformationType == message.InformationPublisherEndpoints || r.InformationType == message.InformationPubSubConnections)
}

// isApplication tells whether a PublisherId is that of the application on a
// discovery domain: the default one, or that of one of the PubSubConnections,
// which the announcements of it tell (§7.2.4.6.2). p.mu is held.
func (p *PubSub) isApplication(id message.PublisherID, dom discoveryDomain) bool {
	return samePublisher(id, p.defaultPub, encUADP) || slices.ContainsFunc(p.connectionsOn(dom), func(c *connection) bool {
		return c.hasPub && samePublisher(id, c.pubID, encUADP)
	})
}

// receivePlace is where a connection received a message: at its address, its
// configured or the default DiscoveryAddress.
type receivePlace int

const (
	atAddress receivePlace = iota
	atDiscovery
	atDefault
)

// maxProbeCopies bounds the probes that are known to have been received.
const maxProbeCopies = 256

// probeSource is where a probe was received. It has the id of the connection,
// which may be removed before the record of the probe is.
type probeSource struct {
	c  ComponentID
	at receivePlace
}

// probeKey identifies a probe by its content, for a discovery domain.
type probeKey struct {
	dom discoveryDomain
	sum [sha256.Size]byte
}

// probeCopies are the copies of a probe that was received at first: by c.
type probeCopies struct {
	at time.Time
	c  ComponentID
	by map[probeSource]bool
}

// newProbe tells whether a probe is not a copy of one that another connection of
// the discovery domain received: one that a connection receives again is another
// one, and so is one after the MinInterval. p.mu is held.
func (p *PubSub) newProbe(dom discoveryDomain, payload []byte, src probeSource, now time.Time) bool {
	recent := func(c *probeCopies) bool {
		d := now.Sub(c.at)
		return d < p.opts.discovery.MinInterval && d > -p.opts.discovery.MinInterval
	}
	k := probeKey{dom, sha256.Sum256(payload)}
	if c := p.probes[k]; c != nil && recent(c) && !c.by[src] {
		c.by[src] = true
		return false
	}
	if len(p.probes) >= maxProbeCopies {
		for k, c := range p.probes {
			if !recent(c) {
				delete(p.probes, k)
			}
		}
		if len(p.probes) >= maxProbeCopies {
			clear(p.probes)
		}
	}
	p.probes[k] = &probeCopies{at: now, c: src.c, by: map[probeSource]bool{src: true}}
	return true
}

// handOver leaves the delayed announcements of the application that a connection
// that stopped was to send to another one of the discovery domain, which also
// answers the probes that it received first. p.mu is held.
func (p *PubSub) handOver(c *connection) {
	for k, x := range p.probes {
		if x.c == c.id {
			delete(p.probes, k)
		}
	}
	now := time.Now()
	for k, a := range c.delayed {
		if !a.ofApplication() {
			continue
		}
		on := p.connectionsOn(k.dom)
		if i := slices.IndexFunc(on, func(x *connection) bool { return x.hasPub }); i >= 0 {
			p.delay(on[i], a, now)
		}
	}
}

// applicationAnswersLocked builds the announcements of the application that answer
// a probe received on a connection of a discovery domain, as far as the limiter
// allows; the others are delayed. p.mu is held.
func (p *PubSub) applicationAnswersLocked(c *connection, req *message.DiscoveryRequest, now time.Time, dom discoveryDomain) []announcement {
	var out []announcement
	add := func(info message.InformationType, conn *connection, a probeAnswer) {
		a.key = discoveryKey{info: info, layout: req.Layout, dom: dom}
		if conn != nil {
			a.key.conn = conn.id
		}
		if x, ok := p.answer(c, &a, now); ok {
			out = append(out, x)
		}
	}
	if req.ProbeType == message.ProbeFindApplications {
		add(0, nil, probeAnswer{build: func(*probeAnswer) *message.Discovery {
			return &message.Discovery{Type: message.DiscoveryApplicationInformation, Application: p.applicationStatus(time.Now())}
		}, call: p.describeApplication})
		return out
	}
	if req.InformationType == message.InformationPublisherEndpoints {
		add(req.InformationType, nil, probeAnswer{build: func(*probeAnswer) *message.Discovery {
			return &message.Discovery{Type: message.DiscoveryPublisherEndpoints, StatusCode: ua.StatusBadNotSupported}
		}, call: p.describeEndpoints})
		return out
	}
	found := p.announcedConnections(dom, req.TransportProfileURIs)
	if req.Layout == message.DiscoveryLayoutDotNet {
		// The .NET layout has one PubSubConnection.
		for _, x := range found {
			add(req.InformationType, x, p.oneConnection(x, dom))
		}
		return out
	}
	if len(found) == 0 {
		return nil
	}
	// Those of the probe that are in use: a delayed answer has as many at most,
	// whatever the probes name.
	var uris []string
	if len(req.TransportProfileURIs) > 0 {
		for _, x := range found {
			uris = append(uris, x.cfg.TransportProfileURI)
		}
	}
	add(req.InformationType, nil, probeAnswer{probed: true, uris: uris, groups: req.IncludeWriterGroups, writers: req.IncludeDataSetWriters, build: p.connectionAnnouncement})
	return out
}

// announcedConnections are the PubSubConnections of an answer to a probe that goes to
// a discovery domain: those of the domain with a TransportProfileUri of uris
// (empty: all; Part 14 Table 182). p.mu is held.
func (p *PubSub) announcedConnections(dom discoveryDomain, uris []string) []*connection {
	return slices.DeleteFunc(p.connectionsOn(dom), func(c *connection) bool { return !selects(uris, c) })
}

func selects(uris []string, c *connection) bool {
	return len(uris) == 0 || slices.Contains(uris, c.cfg.TransportProfileURI)
}

// connectionAnnouncement is the announcement of the PubSubConnections of a discovery
// domain that a probe asked for and of those whose DiscoveryAnnounceRate is due, nil
// if there are none. The "WriterGroup list shall be contained, if the
// IncludeWriterGroups is true in the PubSubConnection information probe message"
// (§7.2.4.6.8): only those of the probe have it. p.mu is held.
func (p *PubSub) connectionAnnouncement(a *probeAnswer) *message.Discovery {
	d := &message.Discovery{Type: message.DiscoveryPubSubConnection}
	for _, c := range p.connectionsOn(a.key.dom) {
		asked := a.probed && selects(a.uris, c)
		if asked || slices.Contains(a.cyclic, c.id) {
			d.Connections = append(d.Connections, connectionConfig(c, asked && a.groups, a.writers))
		}
	}
	if len(d.Connections) == 0 {
		return nil
	}
	return d
}

// oneConnection is the announcement of a PubSubConnection in the .NET layout, which
// has one.
func (p *PubSub) oneConnection(c *connection, dom discoveryDomain) probeAnswer {
	return probeAnswer{build: func(*probeAnswer) *message.Discovery {
		if channelOn(c, dom) == nil {
			return nil
		}
		return &message.Discovery{Type: message.DiscoveryPubSubConnection, Connections: []*ua.PubSubConnectionDataType{connectionConfig(c, false, false)}}
	}}
}
