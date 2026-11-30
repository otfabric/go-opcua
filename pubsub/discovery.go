// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/udp"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// UADP discovery of datagram connections (Part 14 §7.2.4.6.12).
//
// A publisher listens for probes on its connection address when it is a
// multicast group (a unicast address belongs to the subscriber) and on the
// DiscoveryAddress of the connection, that of the configuration or the
// default one (§7.3.2.1). It answers the
// DataSetMetaData and DataSetWriter configuration probes on the connection
// address, where the subscribers of its messages listen, and the other
// probes on the DiscoveryAddress (as the .NET stack does); the
// ActionMetaData of an Action writer and the ActionResponder configuration
// go to the DiscoveryAddress too, where Requestors listen
// (action_discovery.go). Answers are
// secured like the messages of the writer group they describe.
//
// The traffic reduction of §7.2.4.6.12.2 bounds what probes can make a
// publisher send: the same announcement at most every MinInterval, all
// announcements together at most Rate per second (bursts of Burst). A probe
// over that is answered later, see discovery_delay.go.
//
// A subscriber probes for the DataSetMetaData of a reader that has none, or
// that received a DataSetMessage of another MajorVersion, see probeChannel: after a random
// delay of 100 to 500 ms, skipped while another subscriber's probe for it
// is recent, and repeated at an interval that doubles from MinInterval up
// to MaxProbeInterval until the announcement arrives.

// Defaults of DiscoveryOptions.
const (
	defaultDiscoveryMinInterval = 500 * time.Millisecond
	defaultDiscoveryRate        = 20
	defaultDiscoveryBurst       = 20
	defaultMaxProbeInterval     = 8 * time.Second
)

// First probe delay of a subscriber (§7.2.4.6.12.2: a random delay between
// 100 and 500 ms, so that the subscribers started together do not all
// probe).
const (
	probeDelayMin = 100 * time.Millisecond
	probeDelayMax = 500 * time.Millisecond
)

// maxLimiterKeys bounds the announcement times a limiter keeps.
const maxLimiterKeys = 4096

func (o DiscoveryOptions) normalized() DiscoveryOptions {
	if o.MinInterval <= 0 {
		o.MinInterval = defaultDiscoveryMinInterval
	}
	if o.Rate <= 0 {
		o.Rate = defaultDiscoveryRate
	}
	if o.Burst <= 0 {
		o.Burst = defaultDiscoveryBurst
	}
	if o.MaxProbeInterval <= 0 {
		o.MaxProbeInterval = defaultMaxProbeInterval
	}
	o.MaxProbeInterval = max(o.MaxProbeInterval, o.MinInterval)
	return o
}

func firstProbeDelay() time.Duration {
	return probeDelayMin + rand.N(probeDelayMax-probeDelayMin)
}

// discoveryKey identifies an announcement for the limiter: what it carries,
// in which layout and whether it goes to the default DiscoveryAddress. info 0
// is the ApplicationInformation.
type discoveryKey struct {
	info   message.InformationType
	id     uint16
	layout message.DiscoveryLayout
	std    bool
}

// defaultDiscoveryURL is the "default DiscoveryAddress" of UDP, the IANA
// registered multicast group with the recommended port (Part 14 §7.3.2.1).
const defaultDiscoveryURL = "opc.udp://224.0.2.14:4840"

var defaultDiscoveryAddr = netip.AddrFrom4([4]byte{224, 0, 2, 14})

// hasDefaultDiscovery tells whether a connection without a DiscoveryAddress has
// the default one: one of UDP, but not of a loopback address, whose messages
// stay on this host, and not one of that group itself.
func hasDefaultDiscovery(c *connection) bool {
	host, _, err := udp.ParseURL(c.url)
	if err != nil || c.broker {
		return false
	}
	a, err := netip.ParseAddr(host)
	return err != nil || (!a.IsLoopback() && !discoveryGroup(c.url))
}

// discoveryGroup tells whether the address of url is the multicast group for
// discovery.
func discoveryGroup(url string) bool {
	host, _, err := udp.ParseURL(url)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap() == defaultDiscoveryAddr
}

// checkNotDiscovery refuses the multicast group for discovery as the address of
// a WriterGroup or ReaderGroup: "It shall only be used for OPC UA discovery
// purposes" (Part 14 §7.3.2.1). A connection without them may have it.
func checkNotDiscovery(path, url string) error {
	if discoveryGroup(url) {
		return configErr(path, "224.0.2.14 is only for discovery")
	}
	return nil
}

// discoveryLimiter bounds the announcements a connection sends in answer to
// probes: the same announcement at most every MinInterval, all of them by
// a token bucket.
type discoveryLimiter struct {
	mu     sync.Mutex
	last   map[discoveryKey]time.Time
	tokens float64
	at     time.Time
}

func newDiscoveryLimiter() *discoveryLimiter {
	return &discoveryLimiter{last: map[discoveryKey]time.Time{}}
}

// allow tells whether an announcement may be sent now and records it.
func (l *discoveryLimiter) allow(k discoveryKey, now time.Time, o *DiscoveryOptions) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.last[k]; ok && now.Sub(t) < o.MinInterval && now.Sub(t) > -o.MinInterval {
		return false
	}
	if l.at.IsZero() || now.Before(l.at) {
		l.tokens = float64(o.Burst)
	} else {
		l.tokens = min(float64(o.Burst), l.tokens+now.Sub(l.at).Seconds()*o.Rate)
	}
	l.at = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	if len(l.last) >= maxLimiterKeys {
		for k, t := range l.last {
			if now.Sub(t) >= o.MinInterval {
				delete(l.last, k)
			}
		}
		if len(l.last) >= maxLimiterKeys {
			clear(l.last)
		}
	}
	l.last[k] = now
	return true
}

// listensForProbes tells whether a connection subscribes to its own
// address for discovery probes: a running UADP writer group on a shared
// datagram address. p.mu is held.
func (p *PubSub) listensForProbes(c *connection) bool {
	if p.opts.discovery.Disabled || c.broker || !c.shared {
		return false
	}
	for _, g := range c.wgs {
		if g.enc == encUADP && g.cancel != nil {
			return true
		}
	}
	return false
}

// discoveryChannel is where a connection sends the announcements that are not
// for the subscribers of its messages, and the probes for Actions: the
// configured DiscoveryAddress, a shared connection address, or the default
// DiscoveryAddress. p.mu is held.
func (p *PubSub) discoveryChannel(c *connection) transport.Connection {
	switch {
	case c.dtc != nil && !c.disc.std:
		return c.dtc
	case c.shared:
		return c.tc
	}
	return c.dtc
}

// probeChannel is where a reader sends its n-th probe: the DiscoveryAddress. A
// publisher of a version before v1.43.0 without one listens on its shared
// connection address only, which is asked in turn with the default
// DiscoveryAddress. p.mu is held.
func (p *PubSub) probeChannel(c *connection, n int) transport.Connection {
	if c.dtc != nil && (n%2 == 0 || !c.disc.std || !c.shared) {
		return c.dtc
	}
	return p.discoveryChannel(c)
}

// announces reports whether a writer group announces its DataSetMetaData and
// configuration on its datagram connection.
func (p *PubSub) announces(g *writerGroup) bool {
	return !p.opts.discovery.Disabled && !g.conn.broker && g.enc == encUADP
}

// announceRate is the interval of the cyclic announcements of a writer group:
// its DiscoveryAnnounceRate or the one of its connection. p.mu is held.
func (p *PubSub) announceRate(g *writerGroup) time.Duration {
	if !p.announces(g) {
		return 0
	}
	if g.announce > 0 {
		return g.announce
	}
	return g.conn.disc.announce
}

// defaultDiscoveryMaxSizeUDP: "The default DiscoveryMaxMessageSize for UDP is
// 4096 bytes" (Part 14 §7.3.2.1).
const defaultDiscoveryMaxSizeUDP = 4096

// discoveryMaxSize is the size above which announcements are chunked: the
// DiscoveryMaxMessageSize, of which 0 is "the default size for the transport
// protocol" (Part 14 §6.4.1.2.4).
func discoveryMaxSize(c *connection, tc transport.Connection) int {
	if c.disc.maxSize > 0 {
		return c.disc.maxSize
	}
	n := tc.MaxMessageSize()
	if scheme, _ := transport.Scheme(c.url); scheme == udp.Scheme {
		n = min(n, defaultDiscoveryMaxSizeUDP)
	}
	return n
}

// openDiscovery opens the DiscoveryAddress of a connection, subscribing to
// it when the connection publishes or the address is shared. The returned
// function closes it.
func (p *PubSub) openDiscovery(ctx context.Context, c *connection, gen uint64, tcfg transport.Config) (transport.Connection, func()) {
	p.lock()
	url, iface, std := c.disc.url, c.disc.iface, c.disc.std
	listen := sharedAddress(url) || len(c.wgs) > 0
	p.unlock()
	if url == "" || c.broker || p.opts.discovery.Disabled {
		return nil, func() {}
	}
	cfg := tcfg
	cfg.URL, cfg.ListenAddress = url, ""
	if iface != "" {
		cfg.Interface = iface
	}
	dtc, err := p.open(ctx, openConfig{Config: cfg})
	if err != nil {
		switch {
		case ctx.Err() != nil:
		case std:
			// Not configured: without it the connection works as
			// configured.
			p.log.Debug("pubsub: default discovery address failed", "connection", c.name, "address", url, "error", err)
		default:
			p.log.Warn("pubsub: discovery address failed", "connection", c.name, "address", url, "error", err)
			p.lock()
			if c.gen == gen {
				c.err = err
			}
			p.unlock()
		}
		return nil, func() {}
	}
	stop := func() { _ = dtc.Close() }
	if listen {
		unsub, err := dtc.Subscribe(ctx, "", 0, func(m *transport.Message) {
			if !std {
				p.receive(c, gen, m)
			} else if t, _, err := uadp.PeekType(m.Payload); err == nil && t != message.NetworkMessageDataSet {
				// "It shall only be used for OPC UA discovery
				// purposes" (Part 14 §7.3.2.1).
				p.receiveOn(c, gen, m, true, nil)
			}
		})
		if err != nil {
			level := slog.LevelWarn
			if std {
				level = slog.LevelDebug
			}
			p.log.Log(ctx, level, "pubsub: discovery address subscribe failed", "connection", c.name, "address", url, "error", err)
		} else {
			stop = func() {
				_ = unsub()
				_ = dtc.Close()
			}
		}
	}
	return dtc, stop
}

// announcement is an answer to a probe, ready to be encoded.
type announcement struct {
	nm *message.NetworkMessage
	// g is the writer group whose security applies, nil: unsecured.
	g  *writerGroup
	tc transport.Connection
}

// handleProbe answers a discovery probe received on a connection.
// std: on the default DiscoveryAddress.
func (p *PubSub) handleProbe(c *connection, gen uint64, payload []byte, std bool) {
	o := &p.opts.discovery
	p.lock()
	if c.gen != gen {
		p.unlock()
		return
	}
	c.ctr.DiscoveryRequestsReceived++
	// A secured probe is verified with the keys of the first secured
	// writer group.
	var groupID string
	for _, g := range c.wgs {
		if g.mode > ua.MessageSecurityModeNone {
			groupID = g.cfg.SecurityGroupID
			break
		}
	}
	p.unlock()
	opts := &decodeOptions{}
	if groupID != "" {
		keys := p.source(groupID)
		opts.Security = func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
			return ua.MessageSecurityModeNone, keys, nil
		}
	}
	nm, err := p.codecs(encUADP).Decode(payload, opts)
	if err == nil && nm.Request == nil {
		err = uadp.ErrMalformed
	}
	if err != nil {
		p.decodeFailed(c, gen, nil, nil, err)
		return
	}
	req := nm.Request
	now := time.Now()

	p.lock()
	if c.gen != gen {
		p.unlock()
		return
	}
	p.markProbeSeen(c, nm, now)
	// A probe in the spec layout names the publisher it is for; the .NET
	// stack puts the PublisherId of the subscriber there instead.
	forUs := !o.Disabled && c.hasPub &&
		(req.Layout == message.DiscoveryLayoutDotNet || nm.UADPMask&ua.UADPNetworkMessageContentMaskPublisherID == 0 || samePublisher(nm.PublisherID, c.pubID, encUADP))
	var answers []announcement
	if forUs {
		answers = p.answersLocked(c, req, now, std)
	}
	if len(answers) == 0 {
		c.ctr.DiscoveryRequestsIgnored++
	}
	ctx := p.ctx
	p.unlock()

	p.sendAnnouncements(ctx, c, gen, answers)
}

// markProbeSeen notes a probe for the DataSetMetaData or the DataSetWriter
// configuration of the readers of a connection, or for the PubSubConnections a
// call waits for: they wait for its announcement instead of probing themselves
// (§7.2.4.6.12.2). A reader's own probe, which comes back on a shared
// address, does not count. p.mu is held.
func (p *PubSub) markProbeSeen(c *connection, nm *message.NetworkMessage, now time.Time) {
	req := nm.Request
	if req.ProbeType != message.ProbePublisherInformation {
		return
	}
	hasPub := req.Layout == message.DiscoveryLayoutSpec && nm.UADPMask&ua.UADPNetworkMessageContentMaskPublisherID != 0
	if req.InformationType == message.InformationPubSubConnections {
		p.connectionProbeSeen(c, nm, hasPub, now)
		return
	}
	for _, g := range c.rgs {
		for _, r := range g.readers {
			if !r.running || !r.hasPub || (hasPub && !samePublisher(nm.PublisherID, r.pub, encUADP)) {
				continue
			}
			if len(req.DataSetWriterIDs) > 0 && !slices.Contains(req.DataSetWriterIDs, r.cfg.DataSetWriterID) {
				continue
			}
			for _, s := range []*probing{&r.meta, &r.conf} {
				if s.info == req.InformationType && now.Sub(s.sent) >= p.opts.discovery.MinInterval {
					s.seen = now
				}
			}
		}
	}
}

// answersLocked builds the announcements that answer a probe, as far as the
// limiter allows; the others are delayed. p.mu is held.
func (p *PubSub) answersLocked(c *connection, req *message.DiscoveryRequest, now time.Time, std bool) []announcement {
	o := &p.opts.discovery
	disc := func() transport.Connection {
		if std {
			return c.dtc
		}
		return p.discoveryChannel(c)
	}
	var out []announcement
	add := func(info message.InformationType, id uint16, a probeAnswer) {
		a.key = discoveryKey{info: info, id: id, layout: req.Layout}
		if a.tc == nil {
			a.tc, a.key.std = disc, std
		}
		if x, ok := p.answer(c, &a, now); ok {
			out = append(out, x)
		}
	}
	if req.ProbeType == message.ProbeFindApplications {
		add(0, 0, probeAnswer{build: func(*probeAnswer) *message.Discovery {
			return &message.Discovery{Type: message.DiscoveryApplicationInformation, Application: p.applicationInformation(time.Now())}
		}})
		return out
	}
	if req.ProbeType != message.ProbePublisherInformation {
		return nil
	}
	wanted := func(id uint16) bool {
		return len(req.DataSetWriterIDs) == 0 || slices.Contains(req.DataSetWriterIDs, id)
	}
	switch req.InformationType {
	case message.InformationPublisherEndpoints:
		add(req.InformationType, 0, probeAnswer{build: func(*probeAnswer) *message.Discovery {
			d := &message.Discovery{Type: message.DiscoveryPublisherEndpoints, StatusCode: ua.StatusBadNotSupported}
			if o.Endpoints != nil {
				d.StatusCode = ua.StatusBadInternalError
				p.protect("DiscoveryOptions.Endpoints", func() { d.Endpoints, d.StatusCode = o.Endpoints(), ua.StatusGood })
			}
			return d
		}})
	case message.InformationDataSetMetaData:
		for _, g := range c.wgs {
			for _, w := range g.writers {
				if !wanted(w.cfg.DataSetWriterID) || metaDataAnnouncement(c, g, w) == nil {
					continue
				}
				a := probeAnswer{g: g, build: func(*probeAnswer) *message.Discovery { return metaDataAnnouncement(c, g, w) }}
				if !w.isAction() {
					// The ActionMetaData is for the Requestors on the
					// discovery channel.
					a.tc = func() transport.Connection { return groupTC(g) }
				}
				add(req.InformationType, w.cfg.DataSetWriterID, a)
			}
		}
	case message.InformationDataSetWriterConfig:
		for _, g := range c.wgs {
			if !answering(g) {
				continue
			}
			var ids []uint16
			for _, w := range g.writers {
				if wanted(w.cfg.DataSetWriterID) {
					ids = append(ids, w.cfg.DataSetWriterID)
				}
			}
			if len(ids) > 0 {
				add(req.InformationType, g.cfg.WriterGroupID, groupAnswer(g, ids, true))
			}
		}
	case message.InformationWriterGroupConfig:
		for _, g := range c.wgs {
			if answering(g) && g.cfg.WriterGroupID == req.WriterGroupID {
				add(req.InformationType, g.cfg.WriterGroupID, groupAnswer(g, nil, req.IncludeDataSetWriters))
			}
		}
	case message.InformationPubSubConnections:
		if found := p.announcedConnections(c, std, req.TransportProfileURIs); len(found) > 0 {
			// Those of the probe that are in use: a delayed answer has as
			// many at most, whatever the probes name.
			var uris []string
			if len(req.TransportProfileURIs) > 0 {
				for _, x := range found {
					uris = append(uris, x.cfg.TransportProfileURI)
				}
			}
			add(req.InformationType, 0, probeAnswer{uris: uris, groups: req.IncludeWriterGroups, writers: req.IncludeDataSetWriters, build: func(a *probeAnswer) *message.Discovery {
				var conns []*ua.PubSubConnectionDataType
				for _, x := range p.announcedConnections(c, std, a.uris) {
					conns = append(conns, connectionConfig(x, a.groups, a.writers))
				}
				if len(conns) == 0 {
					return nil
				}
				return &message.Discovery{Type: message.DiscoveryPubSubConnection, Connections: conns}
			}})
		}
		if len(req.TransportProfileURIs) > 0 && !slices.Contains(req.TransportProfileURIs, c.cfg.TransportProfileURI) {
			return out
		}
		if actionResponderConfig(c) != nil && req.Layout == message.DiscoveryLayoutSpec {
			// info 6: the key of the ActionResponder announcement.
			add(6, 0, probeAnswer{groups: req.IncludeWriterGroups, writers: req.IncludeDataSetWriters, build: func(a *probeAnswer) *message.Discovery {
				return responderAnnouncement(c, a)
			}})
		}
	}
	return out
}

// announcedConnections are the PubSubConnections of an announcement of c that
// goes to its discovery channel or, with std, to the default DiscoveryAddress:
// it "contains an array of PubSubConnections configured in the OPC UA
// Application" (§7.2.4.6.8), of which those with a TransportProfileUri of uris
// (empty: all; Table 182) that run and have that discovery address, so that
// nothing of another network is sent there. p.mu is held.
func (p *PubSub) announcedConnections(c *connection, std bool, uris []string) []*connection {
	addr := discoveryAddressOf(c)
	if !std && c.shared && (c.disc.std || c.disc.url == "") {
		addr = discoveryAddress{c.url, c.iface}
	}
	var out []*connection
	for _, x := range p.conns {
		on := x == c || x.cancel != nil && !x.broker && (x.disc.url != "" && discoveryAddressOf(x) == addr ||
			x.shared && (x.disc.std || x.disc.url == "") && addr == discoveryAddress{x.url, x.iface})
		if on && (len(uris) == 0 || slices.Contains(uris, x.cfg.TransportProfileURI)) {
			out = append(out, x)
		}
	}
	return out
}

// discoveryAddress is an address with discovery messages and the network
// interface it is of.
type discoveryAddress struct{ url, iface string }

// discoveryAddressOf is the DiscoveryAddress of a connection, the configured or
// the default one.
func discoveryAddressOf(c *connection) discoveryAddress {
	if c.disc.iface != "" {
		return discoveryAddress{c.disc.url, c.disc.iface}
	}
	return discoveryAddress{c.disc.url, c.iface}
}

// answering tells whether the writer group announces its configuration: not
// while a change holds it back. p.mu is held.
func answering(g *writerGroup) bool { return g.enc == encUADP && g.cancel != nil && !g.held }

// groupAnswer is the DataSetWriter configuration of the writers ids of a group,
// nil for all it has when it is sent.
func groupAnswer(g *writerGroup, ids []uint16, writers bool) probeAnswer {
	return probeAnswer{g: g, ids: ids, writers: writers, tc: func() transport.Connection { return groupTC(g) }, build: func(a *probeAnswer) *message.Discovery {
		if !answering(g) {
			return nil
		}
		ids := slices.Clone(a.ids)
		if ids == nil {
			for _, w := range g.writers {
				ids = append(ids, w.cfg.DataSetWriterID)
			}
		}
		slices.Sort(ids)
		return writerConfig(g, ids, a.writers)
	}}
}

// metaDataAnnouncement is the DataSetMetaData or ActionMetaData announcement of
// a writer, nil if it has none. p.mu is held.
func metaDataAnnouncement(c *connection, g *writerGroup, w *dataSetWriter) *message.Discovery {
	if !answering(g) || !w.running || w.pds == nil || w.pds.md == nil {
		return nil
	}
	if w.isAction() {
		return actionMetaDataOf(w, c.pubID).discovery()
	}
	return &message.Discovery{
		Type:            message.DiscoveryDataSetMetaData,
		DataSetWriterID: w.cfg.DataSetWriterID,
		MetaData:        w.pds.md,
		StatusCode:      ua.StatusGood,
	}
}

// responderAnnouncement is the ActionResponder configuration announcement of a
// connection, nil if it has no Actions any more. p.mu is held.
func responderAnnouncement(c *connection, a *probeAnswer) *message.Discovery {
	cfg := actionResponderConfig(c)
	if cfg == nil {
		return nil
	}
	if !a.groups {
		cfg.WriterGroups = nil
	} else if !a.writers {
		for _, g := range cfg.WriterGroups {
			g.DataSetWriters = nil
		}
	}
	return &message.Discovery{Type: message.DiscoveryActionResponder, Connections: []*ua.PubSubConnectionDataType{cfg}}
}

// writerConfig is the DataSetWriter configuration announcement of the
// writers ids of a group (§7.2.4.6.9). A writer that was removed has the
// status Bad_NotFound and no configuration.
func writerConfig(g *writerGroup, ids []uint16, writers bool) *message.Discovery {
	cfg := publicGroup(g, ids, writers)
	d := &message.Discovery{Type: message.DiscoveryDataSetWriterConfig, DataSetWriterIDs: ids, WriterGroup: cfg}
	for _, id := range ids {
		st := ua.StatusBadNotFound
		if slices.ContainsFunc(g.writers, func(w *dataSetWriter) bool { return w.cfg.DataSetWriterID == id }) {
			st = ua.StatusGood
		}
		d.StatusCodes = append(d.StatusCodes, st)
	}
	return d
}

// configAnnouncement is the DataSetWriter configuration announcement that is
// due without a probe: of the writers added or removed since the last one
// ("The Publisher shall send this message without a corresponding discovery
// probe if the configuration of the WriterGroup changed", Part 14
// §7.2.4.6.9), and of all writers at the DiscoveryAnnounceRate; nil if none
// is. p.mu is held.
func (p *PubSub) configAnnouncement(g *writerGroup, now time.Time) *message.Discovery {
	changed := g.changed
	g.changed = nil
	if !p.announces(g) {
		return nil
	}
	ids := slices.Collect(maps.Keys(changed))
	if rate := p.announceRate(g); rate > 0 && now.Sub(g.cfgSentAt) >= rate {
		g.cfgSentAt = now
		for _, w := range g.writers {
			if !changed[w.cfg.DataSetWriterID] {
				ids = append(ids, w.cfg.DataSetWriterID)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	return writerConfig(g, ids, true)
}

// writerChanged notes that a writer of a group was added or removed while the
// runtime runs. p.mu is held.
func (p *PubSub) writerChanged(g *writerGroup, id uint16) {
	if !p.running {
		return
	}
	if g.changed == nil {
		g.changed = map[uint16]bool{}
	}
	g.changed[id] = true
}

// publicGroup is the configuration of a writer group as announced: with the
// writers ids (if writers), without the properties and the key services.
// p.mu is held.
func publicGroup(g *writerGroup, ids []uint16, writers bool) *ua.WriterGroupDataType {
	g.use()
	cfg := g.config()
	cfg.GroupProperties = nil
	cfg.SecurityKeyServices = nil
	var ws []*ua.DataSetWriterDataType
	if writers {
		for _, w := range cfg.DataSetWriters {
			if slices.Contains(ids, w.DataSetWriterID) {
				w.DataSetWriterProperties = nil
				ws = append(ws, w)
			}
		}
	}
	cfg.DataSetWriters = ws
	return cfg
}

// connectionConfig is the configuration of a connection as announced:
// without reader groups and properties, with the writer groups (and their
// writers) if asked for.
func connectionConfig(c *connection, groups, writers bool) *ua.PubSubConnectionDataType {
	cfg, _ := clone(c.cfg)
	cfg.Enabled = c.enabled
	cfg.ConnectionProperties = nil
	cfg.ReaderGroups = nil
	cfg.WriterGroups = nil
	if groups {
		for _, g := range c.wgs {
			if g.held {
				continue
			}
			var ids []uint16
			for _, w := range g.writers {
				ids = append(ids, w.cfg.DataSetWriterID)
			}
			cfg.WriterGroups = append(cfg.WriterGroups, publicGroup(g, ids, writers))
		}
	}
	return cfg
}

// applicationInformation answers a FindApplications probe: the
// ApplicationDescription of the options or, without, the status of the
// runtime (§7.2.4.6.10). p.mu is held.
func (p *PubSub) applicationInformation(now time.Time) *message.ApplicationInformation {
	if f := p.opts.discovery.Application; f != nil {
		var d *ua.ApplicationDescription
		p.protect("DiscoveryOptions.Application", func() { d = f() })
		if d != nil {
			return &message.ApplicationInformation{Type: message.ApplicationInformationDescription, Description: d, Capabilities: p.opts.discovery.Capabilities}
		}
	}
	return &message.ApplicationInformation{Type: message.ApplicationInformationStatus, Status: p.root.state, Timestamp: now}
}

// sendAnnouncement encodes an announcement, secured like its writer group
// and chunked above maxSize, and sends it. It returns the number of chunks
// sent (0 for an unchunked message) and whether it was sent.
func (p *PubSub) sendAnnouncement(ctx context.Context, a announcement, maxSize int) (uint64, bool) {
	opts := &uadp.EncodeOptions{}
	if g := a.g; g != nil && g.mode > ua.MessageSecurityModeNone {
		ks := p.source(g.cfg.SecurityGroupID)
		if ks == nil {
			return 0, false
		}
		opts.SecurityMode, opts.Keys, opts.NextNonceSequenceForToken = g.mode, ks, g.nextNonce
	}
	cd := p.codecs(encUADP)
	b, err := cd.Encode(a.nm, opts)
	parts := [][]byte{b}
	if err == nil && maxSize > 0 && len(b) > maxSize {
		parts, err = cd.EncodeChunks(a.nm, opts, maxSize)
	}
	if err != nil {
		p.log.Warn("pubsub: discovery announcement failed", "type", a.nm.Discovery.Type, "error", err)
		return 0, false
	}
	for _, b := range parts {
		if err := a.tc.Send(ctx, b, transport.PublishOptions{}); err != nil {
			return 0, false
		}
	}
	if len(parts) > 1 {
		return uint64(len(parts)), true
	}
	return 0, true
}

// probing is what a reader asks the Publisher for (Part 14 §7.2.4.6.12): timer
// is that of the next probe, wait the current interval between probes, sent
// and seen when this reader and another subscriber last asked. It is guarded
// by PubSub.mu.
type probing struct {
	info  message.InformationType
	timer *timerRef
	wait  time.Duration
	sent  time.Time
	seen  time.Time
	// n counts the probes.
	n int
}

func (s *probing) stop() {
	if s.timer != nil {
		s.timer.t.Stop()
		s.timer = nil
	}
}

// wantsProbe tells whether a reader probes for its DataSetMetaData or for its
// DataSetWriter configuration: a UADP reader of a datagram connection with a
// discovery channel, for a writer with PublisherId and DataSetWriterId that
// receives messages, without DataSetMetaData, with a version mismatch or with
// another GroupVersion. p.mu is held.
func (p *PubSub) wantsProbe(r *dataSetReader, s *probing) bool {
	c := r.group.conn
	if p.opts.discovery.Disabled || !r.running || r.enc != encUADP || c.broker || !r.hasPub || r.cfg.DataSetWriterID == 0 {
		return false
	}
	if c.disc.url == "" && !c.shared {
		return false
	}
	if s.info == message.InformationDataSetWriterConfig {
		return r.layout.needed
	}
	return r.heard && r.denied == nil && (r.md == nil || len(r.md.Fields) == 0) || r.needMeta
}

// heard notes that readers received a NetworkMessage, decoded or not: one
// without DataSetMetaData asks for it now. "Such a request shall be sent only
// if the Subscriber receives messages and has no meta data with matching
// version information" (ConformanceUnit PubSub Subscriber MetaData Discovery
// Option Request).
func (p *PubSub) heard(c *connection, gen uint64, hdr []*readerSnap) {
	p.lock()
	defer p.unlock()
	if c.gen != gen {
		return
	}
	for _, s := range hdr {
		if s.r.heard || !s.r.active() {
			continue
		}
		s.r.heard = true
		if p.wantsProbe(s.r, &s.r.meta) {
			p.scheduleProbe(s.r, &s.r.meta, firstProbeDelay())
		}
	}
}

// scheduleProbe arms the probe timer of a reader, unless it is armed.
// p.mu is held.
func (p *PubSub) scheduleProbe(r *dataSetReader, s *probing, d time.Duration) {
	if s.timer != nil {
		return
	}
	ref := &timerRef{}
	ref.t = time.AfterFunc(d, func() { p.probeTimer(r, s, ref) })
	s.timer = ref
}

// nextProbeWait doubles the interval between the probes of a reader, from
// MinInterval up to MaxProbeInterval. p.mu is held.
func (p *PubSub) nextProbeWait(s *probing) time.Duration {
	o := &p.opts.discovery
	if s.wait == 0 {
		s.wait = o.MinInterval
	} else {
		s.wait = min(2*s.wait, o.MaxProbeInterval)
	}
	return s.wait
}

// probeTimer sends the probe of a reader and arms the next one.
func (p *PubSub) probeTimer(r *dataSetReader, s *probing, ref *timerRef) {
	p.lock()
	if s.timer != ref {
		p.unlock()
		return
	}
	s.timer = nil
	if p.closed || !p.wantsProbe(r, s) {
		p.unlock()
		return
	}
	c := r.group.conn
	o := &p.opts.discovery
	ch := p.probeChannel(c, s.n)
	now := time.Now()
	if ch == nil || (!s.seen.IsZero() && now.Sub(s.seen) < o.MinInterval) {
		// Not open yet, or another subscriber asked: wait for the
		// announcement.
		p.scheduleProbe(r, s, p.nextProbeWait(s))
		p.unlock()
		return
	}
	nm := &message.NetworkMessage{
		Type:        message.NetworkMessageDiscoveryRequest,
		UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: r.pub,
		Request: &message.DiscoveryRequest{
			ProbeType:        message.ProbePublisherInformation,
			InformationType:  s.info,
			DataSetWriterIDs: []uint16{r.cfg.DataSetWriterID},
			Layout:           o.Layout,
		},
	}
	s.sent = now
	s.n++
	p.scheduleProbe(r, s, p.nextProbeWait(s))
	c.ctr.DiscoveryRequestsSent++
	p.wg.Add(1)
	ctx := p.ctx
	p.unlock()
	defer p.wg.Done()
	b, err := p.codecs(encUADP).Encode(nm, nil)
	if err == nil {
		err = ch.Send(ctx, b, transport.PublishOptions{})
	}
	if err != nil && ctx.Err() == nil {
		p.log.Debug("pubsub: discovery probe failed", "reader", r.name, "error", err)
	}
}

// metaDataMismatch notes that a reader received a DataSetMessage of another
// version than its DataSetMetaData and probes for the new one, at the
// current probe interval if it probed before. p.mu is held.
func (p *PubSub) metaDataMismatch(r *dataSetReader, v ua.ConfigurationVersionDataType) {
	if r.denied != nil && *r.denied == v {
		return
	}
	r.needMeta, r.denied, r.wanted = true, nil, v
	p.wantProbe(r, &r.meta)
}

// wantProbe arms the probe timer of a reader that wants it, at the current
// probe interval if it probed before. p.mu is held.
func (p *PubSub) wantProbe(r *dataSetReader, s *probing) {
	if !p.wantsProbe(r, s) || s.timer != nil {
		return
	}
	d := firstProbeDelay()
	if s.wait > 0 {
		d = p.nextProbeWait(s)
	}
	p.scheduleProbe(r, s, d)
}
