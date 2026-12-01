// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

func connNames(ds []*message.Discovery) (out [][]string) {
	for _, d := range ds {
		if d.Type != message.DiscoveryPubSubConnection {
			continue
		}
		var names []string
		for _, c := range d.Connections {
			names = append(names, c.Name)
		}
		out = append(out, names)
	}
	return out
}

// sentAnnouncements decodes the discovery announcements sent to a bus address, with
// the keys of ring.
func sentAnnouncements(t *testing.T, url string, ring security.KeySource) (out []*message.NetworkMessage) {
	t.Helper()
	for _, s := range bus.sentTo(url) {
		if tp, _, err := uadp.PeekType(s.Payload); err != nil || tp != message.NetworkMessageDiscoveryResponse {
			continue
		}
		nm, err := uadp.Decode(s.Payload, &uadp.DecodeOptions{Security: func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
			return ua.MessageSecurityModeNone, ring, nil
		}})
		require.NoError(t, err)
		out = append(out, nm)
	}
	return out
}

func signed(nm *message.NetworkMessage) bool { return nm.Security != nil && nm.Security.Signed }

// The discovery domain is the transport, the address and the interface, whatever
// the notation of the URL.
func TestDiscoveryDomainOf(t *testing.T) {
	t.Parallel()
	all := map[discoveryDomain]bool{}
	for _, same := range [][]receiveAddress{
		{{"opc.udp://224.0.2.14", ""}, {"opc.udp://224.0.2.14:4840", ""}, {"opc.udp://[::ffff:224.0.2.14]:4840/x", ""}},
		{{"opc.udp://224.0.2.14:4841", ""}},
		{{"opc.udp://224.0.2.14", "eth0"}},
		{{"opc.udp://224.0.2.14", "eth1"}},
		{{"opc.udp://Host.example:4840", ""}, {"opc.udp://host.EXAMPLE", ""}},
		{{"opc.udp://[ff02:0::1]", ""}, {"opc.udp://[ff02::1]:4840", ""}},
		{{"opc.udp://[ff02::1%25eth0]", "25eth0"}, {"opc.udp://[ff02::1%25eth0]", ""}, {"opc.udp://[ff02::1]", "25eth0"}},
		{{"opc.udp://[ff02::1%25eth0]", "eth1"}},
		{{"opc.eth://01-00-5E-00-00-01", "eth0"}, {"opc.eth://01-00-5e-00-00-01:0.6", "eth0"}},
		{{"opc.eth://01-00-5e-00-00-01:5", "eth0"}, {"opc.eth://01-00-5e-00-00-01:5.7", "eth0"}},
		{{"opc.eth://01-00-5e-00-00-01", "eth1"}},
		{{"mem://x", ""}},
		{{"mem://x", "eth0"}},
	} {
		for _, a := range same {
			require.Equal(t, discoveryDomainOf(same[0].url, same[0].iface), discoveryDomainOf(a.url, a.iface), a)
		}
		dom := discoveryDomainOf(same[0].url, same[0].iface)
		require.False(t, all[dom], dom)
		all[dom] = true
	}
}

// domainConn is a running connection with the configured or (std) default
// DiscoveryAddress url.
func domainConn(name, addr, iface, url, discIface string, std bool) *connection {
	c := &connection{base: base{name: name}, cfg: &ua.PubSubConnectionDataType{TransportProfileURI: "uri:" + name}, cancel: func() {}, hasPub: true,
		tc: idleConn{}, shared: true, disc: datagramDiscovery{url: url, iface: discIface, std: std}, limiter: newDiscoveryLimiter()}
	if url != "" {
		c.dtc = idleConn{}
	}
	c.setDomains(iface, addr)
	return c
}

// TestAnnouncedConnections: a PubSubConnection announcement "contains an array of
// PubSubConnections configured in the OPC UA Application" (§7.2.4.6.8), of those
// of the discovery domain it goes to.
func TestAnnouncedConnections(t *testing.T) {
	t.Parallel()
	const own, disc, other = "opc.udp://239.0.0.1:4840", "opc.udp://239.0.0.9:4840", "opc.udp://239.0.0.8:4840"
	conn := domainConn
	stopped := conn("stopped", own, "", "", "", false)
	stopped.cancel = nil
	opening := conn("opening", own, "", "", "", false)
	opening.tc = nil
	broker := conn("broker", own, "", "", "", false)
	broker.broker = true
	unicast := conn("unicast", own, "", "", "", false)
	unicast.shared = false
	stdUni := conn("stdUni", own, "", defaultDiscoveryURL, "", true)
	stdUni.shared = false
	plain := conn("plain", own, "", "", "", false)
	std := conn("std", "opc.udp://239.0.0.1", "", defaultDiscoveryURL, "", true)
	std1 := conn("std1", other, "", "opc.udp://224.0.2.14", "", true)
	stdEth := conn("stdEth", other, "eth1", defaultDiscoveryURL, "", true)
	set := conn("set", own, "", disc, "", false)
	set1 := conn("set1", other, "eth1", disc, "", false)
	set2 := conn("set2", own, "", disc, "eth1", false)
	failed := conn("failed", own, "", disc, "", false)
	failed.dtc = nil
	p := &PubSub{conns: []*connection{stopped, opening, broker, unicast, stdUni, plain, std, std1, stdEth, set, set1, set2, failed}}
	for name, tc := range map[string]struct {
		c    *connection
		std  bool
		uris []string
		want []string
	}{
		"a shared address":            {plain, false, nil, []string{"plain", "std", "failed"}},
		"of one with the default too": {std, false, nil, []string{"plain", "std", "failed"}},
		"the default address":         {std, true, nil, []string{"stdUni", "std", "std1"}},
		"of an interface":             {stdEth, true, nil, []string{"stdEth"}},
		"a configured address":        {set, false, nil, []string{"set"}},
		"that failed":                 {failed, false, nil, []string{"plain", "std", "failed"}},
		"interface of the connection": {set1, false, nil, []string{"set1", "set2"}},
		"interface of the address":    {set2, false, nil, []string{"set1", "set2"}},
		"of a unicast one":            {stdUni, false, nil, []string{"stdUni", "std", "std1"}},
		"a profile":                   {plain, false, []string{"uri:std", "uri:set"}, []string{"std"}},
		"no such profile":             {plain, false, []string{"uri:x"}, nil},
	} {
		dom, ok := p.answerDomain(tc.c, tc.std)
		require.True(t, ok, name)
		var got []string
		for _, x := range p.announcedConnections(dom, tc.uris) {
			got = append(got, x.name)
		}
		require.Equal(t, tc.want, got, name)
	}
	for _, c := range []*connection{stopped, opening, broker, unicast} {
		_, ok := p.answerDomain(c, false)
		require.False(t, ok, c.name)
	}
	_, ok := p.answerDomain(failed, true)
	require.False(t, ok)

	// What the transport was opened with counts.
	c, err := New(NewConfiguration(nil, memConnection("c", memURL(t), uint16(5))), WithTransportConfig(func(_ *ua.PubSubConnectionDataType, cfg *transport.Config) { cfg.Interface = "eth9" }))
	require.NoError(t, err)
	require.NoError(t, c.Start(context.Background()))
	defer func() { require.NoError(t, c.Close()) }()
	waitRunning(t, c, "c")
	c.lock()
	defer c.unlock()
	require.Equal(t, discoveryDomain{memURL(t), "eth9"}, c.conns[0].addr)
}

// twoConnections is a Publisher with the connections a (PublisherId 5) and b (6) on
// url.
func twoConnections(t *testing.T, url string, opts ...Option) *PubSub {
	t.Helper()
	ds, pds := e2eData(t)
	group := func(name string, id uint16) *ua.PubSubConnectionDataType {
		return AttachWriterGroups(memConnection(name, url, id), WriterGroup("wg", id, time.Hour, DataSetWriter("w", id, "pds")))
	}
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, group("a", 5), group("b", 6)), append([]Option{WithDataSource(ds)}, opts...)...)
	require.Eventually(t, func() bool { return bus.subscribers(url) == 2 }, 5*time.Second, time.Millisecond)
	waitRunning(t, p, "a")
	waitRunning(t, p, "b")
	return p
}

// applicationProbes are the probes for the announcements of the application.
var applicationProbes = []*message.DiscoveryRequest{
	{ProbeType: message.ProbeFindApplications},
	{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPublisherEndpoints},
	{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections},
}

// fireAnswers makes the delayed announcements of a connection due.
func fireAnswers(p *PubSub, c *connection) {
	p.lock()
	for k, a := range c.delayed {
		a.due = time.Now()
		for _, x := range p.conns {
			delete(x.limiter.last, k)
		}
	}
	ref := c.answers
	p.unlock()
	p.answerTimer(c, ref)
}

// §7.2.4.6.2, Table 168: the announcements of the application have its default
// PublisherId and its SequenceNumbers, and a probe that several connections
// receive has one, also a delayed one.
func TestApplicationAnnouncements(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := twoConnections(t, url, WithDefaultPublisherID(77), WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
	send := func(pub uint64) {
		for _, r := range applicationProbes {
			// One after the other: each connection answers on its own.
			bus.inject(url, "", probeBytes(t, r, pub))
			require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
		}
	}
	check := func(n int) {
		t.Helper()
		got := sentAnnouncements(t, url, nil)
		require.Len(t, got, n)
		for i, nm := range got {
			require.Equal(t, message.NewPublisherID(message.PublisherIDUInt64, 77), nm.PublisherID)
			require.Equal(t, uint16(i), nm.Discovery.SequenceNumber)
		}
	}
	send(5)
	check(3)
	require.Equal(t, [][]string{{"a", "b"}}, connNames(announcements(t, url)))

	// Again, and for the other connection: one delayed announcement of each kind.
	send(5)
	send(6)
	check(3)
	p.lock()
	a, b := p.conns[0], p.conns[1]
	require.Equal(t, 3, len(a.delayed)+len(b.delayed))
	// Its connection stops: the other one sends it.
	stop, left := a, b
	if len(b.delayed) > 0 {
		stop, left = b, a
	}
	p.unlock()
	require.NoError(t, p.Disable(stop.id))
	p.lock()
	require.Empty(t, stop.delayed)
	require.Len(t, left.delayed, 3)
	p.unlock()
	fireAnswers(p, left)
	check(6)
	require.Equal(t, [][]string{{"a", "b"}, {left.name}}, connNames(announcements(t, url)))

	// Nothing is delayed when none of the domain runs.
	send(left.pubID.Num)
	p.lock()
	require.Len(t, left.delayed, 3)
	p.unlock()
	require.NoError(t, p.Disable(left.id))
	p.lock()
	defer p.unlock()
	require.Empty(t, left.delayed)
	require.Empty(t, p.probes)
}

// One that did not send lately, though another connection of the domain did, waits.
func TestApplicationAnnouncementInterval(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := twoConnections(t, url, WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
	p.lock()
	defer p.unlock()
	a, b := p.conns[0], p.conns[1]
	dom, ok := p.answerDomain(a, false)
	require.True(t, ok)
	now := time.Now()
	require.Len(t, p.applicationAnswersLocked(a, applicationProbes[0], now, dom), 1)
	require.Empty(t, p.applicationAnswersLocked(b, applicationProbes[0], now.Add(time.Minute), dom))
	require.Len(t, b.delayed, 1)
	for _, x := range b.delayed {
		require.Equal(t, now.Add(time.Hour), x.due)
	}
	// Another domain has its own.
	require.Len(t, p.applicationAnswersLocked(b, applicationProbes[0], now, discoveryDomain{"elsewhere", ""}), 0)
	require.Len(t, b.delayed, 1)
	b.addr.iface = "eth1"
	require.Len(t, p.applicationAnswersLocked(b, applicationProbes[0], now, b.addr), 1)
}

// Who answers a probe that names a PublisherId: the application with the default
// one or that of one of its PubSubConnections, and otherwise its connection.
func TestApplicationProbed(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := twoConnections(t, url, WithDefaultPublisherID(77), WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
	p.lock()
	dom := p.conns[0].addr
	for id, want := range map[message.PublisherID]bool{
		message.NewPublisherID(message.PublisherIDUInt64, 77): true,
		message.NewPublisherID(message.PublisherIDUInt16, 77): false,
		message.NewPublisherID(message.PublisherIDUInt16, 5):  true,
		message.NewPublisherID(message.PublisherIDUInt16, 6):  true,
		message.NewPublisherID(message.PublisherIDUInt16, 7):  false,
	} {
		require.Equal(t, want, p.isApplication(id, dom), id)
	}
	require.False(t, p.isApplication(message.NewPublisherID(message.PublisherIDUInt16, 5), discoveryDomain{"elsewhere", ""}))
	p.unlock()
	inject := func(r *message.DiscoveryRequest, pub message.PublisherID, mask ua.UADPNetworkMessageContentMask) {
		b, err := uadp.Encode(&message.NetworkMessage{Type: message.NetworkMessageDiscoveryRequest, UADPMask: mask, PublisherID: pub, Request: r}, nil)
		require.NoError(t, err)
		bus.inject(url, "", b)
		require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
	}
	const named = ua.UADPNetworkMessageContentMaskPublisherID
	answered := func(sent, delayed int) {
		t.Helper()
		require.Len(t, announcements(t, url), sent)
		p.lock()
		defer p.unlock()
		require.Equal(t, delayed, len(p.conns[0].delayed)+len(p.conns[1].delayed))
	}
	for i, r := range applicationProbes {
		inject(r, message.NewPublisherID(message.PublisherIDUInt64, 77), named)
		answered(i+1, i)
		inject(r, message.NewPublisherID(message.PublisherIDUInt16, 7), named)
		answered(i+1, i)
		inject(r, message.PublisherID{}, 0)
		answered(i+1, i+1)
	}
	// The default PublisherId is none of a connection.
	inject(probeOf(message.InformationDataSetMetaData), message.NewPublisherID(message.PublisherIDUInt64, 77), named)
	answered(3, 3)
}

// The .NET layout has one PubSubConnection.
func TestApplicationAnnouncementsDotNet(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := twoConnections(t, url, WithDefaultPublisherID(77), WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
	probe := &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections, Layout: message.DiscoveryLayoutDotNet}
	for range 2 {
		bus.inject(url, "", probeBytes(t, probe, 9))
		require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
		require.Equal(t, [][]string{{"a"}, {"b"}}, connNames(announcements(t, url)))
	}
	for _, nm := range sentAnnouncements(t, url, nil) {
		require.Equal(t, uint64(77), nm.PublisherID.Num)
		require.Equal(t, message.DiscoveryLayoutDotNet, nm.Discovery.Layout)
	}
	// One that stopped is not announced.
	a, b := p.conns[0], p.conns[1]
	require.NoError(t, p.Disable(a.id))
	p.lock()
	require.Len(t, b.delayed, 2)
	p.unlock()
	fireAnswers(p, b)
	require.Equal(t, [][]string{{"a"}, {"b"}, {"b"}}, connNames(announcements(t, url)))
}

// A probe is a copy if another connection, or another address of one, received it
// within the MinInterval, and not the same one.
func TestProbeCopies(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	p.lock()
	defer p.unlock()
	a, b := &connection{base: base{id: 1}}, &connection{base: base{id: 2}}
	dom, now := discoveryDomain{"x", ""}, time.Unix(1000, 0)
	is := func(want bool, c *connection, at receivePlace, now time.Time) {
		t.Helper()
		require.Equal(t, want, p.newProbe(dom, []byte("probe"), probeSource{c.id, at}, now))
	}
	is(true, a, atAddress, now)
	is(false, b, atAddress, now)
	is(false, a, atDiscovery, now)
	is(true, b, atAddress, now) // the next one, which b received first
	is(false, a, atAddress, now)
	is(true, a, atAddress, now)
	is(true, b, atAddress, now.Add(p.opts.discovery.MinInterval))
	is(true, a, atAddress, now.Add(-time.Hour)) // the clock was set back
	require.True(t, p.newProbe(discoveryDomain{"y", ""}, []byte("probe"), probeSource{b.id, atAddress}, now))
	require.True(t, p.newProbe(dom, []byte("other"), probeSource{b.id, atAddress}, now))

	// Those received first by a connection that stops are no copies.
	is(true, a, atAddress, now)
	p.handOver(a)
	is(true, b, atAddress, now)

	// They are bounded: old ones go, or all.
	for i := range 3 * maxProbeCopies {
		require.True(t, p.newProbe(dom, fmt.Append(nil, i), probeSource{a.id, atAddress}, now))
		require.LessOrEqual(t, len(p.probes), maxProbeCopies)
	}
	require.True(t, p.newProbe(dom, []byte("late"), probeSource{a.id, atAddress}, now.Add(time.Hour)))
	require.LessOrEqual(t, len(p.probes), maxProbeCopies)
	for i := range maxProbeCopies {
		p.newProbe(dom, fmt.Append(nil, i), probeSource{a.id, atAddress}, now)
	}
	for _, c := range p.probes {
		c.at = now
	}
	for len(p.probes) < maxProbeCopies {
		p.newProbe(dom, fmt.Append(nil, len(p.probes), "more"), probeSource{a.id, atAddress}, now)
	}
	p.newProbe(dom, []byte("later"), probeSource{a.id, atAddress}, now.Add(time.Hour))
	require.Len(t, p.probes, 1)
}

// An announcement of the application goes out on another channel of the domain if
// its connection stopped meanwhile.
func TestAnnouncementChannels(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := twoConnections(t, url)
	p.lock()
	a, b := p.conns[0], p.conns[1]
	dom := a.addr
	as := p.applicationAnswersLocked(a, applicationProbes[2], time.Now(), dom)
	require.Len(t, as, 1)
	require.Equal(t, []transport.Connection{b.tc}, as[0].others)
	p.unlock()
	as[0].tc = idleConn{}
	n, ok := p.sendAnnouncement(context.Background(), as[0], 0)
	require.True(t, ok)
	require.Zero(t, n)
	require.Len(t, announcements(t, url), 1)
	// Chunked, and on none.
	n, ok = p.sendAnnouncement(context.Background(), as[0], 100)
	require.True(t, ok)
	require.Greater(t, n, uint64(1))
	as[0].others = []transport.Connection{idleConn{}}
	n, ok = p.sendAnnouncement(context.Background(), as[0], 100)
	require.False(t, ok)
	require.Zero(t, n)
}

// A connection whose PublisherId is the default one has its SequenceNumbers.
func TestSequenceOfDefaultPublisher(t *testing.T) {
	t.Parallel()
	p, err := New(NewConfiguration(nil, memConnection("a", memURL(t), uint64(77)), memConnection("b", memURL(t), uint16(77))), WithDefaultPublisherID(77))
	require.NoError(t, err)
	a, b := p.conns[0], p.conns[1]
	require.Equal(t, uint16(0), a.nextAnnouncement())
	require.Equal(t, uint32(1), p.appSeq.Load())
	require.Equal(t, uint16(0), b.nextAnnouncement())
	require.NoError(t, p.RemoveConnection(a.id))
	require.Empty(t, p.seqs.records)
	_, err = p.AddConnection(memConnection("c", memURL(t), uint64(77)))
	require.NoError(t, err)
	require.Equal(t, uint16(1), p.conns[1].nextAnnouncement())
}

// §6.2.7.1: a UInt64, also a String for JSON, and not 0.
func TestDefaultPublisherID(t *testing.T) {
	t.Parallel()
	p, err := New(nil, WithDefaultPublisherID(77))
	require.NoError(t, err)
	require.Equal(t, uint64(77), p.DefaultPublisherID("").Value())
	require.Equal(t, uint64(77), p.DefaultPublisherID(transport.ProfileMQTTUADP).Value())
	require.Equal(t, "77", p.DefaultPublisherID(transport.ProfileMQTTJSON).Value())
	p, err = New(nil)
	require.NoError(t, err)
	id := p.DefaultPublisherID("").Value()
	require.NotZero(t, id)
	require.Equal(t, id, p.DefaultPublisherID("").Value())
	ifs := []net.Interface{{HardwareAddr: net.HardwareAddr{0x00, 0x1b, 0x21, 1, 2, 3}}}
	require.Equal(t, uint64(0x0302_0121_1b00), defaultPublisherID(0, ifs)&0xffff_ffff_ffff)
	require.Equal(t, uint64(77), defaultPublisherID(77, ifs))
	require.NotZero(t, defaultPublisherID(0, nil))
}

// TestAnnounceConnections: on the wire, with the TransportProfileUris of the
// probes (Table 182), also those of a delayed answer.
func TestAnnounceConnections(t *testing.T) {
	t.Parallel()
	const interval = 200 * time.Millisecond
	url, elsewhere := memURL(t), memURL(t)+"/other"
	ds, pds := e2eData(t)
	group := func(name, u string, id uint16) *ua.PubSubConnectionDataType {
		return AttachWriterGroups(memConnection(name, u, id), WriterGroup("wg", id, time.Hour, DataSetWriter("w", id, "pds")))
	}
	pub := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, group("a", url, 5), group("b", url, 6), group("c", elsewhere, 7)),
		WithDataSource(ds), WithDiscovery(DiscoveryOptions{MinInterval: interval}))
	require.Eventually(t, func() bool { return bus.subscribers(url) == 2 && bus.subscribers(elsewhere) == 1 }, 5*time.Second, time.Millisecond)
	for _, n := range []string{"a", "b", "c"} {
		waitRunning(t, pub, n)
	}
	probe := func(uris ...string) {
		bus.inject(url, "", probeBytes(t, &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation,
			InformationType: message.InformationPubSubConnections, TransportProfileURIs: uris, IncludeWriterGroups: true}, 5))
	}
	names := func(n int) (out [][]string) {
		require.Eventually(t, func() bool { out = connNames(announcements(t, url)); return len(out) == n }, 10*time.Second, time.Millisecond)
		return out
	}
	probe()
	require.Equal(t, [][]string{{"a", "b"}}, names(1))
	for _, d := range announcements(t, url) {
		for _, c := range d.Connections {
			require.Len(t, c.WriterGroups, 1)
			require.Nil(t, c.ReaderGroups)
		}
	}

	// Probes that are answered later: the limiter has just allowed one, the
	// answer of which is not sent.
	a, b := pub.conns[0], pub.conns[1]
	delayed := func(then func(), uris ...[]string) {
		pub.lock()
		defer pub.unlock()
		now := time.Now()
		for i, u := range uris {
			req := &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections, TransportProfileURIs: u}
			if i == 0 {
				pub.applicationAnswersLocked(a, req, now, a.addr)
			}
			require.Empty(t, pub.applicationAnswersLocked(a, req, now, a.addr))
		}
		require.Len(t, a.delayed, 1)
		then()
	}
	// Another profile than that of the connection the probe is for.
	pub.lock()
	b.cfg.TransportProfileURI = "uri:b"
	uri := a.cfg.TransportProfileURI
	pub.unlock()
	delayed(func() {}, []string{"uri:b", "uri:x"}, []string{"uri:b"})
	require.Equal(t, []string{"b"}, names(2)[1])
	delayed(func() {}, []string{"uri:b"}, []string{uri})
	require.Equal(t, []string{"a", "b"}, names(3)[2])
	delayed(func() {}, []string{"uri:b"}, nil)
	require.Equal(t, []string{"a", "b"}, names(4)[3])
	// None of the profile is left when the answer is due.
	delayed(func() { b.cfg.TransportProfileURI = "uri:none" }, []string{"uri:b"})
	require.Eventually(t, func() bool {
		pub.lock()
		defer pub.unlock()
		return len(a.delayed) == 0
	}, 10*time.Second, time.Millisecond)
	delayed(func() {}, nil)
	require.Equal(t, []string{"a", "b"}, names(5)[4])
	pub.lock()
	require.Empty(t, pub.applicationAnswersLocked(a, &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation,
		InformationType: message.InformationPubSubConnections, TransportProfileURIs: []string{"uri:x"}}, time.Now(), a.addr))
	require.Empty(t, a.delayed)
	pub.unlock()
	require.Empty(t, connNames(announcements(t, elsewhere)))
}

// The announcements of the application are not secured, with no keys of a group,
// and tell no secrets; those of a group stay secured.
func TestAnnouncementSafeguards(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3t"
	kvp := []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: secret}, Value: ua.MustVariant(secret)}}
	url, ring1, ring2 := memURL(t), testRing(t), testRing(t)
	ds, pds := e2eData(t)
	group := func(name, sg string, id uint16, mode ua.MessageSecurityMode) *ua.WriterGroupDataType {
		w := DataSetWriter("w"+name, id, "pds")
		w.DataSetWriterProperties = kvp
		g := WriterGroup(name, id, time.Hour, w)
		g.GroupProperties = kvp
		if mode != ua.MessageSecurityModeNone {
			Secure(g, mode, sg)
			g.SecurityKeyServices = []*ua.EndpointDescription{{EndpointURL: "opc.tcp://" + secret, SecurityMode: ua.MessageSecurityModeSignAndEncrypt, Server: &ua.ApplicationDescription{}}}
		}
		return g
	}
	conn := withDiscoveryAddress(AttachWriterGroups(memConnection("c", url, uint16(5)), group("g0", "", 1, ua.MessageSecurityModeNone),
		group("g1", "sg1", 2, ua.MessageSecurityModeSign), group("g2", "sg2", 3, ua.MessageSecurityModeSignAndEncrypt)), url+"/disc", 0, 0)
	conn.ConnectionProperties = kvp
	rg := ReaderGroup("rg", DataSetReader("r", uint16(6), 1, 1, nil))
	rg.GroupProperties = kvp
	AttachReaderGroups(conn, rg)
	cfg := NewConfiguration([]*ua.PublishedDataSetDataType{pds}, conn)
	p := newRuntime(t, cfg, WithDataSource(ds), WithKeySource("sg1", ring1), WithKeySource("sg2", ring2))
	require.Eventually(t, func() bool { return bus.subscribers(url+"/disc") == 1 && bus.subscribers(url) == 1 }, 5*time.Second, time.Millisecond)
	waitRunning(t, p, "c")
	before := p.Configuration()
	inject := func(r *message.DiscoveryRequest) {
		bus.inject(url+"/disc", "", probeBytes(t, r, 5))
		require.Eventually(t, func() bool { return bus.settled(url + "/disc") }, 5*time.Second, time.Millisecond)
	}
	inject(applicationProbes[0])
	inject(applicationProbes[1])
	inject(&message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections,
		IncludeWriterGroups: true, IncludeDataSetWriters: true})
	got := sentAnnouncements(t, url+"/disc", nil)
	require.Len(t, got, 3)
	for _, nm := range got {
		require.False(t, signed(nm), nm.Discovery.Type)
	}
	for _, s := range bus.sentTo(url + "/disc") {
		require.NotContains(t, string(s.Payload), secret)
	}
	gs := got[2].Discovery.Connections[0].WriterGroups
	require.Len(t, gs, 3)
	require.Empty(t, got[2].Discovery.Connections[0].ReaderGroups)
	for i, want := range []struct {
		mode  ua.MessageSecurityMode
		group string
	}{{ua.MessageSecurityModeNone, ""}, {ua.MessageSecurityModeSign, "sg1"}, {ua.MessageSecurityModeSignAndEncrypt, "sg2"}} {
		if i > 0 {
			require.Equal(t, want.mode, gs[i].SecurityMode)
		} else {
			require.LessOrEqual(t, gs[i].SecurityMode, want.mode)
		}
		require.Equal(t, want.group, gs[i].SecurityGroupID)
		require.Len(t, gs[i].DataSetWriters, 1)
	}

	// Those of a group have its security.
	inject(probeOf(message.InformationDataSetWriterConfig, 2))
	inject(probeOf(message.InformationDataSetWriterConfig, 3))
	ours := func() (out [][]byte) {
		for _, s := range bus.sentTo(url) {
			if tp, _, err := uadp.PeekType(s.Payload); err == nil && tp == message.NetworkMessageDiscoveryResponse {
				out = append(out, s.Payload)
			}
		}
		return out
	}
	require.Len(t, ours(), 2)
	for i, ring := range []*security.KeyRing{ring1, ring2} {
		b := ours()[i]
		require.NotContains(t, string(b), secret)
		for other, r := range map[bool]*security.KeyRing{false: ring, true: []*security.KeyRing{ring2, ring1}[i]} {
			nm, err := uadp.Decode(b, &uadp.DecodeOptions{Security: func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
				return ua.MessageSecurityModeSign, r, nil
			}})
			require.Equal(t, other, err != nil)
			require.True(t, other || signed(nm))
		}
	}
	require.Equal(t, encodedStruct(t, before), encodedStruct(t, p.Configuration()))
}

// DiscoverConnections takes the announcement of the application by its default
// PublisherId and by that of one of its PubSubConnections, and changes nothing.
func TestDiscoverApplicationConnections(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	twoConnections(t, url, WithDefaultPublisherID(77), WithDiscovery(DiscoveryOptions{MinInterval: 10 * time.Millisecond}))
	rg := ReaderGroup("rg", DataSetReader("r", uint16(6), 6, 6, nil))
	Secure(rg, ua.MessageSecurityModeSignAndEncrypt, "sg")
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, uint16(9)), rg)), WithKeySource("sg", testRing(t)),
		WithDiscovery(DiscoveryOptions{MinInterval: 200 * time.Millisecond}))
	waitRunning(t, sub, "sub")
	before := encodedStruct(t, sub.Configuration())
	for _, id := range []any{uint64(77), uint16(5), uint16(6)} {
		conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: id, IncludeWriterGroups: true})
		require.NoError(t, err, id)
		require.Len(t, conns, 2)
	}
	_, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(77), Timeout: time.Second})
	require.True(t, errors.Is(err, ua.StatusBadTimeout), err)
	require.Equal(t, before, encodedStruct(t, sub.Configuration()))

	nm := &message.NetworkMessage{PublisherID: message.NewPublisherID(message.PublisherIDUInt64, 77), Discovery: &message.Discovery{
		Connections: []*ua.PubSubConnectionDataType{{}, {PublisherID: ua.MustVariant(true)}, {PublisherID: ua.MustVariant(uint16(5))}}}}
	require.True(t, announcesPublisher(nm, message.NewPublisherID(message.PublisherIDUInt16, 5)))
	require.False(t, announcesPublisher(nm, message.PublisherID{}))
}

// The MinInterval of an announcement of the application lasts when the connection
// that sent it is removed (§7.2.4.6.12.2).
func TestApplicationAnnouncementIntervalRemoved(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := twoConnections(t, url, WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
	p.lock()
	a, b := p.conns[0], p.conns[1]
	dom := a.addr
	sent := time.Now().Add(-time.Minute)
	require.Len(t, p.applicationAnswersLocked(a, applicationProbes[0], sent, dom), 1)
	require.Len(t, p.answersLocked(a, metaProbe(), sent, false), 1)
	p.unlock()
	require.NoError(t, p.RemoveConnection(a.id))

	p.lock()
	defer p.unlock()
	require.Len(t, p.removed.last, 1, "only those of the application")
	now := time.Now()
	require.Empty(t, p.applicationAnswersLocked(b, applicationProbes[0], now, dom))
	require.Len(t, b.delayed, 1)
	for _, x := range b.delayed {
		require.WithinDuration(t, sent.Add(time.Hour), x.due, time.Millisecond)
	}
	require.Len(t, p.applicationAnswersLocked(b, applicationProbes[1], now, dom), 1, "another one")
	b.dropAnswers()
	require.Len(t, p.applicationAnswersLocked(b, applicationProbes[0], sent.Add(time.Hour), dom), 1)

	// What is over is forgotten, and the later of two counts.
	o := &p.opts.discovery
	k := func(id uint16) discoveryKey { return discoveryKey{id: id, dom: dom} }
	from := newDiscoveryLimiter()
	from.last[k(1)], from.last[k(2)], from.last[k(3)] = sent, now, now.Add(-time.Hour)
	p.removed.last = map[discoveryKey]time.Time{k(0): now.Add(-time.Hour), k(1): now, k(2): sent}
	p.removed.keep(from, now, o)
	require.Equal(t, map[discoveryKey]time.Time{k(1): now, k(2): now}, p.removed.last)
}

func metaProbe() *message.DiscoveryRequest {
	return &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationDataSetMetaData}
}

// Application and Endpoints may call the runtime and are called one at a time, when
// the announcement is sent, which is numbered then.
func TestDiscoveryFunctionsCallRuntime(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	var p *PubSub
	var running, calls atomic.Int32
	entered, leave := make(chan struct{}, 8), make(chan struct{})
	call := func() {
		if running.Add(1) > 1 {
			t.Error("two calls at a time")
		}
		defer running.Add(-1)
		_ = p.Configuration()
		entered <- struct{}{}
		<-leave
		calls.Add(1)
	}
	p = twoConnections(t, url, WithDefaultPublisherID(77), WithDiscovery(DiscoveryOptions{
		MinInterval: time.Hour,
		Application: func() *ua.ApplicationDescription {
			call()
			return &ua.ApplicationDescription{ApplicationURI: "urn:a"}
		},
		Endpoints: func() []*ua.EndpointDescription {
			call()
			return []*ua.EndpointDescription{{EndpointURL: "opc.tcp://a"}}
		},
	}))
	p.lock()
	a, b := p.conns[0], p.conns[1]
	now := time.Now()
	as := []announcement{}
	for _, r := range []int{0, 2} {
		as = append(as, p.applicationAnswersLocked(a, applicationProbes[r], now, a.addr)...)
	}
	bs := p.applicationAnswersLocked(b, applicationProbes[1], now, b.addr)
	agen, bgen := a.gen, b.gen
	p.unlock()
	require.Len(t, as, 2)
	require.Len(t, bs, 1)
	var wg sync.WaitGroup
	wg.Go(func() { p.sendAnnouncements(context.Background(), a, agen, as) })
	<-entered
	// The one that needs no call does not wait.
	require.Equal(t, [][]string{{"a", "b"}}, connNames(announcements(t, url)))
	wg.Go(func() { p.sendAnnouncements(context.Background(), b, bgen, bs) })
	close(leave)
	wg.Wait()
	require.Equal(t, int32(2), calls.Load())
	got := map[uint16]bool{}
	for _, nm := range sentAnnouncements(t, url, nil) {
		got[nm.Discovery.SequenceNumber] = true
	}
	require.Equal(t, map[uint16]bool{0: true, 1: true, 2: true}, got)
}

// A probe that the application answers is answered by a function that asks the
// runtime.
func TestDiscoveryFunctionsProbed(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	var p atomic.Pointer[PubSub]
	uri := func() string { return p.Load().Configuration().Connections[0].Name }
	rt := twoConnections(t, url, WithDiscovery(DiscoveryOptions{
		Application: func() *ua.ApplicationDescription { return &ua.ApplicationDescription{ApplicationURI: uri()} },
		Endpoints:   func() []*ua.EndpointDescription { return []*ua.EndpointDescription{{EndpointURL: uri()}} },
	}))
	p.Store(rt)
	for _, r := range applicationProbes[:2] {
		bus.inject(url, "", probeBytes(t, r, 5))
	}
	within(t, func() {
		for len(announcements(t, url)) < 2 {
			time.Sleep(time.Millisecond)
		}
	})
	require.Equal(t, "a", announced(t, url, message.DiscoveryApplicationInformation)[0].Application.Description.ApplicationURI)
	require.Equal(t, "a", announced(t, url, message.DiscoveryPublisherEndpoints)[0].Endpoints[0].EndpointURL)
}

// Close waits for a function that is called.
func TestDiscoveryFunctionsClose(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	entered, leave := make(chan struct{}), make(chan struct{})
	var left atomic.Bool
	p := twoConnections(t, url, WithDiscovery(DiscoveryOptions{MinInterval: time.Hour, Application: func() *ua.ApplicationDescription {
		close(entered)
		<-leave
		left.Store(true)
		return nil
	}}))
	bus.inject(url, "", probeBytes(t, applicationProbes[0], 5))
	<-entered
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = p.Close()
		if !left.Load() {
			t.Error("Close does not wait")
		}
	}()
	require.Eventually(t, func() bool { return !p.Running() }, 5*time.Second, time.Millisecond)
	close(leave)
	<-closed
}
