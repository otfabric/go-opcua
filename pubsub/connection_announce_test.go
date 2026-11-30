// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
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

// TestAnnouncedConnections: a PubSubConnection announcement "contains an array of
// PubSubConnections configured in the OPC UA Application" (§7.2.4.6.8), of those
// that have the discovery address it goes to.
func TestAnnouncedConnections(t *testing.T) {
	t.Parallel()
	const own, shared, disc, other = "opc.udp://239.0.0.1:4840", "opc.udp://239.0.0.1:4840", "opc.udp://239.0.0.9:4840", "opc.udp://239.0.0.8:4840"
	// conn is a connection with the configured or (std) default
	// DiscoveryAddress url.
	conn := func(name, addr, iface, url, discIface string, std bool) *connection {
		return &connection{base: base{name: name}, cfg: &ua.PubSubConnectionDataType{TransportProfileURI: "uri:" + name}, cancel: func() {},
			url: addr, iface: iface, shared: true, disc: datagramDiscovery{url: url, iface: discIface, std: std}}
	}
	stopped := conn("stopped", shared, "", "", "", false)
	stopped.cancel = nil
	broker := conn("broker", shared, "", "", "", false)
	broker.broker = true
	unicast := conn("unicast", shared, "", "", "", false)
	unicast.shared = false
	stdUni := conn("stdUni", shared, "", defaultDiscoveryURL, "", true)
	stdUni.shared = false
	plain := conn("plain", own, "", "", "", false)
	std := conn("std", own, "", defaultDiscoveryURL, "", true)
	std1 := conn("std1", other, "", defaultDiscoveryURL, "", true)
	stdEth := conn("stdEth", other, "eth1", defaultDiscoveryURL, "", true)
	set := conn("set", own, "", disc, "", false)
	set1 := conn("set1", other, "eth1", disc, "", false)
	set2 := conn("set2", other, "", disc, "eth1", false)
	p := &PubSub{conns: []*connection{stopped, broker, unicast, stdUni, plain, std, std1, stdEth, set, set1, set2}}
	for name, tc := range map[string]struct {
		c    *connection
		std  bool
		uris []string
		want []string
	}{
		"a shared address":            {plain, false, nil, []string{"plain", "std"}},
		"of one with the default too": {std, false, nil, []string{"plain", "std"}},
		"the default address":         {std, true, nil, []string{"stdUni", "std", "std1"}},
		"of an interface":             {stdEth, true, nil, []string{"stdEth"}},
		"a configured address":        {set, false, nil, []string{"set"}},
		"interface of the connection": {set1, false, nil, []string{"set1", "set2"}},
		"interface of the address":    {set2, false, nil, []string{"set1", "set2"}},
		"its own, whatever":           {unicast, false, nil, []string{"unicast"}},
		"of a unicast one":            {stdUni, false, nil, []string{"stdUni", "std", "std1"}},
		"a profile":                   {plain, false, []string{"uri:std", "uri:set"}, []string{"std"}},
		"no such profile":             {plain, false, []string{"uri:x"}, nil},
	} {
		var got []string
		for _, x := range p.announcedConnections(tc.c, tc.std, tc.uris) {
			got = append(got, x.name)
		}
		require.Equal(t, tc.want, got, name)
	}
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
				pub.answersLocked(a, req, now, false)
			}
			require.Empty(t, pub.answersLocked(a, req, now, false))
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
	require.Empty(t, connNames(announcements(t, elsewhere)))
}
