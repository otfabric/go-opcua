// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

func groupAddress(url string) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{
		Address: ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: url}),
	})
}

// wgID is the id of the writer group "wg" of the connection "pub".
func wgID(t *testing.T, p *PubSub) ComponentID {
	t.Helper()
	return mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "pub"), "wg")
}

// The Address of a WriterGroup is the destination of its messages: it
// "overwrites the Address on the PubSubConnection" (Part 14 §6.4.1.3.4,
// §7.3.2.3). The answers to probes for the group go there as well.
func TestWriterGroupAddress(t *testing.T) {
	t.Parallel()
	ds, pds := e2eData(t)
	connURL := memURL(t)
	groupURL := connURL + "-group"
	g := WriterGroup("wg", 7, 20*time.Millisecond, DataSetWriter("w", 1, "pds"))
	g.TransportSettings = groupAddress(groupURL)
	got := &recorder{}
	newRuntime(t, NewConfiguration(nil,
		AttachReaderGroups(memConnection("sub", groupURL, nil), ReaderGroup("rg", DataSetReader("r", uint16(5), 7, 1, nil)))),
		WithDataSetHandler(got.handler))
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("pub", connURL, uint16(5)), g)), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(got.dataSets()) > 0 || len(bus.sentTo(groupURL)) > 2 }, 10*time.Second, 5*time.Millisecond)
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)

	// A probe on the connection for the metadata and the configuration.
	for _, info := range []message.InformationType{message.InformationDataSetMetaData, message.InformationDataSetWriterConfig, message.InformationWriterGroupConfig} {
		b, err := uadp.Encode(&message.NetworkMessage{
			Type: message.NetworkMessageDiscoveryRequest,
			Request: &message.DiscoveryRequest{
				ProbeType: message.ProbePublisherInformation, InformationType: info, DataSetWriterIDs: []uint16{1}, WriterGroupID: 7,
			},
		}, nil)
		require.NoError(t, err)
		bus.inject(connURL, "", b)
	}
	require.Eventually(t, func() bool { return discoveries(t, groupURL) == 3 }, 10*time.Second, 5*time.Millisecond)
	require.Empty(t, bus.sentTo(connURL))
}

// discoveries counts the discovery announcements sent to a URL.
func discoveries(t *testing.T, url string) int {
	t.Helper()
	n := 0
	for _, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, nil)
		require.NoError(t, err)
		if nm.Type == message.NetworkMessageDiscoveryResponse {
			n++
		}
	}
	return n
}

// The messages of a WriterGroup with an Address, over UDP.
func TestWriterGroupAddressUDP(t *testing.T) {
	t.Parallel()
	ds, pds := e2eData(t)
	subURL := fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t))
	g := WriterGroup("wg", 7, 20*time.Millisecond, DataSetWriter("w", 1, "pds"))
	g.TransportSettings = groupAddress(subURL)
	got := &recorder{}
	newRuntime(t, NewConfiguration(nil,
		AttachReaderGroups(UDPConnection("sub", subURL, nil), ReaderGroup("rg", DataSetReader("r", uint16(5), 7, 1, pds.DataSetMetaData)))),
		WithDataSetHandler(got.handler))
	newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(UDPConnection("pub", fmt.Sprintf("opc.udp://localhost:%d", freeUDPPort(t)), uint16(5)), g)), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(got.dataSets()) > 0 }, 10*time.Second, 5*time.Millisecond)
}

// The Address of a group that cannot be opened is the Error of the group, and
// tried again.
func TestWriterGroupAddressRetry(t *testing.T) {
	t.Parallel()
	ds, pds := e2eData(t)
	connURL := memURL(t)
	groupURL := connURL + "-group"
	cfg := func() *ua.PubSubConfigurationDataType {
		g := WriterGroup("wg", 7, 20*time.Millisecond, DataSetWriter("w", 1, "pds"))
		g.TransportSettings = groupAddress(groupURL)
		return NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", connURL, uint16(5)), g))
	}
	bus.mu.Lock()
	bus.failOpen[groupURL] = 3
	bus.mu.Unlock()
	p := start(t, cfg(), WithDataSource(ds))
	waitState(t, p, wgID(t, p), ua.PubSubStateError)
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)
	require.Eventually(t, func() bool { return len(bus.sentTo(groupURL)) > 0 }, 5*time.Second, time.Millisecond)

	// Disabled while it waits for the next attempt, and while it opens.
	require.NoError(t, p.Disable(wgID(t, p)))
	bus.mu.Lock()
	bus.failOpen[groupURL] = 1
	bus.mu.Unlock()
	p2 := newRuntime(t, cfg(), WithDataSource(ds), WithRetryInterval(time.Hour))
	waitState(t, p2, wgID(t, p2), ua.PubSubStateError)
	require.NoError(t, p2.Disable(wgID(t, p2)))
	waitState(t, p2, wgID(t, p2), ua.PubSubStateDisabled)
	require.NoError(t, p2.Close())

	hold := make(chan struct{})
	bus.mu.Lock()
	bus.holdOpen[groupURL] = hold
	opened := bus.opened[groupURL]
	bus.mu.Unlock()
	p3 := newRuntime(t, cfg(), WithDataSource(ds), WithRetryInterval(time.Millisecond))
	waitState(t, p3, wgID(t, p3), ua.PubSubStatePreOperational)
	require.Eventually(t, func() bool {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		return bus.held[groupURL] == 1
	}, 5*time.Second, time.Millisecond)
	require.NoError(t, p3.Disable(wgID(t, p3)))
	close(hold)
	require.Eventually(t, func() bool {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		return bus.opened[groupURL] > opened
	}, 5*time.Second, time.Millisecond)
	require.NoError(t, p3.Close())
}

// The Address of a WriterGroup is required with unicast and refused with
// multicast and broadcast: the PubSubState of the group is Error (Part 14
// §7.3.2.2, §7.3.2.3).
func TestWriterGroupAddressState(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		conn, group string
		want        error
	}{
		"multicast with an Address":     {"opc.udp://239.255.41.2:%d", "opc.udp://127.0.0.1:%d", errGroupAddress},
		"broadcast with an Address":     {"opc.udp://255.255.255.255:%d", "opc.udp://127.0.0.1:%d", errGroupAddress},
		"localhost without an Address":  {"opc.udp://localhost:%d", "", errNoGroupAddress},
		"no host without an Address":    {"opc.udp://:%d", "", errNoGroupAddress},
		"localhost with an Address":     {"opc.udp://localhost:%d", "opc.udp://127.0.0.1:%d", nil},
		"destination in the connection": {"opc.udp://127.0.0.1:%d", "", nil},
		"destination in both":           {"opc.udp://127.0.0.1:%d", "opc.udp://127.0.0.1:%d", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ds, pds := e2eData(t)
			g := WriterGroup("wg", 7, time.Hour, DataSetWriter("w", 1, "pds"))
			if tc.group != "" {
				g.TransportSettings = groupAddress(fmt.Sprintf(tc.group, freeUDPPort(t)))
			}
			p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
				AttachWriterGroups(UDPConnection("pub", fmt.Sprintf(tc.conn, freeUDPPort(t)), uint16(5)), g)),
				WithDataSource(ds))
			want := ua.PubSubStateOperational
			if tc.want != nil {
				want = ua.PubSubStateError
			}
			waitState(t, p, wgID(t, p), want)
			if tc.want != nil {
				st, err := p.Status(wgID(t, p))
				require.NoError(t, err)
				require.ErrorIs(t, st.LastError, tc.want)
				waitState(t, p, mustID(t, p, KindConnection, Root, "pub"), ua.PubSubStateOperational)
			}
		})
	}
}

// A WriterGroup added at run time is checked like one of a configuration.
func TestAddWriterGroupAddress(t *testing.T) {
	t.Parallel()
	p, err := New(NewConfiguration(nil, UDPConnection("pub", "opc.udp://localhost", uint16(5))))
	require.NoError(t, err)
	g := WriterGroup("wg", 7, time.Second)
	g.TransportSettings = groupAddress("mqtt://localhost")
	_, err = p.AddWriterGroup(mustID(t, p, KindConnection, Root, "pub"), g)
	require.ErrorContains(t, err, "a mqtt URL on a opc.udp connection")
}

// The Topic of a WriterGroup, "the unique name of the data stream produced by the
// WriterGroup" (Part 14 §6.4.1.3.8), is in the configuration and announced.
func TestWriterGroupTopic(t *testing.T) {
	t.Parallel()
	ds, pds := e2eData(t)
	url := memURL(t)
	g := WriterGroup("wg", 7, time.Hour, DataSetWriter("w", 1, "pds"))
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{Topic: "5.7"})
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)), g)), WithDataSource(ds))
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)
	// Operational comes before the subscriptions of the connection, and the
	// bus drops what nobody subscribes to.
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	topic := func(wgs []*ua.WriterGroupDataType) string {
		t.Helper()
		require.Len(t, wgs, 1)
		return eoValue(wgs[0].TransportSettings).(*ua.DatagramWriterGroupTransport2DataType).Topic
	}
	require.Equal(t, "5.7", topic(p.Configuration().Connections[0].WriterGroups))

	conns := probeOf(message.InformationPubSubConnections)
	conns.IncludeWriterGroups = true
	for _, r := range []*message.DiscoveryRequest{probeOf(message.InformationDataSetWriterConfig, 1), conns} {
		b, err := uadp.Encode(&message.NetworkMessage{Type: message.NetworkMessageDiscoveryRequest, Request: r}, nil)
		require.NoError(t, err)
		bus.inject(url, "", b)
	}
	require.Eventually(t, func() bool { return len(sentAnnouncements(t, url, nil)) >= 2 }, 10*time.Second, 5*time.Millisecond)
	for _, nm := range sentAnnouncements(t, url, nil) {
		switch d := nm.Discovery; d.Type {
		case message.DiscoveryDataSetWriterConfig:
			require.Equal(t, "5.7", topic([]*ua.WriterGroupDataType{d.WriterGroup}))
		default:
			require.Equal(t, "5.7", topic(d.Connections[0].WriterGroups))
		}
	}
}

// "The default DiscoveryMaxMessageSize for UDP is 4096 bytes" (Part 14
// §7.3.2.1).
func TestDiscoveryMaxSizeDefault(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		url            string
		configured, tc int
		want           int
	}{
		{"opc.udp://224.0.2.14", 0, 65507, 4096},
		{"opc.udp://224.0.2.14", 0, 1400, 1400},
		{"opc.udp://224.0.2.14", 8000, 65507, 8000},
		{"opc.eth://01-00-5E-00-00-01", 0, 1500, 1500},
	} {
		c := &connection{url: tc.url}
		c.disc.maxSize = tc.configured
		require.Equal(t, tc.want, discoveryMaxSize(c, sizedConn{n: tc.tc}))
	}
}

type sizedConn struct {
	transport.Connection
	n int
}

func (c sizedConn) MaxMessageSize() int { return c.n }
