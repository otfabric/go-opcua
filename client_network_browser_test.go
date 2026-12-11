// SPDX-License-Identifier: MIT

package opcua_test

import (
	"bytes"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/mdns"
	"github.com/otfabric/go-opcua/internal/testhook"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func newTestBrowser(t *testing.T, link *mdns.MemNetwork, cfg opcua.NetworkBrowserConfig) *opcua.NetworkBrowser {
	t.Helper()
	b, err := opcua.TestingNewNetworkBrowser([]mdns.PacketConn{link.Conn()}, nil, cfg)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = b.Close() })
	return b
}

// TestNetworkBrowser finds a go-opcua server, a server with other mDNS
// records (Part 12 Annex C), and notices that they are gone.
func TestNetworkBrowser(t *testing.T) {
	t.Parallel()
	link := mdns.NewMemNetwork()
	b := newTestBrowser(t, link, opcua.NetworkBrowserConfig{})
	srv, url := newScriptedServer(t, nil, testhook.ServerMulticastTransport(link).(server.Option),
		server.WithMulticastDiscovery(server.MulticastServerName("press"), server.MulticastHostname("plant"), server.MulticastCapabilities("DA", "HD")))
	other, err := mdns.New(mdns.Config{Conns: []mdns.PacketConn{link.Conn()}})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = other.Close() })
	for _, typ := range []string{mdns.ServiceOPCUATCP, mdns.ServiceOPCUATLS} {
		require.NoError(t, other.Register(mdns.Service{
			Instance: "Saw", Type: typ, Host: "saw.local.", Port: 4840, Text: []string{"path=/ua", "caps=NA"},
		}))
	}

	find := func(name, caps string) (urls []string) {
		var filter []string
		if caps != "" {
			filter = []string{caps}
		}
		for _, s := range b.Servers(filter...) {
			if s.ServerName == name {
				urls = append(urls, s.DiscoveryURL)
			}
		}
		return urls
	}
	require.Eventually(t, func() bool { return len(find("press-plant", "")) == 1 && len(find("Saw", "")) == 2 }, recoveryTimeout, 10*time.Millisecond)
	require.ElementsMatch(t, []string{"opc.tcp://saw.local:4840/ua", "opc.wss://saw.local:4840/ua"}, find("Saw", "na"))
	require.Regexp(t, `^opc\.tcp://plant\.local:\d+$`, find("press-plant", "hd")[0])
	require.Contains(t, url, find("press-plant", "")[0][len("opc.tcp://plant.local"):])
	require.Empty(t, find("Saw", "HD"))
	ids := map[uint32]bool{}
	for _, s := range b.Servers() {
		ids[s.RecordID] = true
	}
	require.Len(t, ids, 3)

	// What a caller does with the result is its own.
	b.Servers()[0].ServerCapabilities[0] = "changed"
	require.NotEqual(t, "changed", b.Servers()[0].ServerCapabilities[0])

	require.NoError(t, srv.Close())
	require.True(t, other.Unregister("Saw", mdns.ServiceOPCUATLS))
	require.Eventually(t, func() bool { return len(b.Servers()) == 1 }, recoveryTimeout, 10*time.Millisecond)
	require.Equal(t, []string{"opc.tcp://saw.local:4840/ua"}, find("Saw", ""))
	require.NoError(t, b.Close())
	require.NoError(t, b.Close())
}

// TestNetworkBrowserEvents: a server that changes keeps its RecordID, and
// announcements that are no usable server are left out.
func TestNetworkBrowserEvents(t *testing.T) {
	t.Parallel()
	b := newTestBrowser(t, mdns.NewMemNetwork(), opcua.NetworkBrowserConfig{})
	in := mdns.Instance{Name: "A", Type: mdns.ServiceOPCUATCP, Host: "a.local.", Port: 4840, Text: []string{"caps=DA"}}
	b.TestingEvent(mdns.Event{Instance: in})
	second := in
	second.Name = "B"
	b.TestingEvent(mdns.Event{Instance: second})
	in.Port, in.Text = 4841, nil
	b.TestingEvent(mdns.Event{Instance: in})
	require.Equal(t, []*ua.ServerOnNetwork{
		{RecordID: 0, ServerName: "A", DiscoveryURL: "opc.tcp://a.local:4841"},
		{RecordID: 1, ServerName: "B", DiscoveryURL: "opc.tcp://a.local:4840", ServerCapabilities: []string{"DA"}},
	}, b.Servers())

	// Neither with a host name of another kind, nor as a new server.
	in.Host = `a\.b.local.`
	b.TestingEvent(mdns.Event{Instance: in})
	b.TestingEvent(mdns.Event{Instance: mdns.Instance{Name: "C", Type: mdns.ServiceOPCUATCP}})
	b.TestingEvent(mdns.Event{Removed: true, Instance: mdns.Instance{Name: "D", Type: mdns.ServiceOPCUATCP}})
	require.Len(t, b.Servers(), 1)
	b.TestingEvent(mdns.Event{Removed: true, Instance: mdns.Instance{Name: "b", Type: mdns.ServiceOPCUATCP}})
	require.Empty(t, b.Servers())
}

// TestNewNetworkBrowser: the sockets of the host.
func TestNewNetworkBrowser(t *testing.T) {
	t.Parallel()
	_, err := opcua.NewNetworkBrowser(opcua.NetworkBrowserConfig{Interfaces: []string{"no such interface"}})
	require.ErrorContains(t, err, "network browser")
	_, err = opcua.TestingNewNetworkBrowser(nil, nil, opcua.NetworkBrowserConfig{})
	require.ErrorContains(t, err, "no transport")

	var logs bytes.Buffer
	b, err := opcua.TestingNewNetworkBrowser([]mdns.PacketConn{mdns.NewMemNetwork().Conn()}, []error{errors.New("down")},
		opcua.NetworkBrowserConfig{Logger: slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&logs, nil)}), MaxServers: 1})
	require.NoError(t, err)
	require.NoError(t, b.Close())
	require.Contains(t, logs.String(), "interface not used")

	b, err = opcua.NewNetworkBrowser(opcua.NetworkBrowserConfig{})
	if err != nil {
		t.Skipf("no multicast on this host: %v", err)
	}
	require.NoError(t, b.Close())
}
