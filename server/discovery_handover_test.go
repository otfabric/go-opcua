// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/mdns"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// onNetworkRecord returns the ServerOnNetwork row of an instance, or nil.
func onNetworkRecord(s *Server, name string) *ua.ServerOnNetwork {
	for _, r := range s.ServersOnNetwork() {
		if r.ServerName == name {
			return r
		}
	}
	return nil
}

// TestMulticast_LateBrowseEventAfterLapse pins down a registered server that
// lost its row in the ServerOnNetwork table for good. A discovery server
// skips a registered instance that another responder announces, and that is
// how it took a browse event that arrived after the registration had lapsed
// (on a real link a node hears its own multicast, so the late event can be
// an echo of its own announcement, in flight while the instance was
// withdrawn). The server registered again while that row was there, was not
// announced, and when the row went away with the goodbye that followed,
// nothing put the server back until a renewal changed something: a renewal
// that changes nothing is not announced again. The interleaving is driven
// here directly.
func TestMulticast_LateBrowseEventAfterLapse(t *testing.T) {
	link := mdns.NewMemNetwork()
	seen := browseLink(t, link)
	s := multicastServer(t, link, WithMulticastDiscovery(MulticastHostname("lds-host")))
	rs := regServer("urn:test:press")
	const name = "Press-press7"
	echo := mdns.Instance{Name: name, Type: opcuaServiceType, Host: "press7.local.", Port: 4841, Text: []string{"path=/ua", "caps=NA"}}

	status, _ := s.disc.register(nil, rs, nil)
	require.Equal(t, ua.StatusOK, status)
	require.NotNil(t, onNetworkRecord(s, name))

	// The registration lapses; the late browse event comes in after the
	// withdrawal.
	status, _ = s.disc.register(nil, &ua.RegisteredServer{ServerURI: rs.ServerURI}, nil)
	require.Equal(t, ua.StatusOK, status)
	require.Nil(t, onNetworkRecord(s, name))
	s.disc.onNetworkEvent(mdns.Event{Instance: echo})
	require.NotNil(t, onNetworkRecord(s, name), "a discovered server")

	// The server registers again, and the instance goes away on the link.
	status, _ = s.disc.register(nil, rs, nil)
	require.Equal(t, ua.StatusOK, status)
	s.disc.onNetworkEvent(mdns.Event{Removed: true, Instance: echo})

	rec := onNetworkRecord(s, name)
	require.NotNil(t, rec, "the registered server lost its ServerOnNetwork record")
	require.Equal(t, "opc.tcp://press7:4841/ua", rec.DiscoveryURL, "the record of the registration")
	require.Eventually(t, func() bool { _, ok := seen()[name]; return ok }, wait, 5*time.Millisecond,
		"the discovery server does not announce the registered server")

	// A renewal changes nothing, and the server stays.
	status, _ = s.disc.register(nil, rs, nil)
	require.Equal(t, ua.StatusOK, status)
	require.Equal(t, rec.RecordID, onNetworkRecord(s, name).RecordID)

	// A Removed event for a name the discovery server owns leaves it alone.
	s.disc.onNetworkEvent(mdns.Event{Removed: true, Instance: echo})
	require.Equal(t, rec.RecordID, onNetworkRecord(s, name).RecordID)
}

// TestMulticast_TakesOverFromAResponderThatLeaves has a registered server
// whose instance name is announced by another responder on the link (the
// server announcing itself). The discovery server leaves the name to it; when
// the responder leaves while the server stays registered, the discovery
// server announces the server itself.
func TestMulticast_TakesOverFromAResponderThatLeaves(t *testing.T) {
	t.Parallel()
	link := mdns.NewMemNetwork()
	seen := browseLink(t, link)
	s := multicastServer(t, link, WithMulticastDiscovery(MulticastHostname("lds-host")))
	const name = "Press-press7"

	peer, err := mdns.New(mdns.Config{Conns: []mdns.PacketConn{link.Conn()}})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = peer.Close() })
	require.NoError(t, peer.Register(mdns.Service{Instance: name, Type: opcuaServiceType, Host: "press7.local.", Port: 4841, Text: []string{"path=/self", "caps=NA"}}))
	require.Eventually(t, func() bool { return onNetworkRecord(s, name) != nil }, wait, 5*time.Millisecond)

	status, _ := s.disc.register(nil, regServer("urn:test:press"), nil)
	require.Equal(t, ua.StatusOK, status)
	require.Equal(t, "opc.tcp://press7:4841/ua", onNetworkRecord(s, name).DiscoveryURL, "the URL is the one registered")
	require.Never(t, func() bool { return slices.Contains(seen()[name].Text, "path=/ua") }, 50*time.Millisecond, 5*time.Millisecond, "left to the responder")

	require.True(t, peer.Unregister(name, opcuaServiceType))
	require.Eventually(t, func() bool {
		rec := onNetworkRecord(s, name)
		inst, ok := seen()[name]
		return rec != nil && rec.DiscoveryURL == "opc.tcp://press7:4841/ua" && ok && inst.Text[0] == "path=/ua"
	}, wait, 5*time.Millisecond, "the discovery server did not take over the name of the registered server")
}

// TestMulticast_RegisteredURL: the row of a registered server that announces
// itself has the URL it registered, in either order and whatever is announced
// later, until the registration ends.
func TestMulticast_RegisteredURL(t *testing.T) {
	const name, found, registered = "Press-press7", "opc.tcp://press7.local:4841/self", "opc.tcp://press7:4841/ua"
	event := func(host string, port uint16) mdns.Event {
		return mdns.Event{Instance: mdns.Instance{Name: name, Type: opcuaServiceType, Host: host, Port: port, Text: []string{"path=/self", "caps=NA"}}}
	}
	rs := regServer("urn:test:press")
	for _, itself := range []bool{true, false} {
		s := multicastServer(t, mdns.NewMemNetwork(), WithMulticastDiscovery(MulticastHostname("lds-host")))
		url := func() string { return onNetworkRecord(s, name).DiscoveryURL }
		register := func(rs *ua.RegisteredServer) {
			t.Helper()
			status, _ := s.disc.register(nil, rs, nil)
			require.Equal(t, ua.StatusOK, status)
		}
		if itself {
			s.disc.onNetworkEvent(event("press7.local.", 4841))
			require.Equal(t, found, url())
		}
		register(rs)
		require.Equal(t, registered, url())
		s.disc.onNetworkEvent(event("press7.local.", 4841))
		register(rs) // a renewal
		require.Equal(t, registered, url())
		s.disc.onNetworkEvent(event("other.local.", 6666))
		require.Equal(t, registered, url())
		if !itself {
			register(&ua.RegisteredServer{ServerURI: rs.ServerURI})
			require.Nil(t, onNetworkRecord(s, name))
			continue
		}
		s.disc.onNetworkEvent(event("press7.local.", 4841))
		register(rs)
		register(&ua.RegisteredServer{ServerURI: rs.ServerURI})
		require.Equal(t, found, url(), "a discovered server again")
		register(rs)
		s.disc.onNetworkEvent(event("other.local.", 6666))
		register(rs) // another host has the name: announced for the server
		require.False(t, s.disc.byName["press-press7"].silent)
		require.Equal(t, registered, url())

		// A server that cannot be announced in place of itself has no row.
		register(&ua.RegisteredServer{ServerURI: rs.ServerURI})
		s.disc.onNetworkEvent(event("press7.local.", 4841))
		register(rs)
		require.Equal(t, registered, url())
		require.NoError(t, s.disc.node.Close())
		removed := event("press7.local.", 4841)
		removed.Removed = true
		s.disc.onNetworkEvent(removed)
		require.Nil(t, onNetworkRecord(s, name))
	}
	for _, c := range []struct {
		target string
		same   bool
	}{{"plc.local.", false}, {"plc.other.example.", true}, {"PLC.other.example", true}, {"plc.", false}} {
		require.Equal(t, c.same, sameServerURL("opc.tcp://plc.other.example:4840", c.target, 4840), c.target)
	}
	require.False(t, sameServerURL("opc.tcp://plc.local:4840", "plc.local.", 4841))
	require.False(t, sameServerURL("", "", 0))
}

// TestMulticast_ForeignAnnouncementDoesNotHideRegistration: an announcement of
// another host under the instance name of a registered server gives way to the
// registration.
func TestMulticast_ForeignAnnouncementDoesNotHideRegistration(t *testing.T) {
	const name = "Press-press7"
	for _, svc := range []mdns.Service{
		{Instance: name, Type: opcuaServiceType, Host: "other.local.", Port: 4841, Text: []string{"path=/", "caps=NA"}},
		{Instance: name, Type: opcuaServiceType, Host: "press7.local.", Port: 6666, Text: []string{"path=/", "caps=NA"}},
	} {
		link := mdns.NewMemNetwork()
		seen := browseLink(t, link)
		s := multicastServer(t, link, WithMulticastDiscovery(MulticastHostname("lds-host")))
		s.disc.onNetworkEvent(mdns.Event{Instance: mdns.Instance{Name: name, Type: svc.Type, Host: svc.Host, Port: svc.Port, Text: svc.Text}})
		require.NotNil(t, onNetworkRecord(s, name))
		status, _ := s.disc.register(nil, regServer("urn:test:press"), nil)
		require.Equal(t, ua.StatusOK, status)
		require.Equal(t, "opc.tcp://press7:4841/ua", onNetworkRecord(s, name).DiscoveryURL)
		require.Eventually(t, func() bool { return seen()[name].Port == 4841 }, wait, 5*time.Millisecond)
	}
}

// TestMulticast_TakesOverFromARegistrationThatEnds has two registered
// servers that want the same instance name. The second is not announced while
// the first has the name, and is once the first unregisters or expires.
func TestMulticast_TakesOverFromARegistrationThatEnds(t *testing.T) {
	link := mdns.NewMemNetwork()
	s := multicastServer(t, link, WithMulticastDiscovery(MulticastHostname("lds-host")))
	clock := useFakeClock(s)
	const name = "Oven-oven1"
	reg := func(uri, url string) *ua.RegisteredServer {
		rs := regServer(uri)
		rs.ServerNames = []*ua.LocalizedText{ua.NewLocalizedText("Oven")}
		rs.DiscoveryURLs = []string{url}
		status, _ := s.disc.register(nil, rs, nil)
		require.Equal(t, ua.StatusOK, status)
		return rs
	}

	reg("urn:test:oven", "opc.tcp://oven1:4840")
	reg("urn:test:other-oven", "opc.tcp://oven1:9999")
	require.Equal(t, "opc.tcp://oven1:4840", onNetworkRecord(s, name).DiscoveryURL)

	status, _ := s.disc.register(nil, &ua.RegisteredServer{ServerURI: "urn:test:oven"}, nil)
	require.Equal(t, ua.StatusOK, status)
	require.Equal(t, "opc.tcp://oven1:9999", onNetworkRecord(s, name).DiscoveryURL, "taken over on unregistration")

	// And back on expiry: the first server registers again (left out while
	// the name is taken), the second is not renewed.
	clock.Advance(time.Hour)
	reg("urn:test:oven", "opc.tcp://oven1:4840")
	require.Equal(t, "opc.tcp://oven1:9999", onNetworkRecord(s, name).DiscoveryURL)
	s.disc.cleanup(clock.Now().Add(DefaultRegistrationTimeout - time.Minute))
	require.Equal(t, []string{"urn:test:oven"}, registeredURIs(s))
	require.Equal(t, "opc.tcp://oven1:4840", onNetworkRecord(s, name).DiscoveryURL, "taken over on expiry")
}
