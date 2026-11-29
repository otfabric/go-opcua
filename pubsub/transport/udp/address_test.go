// SPDX-License-Identifier: MIT

package udp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/transport"
)

// "By default, the IANA registered OPC UA port for UDP communication shall be
// used" (Part 14 §7.3.2.2, §7.3.2.3).
func TestDefaultPort(t *testing.T) {
	for url, dest := range map[string]string{
		"opc.udp://127.0.0.1":      "127.0.0.1:4840",
		"opc.udp://localhost":      "127.0.0.1:4840",
		"opc.udp://localhost/":     "127.0.0.1:4840",
		"opc.udp://224.0.2.14":     "224.0.2.14:4840",
		"opc.udp://[::1]":          "[::1]:4840",
		"opc.udp://127.0.0.1:4841": "127.0.0.1:4841",
	} {
		host, port, err := ParseURL(url)
		require.NoError(t, err, url)
		a, err := resolve(context.Background(), host)
		require.NoError(t, err, url)
		require.Equal(t, dest, netip.AddrPortFrom(a.Unmap(), port).String(), url)
	}
	c := open(t, transport.Config{URL: "opc.udp://127.0.0.1"})
	require.Equal(t, "127.0.0.1:4840", c.dest.String())
	require.Equal(t, "127.0.0.1:4840", c.bind.String())
}

func TestAddressKinds(t *testing.T) {
	for url, want := range map[string][2]bool{
		"opc.udp://224.0.2.14":           {true, false},
		"opc.udp://[ff02::1%eth0]:4840":  {true, false},
		"opc.udp://255.255.255.255:4840": {false, true},
		"opc.udp://127.0.0.1":            {},
		"opc.udp://127.255.255.255":      {},
		"opc.udp://[::1]":                {},
		"opc.udp://localhost":            {},
		"opc.udp://":                     {},
		"opc.eth://224.0.2.14":           {},
	} {
		require.Equal(t, want, [2]bool{Multicast(url), Broadcast(url)}, url)
	}
}

func TestNetworkBroadcast(t *testing.T) {
	for cidr, want := range map[string]string{
		"192.0.2.17/24": "192.0.2.255",
		"10.1.2.3/30":   "10.1.2.3",
		"10.1.2.3/31":   "invalid IP",
		"10.1.2.3/32":   "invalid IP",
		"2001:db8::/64": "invalid IP",
	} {
		ip, n, err := net.ParseCIDR(cidr)
		require.NoError(t, err)
		n.IP = ip
		require.Equal(t, want, networkBroadcast(n).String(), cidr)
	}
	require.False(t, networkBroadcast(&net.IPAddr{IP: net.IPv4bcast}).IsValid())
	// A directed broadcast address of this host, if it has one.
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, a := range addrs {
		if b := networkBroadcast(a); b.IsValid() && !b.IsLoopback() {
			require.True(t, Broadcast("opc.udp://"+b.String()))
		}
	}
}

// A broadcast address is received on the wildcard address, by several
// subscribers of a host, and sent from the configured interface (Part 14
// §7.3.2.2).
func TestBroadcastAddress(t *testing.T) {
	p := freePort(t)
	url := "opc.udp://" + netip.AddrPortFrom(limitedBroadcast, uint16(p)).String()
	for range 2 {
		c := open(t, transport.Config{URL: url, Interface: "127.0.0.1"})
		require.False(t, c.Unicast())
		require.Equal(t, netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(p)), c.bind)
		require.Equal(t, "127.0.0.1", c.send.LocalAddr().(*net.UDPAddr).IP.String())
		_, err := c.Subscribe(context.Background(), "", 0, func(*transport.Message) {})
		require.NoError(t, err)
	}
	c := open(t, transport.Config{URL: url, ListenAddress: "127.0.0.1"})
	require.Equal(t, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(p)), c.bind)
	require.True(t, open(t, transport.Config{URL: "opc.udp://127.0.0.1"}).Unicast())
	require.False(t, open(t, transport.Config{URL: "opc.udp://224.0.2.14"}).Unicast())
}

// A datagram to the limited or a directed broadcast address reaches every
// subscriber of a host.
func TestBroadcastDelivery(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, a := range addrs {
		b := networkBroadcast(a)
		if !b.IsValid() || b.IsLoopback() || a.(*net.IPNet).IP.IsLoopback() {
			continue
		}
		for _, dest := range []netip.Addr{b, limitedBroadcast} {
			cfg := transport.Config{
				URL:       "opc.udp://" + netip.AddrPortFrom(dest, uint16(freePort(t))).String(),
				Interface: a.(*net.IPNet).IP.String(),
			}
			var cols [2]*collector
			for i := range cols {
				cols[i] = newCollector()
				_, err := open(t, cfg).Subscribe(context.Background(), "", 0, cols[i].handle)
				require.NoError(t, err)
			}
			if err := open(t, cfg).Send(context.Background(), []byte("b"), transport.PublishOptions{}); err != nil {
				t.Logf("%s: %v", cfg.URL, err)
				continue
			}
			if cols[0].wait(t, 1, 500*time.Millisecond) && cols[1].wait(t, 1, 500*time.Millisecond) {
				t.Logf("broadcast to %s from %s", cfg.URL, cfg.Interface)
				return
			}
			t.Logf("%s: no broadcast loopback", cfg.URL)
		}
	}
	t.Skip("no network with broadcast on this host")
}

// "The NetworkInterface is only configured if the Subscriber should listen
// only on the configured interface" (Part 14 §7.3.2.3).
func TestListenInterface(t *testing.T) {
	c := open(t, transport.Config{URL: "opc.udp://localhost"})
	require.False(t, c.bind.Addr().IsValid())
	c = open(t, transport.Config{URL: "opc.udp://localhost", Interface: "127.0.0.1"})
	require.Equal(t, "127.0.0.1:4840", c.bind.String())
	c = open(t, transport.Config{URL: "opc.udp://localhost", Interface: "127.0.0.1", ListenAddress: ":4841"})
	require.False(t, c.bind.Addr().IsValid() && c.bind.Addr().IsLoopback())

	v4, ll, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::1")
	require.Equal(t, v4, listenAddr([]netip.Addr{ll, v6, v4}, "eth0"))
	require.Equal(t, v6, listenAddr([]netip.Addr{ll, v6}, "eth0"))
	require.False(t, listenAddr([]netip.Addr{ll}, "eth0").IsValid())
	require.Equal(t, v4, listenAddr(nil, "192.0.2.1"))
}
