// SPDX-License-Identifier: MIT

package mdns

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestListenNames: not parallel, it replaces the calls of the operating system.
func TestListenNames(t *testing.T) {
	f := &fakeOS{t: t, addrs: map[string][]net.Addr{"eth0": {ipnet(t, "192.168.1.10/24"), ipnet(t, "fe80::1/64")}}}
	f.install()
	old := interfaceByName
	defer func() { interfaceByName = old }()
	missing := errors.New("no such interface")
	interfaceByName = func(name string) (*net.Interface, error) {
		if name != "eth0" {
			return nil, missing
		}
		return &net.Interface{Index: 2, Name: name, Flags: upMulticast}, nil
	}

	for _, ipv4Only := range []bool{false, true} {
		conns, skipped, err := ListenNames([]string{"eth0"}, ipv4Only)
		require.NoError(t, err)
		require.Empty(t, skipped)
		want := 2
		if ipv4Only {
			want = 1
		}
		require.Len(t, conns, want)
		closeAll(t, conns)
	}
	_, _, err := ListenNames([]string{"eth0", "eth1"}, false)
	require.ErrorIs(t, err, missing)
}

func TestDiscoveryURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ typ, path, want string }{
		{ServiceOPCUATCP, "", "opc.tcp://a.local:4840"},
		{ServiceOPCUATCP, "/", "opc.tcp://a.local:4840"},
		{ServiceOPCUATCP, "ua", "opc.tcp://a.local:4840/ua"},
		{ServiceOPCUATLS, "/ua", "opc.wss://a.local:4840/ua"},
	} {
		got, caps, ok := DiscoveryURL(Instance{Name: "A", Type: tc.typ, Host: "a.local.", Port: 4840, Text: []string{"path=" + tc.path, "caps=DA, ,HD"}})
		require.True(t, ok)
		require.Equal(t, tc.want, got)
		require.Equal(t, []string{"DA", "HD"}, caps)
	}
	require.False(t, ValidHostName(".a"))
	require.False(t, ValidHostName("a..b"))
	require.False(t, ValidHostName(strings.Repeat("a", 254)))
	require.True(t, HasCapabilities([]string{"da", "HD"}, []string{"DA"}))
	require.False(t, HasCapabilities([]string{"DA"}, []string{"DA", "HD"}))
}

// FuzzDiscoveryURL: a discovery URL has the scheme of its service type and no
// control character.
func FuzzDiscoveryURL(f *testing.F) {
	f.Add("A", "a.local.", uint16(4840), "path=/ua", "caps=DA,HD", false)
	f.Add("A", "a.local.", uint16(4840), "path=\x00", "caps=\xff", true)
	f.Fuzz(func(t *testing.T, name, host string, port uint16, path, caps string, tls bool) {
		in := Instance{Name: name, Type: ServiceOPCUATCP, Host: host, Port: port, Text: []string{path, caps}}
		scheme := "opc.tcp://"
		if tls {
			in.Type, scheme = ServiceOPCUATLS, "opc.wss://"
		}
		got, list, ok := DiscoveryURL(in)
		if !ok {
			return
		}
		for _, s := range append(list, got) {
			if strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				t.Fatalf("a control character in %q", s)
			}
		}
		if !strings.HasPrefix(got, scheme) {
			t.Fatalf("%q does not start with %q", got, scheme)
		}
	})
}
