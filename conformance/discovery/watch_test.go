// SPDX-License-Identifier: MIT

package discovery

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/server"
	"github.com/stretchr/testify/require"
)

// TestDiscovery_WatchServers: the ConformanceUnit Discovery Client Find
// Servers Dynamic of OPC 10000-7, "Detect new Servers after an initial
// FindServers Service call", with a Local Discovery Server: a server that
// registers after the initial call is reported as new, one that renews its
// registration is not, and one that unregistered and registers again is.
func TestDiscovery_WatchServers(t *testing.T) {
	_, ldsURL := newServer(t,
		server.ApplicationURI(ldsURI),
		server.WithLocalDiscoveryServer(server.LDSAllowInsecureRegistration()),
	)
	c := dialDiscovery(t, ldsURL)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	register := func(uri string, online bool) {
		t.Helper()
		_, err := c.RegisterServer(ctx, sampleServer(uri, online))
		require.NoError(t, err)
	}

	step := 0
	for change, err := range opcua.WatchServers(ctx, ldsURL, 100*time.Millisecond, discoveryOpts()...) {
		require.NoError(t, err)
		var all, added []string
		for _, s := range change.Servers {
			all = append(all, s.ApplicationURI)
		}
		for _, s := range change.New {
			added = append(added, s.ApplicationURI)
		}
		switch step++; step {
		case 1:
			require.Equal(t, []string{ldsURI}, all)
			require.Empty(t, added)
			register("urn:sample:1", true)
		case 2:
			require.Equal(t, []string{ldsURI, "urn:sample:1"}, all)
			require.Equal(t, []string{"urn:sample:1"}, added)
			register("urn:sample:1", true)
			register("urn:sample:2", true)
		case 3:
			require.Equal(t, []string{ldsURI, "urn:sample:1", "urn:sample:2"}, all)
			require.Equal(t, []string{"urn:sample:2"}, added)
			register("urn:sample:1", false)
			register("urn:sample:3", true)
		case 4:
			require.Equal(t, []string{ldsURI, "urn:sample:2", "urn:sample:3"}, all)
			require.Equal(t, []string{"urn:sample:3"}, added)
			register("urn:sample:1", true)
		case 5:
			require.Equal(t, []string{"urn:sample:1"}, added)
			return
		}
	}
	t.Fatal("the watch ended")
}
