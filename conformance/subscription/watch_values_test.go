// SPDX-License-Identifier: MIT

package subscription

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestWatchValues: Client.WatchValues reports the values of its nodes and
// their changes with a Subscription of the server, which is deleted when the
// watch ends.
func TestWatchValues(t *testing.T) {
	srv, url := testutil.NewTestServer(t)
	ns := server.NewNodeNameSpace(srv, "urn:watch-values")
	node := ua.NewStringNodeID(ns.ID(), "v")
	ns.AddNode(server.NewVariableNode(node, "v", int32(1)))
	c := newClient(t, url)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var got []any
	for v, err := range c.WatchValues(ctx, 10*time.Millisecond, node) {
		require.NoError(t, err)
		require.False(t, v.Read)
		require.Equal(t, node, v.NodeID)
		got = append(got, v.Value.Value.Value())
		if len(got) == 2 {
			break
		}
		status, err := c.WriteNodeValue(ctx, node, int32(2))
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, status)
	}
	require.Equal(t, []any{int32(1), int32(2)}, got)
	require.Empty(t, c.SubscriptionIDs())
}
