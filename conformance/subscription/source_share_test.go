// SPDX-License-Identifier: MIT

package subscription

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestSourceShares: the sessions of the clients of one address share
// WithMaxSubscriptionsPerSource and WithMaxMonitoredItemsPerSource, limits
// below those of the server: a second client of the address gets
// Bad_TooManySubscriptions (Part 4 §5.14.2.3) and Bad_TooManyMonitoredItems
// (§5.13.2.4), and what the first deletes makes room.
func TestSourceShares(t *testing.T) {
	srv, url := newServer(t,
		server.WithMaxSubscriptionsPerSource(2),
		server.WithMaxMonitoredItemsPerSource(3))
	f := testutil.AddFixture(t, srv)
	a, b := newClient(t, url), newClient(t, url) // all clients are of one source
	item := itemSpec{node: f.Int32, handle: 1}

	subA := newRawSub(t, a, rawSubParams{})
	subA.mustCreateItems(ua.TimestampsToReturnNeither, item, item)
	subB := newRawSub(t, b, rawSubParams{})
	res := subB.createItems(ua.TimestampsToReturnNeither, item, item)
	require.Equal(t, ua.StatusOK, res[0].StatusCode)
	require.Equal(t, ua.StatusBadTooManyMonitoredItems, res[1].StatusCode)

	create := &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: 1000, RequestedLifetimeCount: 60, RequestedMaxKeepAliveCount: 20,
	}
	_, err := sendRaw[ua.CreateSubscriptionResponse](t, b, create)
	require.ErrorIs(t, err, ua.StatusBadTooManySubscriptions)

	rejected := srv.ResourceUsage().Rejected
	require.EqualValues(t, 1, rejected[server.LimitSubscriptionSourceRefused])
	require.EqualValues(t, 1, rejected[server.LimitMonitoredItemSourceRefused])

	del := mustSendRaw[ua.DeleteSubscriptionsResponse](t, a, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{subA.id}})
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, del.Results)
	res = subB.createItems(ua.TimestampsToReturnNeither, item, item)
	require.Equal(t, ua.StatusOK, res[1].StatusCode)
	_, err = sendRaw[ua.CreateSubscriptionResponse](t, b, create)
	require.NoError(t, err)
}

// TestSourceShareOfContinuationPoints: the Browse continuation points of the
// sessions of one address share WithMaxContinuationPointBytesPerSource. One
// that does not fit is Bad_NoContinuationPoints (Part 4 §7.9), and one that is
// released makes room.
func TestSourceShareOfContinuationPoints(t *testing.T) {
	srv, url := newServer(t, server.WithMaxContinuationPointBytesPerSource(6<<10))
	a, b := newClient(t, url), newClient(t, url)
	ctx := context.Background()
	browse := func(c *opcua.Client) *ua.BrowseResult {
		t.Helper()
		res, err := c.Browse(ctx, &ua.BrowseRequest{
			RequestedMaxReferencesPerNode: 1,
			NodesToBrowse: []*ua.BrowseDescription{{
				NodeID: ua.NewNumericNodeID(0, id.Server), BrowseDirection: ua.BrowseDirectionBoth,
				IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
			}},
		})
		require.NoError(t, err)
		return res.Results[0]
	}

	// A point keeps the References that are not returned yet: the share has
	// room for a few of the Server Object. The session of a frees its own
	// earlier ones for a new one, so it holds as many as fit.
	for i := 0; srv.ResourceUsage().Rejected[server.LimitContinuationPointEvicted] == 0; i++ {
		require.Less(t, i, 9)
		require.Equal(t, ua.StatusOK, browse(a).StatusCode)
	}
	require.Equal(t, ua.StatusBadNoContinuationPoints, browse(b).StatusCode)
	require.Positive(t, srv.ResourceUsage().Rejected[server.LimitContinuationPointSourceRefused])

	require.NoError(t, a.Close(ctx))
	require.Equal(t, ua.StatusOK, browse(b).StatusCode)
}
