// SPDX-License-Identifier: MIT

package subscription

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestSubscription_MaxLifetime: with WithMaxSubscriptionLifetime the server
// revises CreateSubscription and ModifySubscription so that
// RevisedPublishingInterval × RevisedLifetimeCount stays within it, and the
// LifetimeCount at least three times the MaxKeepAliveCount (Part 4
// §5.14.2.2, §5.14.3.2: the Server "may negotiate this value up or down to
// meet its own constraints").
func TestSubscription_MaxLifetime(t *testing.T) {
	_, url := newServer(t, server.WithMaxSubscriptionLifetime(10*time.Second))
	c := newClient(t, url)

	created := mustSendRaw[ua.CreateSubscriptionResponse](t, c, &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: 1000, RequestedLifetimeCount: 100, RequestedMaxKeepAliveCount: 10,
	})
	require.Equal(t, 1000.0, created.RevisedPublishingInterval)
	require.Equal(t, uint32(10), created.RevisedLifetimeCount, "10 s of 1 s")
	require.Equal(t, uint32(3), created.RevisedMaxKeepAliveCount, "a third of the lifetime count")

	modified := mustSendRaw[ua.ModifySubscriptionResponse](t, c, &ua.ModifySubscriptionRequest{
		SubscriptionID: created.SubscriptionID, RequestedPublishingInterval: 60_000,
		RequestedLifetimeCount: 3, RequestedMaxKeepAliveCount: 1,
	})
	require.Equal(t, 3333.0, modified.RevisedPublishingInterval, "a third of 10 s")
	require.Equal(t, uint32(3), modified.RevisedLifetimeCount)
	require.Equal(t, uint32(1), modified.RevisedMaxKeepAliveCount)

	mustSendRaw[ua.DeleteSubscriptionsResponse](t, c, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{created.SubscriptionID}})
}
