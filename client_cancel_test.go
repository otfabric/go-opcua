// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// TestClientCancel: Cancel cancels the outstanding requests of a handle, and
// those only; a cancelled request is not retried (Part 4 §5.7.5).
func TestClientCancel(t *testing.T) {
	t.Parallel()
	_, urls := testutil.NewTransportTestServer(t, server.EnableUAJSON())
	retry := opcua.WithRetryPolicy(opcua.ExponentialBackoff(time.Millisecond, time.Millisecond, 0))
	for _, tc := range []struct {
		name string
		c    *opcua.Client
	}{
		{"opc.tcp", testutil.NewTransportTestClient(t, urls.TCP, retry)},
		{"opc.https", testutil.NewTransportTestClient(t, urls.HTTPS, retry)},
		{"opc.wss JSON", testutil.NewTransportTestClient(t, urls.WSS, retry, opcua.TransportProfile(ua.TransportProfileWSSJSON))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), recoveryTimeout)
			defer cancel()
			c := tc.c
			// A subscription that publishes nothing: the Publish requests
			// stay outstanding.
			require.NoError(t, c.Send(ctx, &ua.CreateSubscriptionRequest{
				RequestedPublishingInterval: 60000, RequestedLifetimeCount: 3000, RequestedMaxKeepAliveCount: 1000, PublishingEnabled: true,
			}, func(ua.Response) error { return nil }))

			publish := func(ctx context.Context) <-chan error {
				done := make(chan error, 1)
				go func() {
					done <- c.Send(ctx, &ua.PublishRequest{SubscriptionAcknowledgements: []*ua.SubscriptionAcknowledgement{}}, func(ua.Response) error { return nil })
				}()
				return done
			}
			// cancelAll cancels n requests; one that is still on its way to
			// the server is not outstanding there.
			cancelAll := func(handle, n uint32) {
				t.Helper()
				var sum uint32
				require.Eventually(t, func() bool {
					got, err := c.Cancel(ctx, handle)
					require.NoError(t, err)
					sum += got
					return sum >= n
				}, recoveryTimeout, 5*time.Millisecond)
				require.Equal(t, n, sum)
			}
			both, handle := opcua.WithRequestHandle(ctx)
			other, otherHandle := opcua.WithRequestHandle(ctx)
			require.NotEqual(t, handle, otherHandle)
			first, second, third := publish(both), publish(both), publish(other)

			cancelAll(handle, 2)
			require.ErrorIs(t, <-first, ua.StatusBadRequestCancelledByClient)
			require.ErrorIs(t, <-second, ua.StatusBadRequestCancelledByClient)
			select {
			case err := <-third:
				t.Fatalf("the request of another handle ended: %v", err)
			default:
			}
			cancelAll(otherHandle, 1)
			require.ErrorIs(t, <-third, ua.StatusBadRequestCancelledByClient)

			n, err := c.Cancel(both, handle)
			require.NoError(t, err)
			require.Zero(t, n, "nothing is outstanding, the Cancel itself neither")
		})
	}
}

func TestClientCancelNotConnected(t *testing.T) {
	t.Parallel()
	c := newCovClient(t, "opc.tcp://localhost:4840")
	_, handle := opcua.WithRequestHandle(context.Background())
	_, err := c.Cancel(context.Background(), handle)
	require.ErrorIs(t, err, ua.StatusBadServerNotConnected)
}

// TestRequestHandle: a request has the handle of its context, the Read of the
// OperationLimits the client sends for it has another, and the handles the
// client assigns by itself are none an application gets.
func TestRequestHandle(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	handles := map[bool][]uint32{} // by: of the OperationLimits
	values := readHandler(func(*ua.ReadValueID) *ua.DataValue { return valueDV(uint32(100)) })
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: func(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
			mu.Lock()
			limits := r.(*ua.ReadRequest).NodesToRead[0].NodeID.IntID() == id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead
			handles[limits] = append(handles[limits], r.Header().RequestHandle)
			mu.Unlock()
			return values(ctx, sc, r, reqID)
		},
	})
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	ctx, handle := opcua.WithRequestHandle(context.Background())
	node := &ua.ReadValueID{NodeID: ua.NewStringNodeID(1, "n"), AttributeID: ua.AttributeIDValue}
	_, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{node, node}})
	require.NoError(t, err)
	_, err = c.Read(context.Background(), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{node}})
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, handles[false], 2)
	require.Equal(t, handle, handles[false][0])
	require.NotEmpty(t, handles[true])
	for _, h := range append(handles[true], handles[false][1]) {
		require.Less(t, h, uint32(1)<<31)
	}
	require.GreaterOrEqual(t, handle, uint32(1)<<31)
}
