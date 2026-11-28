// SPDX-License-Identifier: MIT

package subscription

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// publishRequestsQueued returns the CurrentPublishRequestsInQueue of the
// session of c, from the SessionDiagnosticsArray of the server (its
// SessionDiagnosticsDataType, OPC 10000-5).
func publishRequestsQueued(t *testing.T, c *opcua.Client) uint32 {
	t.Helper()
	dv, err := c.ReadValue(context.Background(), ua.NewNumericNodeID(0, id.ServerServerDiagnosticsSessionsDiagnosticsSummarySessionDiagnosticsArray))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, dv.Status)
	eos, ok := dv.Value.Value().([]*ua.ExtensionObject)
	require.True(t, ok, "%T", dv.Value.Value())
	for _, eo := range eos {
		if sd, ok := eo.Value.(*ua.SessionDiagnosticsDataType); ok && sd.SessionID.Equal(c.Session().SessionID()) {
			return sd.CurrentPublishRequestsInQueue
		}
	}
	t.Fatal("no diagnostics of the session")
	return 0
}

// TestClient_PublishRequestsOutstanding: the ConformanceUnits Subscription
// Client Basic ("Supply a sufficient number of Publish requests to the Server
// so that Notifications can be sent whenever a publish timer expires") and
// Subscription Client Publish Multiple ("Send multiple Publish Service
// requests to assure that the Server is always able to send Notifications")
// of OPC 10000-7. The client keeps one Publish request per Subscription and
// one more outstanding, bounded by MaxPublishRequests. The Subscriptions
// publish every second and send a keep-alive only after 100 cycles, so the
// requests stay queued in the server while the test counts them.
func TestClient_PublishRequestsOutstanding(t *testing.T) {
	_, url := newServer(t)
	for _, tt := range []struct {
		opts []opcua.Option
		subs int
		want uint32
	}{
		{nil, 1, 2},
		{nil, 3, 4},
		{nil, 12, opcua.DefaultMaxPublishRequests},
		{[]opcua.Option{opcua.MaxPublishRequests(1)}, 3, 1},
		{[]opcua.Option{opcua.MaxPublishRequests(2)}, 3, 2},
	} {
		t.Run(fmt.Sprintf("%d subscriptions, %d options, %d requests", tt.subs, len(tt.opts), tt.want), func(t *testing.T) {
			ctx := context.Background()
			c := newClient(t, url, tt.opts...)
			for range tt.subs {
				sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second, MaxKeepAliveCount: 100}, make(chan *opcua.PublishNotificationData, 4))
				require.NoError(t, err)
				cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
			}
			eventually(t, func() bool { return publishRequestsQueued(t, c) == tt.want },
				fmt.Sprintf("%d Publish requests queued in the server", tt.want))
		})
	}
}
