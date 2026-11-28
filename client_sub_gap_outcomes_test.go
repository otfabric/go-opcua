// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// TestRepublishMissing_Outcomes: the Republish of the notification messages a
// live session missed takes each message the server retransmits, skips the
// ones it no longer has (Bad_MessageNotAvailable, OPC 10000-4 §5.14.6.3, in
// the ResponseHeader or as a ServiceFault) and an answer with another message,
// stops at any other error, and stops when the subscription is cancelled
// meanwhile. The Publish responses are scripted; the Republish requests go
// to a server that answers them per sequence number.
//
// Not parallel: the Publish hook is global while it is installed.
func TestRepublishMissing_Outcomes(t *testing.T) {
	msg := func(seq uint32, data bool) *ua.NotificationMessage {
		m := &ua.NotificationMessage{SequenceNumber: seq, PublishTime: time.Now()}
		if data {
			m.NotificationData = []*ua.ExtensionObject{ua.NewExtensionObject(&ua.DataChangeNotification{
				MonitoredItems: []*ua.MonitoredItemNotification{{ClientHandle: 1, Value: valueDV(int32(seq))}},
			})}
		}
		return m
	}
	var c *opcua.Client
	var subID uint32
	republished := make(chan uint32, 16)
	republish := func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		req := r.(*ua.RepublishRequest)
		republished <- req.RetransmitSequenceNumber
		res := &ua.RepublishResponse{ResponseHeader: okHeader(req)}
		switch req.RetransmitSequenceNumber {
		case 3:
			res.ResponseHeader.ServiceResult = ua.StatusBadMessageNotAvailable
		case 4:
			return nil, ua.StatusBadMessageNotAvailable
		case 5:
			res.NotificationMessage = msg(50, true)
		case 6:
			return nil, ua.StatusBadInternalError
		case 8:
			// The subscription is cancelled while its message is on the way.
			c.TestingForgetSubscription(subID)
			res.NotificationMessage = msg(8, true)
		default:
			res.NotificationMessage = msg(req.RetransmitSequenceNumber, true)
		}
		return res, nil
	}
	_, url := newScriptedServer(t, map[uint16]server.Handler{id.RepublishRequestEncodingDefaultBinary: republish})
	c = connectCovClient(t, url)
	ctx := context.Background()

	script := make(chan *ua.PublishResponse)
	restore := opcua.TestingPublishHook(c, func(ctx context.Context, _ func([]*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error), acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		select {
		case res := <-script:
			res.Results = make([]ua.StatusCode, len(acks))
			return res, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	cleanup.Register(t, restore)

	notifs := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second}, notifs)
	require.NoError(t, err)
	subID = sub.SubscriptionID
	respond := func(m *ua.NotificationMessage, available ...uint32) {
		script <- &ua.PublishResponse{SubscriptionID: subID, NotificationMessage: m, AvailableSequenceNumbers: available}
	}
	next := func() int32 {
		t.Helper()
		select {
		case n := <-notifs:
			require.NoError(t, n.Error)
			return n.Value.(*ua.DataChangeNotification).MonitoredItems[0].Value.Value.Value().(int32)
		case <-time.After(30 * time.Second):
			t.Fatal("no data change")
			return 0
		}
	}
	asked := func() []uint32 {
		var out []uint32
		for {
			select {
			case seq := <-republished:
				out = append(out, seq)
			default:
				return out
			}
		}
	}

	respond(msg(1, true), 1)
	require.Equal(t, int32(1), next())
	require.Empty(t, asked())

	// 2 to 6 are missing: 2 comes back, 3 and 4 are lost, 5 is answered
	// with another message, and 6 fails, which ends the republishing.
	respond(msg(7, true), 1, 2, 3, 4, 5, 6, 7)
	require.Equal(t, int32(2), next())
	require.Equal(t, int32(7), next())
	require.Equal(t, []uint32{2, 3, 4, 5, 6}, asked())

	// A keep-alive with the next sequence number 10 shows that 8 and 9 are
	// missing; the subscription is cancelled during the Republish of 8.
	respond(msg(10, false), 8, 9)
	require.Eventually(t, func() bool { return len(c.SubscriptionIDs()) == 0 }, 30*time.Second, 10*time.Millisecond)
	require.Equal(t, []uint32{8}, asked(), "nothing more is republished for a cancelled subscription")
	select {
	case n := <-notifs:
		t.Fatalf("delivered after the cancel: %v", n)
	default:
	}
}
