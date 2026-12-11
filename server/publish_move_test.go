// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// movingAccess calls move at the next check of a session's rights, once. Only
// the session allowed has rights, every one if it is nil.
type movingAccess struct {
	DefaultAccessController
	move    atomic.Pointer[func()]
	allowed *session
}

func (a *movingAccess) check(s *Session) ua.StatusCode {
	if f := a.move.Swap(nil); f != nil {
		(*f)()
	}
	if a.allowed != nil && s.internal() != a.allowed {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func (a *movingAccess) CheckRead(_ context.Context, s *Session, _ *ua.NodeID) ua.StatusCode {
	return a.check(s)
}

func (a *movingAccess) CheckReceiveEventsFrom(_ context.Context, s *Session, _, _ *ua.NodeID) ua.StatusCode {
	return a.check(s)
}

// moveFixture is a stateFixture with a Variable and an event item, whose
// subscription moves to other sessions.
type moveFixture struct {
	*stateFixture
	*recordedChannel
	items *samplerFixture
	ac    *movingAccess
	from  *session
	to    *session
	node  *ua.NodeID
}

func runMove(t *testing.T, test func(f *moveFixture, begin time.Time)) {
	t.Helper()
	runState(t, func(f *stateFixture) {
		ns, _ := addTestNamespace(f.srv)
		r, stop := f.record()
		defer stop()
		m := &moveFixture{
			stateFixture: f, recordedChannel: r, ac: &movingAccess{},
			items: &samplerFixture{t: t, srv: f.srv, ns: ns, sub: f.sub, svc: f.srv.MonitoredItemService},
			from:  f.sub.Session, to: f.srv.sb.NewSession(),
		}
		f.srv.cfg.accessController = m.ac
		// The authorization stages run on the executor of the server, in
		// the bubble.
		defer f.srv.closeModelEvents()
		m.node = m.items.node("rw_int32")
		m.items.add(1, m.node, nil)
		event := m.items.add(2, ua.NewNumericNodeID(0, id.Server), func(mi *MonitoredItem) {
			mi.isEvent = true
			mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
		})
		f.srv.eventItems.register(event.ID, &EventMonitoredItem{})
		test(m, time.Now())
	})
}

// moves makes the subscription move to the sessions at the next check.
func (f *moveFixture) moves(sessions ...*session) {
	move := func() {
		f.sub.Mu.Lock()
		defer f.sub.Mu.Unlock()
		for _, s := range sessions {
			f.sub.moveLocked(s)
		}
	}
	f.ac.move.Store(&move)
}

// got returns the message Publish request id was answered with, nil if it was
// not.
func (f *moveFixture) got(id uint32) *ua.NotificationMessage {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	resp, ok := f.resp[id]
	if !ok {
		return nil
	}
	return resp.(*ua.PublishResponse).NotificationMessage
}

// TestPublish_Moved: a message whose items were checked for another session
// than the one whose Publish request was taken is sent with a Publish request
// of the session the subscription is in.
func TestPublish_Moved(t *testing.T) {
	for name, notify := range map[string]func(f *moveFixture){
		"Value": func(f *moveFixture) { f.items.set(f.node, int32(f.sub.seq.Load()+1)) },
		"Event": func(f *moveFixture) {
			f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}, false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			runMove(t, func(f *moveFixture, begin time.Time) {
				other := f.other()
				f.publish(f.from, 1)
				notify(f)
				f.moves(f.to)
				f.at(begin, 150)
				require.Nil(t, f.ac.move.Load(), "the rights were checked")
				require.Nil(t, f.got(1), "the subscription left the session")
				require.Len(t, f.from.PublishRequests, 1, "which has another")
				f.publish(f.to, 2)
				f.at(begin, 250)
				require.Len(t, f.got(2).NotificationData, 1)
				require.Equal(t, uint32(1), f.got(2).SequenceNumber)

				// Away and back in the same check.
				f.svc.deleteSubscription(other.ID)
				notify(f)
				f.publish(f.to, 3)
				f.moves(f.from, f.to)
				f.at(begin, 350)
				require.Nil(t, f.ac.move.Load())
				require.Nil(t, f.got(3))
				f.at(begin, 450)
				require.Equal(t, uint32(2), f.got(3).SequenceNumber, "the next publishing cycle")
			})
		})
	}
}

// TestPublish_MovedLast: the Publish request of a session that has no
// subscription left is answered, and the session the subscription went to does
// not get what it may not read.
func TestPublish_MovedLast(t *testing.T) {
	runMove(t, func(f *moveFixture, begin time.Time) {
		f.from.addStatusChange(pendingStatusChange{subID: f.sub.ID, seq: 1, status: ua.StatusGoodSubscriptionTransferred})
		f.publish(f.from, 1)
		f.items.set(f.node, int32(1))
		f.ac.allowed = f.from
		f.moves(f.to)
		f.at(begin, 150)
		change, ok := f.got(1).NotificationData[0].Value.(*ua.StatusChangeNotification)
		require.True(t, ok)
		require.Equal(t, ua.StatusGoodSubscriptionTransferred, change.Status)
		f.publish(f.to, 2)
		f.at(begin, 550)
		for _, eo := range f.got(2).NotificationData {
			for _, n := range eo.Value.(*ua.DataChangeNotification).MonitoredItems {
				require.Nil(t, n.Value.Value)
			}
		}
	})
}

// TestPublish_MovedResent: a message that is sent again, too.
func TestPublish_MovedResent(t *testing.T) {
	runMove(t, func(f *moveFixture, begin time.Time) {
		f.other()
		f.items.set(f.node, int32(1))
		gone := scNone()
		f.from.PublishRequests <- PubReq{ID: 1, Channel: gone, Req: &ua.PublishRequest{RequestHeader: &ua.RequestHeader{}}}
		f.at(begin, 150)
		require.True(t, f.sub.retransmittable(1))
		f.publish(f.from, 2)
		f.moves(f.to)
		f.at(begin, 250)
		require.Nil(t, f.got(2))
		f.publish(f.to, 3)
		f.at(begin, 350)
		require.Equal(t, uint32(1), f.got(3).SequenceNumber)
	})
}

// TestRepublish_Moved: Republish has the rights of the session that calls it.
func TestRepublish_Moved(t *testing.T) {
	runMove(t, func(f *moveFixture, begin time.Time) {
		republish := func(sess *session) ua.StatusCode {
			resp, err := f.svc.Republish(context.Background(), nil, &ua.RepublishRequest{
				RequestHeader:  &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
				SubscriptionID: f.sub.ID, RetransmitSequenceNumber: 1,
			}, 1)
			require.NoError(t, err)
			return resp.Header().ServiceResult
		}
		f.publish(f.from, 1)
		f.items.set(f.node, int32(1))
		f.at(begin, 150)
		require.Len(t, f.got(1).NotificationData, 1)
		require.Equal(t, ua.StatusOK, republish(f.from))
		f.moves(f.to)
		require.Equal(t, ua.StatusBadMessageNotAvailable, republish(f.from))
		f.moves(f.from, f.to)
		require.Equal(t, ua.StatusBadMessageNotAvailable, republish(f.to))
		require.Equal(t, ua.StatusOK, republish(f.to))
	})
}
