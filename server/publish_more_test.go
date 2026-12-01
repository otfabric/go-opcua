// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// recordedChannel is the channel of a stateFixture whose connection is there:
// it keeps the responses sent on it. The clients of the requests in gone have
// left.
type recordedChannel struct {
	mu   sync.Mutex
	resp map[uint32]ua.Response
	gone map[uint32]bool
}

// record gives the subscription of f a recordedChannel until the returned
// function is called.
func (f *stateFixture) record() (*recordedChannel, func()) {
	r := &recordedChannel{resp: map[uint32]ua.Response{}, gone: map[uint32]bool{}}
	w := newChannelWriter(f.sub.Channel, nil, nil, 0, 0)
	w.deliver = func(id uint32, resp ua.Response) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.resp[id] = resp
	}
	w.waiting = func(id uint32) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.gone[id]
	}
	f.srv.cb.addWriter(f.sub.Channel, w)
	go w.run()
	return r, func() {
		f.srv.cb.removeWriter(f.sub.Channel)
		w.close()
		<-w.exited
	}
}

func (r *recordedChannel) leave(id uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gone[id] = true
}

// events returns the number of events of the response to id, -1 without one,
// and its MoreNotifications.
func (r *recordedChannel) events(id uint32) (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	resp, ok := r.resp[id].(*ua.PublishResponse)
	if !ok {
		return -1, false
	}
	if len(resp.NotificationMessage.NotificationData) == 0 {
		return 0, resp.MoreNotifications
	}
	return len(resp.NotificationMessage.NotificationData[0].Value.(*ua.EventNotificationList).Events), resp.MoreNotifications
}

func (f *stateFixture) require(r *recordedChannel, id uint32, events int, more bool, msg string) {
	f.t.Helper()
	n, m := r.events(id)
	require.Equal(f.t, events, n, msg)
	require.Equal(f.t, more, m, msg)
}

// emit queues n events on the subscription.
func (f *stateFixture) emit(n int) {
	for range n {
		f.sub.queueLooseEvent(&ua.EventFieldList{})
	}
}

// runMore runs test with a subscription of one notification per message on a
// recordedChannel.
func runMore(t *testing.T, test func(f *stateFixture, r *recordedChannel, begin time.Time)) {
	t.Helper()
	runState(t, func(f *stateFixture) {
		r, stop := f.record()
		defer stop()
		f.sub.Mu.Lock()
		f.sub.MaxNotificationsPerPublish = 1
		f.sub.Mu.Unlock()
		test(f, r, time.Now())
	})
}

// TestPublish_MoreNotificationsQueued: ReturnNotifications loops "If
// (MoreNotifications == TRUE) && (PublishingReqQueued == TRUE)" (Part 4
// §5.14.1.4).
func TestPublish_MoreNotificationsQueued(t *testing.T) {
	runMore(t, func(f *stateFixture, r *recordedChannel, begin time.Time) {
		f.emit(3)
		for id := range uint32(4) {
			f.publish(f.sub.Session, id)
		}
		f.at(begin, 101)
		f.require(r, 0, 1, true, "the first message")
		f.require(r, 1, 1, true, "the second, at once")
		f.require(r, 2, 1, false, "the third, at once")
		f.require(r, 3, -1, false, "no more notifications")
		f.emit(1)
		f.at(begin, 199)
		f.require(r, 3, -1, false, "a new notification waits for the interval")
		f.at(begin, 201)
		f.require(r, 3, 1, false, "its end")
	})
}

// TestPublish_MoreNotificationsNextRequest: "The previous Publish response
// indicated that there were still more Notifications ready to be transferred
// and there were no more Publish requests queued to transfer them ... the
// newly received Publish request is processed immediately" (Part 4 §5.14.1.2).
func TestPublish_MoreNotificationsNextRequest(t *testing.T) {
	runMore(t, func(f *stateFixture, r *recordedChannel, begin time.Time) {
		f.emit(4)
		f.publish(f.sub.Session, 1)
		f.at(begin, 110)
		f.require(r, 1, 1, true, "the first message")
		f.publish(f.sub.Session, 2)
		f.require(r, 2, 1, true, "the second, at once (row 5)")

		// The publishing timer expires: LATE (row 8).
		f.at(begin, 250)
		f.publish(f.sub.Session, 3)
		f.require(r, 3, 1, true, "the third, at once (row 10)")

		// The client of a request has gone.
		r.leave(4)
		f.publish(f.sub.Session, 4)
		f.publish(f.sub.Session, 5)
		f.require(r, 4, -1, false, "nobody waits for it")
		f.require(r, 5, 1, false, "the next one is used")
	})
}

// TestPublish_MoreNotificationsDisabled: "Receive Publish Request &&
// PublishingEnabled == FALSE: EnqueuePublishingReq()" (Part 4 §5.14.1.2, row
// 4), and once it is enabled again the rest is sent.
func TestPublish_MoreNotificationsDisabled(t *testing.T) {
	runMore(t, func(f *stateFixture, r *recordedChannel, begin time.Time) {
		mode := func(enabled bool) {
			_, err := f.svc.SetPublishingMode(context.Background(), nil, &ua.SetPublishingModeRequest{
				RequestHeader: f.hdr, PublishingEnabled: enabled, SubscriptionIDs: []uint32{f.sub.ID}}, 1)
			require.NoError(t, err)
			time.Sleep(time.Millisecond)
		}
		f.emit(3)
		f.publish(f.sub.Session, 1)
		f.at(begin, 110)
		f.require(r, 1, 1, true, "the first message")

		mode(false)
		f.publish(f.sub.Session, 2)
		f.require(r, 2, -1, false, "publishing is disabled")
		mode(true)
		f.require(r, 2, 1, true, "enabled again")

		// Disabled between the arrival of a request and its handling.
		f.sub.Mu.Lock()
		f.sub.publishingEnabled = false
		f.sub.Mu.Unlock()
		f.publish(f.sub.Session, 3)
		f.require(r, 3, -1, false, "publishing is disabled")
		f.queued(1, "the request stays queued")
	})
}

// TestSubscription_Wake: a wake that is pending already is enough, and a
// subscription without a session keeps the one it was served with.
func TestSubscription_Wake(t *testing.T) {
	s := &Subscription{NotifyChannel: make(chan *ua.MonitoredItemNotification, 1)}
	s.wake()
	s.wake()
	require.Len(t, s.NotifyChannel, 1)
	sess := &session{}
	require.Same(t, sess, s.follow(sess))
}

// other adds a subscription to the session of that of f.
func (f *stateFixture) other() *Subscription {
	s := NewSubscription()
	s.srv, s.ID, s.Session, s.running = f.svc, 99, f.sub.Session, true
	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	f.svc.Subs[s.ID] = s
	return s
}

// TestPublish_MoreNotificationsTransferred: a request of the session that the
// subscription left stays there.
func TestPublish_MoreNotificationsTransferred(t *testing.T) {
	runMore(t, func(f *stateFixture, r *recordedChannel, begin time.Time) {
		from, to := f.sub.Session, f.srv.sb.NewSession()
		f.other() // which has nothing to send
		f.emit(2)
		f.publish(from, 1)
		f.at(begin, 110)
		f.require(r, 1, 1, true, "the first message")
		f.sub.Mu.Lock()
		f.sub.moveLocked(to)
		f.sub.Mu.Unlock()
		f.publish(from, 2)
		f.require(r, 2, -1, false, "the session has no subscription that answers it")
		require.Len(t, from.PublishRequests, 1)
		f.publish(to, 3)
		f.require(r, 3, 1, false, "the new session")
	})
}

// TestPublish_MoreNotificationsResent: a message sent again says whether
// there are more.
func TestPublish_MoreNotificationsResent(t *testing.T) {
	runState(t, func(f *stateFixture) {
		begin := time.Now()
		f.sub.Mu.Lock()
		f.sub.MaxNotificationsPerPublish = 1
		f.sub.Mu.Unlock()
		f.emit(2)
		f.publish(f.sub.Session, 1) // its connection is gone
		f.at(begin, 110)
		r, stop := f.record()
		defer stop()
		f.publish(f.sub.Session, 2)
		f.require(r, 2, -1, false, "the message waits for the interval")
		f.at(begin, 201)
		f.require(r, 2, 1, true, "the message of request 1")
		f.publish(f.sub.Session, 3)
		f.require(r, 3, 1, false, "the rest")
	})
}

// TestTakePublishRequest_Abandoned: a Publish request whose client has gone is
// not used.
func TestTakePublishRequest_Abandoned(t *testing.T) {
	runState(t, func(f *stateFixture) {
		r, stop := f.record()
		defer stop()
		begin := time.Now()
		r.leave(1)
		f.publish(f.sub.Session, 1)
		f.publish(f.sub.Session, 2)
		f.at(begin, 101)
		f.require(r, 1, -1, false, "nobody waits for it")
		f.require(r, 2, 0, false, "the keep-alive")
	})
}
