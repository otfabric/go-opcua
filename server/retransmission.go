// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// retransmissionQueue is the retransmission queue of a Session: "Sessions
// maintain a retransmission queue of sent NotificationMessages.
// NotificationMessages are retained in this queue until they are acknowledged
// or until they are removed due to queue overflow" (Part 4 §5.14.1.1). The
// zero value is a queue for a session that queues minPublishQueue Publish
// requests.
type retransmissionQueue struct {
	mu sync.Mutex
	// publishRequests is how many Publish requests the session queues.
	publishRequests int
	// msgs are the messages in the order they were sent.
	msgs []sentMessage
}

// sentMessage is a message of a retransmission queue. items is what of it
// needs access rights when it is sent again (monitored_item_access.go).
type sentMessage struct {
	sub   *Subscription
	msg   *ua.NotificationMessage
	items []sentItem
	at    time.Time
}

// size is how many messages the queue keeps: "The Session maintains a
// retransmission queue size of at least two times the number of Publish
// requests per Session the Server supports" (Part 4 §5.14.1.1).
func (q *retransmissionQueue) size() int {
	return 2 * max(q.publishRequests, minPublishQueue)
}

// add appends a message. "In the case of a retransmission queue overflow,
// the oldest sent NotificationMessage gets deleted" (Part 4 §5.14.1.1): the
// order is that of sending, as the sequence number rolls over.
func (q *retransmissionQueue) add(m sentMessage) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.msgs = append(q.msgs, m)
	q.trimLocked()
}

func (q *retransmissionQueue) trimLocked() {
	if n := len(q.msgs) - q.size(); n > 0 {
		for _, m := range q.msgs[:n] {
			m.sub.countDiscarded()
			m.sub.limitHit(limRetransmissionDiscarded)
		}
		q.msgs = slices.Delete(q.msgs, 0, n)
	}
}

// countDiscarded counts a message "discarded before [it was] acknowledged"
// (Part 5 §12.15, discardedMessageCount).
func (s *Subscription) countDiscarded() {
	s.countSub(func(c *subscriptionCounters) *atomic.Uint32 { return &c.discarded })
}

// limitHit counts that a limit of the subscription's server was reached.
func (s *Subscription) limitHit(id limitID) {
	if s != nil && s.srv != nil {
		s.srv.srv.limitHit(id, "", 1)
	}
}

// get returns the message of sub with the sequence number seq.
func (q *retransmissionQueue) get(sub *Subscription, seq uint32) (sentMessage, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, m := range q.msgs {
		if m.sub == sub && m.msg.SequenceNumber == seq {
			return m, true
		}
	}
	return sentMessage{}, false
}

// remove removes the message of sub with the sequence number seq and reports
// whether there was one.
func (q *retransmissionQueue) remove(sub *Subscription, seq uint32) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := len(q.msgs)
	q.msgs = slices.DeleteFunc(q.msgs, func(m sentMessage) bool { return m.sub == sub && m.msg.SequenceNumber == seq })
	return len(q.msgs) < n
}

// take removes the messages of sub and returns them.
func (q *retransmissionQueue) take(sub *Subscription) []sentMessage {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []sentMessage
	q.msgs = slices.DeleteFunc(q.msgs, func(m sentMessage) bool {
		if m.sub != sub {
			return false
		}
		out = append(out, m)
		return true
	})
	return out
}

// merge adds the messages of a transferred subscription, in the order they
// were sent.
func (q *retransmissionQueue) merge(msgs []sentMessage) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.msgs = append(q.msgs, msgs...)
	slices.SortStableFunc(q.msgs, func(a, b sentMessage) int { return a.at.Compare(b.at) })
	q.trimLocked()
}

// sequenceNumbers returns the sequence numbers of the messages of sub, in the
// order they were sent.
func (q *retransmissionQueue) sequenceNumbers(sub *Subscription) []uint32 {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := []uint32{}
	for _, m := range q.msgs {
		if m.sub == sub {
			out = append(out, m.msg.SequenceNumber)
		}
	}
	return out
}

// retransmissionLocked returns the queue with the sent messages of the
// subscription, that of its session. s.Mu must be held; it is taken before
// the lock of the queue.
func (s *Subscription) retransmissionLocked() *retransmissionQueue {
	if s.Session == nil {
		return &s.loose
	}
	return &s.Session.retransmission
}

// moveLocked makes sess the session of the subscription: "If a Subscription is
// transferred to another Session, the queued NotificationMessages for this
// Subscription are moved from the old to the new Session" (Part 4
// §5.14.1.1). s.Mu must be held.
func (s *Subscription) moveLocked(sess *session) {
	msgs := s.retransmissionLocked().take(s)
	s.Session = sess
	s.moves++
	s.retransmissionLocked().merge(msgs)
	if s.srv != nil {
		s.srv.owners.move(s, sess)
	}
}

// storeSentMessage keeps a notification message for Republish. sent is what
// of the message needs access rights when it is sent again.
func (s *Subscription) storeSentMessage(msg *ua.NotificationMessage, sent []sentItem) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if s.deleted {
		return
	}
	s.retransmissionLocked().add(sentMessage{sub: s, msg: msg, items: sent, at: time.Now()})
}

// forgetSentLocked drops the sent messages of a deleted subscription. s.Mu
// must be held.
func (s *Subscription) forgetSentLocked() {
	s.deleted = true
	s.retransmissionLocked().take(s)
}

// sentMessage returns the message with the sequence number seq of the
// retransmission queue.
func (s *Subscription) sentMessage(seq uint32) (sentMessage, bool) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.retransmissionLocked().get(s, seq)
}

// dropSentMessage removes a message from the retransmission queue and reports
// whether it was there.
func (s *Subscription) dropSentMessage(seq uint32) bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.retransmissionLocked().remove(s, seq)
}

// retransmittable reports whether the message with sequence number seq is
// still in the retransmission queue.
func (s *Subscription) retransmittable(seq uint32) bool {
	_, ok := s.sentMessage(seq)
	return ok
}

// availableSequenceNumbers returns the sequence numbers available for
// retransmission.
func (s *Subscription) availableSequenceNumbers() []uint32 {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.retransmissionLocked().sequenceNumbers(s)
}
