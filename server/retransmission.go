// SPDX-License-Identifier: MIT

package server

import (
	"cmp"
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
//
// msg is the message as it was sent. Once keptDecoded newer messages are in
// the queue it is nil, and seq, publishTime and data keep the message in a
// compact form (see compactOld).
type sentMessage struct {
	sub         *Subscription
	seq         uint32
	msg         *ua.NotificationMessage
	publishTime time.Time
	data        []sentData
	// compacting is set while the message is encoded outside the lock.
	compacting bool
	items      []sentItem
	// order is the place of the message among all that were sent: a clock can
	// give two of them the same time.
	order uint64
	// bytes is what the message holds of the memory budget of the server
	// (queue_pool.go), charged to sub.
	bytes int64
}

// sentOrder is the order of the newest message that was sent.
var sentOrder atomic.Uint64

// newSentMessage returns the entry of msg, sent now for sub.
func newSentMessage(sub *Subscription, msg *ua.NotificationMessage, sent []sentItem) sentMessage {
	m := sentMessage{sub: sub, seq: msg.SequenceNumber, msg: msg, publishTime: msg.PublishTime, items: keptItems(sent), order: sentOrder.Add(1)}
	for _, eo := range msg.NotificationData {
		m.bytes += notificationBytes(eo)
	}
	return m
}

// sentDataBytes is about how many bytes a compact NotificationData takes
// beside its body.
const sentDataBytes = 64

// notificationBytes is about how many bytes of memory the NotificationData eo
// takes, as the queue budget counts its notifications.
func notificationBytes(eo *ua.ExtensionObject) int64 {
	if eo == nil {
		return sentDataBytes
	}
	var fields int64
	switch v := eo.Value.(type) {
	case *ua.DataChangeNotification:
		for _, n := range v.MonitoredItems {
			if n != nil {
				fields += dataNotificationWeight + valueWeight(n.Value)
			}
		}
	case *ua.EventNotificationList:
		for _, ef := range v.Events {
			if ef != nil {
				fields += eventWeight(ef)
			}
		}
	}
	return sentDataBytes + int64(len(eo.RawBody)) + fields*poolBytesPerField
}

// bytes is about how many bytes of memory d takes.
func (d sentData) bytes() int64 {
	if d.body == nil {
		return notificationBytes(d.eo)
	}
	return sentDataBytes + int64(len(d.body))
}

// release gives back what the messages hold of the memory budget.
func release(msgs []sentMessage) {
	for _, m := range msgs {
		m.sub.poolCharge(-m.bytes)
	}
}

// keptDecoded is how many of the newest messages of a queue stay as they were
// sent. "Clients are required to acknowledge NotificationMessages as they are
// received" (Part 4 §5.14.1.1): a client that acknowledges a message before
// keptDecoded more are sent to its session costs no encoding beyond that of
// the Publish response. Older messages take the memory of their encoding.
const keptDecoded = 10

// sentData is a NotificationData of a compact message: the body of the
// ExtensionObject in UA Binary, or, with body nil, the object itself.
type sentData struct {
	// eo is the object as it was sent when it is not encoded.
	eo *ua.ExtensionObject
	// typeID is the TypeId of the object, events whether body is an
	// EventNotificationList rather than a DataChangeNotification.
	typeID *ua.ExpandedNodeID
	events bool
	body   []byte
}

// compactData returns the compact form of the NotificationData of a message.
// The bodies of the DataChangeNotification and EventNotificationList objects
// are kept in UA Binary, which takes a fraction of the memory of the decoded
// values. An object of another type, one that cannot be encoded, and one that
// would not decode back to the same encoding (decodeCheck) is kept as it was
// sent.
func compactData(msg *ua.NotificationMessage) []sentData {
	if msg.NotificationData == nil {
		return nil
	}
	data := make([]sentData, len(msg.NotificationData))
	for i, eo := range msg.NotificationData {
		data[i] = compactObject(eo)
	}
	return data
}

func compactObject(eo *ua.ExtensionObject) sentData {
	if eo == nil || eo.EncodingMask != ua.ExtensionObjectBinary {
		return sentData{eo: eo}
	}
	var (
		events bool
		ok     bool
		c      decodeCheck
	)
	switch v := eo.Value.(type) {
	case *ua.DataChangeNotification:
		ok = v != nil && c.dataChanges(v)
	case *ua.EventNotificationList:
		ok, events = v != nil && c.events(v), true
	}
	if !ok {
		return sentData{eo: eo}
	}
	body, err := ua.Encode(eo.Value)
	if err != nil || !c.fits(len(body)) {
		return sentData{eo: eo}
	}
	// The encoder grows its buffer: only the bytes of the body are kept.
	return sentData{typeID: eo.TypeID, events: events, body: slices.Clone(body)}
}

// message returns the NotificationMessage that m keeps. A compact message is
// decoded again, with the UA Binary encoding it had when it was sent.
func (m sentMessage) message() *ua.NotificationMessage {
	if m.msg != nil {
		return m.msg
	}
	msg := &ua.NotificationMessage{SequenceNumber: m.seq, PublishTime: m.publishTime}
	if m.data != nil {
		msg.NotificationData = make([]*ua.ExtensionObject, len(m.data))
	}
	for i, d := range m.data {
		msg.NotificationData[i] = d.extensionObject()
	}
	return msg
}

// extensionObject returns the object that d keeps, its body decoded as the
// receiver of a message decodes it. compactObject keeps only bodies that
// decodeCheck finds the decoder takes back, so a body that does not decode
// should not occur. Should it, the body is sent as the encoded body it is
// rather than lost: an ExtensionObject "may be serialized as a ByteString
// [...] by the application and then passed to the encoder" (Part 6
// §5.2.2.15). Its UA Binary encoding is that of the message as it was sent;
// in JSON it is a body with UaEncoding 1 then.
func (d sentData) extensionObject() *ua.ExtensionObject {
	if d.body == nil {
		return d.eo
	}
	eo := &ua.ExtensionObject{TypeID: d.typeID, EncodingMask: ua.ExtensionObjectBinary}
	var v any = new(ua.DataChangeNotification)
	if d.events {
		v = new(ua.EventNotificationList)
	}
	if _, err := ua.Decode(d.body, v); err != nil {
		eo.RawBody = d.body
		return eo
	}
	eo.Value = v
	return eo
}

// compactOld puts the messages older than the keptDecoded newest ones in
// their compact form. They are encoded outside the lock of the queue.
func (q *retransmissionQueue) compactOld() {
	for _, msg := range q.takeOld() {
		q.putCompact(msg, compactData(msg))
	}
}

// takeOld marks the messages older than the keptDecoded newest ones that are
// not compact yet, and returns them.
func (q *retransmissionQueue) takeOld() []*ua.NotificationMessage {
	q.mu.Lock()
	defer q.mu.Unlock()
	var old []*ua.NotificationMessage
	for i := range len(q.msgs) - keptDecoded {
		if m := &q.msgs[i]; m.msg != nil && !m.compacting {
			m.compacting = true
			old = append(old, m.msg)
		}
	}
	return old
}

// putCompact replaces msg with its compact form data. A message that has left
// the queue meanwhile stays as it is.
func (q *retransmissionQueue) putCompact(msg *ua.NotificationMessage, data []sentData) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if i := slices.IndexFunc(q.msgs, func(m sentMessage) bool { return m.msg == msg }); i >= 0 {
		m := &q.msgs[i]
		m.msg, m.data, m.compacting = nil, data, false
		var n int64
		for _, d := range data {
			n += d.bytes()
		}
		m.sub.poolCharge(n - m.bytes)
		m.bytes = n
	}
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
	m.sub.poolCharge(m.bytes)
	q.trimLocked()
}

func (q *retransmissionQueue) trimLocked() {
	if n := len(q.msgs) - q.size(); n > 0 {
		for _, m := range q.msgs[:n] {
			m.sub.countDiscarded()
			m.sub.limitHit(limRetransmissionDiscarded)
		}
		release(q.msgs[:n])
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
		if m.sub == sub && m.seq == seq {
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
	i := slices.IndexFunc(q.msgs, func(m sentMessage) bool { return m.sub == sub && m.seq == seq })
	if i < 0 {
		return false
	}
	release(q.msgs[i : i+1])
	q.msgs = slices.Delete(q.msgs, i, i+1)
	return true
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
		// compactOld finds it no more: the queue it goes to compacts it.
		m.compacting = false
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
	slices.SortStableFunc(q.msgs, func(a, b sentMessage) int { return cmp.Compare(a.order, b.order) })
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
			out = append(out, m.seq)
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
	s.poolJoin(sess)
	if s.srv != nil {
		s.srv.owners.move(s, sess)
	}
}

// storeSentMessage keeps a notification message for Republish. sent is what
// of the message needs access rights when it is sent again.
func (s *Subscription) storeSentMessage(msg *ua.NotificationMessage, sent []sentItem) {
	m := newSentMessage(s, msg, sent)
	s.Mu.Lock()
	if s.deleted {
		s.Mu.Unlock()
		return
	}
	q := s.retransmissionLocked()
	q.add(m)
	s.Mu.Unlock()
	q.compactOld()
}

// forgetSentLocked drops the sent messages of a deleted subscription. s.Mu
// must be held.
func (s *Subscription) forgetSentLocked() {
	s.deleted = true
	release(s.retransmissionLocked().take(s))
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
