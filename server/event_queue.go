// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// queuedEvent is an event waiting in the queue of an event item for a
// Publish. seq orders the events of all items of a subscription in the
// order they were queued.
type queuedEvent struct {
	seq      uint64
	ef       *ua.EventFieldList
	overflow bool // an EventQueueOverflowEventType event
	refresh  bool // an event of a ConditionRefresh
	// event is what tells who may receive the event (accessFields), nil for
	// one that everyone may: the session may not be allowed to any more when
	// it is taken for a Publish response (takeEvents). item is its item.
	event *BaseEvent
	item  *MonitoredItem
	// weight is what the event takes of the budgets (event_budget.go).
	weight int64
}

// eventMode is what the MonitoringMode of an event item (Part 4 §7.23) makes
// of its events.
type eventMode uint8

const (
	eventsReported  eventMode = iota // REPORTING
	eventsQueued                     // SAMPLING: "queued", "reporting is disabled"
	eventsDiscarded                  // DISABLED: "not generated or queued"
)

// eventModeOf returns the eventMode of an item in mode.
func eventModeOf(mode ua.MonitoringMode) eventMode {
	switch mode {
	case ua.MonitoringModeDisabled:
		return eventsDiscarded
	case ua.MonitoringModeSampling:
		return eventsQueued
	default:
		return eventsReported
	}
}

// setEventMode sets what becomes of the events of item. "Setting the mode to
// DISABLED causes all queued Notifications to be deleted" (Part 4
// §5.13.4.1).
func (item *MonitoredItem) setEventMode(mode eventMode) {
	sub := item.Sub
	sub.evMu.Lock()
	defer sub.evMu.Unlock()
	item.evMode = mode
	if mode == eventsDiscarded {
		item.discardEventsLocked()
	}
}

// discardEventsLocked discards the queued events of item. Sub.evMu must be
// held.
func (item *MonitoredItem) discardEventsLocked() {
	item.removeLocked(0, len(item.events))
	item.evTriggered = false
	delete(item.Sub.evItems, item)
}

// reportableLocked reports whether the queued events of item are for the
// next Publish response: in Sampling mode they are when an item that triggers
// it did (Part 4 §5.13.1.6). Sub.evMu must be held.
func (item *MonitoredItem) reportableLocked() bool {
	return item.evMode == eventsReported || item.evTriggered
}

// setEventQueue sets the revised QueueSize and DiscardOldest of an event item.
// Events beyond the new size are discarded by the configured discard policy
// (Part 4 §5.13.3.2): the oldest with DiscardOldest, otherwise the
// newest, as if they had met the new size when they were queued. As there
// (queueEvent), the audit events of requests before authentication go first,
// the events of a ConditionRefresh and the overflow event do not count for the
// size and stay, and an overflow event marks the loss of the first event
// (§5.13.1.5).
func (item *MonitoredItem) setEventQueue(size uint32, discardOldest bool) {
	sub := item.Sub
	if sub == nil {
		return
	}
	sub.evMu.Lock()
	defer sub.evMu.Unlock()
	item.evQueueSize = size
	item.evDiscardOldest = discardOldest
	if size == 0 {
		size = defaultEventQueueSize
	}
	excess := item.countLocked(false) - int(size)
	if excess <= 0 {
		return
	}
	// The place of the overflow event is that of the first event lost, or
	// after the last one.
	lost := item.events[len(item.events)-1].seq
	marked := item.markerLocked()
	for range excess {
		var i int
		if discardOldest {
			if i = item.oldestLocked(true, false); i < 0 {
				i = item.oldestLocked(false, false)
			}
			lost = min(lost, item.events[i].seq)
		} else if i = item.newestUnauthLocked(); i < 0 {
			i = item.newestLocked()
		}
		sub.discardLocked(item, i)
	}
	if !marked {
		sub.overflowLocked(item, lost)
	}
}

// queueEvent queues the event ef for item, applying the QueueSize and
// DiscardOldest of the item (Part 4 §5.13.1.5). When the queue is full, or the
// queues of the subscription or session are (event_budget.go), an
// EventQueueOverflowEventType event marks the place where events were lost:
// with DiscardOldest the oldest event is discarded and the overflow event
// heads the queue; otherwise the new event is discarded and the overflow
// event ends the queue. A queue holds at most one overflow event.
//
// refresh is for the events of a ConditionRefresh, which reports every
// retained condition whatever the QueueSize: they are bounded by
// maxEventQueueSize, or as many as have maxQueuedEventFields, and do not count
// for the QueueSize, so that an event that follows them does not discard them.
// A queue then never has more than that bound + QueueSize + 1 entries. event
// tells who may receive it, see queuedEvent. An item in the mode DISABLED
// queues nothing.
func (s *Subscription) queueEvent(item *MonitoredItem, ef *ua.EventFieldList, refresh bool, event *BaseEvent) {
	e := queuedEvent{ef: ef, event: event, item: item, refresh: refresh, weight: eventWeight(ef)}
	sess, _ := s.sessionChannel()
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if item.evMode == eventsDiscarded {
		return
	}
	s.accountLocked(sess)
	e.seq = s.nextEventLocked(item)

	size := int(item.evQueueSize)
	if size <= 0 {
		size = int(defaultEventQueueSize)
	}
	if refresh {
		size = max(size, int(min(maxEventQueueSize, eventQueueLimit(len(ef.EventFields)))))
	}
	marked := item.markerLocked()
	live := item.countLocked(refresh)
	add := func() {
		item.events = append(item.events, e)
		s.chargeLocked(e.weight)
	}
	if live < size && s.hasRoomLocked(e.weight) {
		add()
		return
	}
	lost := e.seq
	added := false
	unauth := e.unauth()
	if item.evDiscardOldest {
		// Discard the oldest real events; the overflow event takes their
		// place at the head of the queue. The audit events of requests
		// before authentication go first, and only they make room for one
		// of them.
		for live >= size || !s.hasRoomLocked(e.weight) {
			i := item.oldestLocked(true, true)
			if i < 0 && !unauth {
				// A refresh event makes room in the budgets only.
				i = item.oldestLocked(false, refresh || live < size)
			}
			if i < 0 {
				break
			}
			lost = min(lost, item.events[i].seq)
			if refresh || !item.events[i].refresh {
				live--
			}
			s.discardLocked(item, i)
		}
		if live < size && s.hasRoomLocked(e.weight) {
			add()
			added = true
		}
	} else if !unauth {
		// The new event is kept in the place of the newest audit events of
		// requests before authentication, if there are any.
		for live > 0 && (live >= size || !s.hasRoomLocked(e.weight)) {
			i := item.newestUnauthLocked()
			if i < 0 {
				break
			}
			lost = min(lost, item.events[i].seq)
			s.discardLocked(item, i)
			live--
		}
		if live < size && s.hasRoomLocked(e.weight) {
			add()
			added = true
		}
	}
	if !added && e.isAudit() {
		s.limitHit(limSecurityEventLost)
	}
	if !marked {
		s.overflowLocked(item, lost)
	}
}

// unauth reports whether e is an audit event of a request before
// authentication (classUnauth).
func (e queuedEvent) unauth() bool { return e.event != nil && e.event.class == classUnauth }

// isAudit reports whether e is an audit event.
func (e queuedEvent) isAudit() bool { return e.event.isAudit() }

// countLocked returns the number of real events in the queue of item, without
// those of a ConditionRefresh unless refresh. Sub.evMu must be held.
func (item *MonitoredItem) countLocked(refresh bool) int {
	n := 0
	for i := range item.events {
		if e := &item.events[i]; !e.overflow && (refresh || !e.refresh) {
			n++
		}
	}
	return n
}

// oldestLocked returns the index of the oldest real event in the queue of
// item, of an audit event of a request before authentication if unauth, and
// one of a ConditionRefresh only if refresh, -1 for none. Sub.evMu must be
// held.
func (item *MonitoredItem) oldestLocked(unauth, refresh bool) int {
	return slices.IndexFunc(item.events, func(e queuedEvent) bool {
		return !e.overflow && (!unauth || e.unauth()) && (refresh || !e.refresh)
	})
}

// newestUnauthLocked returns the index of the newest audit event of a request
// before authentication in the queue of item, -1 for none. Sub.evMu must be
// held.
func (item *MonitoredItem) newestUnauthLocked() int {
	for i := len(item.events) - 1; i >= 0; i-- {
		if e := item.events[i]; !e.overflow && e.unauth() {
			return i
		}
	}
	return -1
}

// newestLocked returns the index of the newest real event in the queue of item
// that is not one of a ConditionRefresh, -1 for none. Sub.evMu must be held.
func (item *MonitoredItem) newestLocked() int {
	for i := len(item.events) - 1; i >= 0; i-- {
		if e := &item.events[i]; !e.overflow && !e.refresh {
			return i
		}
	}
	return -1
}

// discardLocked discards the event at i of the queue of item, which is full,
// and counts an audit event as lost. s.evMu must be held.
func (s *Subscription) discardLocked(item *MonitoredItem, i int) {
	if item.events[i].isAudit() {
		s.limitHit(limSecurityEventLost)
	}
	item.removeLocked(i, 1)
}

// nextEventLocked returns the number of a new event of item, which has queued
// events from now on. s.evMu must be held.
func (s *Subscription) nextEventLocked(item *MonitoredItem) uint64 {
	s.evSeq++
	if s.evItems == nil {
		s.evItems = make(map[*MonitoredItem]struct{})
	}
	s.evItems[item] = struct{}{}
	return s.evSeq
}

// markerLocked reports whether the queue of item has an overflow event.
// Sub.evMu must be held.
func (item *MonitoredItem) markerLocked() bool {
	return slices.ContainsFunc(item.events, func(e queuedEvent) bool { return e.overflow })
}

// overflowLocked puts the overflow event into the queue of item: at its head
// with DiscardOldest, else at its end. s.evMu must be held.
func (s *Subscription) overflowLocked(item *MonitoredItem, seq uint64) {
	e := queuedEvent{seq: seq, ef: s.overflowEvent(item), overflow: true}
	e.weight = eventWeight(e.ef)
	at := len(item.events)
	if item.evDiscardOldest {
		at = 0
	}
	item.events = slices.Insert(item.events, at, e)
	s.chargeLocked(e.weight)
}

// loseEvent marks the place of an event that was not selected for item.
func (s *Subscription) loseEvent(item *MonitoredItem) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if item.evMode == eventsDiscarded || item.markerLocked() {
		return
	}
	seq := s.nextEventLocked(item)
	if item.evDiscardOldest && len(item.events) > 0 {
		seq = item.events[0].seq
	}
	s.overflowLocked(item, seq)
}

// overflowEvent builds the EventQueueOverflowEventType event of item with
// the fields its SelectClauses request. Its SourceNode is the Server object
// (Part 5 §6.4.33).
func (s *Subscription) overflowEvent(item *MonitoredItem) *ua.EventFieldList {
	s.countSub(func(c *subscriptionCounters) *atomic.Uint32 { return &c.eventOverflows })
	s.limitHit(limQueueOverflow)
	ev := &BaseEvent{
		EventID:    newEventID(),
		EventType:  ua.NewNumericNodeID(0, id.EventQueueOverflowEventType),
		SourceNode: ua.NewNumericNodeID(0, id.Server),
		SourceName: "Internal/EventQueueOverflow",
		Time:       time.Now(),
		Message:    ua.NewLocalizedText("Event queue overflow"),
		Severity:   1,
	}
	var srv *Server
	var clauses []*ua.SimpleAttributeOperand
	if s.srv != nil && s.srv.srv != nil && s.srv.srv.eventItems != nil {
		srv = s.srv.srv
		if emi := srv.eventItems.get(item.ID); emi != nil {
			clauses = emi.SelectClauses
		}
	}
	h := uint32(0)
	if item.Req != nil && item.Req.RequestedParameters != nil {
		h = item.Req.RequestedParameters.ClientHandle
	}
	return &ua.EventFieldList{ClientHandle: h, EventFields: srv.selectEventFields(ev, clauses)}
}

// queueLooseEvent queues an event that was sent to EventNotifyChannel
// directly, without an item. Such events are bounded by maxEventQueueSize,
// the oldest being discarded.
func (s *Subscription) queueLooseEvent(ef *ua.EventFieldList) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	s.evSeq++
	if len(s.looseEvents) >= int(maxEventQueueSize) {
		s.looseEvents = slices.Delete(s.looseEvents, 0, 1)
		s.limitHit(limQueueOverflow)
	}
	s.looseEvents = append(s.looseEvents, queuedEvent{seq: s.evSeq, ef: ef})
}

// pendingEvents reports whether events wait for a Publish that takes them.
func (s *Subscription) pendingEvents() bool {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if len(s.looseEvents) > 0 {
		return true
	}
	for it := range s.evItems {
		if it.reportableLocked() {
			return true
		}
	}
	return false
}

// dropEventQueue discards the queued events of item, which is being
// deleted, and those that follow.
func (s *Subscription) dropEventQueue(item *MonitoredItem) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	item.evMode = eventsDiscarded
	item.discardEventsLocked()
}

// takeEvents removes and returns the queued events of the subscription in
// the order they were queued, at most limit of them and as many as l has room
// for beside used bytes. more
// reports whether events are left (Part 4 §5.14.1.3 MoreNotifications). An
// event that the session may not receive any more is left out, as is one with
// Changes of a Node that it may not browse any more, and the values
// that it may not see any more are; sent has those it may.
func (s *Subscription) takeEvents(limit int, l messageLimits, used int) (out []*ua.EventFieldList, sent []sentItem, more bool) {
	taken, more := s.takeQueued(limit, l, used)
	for _, e := range taken {
		if e.event != nil {
			send, values := s.srv.srv.eventSendable(e.item, e.event)
			if !send {
				continue
			}
			if !values {
				e = e.withoutValues()
			}
			sent = append(sent, sentItem{item: e.item, event: e.event})
		}
		out = append(out, l.fit(e.ef))
	}
	return out, sent, more
}

// takeQueued takes the events of takeEvents from the queues.
func (s *Subscription) takeQueued(limit int, l messageLimits, used int) (out []queuedEvent, more bool) {
	s.evMu.Lock()
	defer s.evMu.Unlock()

	type ref struct {
		seq   uint64
		queue *[]queuedEvent
	}
	var all []ref
	add := func(q *[]queuedEvent) {
		for _, e := range *q {
			all = append(all, ref{seq: e.seq, queue: q})
		}
	}
	add(&s.looseEvents)
	for it := range s.evItems {
		if it.reportableLocked() {
			add(&it.events)
		}
	}
	if len(all) == 0 {
		return nil, false
	}
	slices.SortFunc(all, func(a, b ref) int {
		switch {
		case a.seq < b.seq:
			return -1
		case a.seq > b.seq:
			return 1
		}
		return 0
	})
	n := min(len(all), limit)
	// The events of one queue are in seq order, so the first n of all are
	// a prefix of every queue.
	taken := make(map[*[]queuedEvent]int)
	for _, r := range all[:n] {
		e := (*r.queue)[taken[r.queue]]
		if used = l.add(used, eventSize(e.ef)); used < 0 {
			break
		}
		s.chargeLocked(-e.weight)
		out = append(out, e)
		taken[r.queue]++
	}
	for q, k := range taken {
		rest := (*q)[k:]
		if len(rest) == 0 {
			*q = nil
		} else {
			*q = slices.Clone(rest)
		}
	}
	for it := range s.evItems {
		if len(it.events) == 0 {
			delete(s.evItems, it)
		}
	}
	return out, len(out) < len(all)
}
