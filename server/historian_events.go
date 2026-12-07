// SPDX-License-Identifier: MIT

package server

import (
	"encoding/hex"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// Compile-time checks for the event history interfaces on *Historian.
var (
	_ EventHistoryProvider = (*Historian)(nil)
	_ EventHistoryUpdater  = (*Historian)(nil)
	_ EventHistoryDeleter  = (*Historian)(nil)
)

// defaultHistoryMaxEvents is the event history capacity of a notifier when
// EnableEvents is given none.
const defaultHistoryMaxEvents = 1000

// after reports whether e comes after the key (t, seq) in time order.
func (e *storedEvent) after(t time.Time, seq uint64) bool {
	return e.time.After(t) || e.time.Equal(t) && e.seq > seq
}

// before reports whether e comes before the key (t, seq) in time order.
func (e *storedEvent) before(t time.Time, seq uint64) bool {
	return e.time.Before(t) || e.time.Equal(t) && e.seq < seq
}

// eventContinuation is the state of a continued event read: the read and
// the key of the last event returned. Continuing after the key, not at an
// index, keeps the pages consistent while events are stored, replaced or
// deleted in between: no event is returned twice and none that was there
// all the time is skipped.
type eventContinuation struct {
	notifierKey string
	startTime   time.Time
	endTime     time.Time
	numValues   uint32
	lastTime    time.Time
	lastSeq     uint64
}

// EnableEvents keeps the event history of notifier, at most maxEvents
// events (default 1000) and the bytes of SetMaxBytes; a full history drops its
// oldest events. The audit events that the server reports for requests of
// clients that have not authenticated take at most a quarter of it, and
// their summaries an eighth: they make room among themselves and never drop
// another event. Events reach
// the history when the notifier is a HistoricalEventNode of the server
// ([Server.EnableEventHistory]) or through RecordEvent.
func (h *Historian) EnableEvents(notifier *ua.NodeID, maxEvents int) {
	if maxEvents <= 0 {
		maxEvents = defaultHistoryMaxEvents
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.events == nil {
		h.events = make(map[string]*eventHistory)
	}
	h.events[notifier.String()] = &eventHistory{maxSize: maxEvents}
	delete(h.deleted, notifier.String())
}

// EventsEnabled reports whether the event history of notifier is kept.
func (h *Historian) EventsEnabled(notifier *ua.NodeID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.events[notifier.String()]
	return ok
}

// RecordEvent implements EventHistoryProvider. The event needs a Time to be
// stored; events of a notifier whose history is not kept are ignored.
func (h *Historian) RecordEvent(notifier *ua.NodeID, ev *HistoricalEvent) {
	_ = h.recordEvent(notifier, ev)
}

// recordEvent is RecordEvent, and reports false when the history of the
// notifier is kept and had no place for ev (eventHistory.makeRoomFor).
func (h *Historian) recordEvent(notifier *ua.NodeID, ev *HistoricalEvent) bool {
	if ev == nil {
		return true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	eh, ok := h.events[notifier.String()]
	if !ok {
		return true
	}
	return h.insertEventLocked(eh, ev) == ua.StatusOK
}

// insertEventLocked stores ev in eh in time order, behind every event of the
// same Time. A full history drops its oldest events, or returns why it does not
// store ev (eventHistory.makeRoom).
func (h *Historian) insertEventLocked(eh *eventHistory, ev *HistoricalEvent) ua.StatusCode {
	h.eventSeq++
	se := &storedEvent{ev: ev, time: ev.Time(), seq: h.eventSeq, id: string(ev.EventID()), size: eventMemory(ev), class: ev.class}
	st := eh.makeRoomFor(se, h.byteLimitLocked(eh.maxSize))
	if st == ua.StatusOK {
		eh.insert(se)
	}
	return st
}

// ReadEvents implements EventHistoryProvider.
//
// The range (Part 11 §6.5.2.2): with startTime before endTime the events
// from startTime (inclusive) to endTime (exclusive), oldest first; with
// startTime after endTime the events from startTime (inclusive) back to
// endTime (exclusive), newest first; with equal times the events of that
// Time. With only startTime the events from startTime on, oldest first;
// with only endTime the events up to endTime (inclusive), newest first. A
// continued read returns at most the numValues of the first one, and no more
// than its own.
func (h *Historian) ReadEvents(notifier *ua.NodeID, startTime, endTime time.Time, numValues uint32, match func(*HistoricalEvent) bool, continuationPoint []byte) ([]*HistoricalEvent, []byte, ua.StatusCode) {
	h.mu.Lock()
	nodeKey := notifier.String()
	var cont *eventContinuation
	if len(continuationPoint) > 0 {
		cpKey := hex.EncodeToString(continuationPoint)
		cont = h.eventCPs[cpKey]
		if cont == nil {
			h.mu.Unlock()
			return nil, nil, ua.StatusBadContinuationPointInvalid
		}
		delete(h.eventCPs, cpKey)
		if cont.notifierKey != nodeKey {
			// The continuation point of another notifier.
			h.mu.Unlock()
			return nil, nil, ua.StatusBadContinuationPointInvalid
		}
		startTime, endTime = cont.startTime, cont.endTime
		if n := cont.numValues; n > 0 && (numValues == 0 || n < numValues) {
			numValues = n
		}
	}
	eh, ok := h.events[nodeKey]
	if !ok {
		h.mu.Unlock()
		return nil, nil, ua.StatusBadHistoryOperationUnsupported
	}
	r := newEventRange(startTime, endTime)
	// The candidates are taken under the lock and filtered without it:
	// match evaluates the filter of the client, which may consult the
	// address space and the access controller.
	candidates := r.collect(eh.events, cont)
	h.mu.Unlock()

	var out []*HistoricalEvent
	var last *storedEvent
	more := false
	for _, se := range candidates {
		if match != nil && !match(se.ev) {
			continue
		}
		if numValues > 0 && uint32(len(out)) >= numValues {
			more = true
			break
		}
		out = append(out, se.ev)
		last = se
	}

	var cp []byte
	if more {
		cp = generateContinuationPoint()
		h.mu.Lock()
		if h.eventCPs == nil {
			h.eventCPs = make(map[string]*eventContinuation)
		}
		h.eventCPs[hex.EncodeToString(cp)] = &eventContinuation{
			notifierKey: nodeKey,
			startTime:   startTime,
			endTime:     endTime,
			numValues:   numValues,
			lastTime:    last.time,
			lastSeq:     last.seq,
		}
		h.mu.Unlock()
	}
	if len(out) == 0 {
		return nil, nil, ua.StatusGoodNoData
	}
	return out, cp, ua.StatusOK
}

// eventRange is the time range of an event, raw or modified read and its
// direction.
type eventRange struct {
	reverse bool
	// from is the inclusive bound the read starts at, to the bound it ends
	// at (exclusive; inclusive when exact is set). A zero time is no bound.
	from, to time.Time
	exact    bool
}

func newEventRange(startTime, endTime time.Time) eventRange {
	switch {
	case startTime.IsZero() && !endTime.IsZero():
		// Only endTime (with NumValuesPerNode): newest first, up to endTime.
		return eventRange{reverse: true, from: endTime}
	case !startTime.IsZero() && !endTime.IsZero() && startTime.After(endTime):
		return eventRange{reverse: true, from: startTime, to: endTime}
	default:
		return eventRange{from: startTime, to: endTime, exact: startTime.Equal(endTime)}
	}
}

// before reports whether a comes before b in the direction of the range.
func (r eventRange) before(a, b time.Time) bool {
	if r.reverse {
		return a.After(b)
	}
	return a.Before(b)
}

// in reports whether t lies in the range.
func (r eventRange) in(t time.Time) bool {
	if r.reverse {
		return (r.from.IsZero() || !t.After(r.from)) && (r.to.IsZero() || t.After(r.to))
	}
	if r.exact {
		return r.from.IsZero() || t.Equal(r.from)
	}
	return (r.from.IsZero() || !t.Before(r.from)) && (r.to.IsZero() || t.Before(r.to))
}

// collect returns the events of the range in read order, after the last
// event of a continued read.
func (r eventRange) collect(events []*storedEvent, cont *eventContinuation) []*storedEvent {
	var out []*storedEvent
	if r.reverse {
		for i := len(events) - 1; i >= 0; i-- {
			se := events[i]
			if cont != nil && !se.before(cont.lastTime, cont.lastSeq) {
				continue
			}
			if r.in(se.time) {
				out = append(out, se)
			}
		}
		return out
	}
	for _, se := range events {
		if cont != nil && !se.after(cont.lastTime, cont.lastSeq) {
			continue
		}
		if r.in(se.time) {
			out = append(out, se)
		}
	}
	return out
}

// UpdateEvents implements EventHistoryUpdater. A replaced event takes the
// fields given; EventId, EventType and Time not given are kept. An event
// older than those of a full history that would have to go is not inserted
// (Bad_OutOfRange, Part 11 §6.9.4.2), nor one that is larger than the history
// (Bad_OutOfMemory).
func (h *Historian) UpdateEvents(notifier *ua.NodeID, perform ua.PerformUpdateType, events []*HistoricalEvent) *ua.HistoryUpdateResult {
	ops := make([]ua.StatusCode, len(events))
	for i := 0; i == 0 || i < len(events); i += historyBatch {
		end := min(i+historyBatch, len(events))
		if !h.updateEventBatch(notifier.String(), perform, events[i:end], ops[i:end]) {
			return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
		}
	}
	return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK, OperationResults: ops}
}

// updateEventBatch is UpdateEvents for some of the events, without the lock
// between them; false if the notifier has no history.
func (h *Historian) updateEventBatch(key string, perform ua.PerformUpdateType, events []*HistoricalEvent, ops []ua.StatusCode) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	eh, ok := h.events[key]
	if !ok {
		return false
	}
	for i, ev := range events {
		if ev == nil {
			ops[i] = ua.StatusBadInvalidArgument
			continue
		}
		old := eh.find(ev.EventID())
		switch {
		case perform == ua.PerformUpdateTypeInsert && old != nil:
			ops[i] = ua.StatusBadEntryExists
		case perform == ua.PerformUpdateTypeReplace && old == nil:
			ops[i] = ua.StatusBadNoEntryExists
		case perform != ua.PerformUpdateTypeInsert && perform != ua.PerformUpdateTypeReplace && perform != ua.PerformUpdateTypeUpdate:
			ops[i] = ua.StatusBadInvalidArgument
		case old != nil:
			eh.remove(old)
			if ops[i] = h.insertEventLocked(eh, ev.replacing(old.ev, perform)); ops[i] == ua.StatusOK {
				ops[i] = ua.StatusGoodEntryReplaced
			} else {
				eh.insert(old)
			}
		default:
			if ops[i] = h.insertEventLocked(eh, ev); ops[i] == ua.StatusOK {
				ops[i] = ua.StatusGoodEntryInserted
			}
		}
	}
	return true
}

// DeleteEvents implements EventHistoryDeleter: it deletes every event with
// one of the EventIds (Part 11 §6.9.7.2). An EventId without an event is
// Bad_NoEntryExists, "no matching entry exists" (Part 11 §6.2.2 Table 25).
// When no event matches any of the EventIds, the node status is Bad_NoData
// (§6.9.7.2).
func (h *Historian) DeleteEvents(notifier *ua.NodeID, eventIDs [][]byte) *ua.HistoryUpdateResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	eh, ok := h.events[notifier.String()]
	if !ok {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}
	ops := make([]ua.StatusCode, len(eventIDs))
	deleted := make(map[*storedEvent]bool)
	for i, eventID := range eventIDs {
		ops[i] = ua.StatusBadNoEntryExists
		for se := eh.find(eventID); se != nil; se = eh.find(eventID) {
			eh.forget(se)
			deleted[se] = true
			ops[i] = ua.StatusOK
		}
	}
	eh.events = slices.DeleteFunc(eh.events, func(se *storedEvent) bool { return deleted[se] })
	status := ua.StatusOK
	if len(eventIDs) > 0 && len(deleted) == 0 {
		status = ua.StatusBadNoData
	}
	return &ua.HistoryUpdateResult{StatusCode: status, OperationResults: ops}
}
