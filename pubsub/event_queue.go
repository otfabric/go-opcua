// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/ua"
)

// AuditEventSource is an [EventSource] that tells the audit events apart.
// The runtime calls SubscribeAuditEvents instead of SubscribeEvents, and
// keeps room for the audit events in the queue of the DataSetWriter (see
// [PubSub.PublishedEventsDropped]). The EventSource of a go-opcua server
// implements it.
type AuditEventSource interface {
	EventSource
	// SubscribeAuditEvents is SubscribeEvents with audit set for the audit
	// events the source reports; for a go-opcua server, the audits it
	// generates and those of ReportAuditEvent.
	SubscribeAuditEvents(ctx context.Context, events *ua.PublishedEventsDataType, deliver func(fields []*ua.Variant, audit bool)) (cancel func(), err error)
}

// subscribeEvents subscribes deliver to the events of es: with audit set by
// an AuditEventSource, never by another EventSource.
func subscribeEvents(ctx context.Context, es EventSource, events *ua.PublishedEventsDataType, deliver func(fields []*ua.Variant, audit bool)) (cancel func(), err error) {
	if aes, ok := es.(AuditEventSource); ok {
		return aes.SubscribeAuditEvents(ctx, events, deliver)
	}
	return es.SubscribeEvents(ctx, events, func(fields []*ua.Variant) { deliver(fields, false) })
}

// maxQueuedEvents is the number of events a DataSetWriter of
// PublishedEvents holds until its next publishing interval.
const maxQueuedEvents = 1000

// maxOrdinaryEvents is the part of maxQueuedEvents that events that are not
// audit events may take: the rest is the room of the audit events
// (OBS-R03).
const maxOrdinaryEvents = maxQueuedEvents * 3 / 4

// writerEvent is an event waiting in the queue of a DataSetWriter: the
// values of its SelectedFields.
type writerEvent struct {
	fields []*ua.Variant
	audit  bool
}

// queueEventLocked adds ev to the queue of w. A full queue loses its oldest
// event that is not an audit event, and an event that is not an audit event
// is never queued at the expense of an audit event, nor, with an
// AuditEventSource, past maxOrdinaryEvents; only an audit event in a queue
// of audit events loses the oldest audit event. Every loss is counted, the
// audit events apart. The loss of the oldest is a copy of the queue under
// p.mu, at most maxQueuedEvents entries. p.mu must be held.
func (p *PubSub) queueEventLocked(w *dataSetWriter, ev writerEvent) {
	full := len(w.events) >= maxQueuedEvents
	if !ev.audit && (full || w.evMarked && w.evOrdinary >= maxOrdinaryEvents) || ev.audit && full {
		i := w.oldestEvent(false)
		switch {
		case i >= 0:
		case ev.audit:
			i = w.oldestEvent(true)
		default:
			// Only audit events are queued: the new event is lost.
			p.evDropped.Add(1)
			return
		}
		p.evDropped.Add(1)
		if w.removeEvent(i) {
			p.evAuditDropped.Add(1)
		}
	}
	w.events = append(w.events, ev)
	if !ev.audit {
		w.evOrdinary++
	}
}

// oldestEvent returns the index of the oldest queued event that is an audit
// event if audit, else of one that is not; -1 for none.
func (w *dataSetWriter) oldestEvent(audit bool) int {
	for i, e := range w.events {
		if e.audit == audit {
			return i
		}
	}
	return -1
}

// removeEvent removes the queued event at i and reports whether it was an
// audit event.
func (w *dataSetWriter) removeEvent(i int) bool {
	audit := w.events[i].audit
	if !audit {
		w.evOrdinary--
	}
	w.events = slices.Delete(w.events, i, i+1)
	return audit
}

// takeEvents removes and returns the n oldest queued events of w.
func (w *dataSetWriter) takeEvents(n int) []writerEvent {
	out := w.events[:n:n]
	for _, e := range out {
		if !e.audit {
			w.evOrdinary--
		}
	}
	w.events = w.events[n:]
	return out
}

// clearEvents drops the queued events of w when it stops or starts again;
// they are not losses of a running writer.
func (w *dataSetWriter) clearEvents() {
	w.events = nil
	w.evOrdinary = 0
}

// PublishedEventsDropped returns the number of events of PublishedEvents
// that a DataSetWriter lost because its queue was full (1000 events until
// the next publishing interval). PublishedAuditEventsDropped is the part of
// it that were audit events.
//
// An [AuditEventSource] tells the audit events apart: events that are not
// audit events take at most three quarters of the queue, and a full queue
// loses its oldest event that is not an audit event, so that a flood of
// ordinary events never takes the room of the audit events. With another
// EventSource every event is ordinary and the queue holds 1000 of them, as
// before.
func (p *PubSub) PublishedEventsDropped() uint64 { return p.evDropped.Load() }

// PublishedAuditEventsDropped returns the number of audit events among
// PublishedEventsDropped.
func (p *PubSub) PublishedAuditEventsDropped() uint64 { return p.evAuditDropped.Load() }
