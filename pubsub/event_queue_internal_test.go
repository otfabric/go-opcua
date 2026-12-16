// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestWriterEventQueueReserve: OBS-R03. A flood of events that are not
// audit events takes at most three quarters of the queue of a DataSetWriter;
// the audit events take the rest, a full queue loses its oldest ordinary
// event first, and the losses of audit events are counted apart.
func TestWriterEventQueueReserve(t *testing.T) {
	p := &PubSub{}
	w := &dataSetWriter{evMarked: true}
	ordinary := writerEvent{fields: []*ua.Variant{ua.MustVariant(int32(1))}}
	audit := writerEvent{fields: []*ua.Variant{ua.MustVariant(int32(2))}, audit: true}
	for range maxQueuedEvents {
		p.queueEventLocked(w, ordinary)
	}
	require.Len(t, w.events, maxOrdinaryEvents)
	require.EqualValues(t, maxQueuedEvents-maxOrdinaryEvents, p.PublishedEventsDropped())
	for range maxQueuedEvents - maxOrdinaryEvents {
		p.queueEventLocked(w, audit)
	}
	require.Len(t, w.events, maxQueuedEvents)
	require.Zero(t, p.PublishedAuditEventsDropped())

	// Full: an audit event takes the place of the oldest ordinary one.
	p.queueEventLocked(w, audit)
	require.Len(t, w.events, maxQueuedEvents)
	require.Equal(t, maxOrdinaryEvents-1, w.evOrdinary)
	require.Zero(t, p.PublishedAuditEventsDropped())

	// The publisher takes the oldest; the count of ordinary events follows.
	taken := w.takeEvents(maxOrdinaryEvents - 1)
	require.False(t, taken[0].audit)
	require.Zero(t, w.evOrdinary)

	// A queue of audit events only: an ordinary event is lost, an audit
	// event loses the oldest audit event.
	for len(w.events) < maxQueuedEvents {
		p.queueEventLocked(w, audit)
	}
	dropped := p.PublishedEventsDropped()
	p.queueEventLocked(w, ordinary)
	require.Equal(t, dropped+1, p.PublishedEventsDropped())
	require.Zero(t, p.PublishedAuditEventsDropped())
	p.queueEventLocked(w, audit)
	require.EqualValues(t, 1, p.PublishedAuditEventsDropped())
	require.Len(t, w.events, maxQueuedEvents)

	w.clearEvents()
	require.Empty(t, w.events)
	require.Zero(t, w.evOrdinary)

	// Without an AuditEventSource every event is ordinary and takes the
	// whole queue, as before; a full queue loses its oldest.
	plain := &dataSetWriter{}
	dropped = p.PublishedEventsDropped()
	for range maxQueuedEvents + 1 {
		p.queueEventLocked(plain, ordinary)
	}
	require.Len(t, plain.events, maxQueuedEvents)
	require.Equal(t, dropped+1, p.PublishedEventsDropped())
}
