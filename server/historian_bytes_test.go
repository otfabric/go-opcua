// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

func bigValue(base time.Time, sec float64, n int) *ua.DataValue {
	dv := updValue(base, sec, 0)
	dv.Value = ua.MustVariant(strings.Repeat("a", n))
	return dv
}

// checkBytes checks what the history of n holds.
func checkBytes(t *testing.T, h *Historian, n *ua.NodeID) {
	t.Helper()
	for _, nh := range []*nodeHistory{h.stores[n.String()], h.annotations[n.String()]} {
		if nh == nil {
			continue
		}
		require.Len(t, nh.sizes, len(nh.samples))
		sum := int64(0)
		for i, dv := range nh.samples {
			require.Equal(t, sampleSize(dv), nh.sizes[i])
			sum += nh.sizes[i]
		}
		require.Equal(t, sum, nh.bytes)
	}
	sum := int64(0)
	for _, m := range h.modifications[n.String()].list() {
		sum += sampleSize(m.value)
	}
	if log := h.modifications[n.String()]; log != nil {
		require.Equal(t, sum, log.bytes)
	}
}

// TestHistorian_MaxBytes: a history has as many bytes as SetMaxBytes lets it,
// whatever the number of its values.
func TestHistorian_MaxBytes(t *testing.T) {
	h, n, base := updHistory(1000, 0)
	h.SetMaxBytes(1000)
	update := func(perform ua.PerformUpdateType, values ...*ua.DataValue) []ua.StatusCode {
		t.Helper()
		out := h.UpdateData(n, perform, values).OperationResults
		checkBytes(t, h, n)
		require.LessOrEqual(t, h.stores[n.String()].bytes, int64(1000))
		return out
	}
	times := func() (out []float64) {
		for _, dv := range h.stores[n.String()].samples {
			out = append(out, dv.SourceTimestamp.Sub(base).Seconds())
		}
		return out
	}
	for i := range 10 {
		require.Equal(t, []ua.StatusCode{ua.StatusOK}, update(ua.PerformUpdateTypeInsert, bigValue(base, float64(i), 300)))
	}
	require.Equal(t, []float64{7, 8, 9}, times(), "the oldest are dropped")
	require.Len(t, h.modifications[n.String()].list(), 3)

	// Nothing is dropped for one that cannot be stored.
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange, ua.StatusBadOutOfMemory, ua.StatusBadOutOfMemory},
		update(ua.PerformUpdateTypeUpdate, bigValue(base, 6, 300), bigValue(base, 20, 1001), bigValue(base, 9, 1001)))
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange}, update(ua.PerformUpdateTypeInsert, bigValue(base, 7.5, 800)))
	require.Equal(t, []float64{7, 8, 9}, times())

	// Replace.
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadOutOfRange, ua.StatusGoodEntryReplaced}, append(
		update(ua.PerformUpdateTypeReplace, bigValue(base, 9, 600), bigValue(base, 8, 900)),
		update(ua.PerformUpdateTypeUpdate, bigValue(base, 8, 10))...))
	require.Equal(t, []float64{8, 9}, times())

	// The application.
	h.RecordValue(n, bigValue(base, 8.5, 400))
	require.Equal(t, []float64{8.5, 9}, times(), "in the order of their times")
	h.RecordValue(n, bigValue(base, 10, 1001))
	require.Equal(t, []float64{8.5, 9}, times())
	h.RecordValue(n, &ua.DataValue{SourceTimestamp: base.Add(11 * time.Second)})
	require.Equal(t, []float64{8.5, 9, 11}, times())
	checkBytes(t, h, n)

	// What is deleted makes room.
	h.DeleteAtTime(n, []time.Time{base.Add(9 * time.Second)})
	checkBytes(t, h, n)
	h.DeleteRawModified(n, false, base, base.Add(9*time.Second))
	checkBytes(t, h, n)
	h.DeleteRawModified(n, true, base, base.Add(time.Hour))
	checkBytes(t, h, n)
	require.Empty(t, h.modifications[n.String()].list())

	h.SetMaxBytes(0)
	require.EqualValues(t, DefaultHistoryMaxBytes, h.byteLimitLocked(1000))
	require.EqualValues(t, 64_000_000, h.byteLimitLocked(1_000_000))
}

// TestHistorian_MaxBytes_Annotations: the Annotations of a node have their own.
func TestHistorian_MaxBytes_Annotations(t *testing.T) {
	h, n, base := updHistory(1000, 0)
	h.SetMaxBytes(10_000)
	ann := func(sec, size int) *ua.DataValue {
		return annotationValue(&ua.Annotation{Message: strings.Repeat("a", size)}, base.Add(time.Duration(sec)*time.Second))
	}
	update := func(perform ua.PerformUpdateType, values ...*ua.DataValue) []ua.StatusCode {
		out := h.UpdateAnnotations(n, perform, values).OperationResults
		checkBytes(t, h, n)
		require.LessOrEqual(t, h.annotations[n.String()].bytes, int64(10_000))
		return out
	}
	for i := range 20 {
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, update(ua.PerformUpdateTypeInsert, ann(i, 1000)))
	}
	left := len(h.annotations[n.String()].samples)
	require.Less(t, left, 10)
	require.Positive(t, left)
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange, ua.StatusBadOutOfMemory, ua.StatusBadOutOfMemory, ua.StatusOK},
		append(update(ua.PerformUpdateTypeUpdate, ann(0, 1000), ann(30, 20_000), ann(19, 20_000)), update(ua.PerformUpdateTypeRemove, ann(19, 0))...))
	require.Len(t, h.annotations[n.String()].samples, left-1)
}

// TestHistorian_MaxBytes_Events: so have the events of a notifier.
func TestHistorian_MaxBytes_Events(t *testing.T) {
	h, n := NewHistorian(), ua.NewStringNodeID(1, "Notifier")
	h.EnableEvents(n, 100)
	h.SetMaxBytes(3000)
	eh := h.events[n.String()]
	event := func(name string, sec, size int) *HistoricalEvent {
		ev := hev(name, evAt(sec), 1)
		ev.Fields["Message"] = ua.MustVariant(strings.Repeat("a", size))
		return ev
	}
	check := func() {
		t.Helper()
		sum, ids := int64(0), 0
		for i, se := range eh.events {
			sum += se.size
			require.Equal(t, i, eh.index(se))
			if se.id != "" {
				require.Contains(t, eh.byID[se.id], se)
				ids++
			}
		}
		n := 0
		for _, l := range eh.byID {
			n += len(l)
		}
		require.Equal(t, ids, n)
		require.Equal(t, sum, eh.bytes)
		require.LessOrEqual(t, sum, int64(3000))
	}
	update := func(perform ua.PerformUpdateType, events ...*HistoricalEvent) []ua.StatusCode {
		t.Helper()
		out := h.UpdateEvents(n, perform, events).OperationResults
		check()
		return out
	}
	for i := range 10 {
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, update(ua.PerformUpdateTypeInsert, event(fmt.Sprint(i), i, 800)))
	}
	require.Len(t, eh.events, 3)
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange, ua.StatusBadOutOfMemory, ua.StatusBadOutOfMemory},
		update(ua.PerformUpdateTypeUpdate, event("x", 1, 800), event("y", 20, 4000), event("9", 9, 4000)))
	require.Len(t, eh.events, 3, "an event that is not replaced stays")
	require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, update(ua.PerformUpdateTypeUpdate, event("9", 9, 1600)))
	require.Len(t, eh.events, 2)

	// Events of the application, of the same EventId and without any.
	h.RecordEvent(n, event("9", 8, 10))
	anonymous := event("", 8, 10)
	delete(anonymous.Fields, "EventId")
	anonymous.Fields["Other"] = nil
	h.RecordEvent(n, anonymous)
	check()
	require.Equal(t, evAt(8), eh.find([]byte("9")).time, "the first of them")
	res := h.DeleteEvents(n, [][]byte{[]byte("9"), []byte("9"), nil})
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNoEntryExists, ua.StatusBadNoEntryExists}, res.OperationResults)
	check()
	for i := 20; i < 30; i++ {
		h.RecordEvent(n, event("z", i, 1200))
	}
	check()
	require.Len(t, eh.events, 2)
}

// TestHistorian_UpdateBatches: a HistoryUpdate of many values leaves the
// Historian to others between them, with the results of all.
func TestHistorian_UpdateBatches(t *testing.T) {
	const size = 2*historyBatch + 5
	h, n, base := updHistory(size, 0)
	values := make([]*ua.DataValue, size)
	for i := range values {
		values[i] = updValue(base, float64(size-i), 1)
	}
	res := h.UpdateData(n, ua.PerformUpdateTypeInsert, values)
	require.Len(t, res.OperationResults, size)
	for _, st := range res.OperationResults {
		require.Equal(t, ua.StatusOK, st)
	}
	require.Len(t, h.stores[n.String()].samples, size)
	require.Empty(t, h.UpdateData(n, ua.PerformUpdateTypeInsert, nil).OperationResults)
	require.Empty(t, h.UpdateAnnotations(n, ua.PerformUpdateTypeInsert, nil).OperationResults)

	h.EnableEvents(n, size)
	events := make([]*HistoricalEvent, size)
	for i := range events {
		events[i] = hev(fmt.Sprint(i), evAt(i), 1)
	}
	require.Len(t, h.UpdateEvents(n, ua.PerformUpdateTypeInsert, events).OperationResults, size)
	require.Len(t, h.events[n.String()].events, size)
}
