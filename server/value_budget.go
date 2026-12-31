// SPDX-License-Identifier: MIT

package server

import (
	"reflect"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The data items take from the budgets of the event queues (event_budget.go):
// what they have queued, the last value they have sent or compare the next one
// with, and the raw values of an AggregateFilter. A value counts
// dataNotificationWeight and one more per eventWeightBytes of its memory.
//
//   - A queue without room overflows as one that is full does, and an aggregate
//     item drops its oldest raw values.
//   - A value for which there would be no room in an empty queue is
//     Bad_OutOfMemory, "Not enough memory to complete the operation" (Part 4
//     §7.38.2, Table 178); the item is sampled again after starvedRetry or its sampling
//     interval. A small one is always queued.

// dataNotificationWeight is what a queued value takes of the budgets beside its
// memory: the queues of the items that a session may have by default, full of
// numbers, fit.
const dataNotificationWeight = 2

// starvedRetry is the time after which an item whose value had no room is
// sampled again, at least.
const starvedRetry = time.Second

// WithMaxQueuedPerSession sets how much the queues of the event and data items
// of a session and the raw values of its AggregateFilters hold together, in
// fields: an event counts its fields, a value two, and either one more per 64
// bytes. A subscription has half of it. The queues overflow beyond it, as those
// that are full do; a value too large for what is left is Bad_OutOfMemory. Those
// of a durable subscription have as much more as DurableSubscriptions.MaxQueueSize
// is larger than 10000.
//
// The default is 4194304, 256 MiB of large values. Zero or a negative value
// selects the default.
func WithMaxQueuedPerSession(n int) Option {
	return func(s *serverConfig) error {
		s.maxQueuedPerSession = n
		return nil
	}
}

// queueBudget returns the budget of the queues of a session; that of a
// subscription is half of it. More than any memory is as much as that.
func (s *serverConfig) queueBudget() int64 {
	return min(int64(limitOrDefault(s.maxQueuedPerSession, maxSessionEventFields)), 1<<40)
}

// valueWeight is what dv takes of the budgets beside dataNotificationWeight.
func valueWeight(dv *ua.DataValue) int64 {
	if dv == nil {
		return 0
	}
	return variantWeight(dv.Value)
}

// variantWeight is valueWeight of a DataValue with the value x.
func variantWeight(x *ua.Variant) int64 {
	switch v := x.Value().(type) {
	case nil:
		return 0
	case float64, float32, int64, uint64, int32, uint32, int16, uint16, int8, uint8, bool:
		return 0 // no more than a word
	case string:
		return int64(len(v) / eventWeightBytes)
	}
	return int64(valueMemory(x.Value(), 0) / eventWeightBytes)
}

// valueMemory is about how many bytes of memory v, at depth in a value, has.
func valueMemory(v any, depth int) int {
	rv := reflect.ValueOf(v)
	switch {
	case v == nil:
		return 0
	case rv.Kind() == reflect.String:
		return rv.Len()
	case rv.Kind() == reflect.Slice && depth < maxValueDepth:
		t := rv.Type().Elem()
		n := rv.Len() * int(t.Size())
		if t.Kind() <= reflect.Float64 {
			return n
		}
		for i := range rv.Len() {
			n += valueMemory(rv.Index(i).Interface(), depth+1)
		}
		return n
	case rv.Kind() == reflect.Pointer:
		if rv.IsNil() {
			return 0
		}
		n := int(rv.Type().Elem().Size())
		if x, ok := v.(*ua.Variant); ok && depth < maxValueDepth {
			return n + valueMemory(x.Value(), depth+1)
		}
		return n + 2*valueSize(v, 0)
	}
	return int(rv.Type().Size())
}

// settle makes the budgets what the data item holds. Caller must hold s.Mu.
func (item *MonitoredItem) settle() {
	if item.Sub == nil {
		return
	}
	w := item.queueWeight + item.lastSentWeight
	if item.agg != nil {
		w += item.agg.weight
	}
	if item.hasLast && item.last.value != item.newestValue() {
		w += item.lastWeight
	}
	if w == item.charged {
		return
	}
	sess, _ := item.Sub.sessionChannel()
	item.Sub.evMu.Lock()
	defer item.Sub.evMu.Unlock()
	item.Sub.accountLocked(sess)
	item.Sub.chargeLocked(w - item.charged)
	item.charged = w
}

// newestValue returns the value the item queued last, or sent. Caller must hold
// s.Mu.
func (item *MonitoredItem) newestValue() *ua.Variant {
	n := item.lastSent
	if len(item.queue) > 0 {
		n = item.queue[len(item.queue)-1]
	}
	if n == nil || n.Value == nil {
		return nil
	}
	return n.Value.Value
}

// hasRoom reports whether the budgets have w left, and less that the item has
// freed. Caller must hold s.Mu.
func (item *MonitoredItem) hasRoom(w, freed int64) bool {
	if item.Sub == nil {
		return true // an item has a Subscription
	}
	item.settle()
	sess, _ := item.Sub.sessionChannel()
	item.Sub.evMu.Lock()
	defer item.Sub.evMu.Unlock()
	item.Sub.accountLocked(sess)
	return item.Sub.hasRoomLocked(w - freed)
}

// starves reports whether there is no room for dv, even with an empty queue.
// Caller must hold s.Mu.
func (item *MonitoredItem) starves(dv *ua.DataValue) bool {
	w := valueWeight(dv)
	return w > 0 && !item.hasRoom(dataNotificationWeight+w, item.queueWeight)
}

// starvedValue is what the item reports instead of dv.
func starvedValue(dv *ua.DataValue) *ua.DataValue {
	out := *dv
	out.Value = nil
	out.EncodingMask = out.EncodingMask&^ua.DataValueValue | ua.DataValueStatusCode
	out.Status = ua.StatusBadOutOfMemory
	return &out
}

// push queues n, whatever the size of the queue. Caller must hold s.Mu.
func (item *MonitoredItem) push(n *ua.MonitoredItemNotification) {
	item.queue = append(item.queue, n)
	item.queueWeight += dataNotificationWeight + valueWeight(n.Value)
}

// drop removes the n notifications at i of the queue. The weight of a value that
// the application changed meanwhile is another than it was: what is left of it
// goes with the last one. Caller must hold s.Mu.
func (item *MonitoredItem) drop(i, n int) {
	for _, x := range item.queue[i : i+n] {
		item.queueWeight -= dataNotificationWeight + valueWeight(x.Value)
	}
	rest := item.queue[n:]
	if i > 0 {
		rest = append(item.queue[:i], item.queue[i+n:]...)
		clear(item.queue[len(rest):])
	} else {
		clear(item.queue[:n])
	}
	if len(rest) == 0 {
		rest, item.queueWeight = item.queue[:0], 0
	}
	item.queue = rest
	item.queueWeight = max(item.queueWeight, 0)
}

// setLast makes last what the next sample is compared with. Caller must hold
// s.Mu.
func (item *MonitoredItem) setLast(last sampleState) {
	item.last, item.hasLast = last, true
	item.lastWeight = variantWeight(last.value)
	item.settle()
}

// forgetLast forgets what the next sample is compared with. Caller must hold
// s.Mu.
func (item *MonitoredItem) forgetLast() {
	item.last, item.hasLast, item.lastWeight = sampleState{}, false, 0
	item.settle()
}

// setLastSent makes n, or nothing, the last notification sent. Caller must hold
// s.Mu.
func (item *MonitoredItem) setLastSent(n *ua.MonitoredItemNotification) {
	item.lastSent, item.lastSentWeight = n, 0
	if n != nil {
		item.lastSentWeight = valueWeight(n.Value)
	}
	item.settle()
}

// clearQueue drops what the item has queued. Caller must hold s.Mu.
func (item *MonitoredItem) clearQueue() {
	item.drop(0, len(item.queue))
	item.settle()
}

// release gives back what the item holds: it is deleted. Caller must hold s.Mu.
func (item *MonitoredItem) release() {
	if item.agg != nil {
		item.agg.drop(len(item.agg.raw))
	}
	item.clearQueue()
	item.setLastSent(nil)
	item.forgetLast()
}

// record keeps a sample of an aggregate item, at the cost of the oldest ones
// when there is no room for it. Caller must hold s.Mu.
func (item *MonitoredItem) record(dv *ua.DataValue, now time.Time) {
	a := item.agg
	a.record(dv, now)
	for len(a.raw) > 0 && (len(a.raw) > 1 || valueWeight(a.raw[0]) > 0) && !item.hasRoom(0, 0) {
		a.lost = true
		a.drop(1)
	}
	item.settle()
}

// detached returns a copy of v that shares no array with the value it is a part
// of, which would stay in memory with it.
func detached(v *ua.Variant) *ua.Variant {
	if v.Value() == nil || reflect.TypeOf(v.Value()).Kind() != reflect.Slice {
		return v
	}
	return ua.MustVariant(cloneSlices(reflect.ValueOf(v.Value())).Interface())
}

// cloneSlices returns a copy of the slice rv and of the slices in it.
func cloneSlices(rv reflect.Value) reflect.Value {
	if rv.Kind() != reflect.Slice || rv.IsNil() {
		return rv
	}
	out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
	reflect.Copy(out, rv)
	if rv.Type().Elem().Kind() == reflect.Slice {
		for i := range rv.Len() {
			out.Index(i).Set(cloneSlices(rv.Index(i)))
		}
	}
	return out
}
