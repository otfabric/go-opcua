// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"sort"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// What the histories of a Historian hold in bytes, beside their number of
// samples and events.

// DefaultHistoryMaxBytes is the memory of the values of one history of a
// [Historian] without [Historian.SetMaxBytes]: 16 MiB, or 64 bytes for each
// value that its EnableNode or EnableEvents asked for if that is more.
const DefaultHistoryMaxBytes = 16 << 20

// historyBytesPerValue is what each value of a large history has by default.
const historyBytesPerValue = 64

// historyBatch is how many values or events of a HistoryUpdate are stored
// before others get their turn.
const historyBatch = 256

// SetMaxBytes sets how many bytes of memory the values of one history take: of
// the samples of a node, of their modifications, of its Annotations, and of the
// events of a notifier, each about. A history beyond it drops its oldest entries,
// as one that has as many as its EnableNode or EnableEvents asked for; a value
// that is larger than all of it is not stored, which a HistoryUpdate answers
// with Bad_OutOfMemory. It applies from the next value on. Zero or a negative
// value selects the default, see [DefaultHistoryMaxBytes].
func (h *Historian) SetMaxBytes(n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.maxBytes = n
}

// byteLimitLocked is the limit of a history of n values. Caller holds h.mu.
func (h *Historian) byteLimitLocked(n int) int64 {
	if h.maxBytes > 0 {
		return int64(h.maxBytes)
	}
	return max(DefaultHistoryMaxBytes, int64(n)*historyBytesPerValue)
}

// sampleSize is about how many bytes the value of dv has.
func sampleSize(dv *ua.DataValue) int64 {
	if dv.Value == nil {
		return 0
	}
	return int64(valueMemory(dv.Value.Value(), 0))
}

// nodeHistory are the samples or the Annotations of a node, in the order of
// their SourceTimestamps. sizes[i] is the size of samples[i], bytes their sum.
type nodeHistory struct {
	samples []*ua.DataValue
	sizes   []int64
	bytes   int64
	maxSize int
}

// evictions returns how many of the oldest samples, all before ts, have to go for
// added bytes and n samples more; false if there are not enough of them.
func (nh *nodeHistory) evictions(ts time.Time, added int64, n int, limit int64) (int, bool) {
	over, bytes := len(nh.samples)+n-nh.maxSize, nh.bytes+added-limit
	i := 0
	for ; over > i || bytes > 0; i++ {
		if i == len(nh.samples) || !nh.samples[i].SourceTimestamp.Before(ts) {
			return 0, false
		}
		bytes -= nh.sizes[i]
	}
	return i, true
}

// dropOldest drops the n oldest samples.
func (nh *nodeHistory) dropOldest(n int) {
	for _, s := range nh.sizes[:n] {
		nh.bytes -= s
	}
	clear(nh.samples[:n])
	nh.samples, nh.sizes = nh.samples[n:], nh.sizes[n:]
}

// add adds dv behind the samples of its time.
func (nh *nodeHistory) add(dv *ua.DataValue) {
	ts := dv.SourceTimestamp
	i := sort.Search(len(nh.samples), func(i int) bool { return nh.samples[i].SourceTimestamp.After(ts) })
	size := sampleSize(dv)
	nh.samples, nh.sizes = slices.Insert(nh.samples, i, dv), slices.Insert(nh.sizes, i, size)
	nh.bytes += size
}

// store adds the value dv of a client, or replaces the sample at i if it is not
// negative, and returns the status: "If the Time does not fall within range that
// can be stored then the related operationResults entry shall indicate
// Bad_OutOfRange" (Part 11 §6.9.2.2, §6.9.2.4).
func (nh *nodeHistory) store(i int, dv *ua.DataValue, limit int64) ua.StatusCode {
	size, n := sampleSize(dv), 1
	if size > limit {
		return ua.StatusBadOutOfMemory
	}
	added := size
	if i >= 0 {
		added, n = size-nh.sizes[i], 0
	}
	drop, ok := nh.evictions(dv.SourceTimestamp, added, n, limit)
	if !ok {
		return ua.StatusBadOutOfRange
	}
	nh.dropOldest(drop)
	if i < 0 {
		nh.add(dv)
		return ua.StatusOK
	}
	i -= drop
	nh.samples[i], nh.sizes[i] = dv, size
	nh.bytes += added
	return ua.StatusOK
}

// record adds the sample dv of the application; the oldest make room for it,
// whatever its time.
func (nh *nodeHistory) record(dv *ua.DataValue, limit int64) {
	size := sampleSize(dv)
	if size > limit {
		return
	}
	for len(nh.samples) > 0 && (len(nh.samples) >= nh.maxSize || nh.bytes+size > limit) {
		nh.dropOldest(1)
	}
	nh.add(dv)
}

// deleteFunc deletes the samples that del accepts, and returns how many.
func (nh *nodeHistory) deleteFunc(del func(*ua.DataValue) bool) int {
	n, sizes := len(nh.samples), nh.sizes[:0]
	i := -1
	nh.samples = slices.DeleteFunc(nh.samples, func(dv *ua.DataValue) bool {
		i++
		if del(dv) {
			nh.bytes -= nh.sizes[i]
			return true
		}
		sizes = append(sizes, nh.sizes[i])
		return false
	})
	nh.sizes = sizes
	return n - len(nh.samples)
}

// modificationLog are the modifications of a node in the order they were made.
type modificationLog struct {
	mods  []historyModification
	bytes int64
}

// add adds m; the oldest go beyond n modifications or limit bytes.
func (l *modificationLog) add(m historyModification, n int, limit int64) {
	m.size = sampleSize(m.value)
	l.mods, l.bytes = append(l.mods, m), l.bytes+m.size
	drop := 0
	for ; len(l.mods)-drop > n || l.bytes > limit; drop++ {
		l.bytes -= l.mods[drop].size
	}
	clear(l.mods[:drop])
	l.mods = l.mods[drop:]
}

// deleteFunc deletes the modifications of the values that del accepts, and
// returns how many.
func (l *modificationLog) deleteFunc(del func(*ua.DataValue) bool) int {
	if l == nil {
		return 0
	}
	n := len(l.mods)
	l.mods = slices.DeleteFunc(l.mods, func(m historyModification) bool {
		if !del(m.value) {
			return false
		}
		l.bytes -= m.size
		return true
	})
	return n - len(l.mods)
}

// list returns the modifications.
func (l *modificationLog) list() []historyModification {
	if l == nil {
		return nil
	}
	return l.mods
}

// eventHistory is the event history of one notifier: the events ordered by
// Time, events of the same Time in the order they were stored. byID has them by
// their EventId, bytes is the sum of their sizes.
type eventHistory struct {
	events  []*storedEvent
	byID    map[string][]*storedEvent
	bytes   int64
	maxSize int
	// classes counts the events of each class (eventClass).
	classes [numEventClasses]int
}

// storedEvent is an event of an eventHistory with its ordering key, its EventId
// and its size.
type storedEvent struct {
	ev    *HistoricalEvent
	time  time.Time
	seq   uint64
	id    string
	size  int64
	class eventClass
}

// eventMemory is about how many bytes ev has.
func eventMemory(ev *HistoricalEvent) int64 {
	n := int64(0)
	for name, v := range ev.Fields {
		n += int64(len(name))
		if v != nil {
			n += int64(valueMemory(v.Value(), 0))
		}
	}
	return n
}

// index returns the place of se, or where it would be.
func (eh *eventHistory) index(se *storedEvent) int {
	return sort.Search(len(eh.events), func(i int) bool { return !eh.events[i].before(se.time, se.seq) })
}

// find returns the first event with the EventId id, nil if there is none.
func (eh *eventHistory) find(id []byte) *storedEvent {
	if len(id) == 0 {
		return nil
	}
	var first *storedEvent
	for _, se := range eh.byID[string(id)] {
		if first == nil || se.before(first.time, first.seq) {
			first = se
		}
	}
	return first
}

// insert adds se in its place.
func (eh *eventHistory) insert(se *storedEvent) {
	eh.events = slices.Insert(eh.events, eh.index(se), se)
	eh.bytes += se.size
	eh.classes[se.class]++
	if se.id == "" {
		return
	}
	if eh.byID == nil {
		eh.byID = make(map[string][]*storedEvent)
	}
	eh.byID[se.id] = append(eh.byID[se.id], se)
}

// forget takes se out of what the history counts and finds; it is still among
// the events.
func (eh *eventHistory) forget(se *storedEvent) {
	eh.bytes -= se.size
	eh.classes[se.class]--
	if se.id == "" {
		return
	}
	left := slices.DeleteFunc(eh.byID[se.id], func(o *storedEvent) bool { return o == se })
	if eh.byID[se.id] = left; len(left) == 0 {
		delete(eh.byID, se.id)
	}
}

// remove removes se.
func (eh *eventHistory) remove(se *storedEvent) {
	eh.forget(se)
	i := eh.index(se)
	eh.events = slices.Delete(eh.events, i, i+1)
}

// makeRoom drops the oldest events for se, and returns why it cannot be stored:
// Bad_OutOfMemory for one larger than the history, Bad_OutOfRange for one older
// than those that would have to go.
func (eh *eventHistory) makeRoom(se *storedEvent, limit int64) ua.StatusCode {
	if se.size > limit {
		return ua.StatusBadOutOfMemory
	}
	over, bytes := len(eh.events)+1-eh.maxSize, eh.bytes+se.size-limit
	n := 0
	for ; over > n || bytes > 0; n++ {
		if n == len(eh.events) || se.time.Before(eh.events[n].time) {
			return ua.StatusBadOutOfRange
		}
		bytes -= eh.events[n].size
	}
	for _, old := range eh.events[:n] {
		eh.forget(old)
	}
	clear(eh.events[:n])
	eh.events = eh.events[n:]
	return ua.StatusOK
}

// classQuota returns how many events of class c a history of maxSize events
// keeps at most, 0 for no quota of its own: the audit events of requests
// before authentication a quarter, their summaries an eighth. They make room
// among their own class only, so that they never displace another event.
func classQuota(c eventClass, maxSize int) int {
	switch c {
	case classUnauth:
		return max(1, maxSize/4)
	case classSummary:
		return max(1, maxSize/8)
	case classOrdinary, classAudit, numEventClasses:
	}
	return 0
}

// makeRoomFor is makeRoom for se of any class: an event of a class with a
// quota (classQuota) makes room by dropping the oldest events of its class
// only, and is not stored, Bad_OutOfRange, if that is not enough.
func (eh *eventHistory) makeRoomFor(se *storedEvent, limit int64) ua.StatusCode {
	quota := classQuota(se.class, eh.maxSize)
	if quota == 0 {
		return eh.makeRoom(se, limit)
	}
	if se.size > limit {
		return ua.StatusBadOutOfMemory
	}
	for eh.classes[se.class] >= quota || len(eh.events) >= eh.maxSize || eh.bytes+se.size > limit {
		i := slices.IndexFunc(eh.events, func(o *storedEvent) bool { return o.class == se.class })
		if i < 0 || se.time.Before(eh.events[i].time) {
			return ua.StatusBadOutOfRange
		}
		eh.forget(eh.events[i])
		eh.events = slices.Delete(eh.events, i, i+1)
	}
	return ua.StatusOK
}
