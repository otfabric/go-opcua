// SPDX-License-Identifier: MIT

package server

import "time"

// dueQueue holds the data items whose next sample was postponed to the end of
// their sampling interval (monitored_item_filter.go), by the time they are due.
//
// Items that were sampled together with the same interval are due together. They
// share a dueGroup, and the groups are a binary heap: what is due is found
// without looking at the others, and most items join or leave a group without a
// change of the heap. The zero value is an empty queue. It is guarded by
// MonitoredItemService.Mu.
type dueQueue struct {
	heap []dueEntry
	n    int
	// short is how many of the items have a sampling interval below
	// minSlackInterval.
	short int
	// start is the time that dueEntry.key counts from.
	start time.Time
	// last is the group that an item joined last, nil when it is gone: the
	// next item is often due at the same time.
	last *dueGroup
	free []*dueGroup
}

// dueEntry is a group in the heap, with the time it is due in nanoseconds from
// dueQueue.start.
type dueEntry struct {
	key int64
	g   *dueGroup
}

// dueGroup are the items that are due at the same time. It is never empty while
// it is in the heap.
type dueGroup struct {
	at    time.Time
	pos   int // in the heap
	items []*MonitoredItem
	few   [3]*MonitoredItem // the first array of items
}

// What the queue keeps of the groups that are gone for the next ones.
const (
	maxFreeDueGroups = 4096
	maxFreeDueItems  = 1024
)

// len returns the number of items in the queue.
func (q *dueQueue) len() int { return q.n }

// has reports whether item is in the queue.
func (q *dueQueue) has(item *MonitoredItem) bool { return item.dueIn != nil }

// next returns when the first item is due, the zero time for an empty queue.
func (q *dueQueue) next() time.Time {
	if len(q.heap) == 0 {
		return time.Time{}
	}
	return q.heap[0].g.at
}

// add puts item, which is not in the queue, in it, due at at.
func (q *dueQueue) add(item *MonitoredItem, at time.Time) {
	g := q.last
	if g == nil || !g.at.Equal(at) {
		g = q.group(at)
		q.last = g
	}
	item.dueIn, item.dueSlot, item.sampleDue = g, len(g.items), at
	g.items = append(g.items, item)
	q.n++
	if item.dueShort = item.samplingInterval < minSlackInterval; item.dueShort {
		q.short++
	}
}

// key returns at as a dueEntry.key.
func (q *dueQueue) key(at time.Time) int64 { return int64(at.Sub(q.start)) }

// group puts an empty group for at in the heap.
func (q *dueQueue) group(at time.Time) *dueGroup {
	var g *dueGroup
	if n := len(q.free); n > 0 {
		g, q.free[n-1] = q.free[n-1], nil
		q.free = q.free[:n-1]
	} else {
		g = &dueGroup{}
		g.items = g.few[:0]
	}
	if q.start.IsZero() {
		q.start = at
	}
	g.at, g.pos = at, len(q.heap)
	q.heap = append(q.heap, dueEntry{key: q.key(at), g: g})
	q.up(g.pos)
	return g
}

// remove takes item out of the queue, if it is in it.
func (q *dueQueue) remove(item *MonitoredItem) {
	item.sampleDue = time.Time{}
	g := item.dueIn
	if g == nil {
		return
	}
	end := len(g.items) - 1
	moved := g.items[end]
	g.items[item.dueSlot], moved.dueSlot = moved, item.dueSlot
	g.items[end] = nil
	g.items = g.items[:end]
	item.dueIn = nil
	q.n--
	if item.dueShort {
		q.short--
	}
	if end == 0 {
		q.drop(g)
	}
}

// move makes item, which is in the queue, due at at.
func (q *dueQueue) move(item *MonitoredItem, at time.Time) {
	q.remove(item)
	q.add(item, at)
}

// take takes an item that is due at now out of the queue, nil if there is none.
func (q *dueQueue) take(now time.Time) *MonitoredItem {
	if len(q.heap) == 0 || q.heap[0].key > q.key(now) {
		return nil
	}
	g := q.heap[0].g
	item := g.items[len(g.items)-1]
	q.remove(item)
	return item
}

// drop takes the group g, which is empty, out of the heap.
func (q *dueQueue) drop(g *dueGroup) {
	i, end := g.pos, len(q.heap)-1
	last := q.heap[end]
	q.heap[end] = dueEntry{}
	q.heap = q.heap[:end]
	if i < end {
		q.set(i, last)
		q.down(i)
		q.up(i)
	}
	if q.last == g {
		q.last = nil
	}
	if len(q.free) < maxFreeDueGroups && cap(g.items) <= maxFreeDueItems {
		q.free = append(q.free, g)
	}
}

// set puts e at i.
func (q *dueQueue) set(i int, e dueEntry) {
	q.heap[i] = e
	e.g.pos = i
}

// up moves the entry at i up to its place.
func (q *dueQueue) up(i int) {
	e := q.heap[i]
	for i > 0 {
		parent := (i - 1) / 2
		if e.key >= q.heap[parent].key {
			break
		}
		q.set(i, q.heap[parent])
		i = parent
	}
	q.set(i, e)
}

// down moves the entry at i down to its place.
func (q *dueQueue) down(i int) {
	e := q.heap[i]
	for {
		c := 2*i + 1
		if c >= len(q.heap) {
			break
		}
		if c+1 < len(q.heap) && q.heap[c+1].key < q.heap[c].key {
			c++
		}
		if e.key <= q.heap[c].key {
			break
		}
		q.set(i, q.heap[c])
		i = c
	}
	q.set(i, e)
}
