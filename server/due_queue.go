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
	heap []*dueGroup
	n    int
	// last is the group that an item joined last, nil when it is gone: the
	// next item is often due at the same time.
	last *dueGroup
	free []*dueGroup
}

// dueGroup are the items that are due at the same time. It is never empty while
// it is in the heap.
type dueGroup struct {
	at    time.Time
	pos   int // in the heap
	items []*MonitoredItem
}

// What the queue keeps of the groups that are gone for the next ones.
const (
	maxFreeDueGroups = 1024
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
	return q.heap[0].at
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
}

// group puts an empty group for at in the heap.
func (q *dueQueue) group(at time.Time) *dueGroup {
	g := &dueGroup{}
	if n := len(q.free); n > 0 {
		g, q.free[n-1] = q.free[n-1], nil
		q.free = q.free[:n-1]
	}
	g.at, g.pos = at, len(q.heap)
	q.heap = append(q.heap, g)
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
	if len(q.heap) == 0 || q.heap[0].at.After(now) {
		return nil
	}
	g := q.heap[0]
	item := g.items[len(g.items)-1]
	q.remove(item)
	return item
}

// drop takes the group g, which is empty, out of the heap.
func (q *dueQueue) drop(g *dueGroup) {
	i, end := g.pos, len(q.heap)-1
	q.swap(i, end)
	q.heap[end] = nil
	q.heap = q.heap[:end]
	if i < end {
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

func (q *dueQueue) swap(i, j int) {
	q.heap[i], q.heap[j] = q.heap[j], q.heap[i]
	q.heap[i].pos, q.heap[j].pos = i, j
}

func (q *dueQueue) up(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if !q.heap[i].at.Before(q.heap[parent].at) {
			return
		}
		q.swap(i, parent)
		i = parent
	}
}

func (q *dueQueue) down(i int) {
	for {
		least := i
		for c := 2*i + 1; c <= 2*i+2 && c < len(q.heap); c++ {
			if q.heap[c].at.Before(q.heap[least].at) {
				least = c
			}
		}
		if least == i {
			return
		}
		q.swap(i, least)
		i = least
	}
}
