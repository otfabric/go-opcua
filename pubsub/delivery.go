// SPDX-License-Identifier: MIT

package pubsub

import (
	"reflect"
	"sync"
)

// maxLaneDataSets and maxLaneBytes bound the DataSets of a reader that wait
// for its DataSetHandlers: beyond them the oldest ones are dropped. The size
// of a DataSet is an estimate of its decoded values (dataSetSize).
const (
	maxLaneDataSets = 256
	maxLaneBytes    = 16 << 20
)

// deliveryLane runs the DataSetHandlers for the DataSets of one reader, in
// the order they were received, on a goroutine of its own (Part 14 has no
// equivalent: it is how the runtime hands DataSets to the application). A
// slow handler holds up neither the receiving goroutine of the transport,
// which decodes, verifies, tracks sequence numbers and reconstructs delta
// frames, nor the other readers. A lane that falls behind by more than
// maxLaneDataSets or maxLaneBytes drops its oldest waiting DataSets, counts
// them (Counters.DataSetsDropped), gives their number to the next DataSet it
// delivers (ReceivedDataSet.Gap: the gap marker of events) and logs a warning
// once until it caught up. Its goroutine runs while DataSets wait, and ends when the runtime is
// closed. The DataSets a reader received before it stopped are still
// delivered, in order also after it starts again (the lane is the reader's);
// a reader that is removed and added again is a new reader with a lane of its
// own. Those that wait when the runtime closes are dropped, uncounted.
type deliveryLane struct {
	hs   []DataSetHandler
	r    *dataSetReader
	name string

	mu    sync.Mutex
	queue []laneItem
	bytes int
	// running is set while a goroutine delivers; dropping from a drop until
	// the lane is empty.
	running  bool
	dropping bool
}

type laneItem struct {
	ds   *ReceivedDataSet
	size int
	// gap counts the DataSets dropped right before this one.
	gap uint64
}

// laneLocked returns the lane of a reader. p.mu is held.
func (p *PubSub) laneLocked(r *dataSetReader) *deliveryLane {
	if r.lane == nil {
		r.lane = &deliveryLane{hs: p.opts.dataSetHandlers, r: r, name: r.name}
	}
	return r.lane
}

// deliver queues ds on its lane. p.mu is not held.
func (p *PubSub) deliver(l *deliveryLane, ds *ReceivedDataSet) {
	size := dataSetSize(ds)
	l.mu.Lock()
	l.queue = append(l.queue, laneItem{ds: ds, size: size})
	l.bytes += size
	dropped := 0
	for len(l.queue) > maxLaneDataSets || (l.bytes > maxLaneBytes && len(l.queue) > 1) {
		gap := l.queue[0].gap + 1
		l.bytes -= l.queue[0].size
		l.queue[0] = laneItem{}
		l.queue = l.queue[1:]
		l.queue[0].gap += gap
		dropped++
	}
	warn := dropped > 0 && !l.dropping
	l.dropping = l.dropping || dropped > 0
	start := !l.running
	l.running = true
	l.mu.Unlock()
	if dropped > 0 {
		p.withLock(func() { l.r.ctr.DataSetsDropped += uint64(dropped) })
		if warn {
			p.log.Warn("pubsub: DataSets dropped, the DataSetHandlers do not keep up", "reader", l.name, "dropped", dropped)
		}
	}
	if start {
		p.runLane(l)
	}
}

// runLane starts the goroutine of a lane whose running flag the caller set,
// unless the runtime is closed: then the lane is emptied. The goroutine is
// added to p.wg under p.mu, before Close waits for it.
func (p *PubSub) runLane(l *deliveryLane) {
	started := false
	p.withLock(func() {
		if !p.closed {
			p.wg.Add(1)
			started = true
		}
	})
	if !started {
		l.mu.Lock()
		l.queue, l.bytes, l.running, l.dropping = nil, 0, false, false
		l.mu.Unlock()
		return
	}
	go p.laneLoop(l)
}

// laneLoop delivers the DataSets of a lane until it is empty or the runtime
// is closed. A handler that ends the goroutine (runtime.Goexit, counted by
// protect) skips the other handlers of its DataSet; another goroutine goes on
// with the next one.
func (p *PubSub) laneLoop(l *deliveryLane) {
	defer p.wg.Done()
	returned := false
	defer func() {
		if !returned {
			p.runLane(l)
		}
	}()
	for {
		l.mu.Lock()
		if len(l.queue) == 0 || p.stopping() {
			l.queue, l.bytes, l.running, l.dropping = nil, 0, false, false
			l.mu.Unlock()
			returned = true
			return
		}
		it := l.queue[0]
		l.queue[0] = laneItem{}
		l.queue = l.queue[1:]
		l.bytes -= it.size
		l.mu.Unlock()
		it.ds.Gap = it.gap
		for _, h := range l.hs {
			p.protect("DataSetHandler", func() { h(it.ds) })
		}
	}
}

// stopping reports whether Close has begun.
func (p *PubSub) stopping() bool { return p.closing.Load() }

// dataSetSize estimates the memory of a received DataSet.
func dataSetSize(ds *ReceivedDataSet) int {
	n := 256 + 8*len(ds.Changed)
	for _, f := range ds.Fields {
		n += 64 + len(f.Name)
		if f.Value != nil && f.Value.Value != nil {
			n += valueSize(f.Value.Value.Value())
		}
	}
	return n
}

// valueSize estimates the memory of the value of a Variant: strings and
// byte strings by their length, arrays by their elements, other values 16
// bytes.
func valueSize(v any) int {
	return sizeOf(reflect.ValueOf(v), true)
}

// sizeOf is valueSize of rv; deep sizes the elements of an array.
func sizeOf(rv reflect.Value, deep bool) int {
	if rv.Kind() == reflect.String || (rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8) {
		return rv.Len()
	}
	if rv.Kind() != reflect.Slice {
		return 16
	}
	if !deep {
		return 16 * rv.Len()
	}
	n := 0
	for i := range rv.Len() {
		n += 16 + sizeOf(rv.Index(i), false)
	}
	return n
}
