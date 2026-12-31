// SPDX-License-Identifier: MIT

package pubsub

import (
	"math"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// processing is the timing of a UADP DataSetReader inside its
// PublishingInterval: "the offset in the PublishingInterval cycle when the
// received DataSet need to be processed by the application in the Subscriber"
// (Part 14 §6.3.1.4.9). What processes a DataSet (the DataSetHandlers, the
// writes to the target variables and the mirror) waits for it; what receives
// it (the sequence numbers, the state, the counters) does not. It is guarded by
// PubSub.mu.
type processing struct {
	interval, offset time.Duration
	// clock is the time base, that of the publisher (§6.3.1.1.1).
	clock func() int64
	queue []processItem
	// fields is how many fields the items of queue have.
	fields int
	// bytes is the memory of their DataSets.
	bytes int
	timer *timerRef
	// running tells that a goroutine processes what is due, in the order it
	// was received.
	running bool
}

type processItem struct {
	due    int64
	f      func()
	fields int
	bytes  int
}

// maxProcessing bounds what waits for the ProcessingOffset of a reader: with
// more it is processed at once, on the goroutine that received it.
const maxProcessing = 1024

// maxProcessingFields bounds the fields of the DataSets that wait, in the same
// way.
const maxProcessingFields = 1 << 22

// maxProcessingBytes bounds their memory (dataSetSize), in the same way.
const maxProcessingBytes = 64 << 20

// newProcessing returns the timing of a reader, nil if it is not configured:
// without a PublishingInterval, with a ProcessingOffset that is negative ("the
// timing inside the PublishingInterval is application specific", §6.3.1.4.9),
// and with a ProcessingOffset and a ReceiveOffset of 0, which is what a reader
// without has.
func newProcessing(ms *ua.UADPDataSetReaderMessageDataType) *processing {
	interval := duration(ms.PublishingInterval)
	if interval <= 0 || ms.ProcessingOffset < 0 || (ms.ProcessingOffset == 0 && ms.ReceiveOffset == 0) {
		return nil
	}
	interval = min(interval, math.MaxInt64/4)
	return &processing{interval: interval, offset: min(signedDuration(ms.ProcessingOffset), interval), clock: systemClock}
}

// due returns when a DataSet received at now is processed: at the first
// ProcessingOffset from then on, of a PublishingInterval that begins at a
// multiple of its length (§6.3.1.4.7, §6.3.1.1.1).
func (s *processing) due(now int64) int64 {
	since := (now - int64(s.offset)) % int64(s.interval)
	switch {
	case since > 0:
		return now + int64(s.interval) - since
	case since < 0:
		return now - since
	}
	return now
}

// process runs f, which processes a DataSet of a reader with a number of fields
// and bytes:
// after the lock is released or at its ProcessingOffset. p.mu is held.
func (p *PubSub) process(r *dataSetReader, fields, bytes int, f func()) {
	s := r.proc
	if s == nil {
		p.later(f)
		return
	}
	s.queue = append(s.queue, processItem{due: s.due(s.clock()), f: f, fields: fields, bytes: bytes})
	s.fields += fields
	s.bytes += bytes
	if len(s.queue) >= maxProcessing || s.fields >= maxProcessingFields || s.bytes >= maxProcessingBytes {
		for _, it := range s.queue {
			p.later(it.f)
		}
		p.dropProcessing(r)
		return
	}
	p.armProcessing(r)
}

// processNow runs f after what waits for the ProcessingOffset of a reader,
// without waiting for that any longer. p.mu is held.
func (p *PubSub) processNow(r *dataSetReader, f func()) {
	s := r.proc
	if s == nil || (len(s.queue) == 0 && !s.running) {
		p.later(f)
		return
	}
	s.queue = append(s.queue, processItem{f: f})
	for i := range s.queue {
		s.queue[i].due = math.MinInt64
	}
	p.stopProcessingTimer(r)
	p.armProcessing(r)
}

// armProcessing arms the timer of the first waiting DataSet of a reader.
// p.mu is held.
func (p *PubSub) armProcessing(r *dataSetReader) {
	s := r.proc
	if s.timer != nil || s.running || len(s.queue) == 0 {
		return
	}
	var d time.Duration
	if due, now := s.queue[0].due, s.clock(); due > now {
		// The clock may be set meanwhile.
		d = min(time.Duration(due-now), maxClockWait)
	}
	ref := &timerRef{}
	ref.t = time.AfterFunc(d, func() { p.processingTimer(r, ref) })
	s.timer = ref
}

// processingTimer processes the DataSets of a reader that are due.
func (p *PubSub) processingTimer(r *dataSetReader, ref *timerRef) {
	s := r.proc
	p.lock()
	if s.timer != ref || p.closed {
		p.unlock()
		return
	}
	s.timer, s.running = nil, true
	p.wg.Add(1)
	defer p.wg.Done()
	for len(s.queue) > 0 && s.isDue(s.queue[0].due) {
		f := s.queue[0].f
		s.fields -= s.queue[0].fields
		s.bytes -= s.queue[0].bytes
		s.queue = s.queue[1:]
		p.unlock()
		p.processDataSet(r, f)
		p.lock()
	}
	s.running = false
	p.armProcessing(r)
	p.unlock()
}

// processDataSet runs f, the processing of a DataSet of r, without p.mu. If
// the application code it calls ends the goroutine (runtime.Goexit), the
// processing of r goes on with a timer for the DataSets that wait.
func (p *PubSub) processDataSet(r *dataSetReader, f func()) {
	returned := false
	defer func() {
		if !returned {
			p.lock()
			r.proc.running = false
			p.armProcessing(r)
			p.unlock()
		}
	}()
	p.protect("callback", f)
	returned = true
}

// isDue tells whether a DataSet is processed now. One that is further away
// than two PublishingIntervals is: the clock was set back meanwhile.
func (s *processing) isDue(due int64) bool {
	now := s.clock()
	return due <= now || due-now > 2*int64(s.interval)
}

func (p *PubSub) stopProcessingTimer(r *dataSetReader) {
	if s := r.proc; s.timer != nil {
		s.timer.t.Stop()
		s.timer = nil
	}
}

// dropProcessing forgets what waits for the ProcessingOffset of a reader.
// p.mu is held.
func (p *PubSub) dropProcessing(r *dataSetReader) {
	if r.proc != nil {
		r.proc.queue, r.proc.fields, r.proc.bytes = nil, 0, 0
		p.stopProcessingTimer(r)
	}
}
