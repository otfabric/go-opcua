// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"math"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// schedule is the timing of a UADP WriterGroup inside its PublishingInterval
// (Part 14 §6.3.1.1.1, §6.3.1.1.5 and §6.3.1.1.6). It belongs to the publish
// cycle of the group.
type schedule struct {
	interval time.Duration
	// sampling is the SamplingOffset, negative if it is not configured.
	sampling time.Duration
	// offsets are the PublishingOffsets of the NetworkMessages.
	offsets []time.Duration
	// lead is the time before the first PublishingOffset the group needs to
	// create its NetworkMessages.
	lead time.Duration
	// clock is the time base, in nanoseconds since its epoch.
	clock func() int64
}

// minLead is the least time a schedule without SamplingOffset samples before
// its PublishingOffset.
const minLead = time.Millisecond

// newSchedule returns the schedule of a UADP WriterGroup, nil if its timing
// inside the PublishingInterval is not configured: without a PublishingOffset,
// and a SamplingOffset of 0 or less, which is what a WriterGroup without has.
// "Any negative value indicates that the PublishingOffset is not configured"
// (§6.3.1.1.6).
func newSchedule(interval time.Duration, ms *ua.UADPWriterGroupMessageDataType) *schedule {
	s := &schedule{interval: min(interval, math.MaxInt64/4), sampling: signedDuration(ms.SamplingOffset), lead: minLead, clock: systemClock}
	for _, o := range ms.PublishingOffset {
		if o < 0 {
			s.offsets = nil
			break
		}
		s.offsets = append(s.offsets, signedDuration(o))
	}
	if interval <= 0 || (len(s.offsets) == 0 && s.sampling <= 0) {
		return nil
	}
	return s
}

// systemClock is the time base of the PublishingIntervals and of the Timestamp
// in the NetworkMessage header: "shall use the same time base" (§6.3.1.1.1).
func systemClock() int64 { return time.Now().UnixNano() }

// signedDuration converts a Duration in milliseconds, -1 for a negative one.
func signedDuration(ms float64) time.Duration {
	if ms < 0 {
		return -1
	}
	return time.Duration(min(ms*float64(time.Millisecond), math.MaxInt64/4))
}

// sampleOffset returns when the group samples, relative to the beginning of
// the PublishingInterval: at its SamplingOffset or, without, "the time before
// the PublishingOffset that is necessary to create the NetworkMessage in time
// for sending at the PublishingOffset" (§6.3.1.1.5).
func (s *schedule) sampleOffset() time.Duration {
	if s.sampling >= 0 {
		return s.sampling
	}
	return s.offsets[0] - s.lead
}

// created records how long the creation of the NetworkMessages took.
func (s *schedule) created(d time.Duration) {
	s.lead = min(max(2*d, minLead), s.interval/2)
}

// next returns the beginning of the first PublishingInterval whose sampling is
// due at now or later, and after the one that began at prev: "The beginning of
// a PublishingInterval shall be a multiple of the PublishingInterval relative
// to the start of the time base" (§6.3.1.1.1), the epoch of the system clock.
// All are nanoseconds since then.
func (s *schedule) next(now, prev int64) int64 {
	interval := int64(s.interval)
	due := now - int64(s.sampleOffset())
	r := due % interval
	begin := due - r
	if r > 0 {
		begin += interval
	}
	if begin <= prev && prev-begin <= interval {
		begin = prev + interval
	}
	return begin
}

// offset returns the PublishingOffset of the n-th NetworkMessage of an
// interval, counted from 0; ok is false for one that follows the one before
// immediately. "If a scalar value is configured, the first NetworkMessage is
// sent at the offset and the following NetworkMessages are sent immediately
// after each other. If more NetworkMessages are available for sending than
// offset values in the array, the offset for the remaining NetworkMessages is
// extrapolated from the last two offset values in the array" (§6.3.1.1.6). One
// behind the interval is sent at its end.
func (s *schedule) offset(n int) (time.Duration, bool) {
	k := len(s.offsets)
	if k == 0 || (k == 1 && n > 0) {
		return 0, false
	}
	if n < k {
		return min(s.offsets[n], s.interval), true
	}
	step, more := s.offsets[k-1]-s.offsets[k-2], time.Duration(n-k+1)
	if step > 0 && more > s.interval/step {
		return s.interval, true
	}
	return min(s.offsets[k-1]+more*max(step, 0), s.interval), true
}

// maxClockWait bounds a wait for the clock, which may be set meanwhile.
const maxClockWait = time.Second

// wait waits until the clock is at t, or was set back so that t is more than
// two PublishingIntervals ahead. It returns false if ctx ends first.
func (s *schedule) wait(ctx context.Context, t int64) bool {
	for {
		d := time.Duration(t - s.clock())
		if d <= 0 || d > 2*s.interval {
			return ctx.Err() == nil
		}
		timer := time.NewTimer(min(d, maxClockWait))
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

// runSchedule publishes a writer group in every PublishingInterval at its
// offsets.
func (p *PubSub) runSchedule(ctx context.Context, g *writerGroup, gen uint64) {
	s := g.schedule
	prev := int64(math.MinInt64 / 2)
	for {
		begin := s.next(s.clock(), prev)
		due := begin + int64(s.sampleOffset())
		if !s.wait(ctx, due) {
			return
		}
		if s.clock() < due {
			continue // the clock was set back
		}
		prev = begin
		p.publishCycle(ctx, g, gen, begin)
	}
}

// pace waits for the PublishingOffset of the next NetworkMessage of the cycle.
// It returns false if ctx ends first.
func (e *encoder) pace(ctx context.Context) bool {
	s := e.g.schedule
	if s == nil {
		return true
	}
	if e.paced == 0 {
		s.created(time.Since(e.start))
	}
	off, ok := s.offset(e.paced)
	e.paced++
	return !ok || s.wait(ctx, e.begin+int64(off))
}
