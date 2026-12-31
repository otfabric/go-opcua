// SPDX-License-Identifier: MIT

package pubsub

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestNewProcessing(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		interval, receive, processing float64
		ok                            bool
	}{
		"not configured":                  {100, 0, 0, false},
		"no PublishingInterval":           {0, 10, 20, false},
		"negative ProcessingOffset":       {100, 10, -1, false},
		"ProcessingOffset":                {100, 0, 20, true},
		"behind the ReceiveOffset":        {100, 10, 20, true},
		"at the beginning of an interval": {100, 10, 0, true},
		"a negative ReceiveOffset":        {100, -1, 0, true},
	} {
		s := newProcessing(&readerSettings{PublishingInterval: c.interval, ReceiveOffset: c.receive, ProcessingOffset: c.processing})
		require.Equal(t, c.ok, s != nil, name)
	}
	// An absurd configuration does not overflow.
	s := newProcessing(&readerSettings{PublishingInterval: math.MaxFloat64, ProcessingOffset: math.MaxFloat64})
	now := systemClock()
	require.GreaterOrEqual(t, s.due(now), now)
}

// The conversion of a float64 that an int64 does not hold is another value on
// each processor.
func TestDurationOutOfRange(t *testing.T) {
	t.Parallel()
	for _, ms := range []float64{math.MaxFloat64, math.MaxInt64, math.MaxInt64 / float64(time.Millisecond)} {
		require.Equal(t, time.Duration(1<<61), duration(ms), ms)
		require.Equal(t, time.Duration(1<<61), signedDuration(ms), ms)
	}
	for _, ms := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1, 0} {
		require.Zero(t, duration(ms), ms)
	}
	require.Equal(t, 1500*time.Microsecond, duration(1.5))
}

// §6.3.1.4.9: a DataSet is processed at the ProcessingOffset of the
// PublishingInterval, of the next one if that is over.
func TestProcessingDue(t *testing.T) {
	t.Parallel()
	const ms = int64(time.Millisecond)
	s := newProcessing(&readerSettings{PublishingInterval: 100, ReceiveOffset: 10, ProcessingOffset: 30})
	for _, c := range []struct{ now, want int64 }{
		{1010, 1030}, {1030, 1030}, {1031, 1130}, {1000, 1030}, {20, 30}, {0, 30}, {-10, 30}, {-70, -70},
	} {
		require.Equal(t, c.want*ms, s.due(c.now*ms), c.now)
	}
	// An offset of the whole interval is the beginning of the next.
	s = newProcessing(&readerSettings{PublishingInterval: 100, ProcessingOffset: 250})
	require.Equal(t, 1100*ms, s.due(1001*ms))
}

func TestProcessingOffsetsFinite(t *testing.T) {
	t.Parallel()
	for _, s := range []*readerSettings{
		{PublishingInterval: math.NaN()}, {ReceiveOffset: math.Inf(1)}, {ProcessingOffset: math.Inf(-1)},
	} {
		md, _ := clone(testMD)
		r := DataSetReader("r", uint16(7), 10, 20, md)
		r.MessageSettings = ua.NewExtensionObject(s)
		_, err := New(NewConfiguration(nil, AttachReaderGroups(memConnection("sub", memURL(t), nil), ReaderGroup("rg", r))))
		var ce *ConfigError
		require.ErrorAs(t, err, &ce)
		require.ErrorContains(t, err, "must be finite")
	}
}

// processingFixture is a reader whose clock stands at 10 ms and that processes
// what it receives at 30 ms of an interval of an hour. The clock moves with
// tick.
type processingFixture struct {
	*subFixture
	now atomic.Int64
	r   *dataSetReader
}

func processingReader(t *testing.T, adjust func(r *ua.DataSetReaderDataType), opts ...Option) *processingFixture {
	t.Helper()
	f := &processingFixture{}
	f.now.Store(10 * int64(time.Millisecond))
	f.subFixture = subscriberOnly(t, func(r *ua.DataSetReaderDataType) {
		r.MessageSettings = ua.NewExtensionObject(&readerSettings{PublishingInterval: 3600_000, ReceiveOffset: 10, ProcessingOffset: 30})
		if adjust != nil {
			adjust(r)
		}
	}, opts...)
	f.p.lock()
	f.r = f.p.comps[f.rid].(*dataSetReader)
	f.r.proc.clock = f.now.Load
	f.p.unlock()
	return f
}

// timer returns the armed timer of the reader.
func (f *processingFixture) timer() *timerRef {
	f.p.lock()
	defer f.p.unlock()
	return f.r.proc.timer
}

// tick sets the clock, runs the timer and waits until nothing is due.
func (f *processingFixture) tick(ms int64) {
	f.t.Helper()
	f.now.Store(ms * int64(time.Millisecond))
	if ref := f.timer(); ref != nil {
		f.p.processingTimer(f.r, ref)
	}
	require.Eventually(f.t, func() bool {
		f.p.lock()
		s := f.r.proc
		done := !s.running && (len(s.queue) == 0 || !s.isDue(s.queue[0].due))
		f.p.unlock()
		// What was processed is delivered on the lane of the reader.
		return done && f.p.lanesIdle()
	}, 5*time.Second, time.Millisecond)
}

// What processes a DataSet waits for the ProcessingOffset; the state and the
// sequence of the reader do not.
func TestProcessingOffset(t *testing.T) {
	t.Parallel()
	f := processingReader(t, func(r *ua.DataSetReaderDataType) {
		SetTargetVariables(r, &ua.FieldTargetDataType{TargetNodeID: nodeA, AttributeID: ua.AttributeIDValue})
	})
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	f.sendSync(msg(message.DataSetMessageKeyFrame, 2, 4, 5, 6))
	waitState(t, f.p, f.rid, ua.PubSubStateOperational)
	require.Equal(t, uint64(2), f.counters().DataSetMessagesReceived)
	require.Empty(t, f.rec.dataSets())
	require.Empty(t, f.rec.writes())

	f.tick(29)
	require.Empty(t, f.rec.dataSets(), "not due")
	f.tick(30)
	require.Len(t, f.rec.dataSets(), 2)
	require.Equal(t, []int32{1, 2, 3}, int32Values(f.rec.dataSets()[0]))
	require.Equal(t, []int32{4, 5, 6}, int32Values(f.rec.dataSets()[1]))
	w := f.rec.writes()
	require.Len(t, w, 2)
	require.Equal(t, int32(1), w[0].Value.Value.Value())
	require.Equal(t, int32(4), w[1].Value.Value.Value())
	require.Nil(t, f.timer())

	// Behind the offset: that of the next interval.
	f.now.Add(1)
	f.sendSync(msg(message.DataSetMessageKeyFrame, 3, 7, 8, 9))
	f.tick(3600_029)
	require.Len(t, f.rec.dataSets(), 2)
	f.tick(3600_030)
	require.Len(t, f.rec.dataSets(), 3)

	// The clock is set back by more than two intervals.
	f.now.Add(1)
	f.sendSync(msg(message.DataSetMessageKeyFrame, 4, 1, 1, 1))
	f.tick(10)
	require.Len(t, f.rec.dataSets(), 4)
}

// The mirror of a reader is processing, too.
func TestProcessingOffsetMirror(t *testing.T) {
	t.Parallel()
	mr := &mirrorRec{}
	f := processingReader(t, func(r *ua.DataSetReaderDataType) { SetMirror(r, "m") }, WithTargetWriter(mr))
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	require.Zero(t, mr.count())
	f.tick(30)
	require.Equal(t, 1, mr.count())
}

// With the real clock the timer does it.
func TestProcessingOffsetTimer(t *testing.T) {
	t.Parallel()
	const interval = 200 * time.Millisecond
	var mu sync.Mutex
	var at []time.Time
	f := subscriberOnly(t, func(r *ua.DataSetReaderDataType) {
		r.MessageSettings = ua.NewExtensionObject(&readerSettings{PublishingInterval: 200, ProcessingOffset: 60})
	}, WithDataSetHandler(func(*ReceivedDataSet) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
	}))
	// Both are received long before the offset, which a busy machine does
	// not move: a DataSet is never processed before its offset.
	time.Sleep(time.Until(time.Now().Truncate(interval).Add(interval + 80*time.Millisecond)))
	sent := time.Now()
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(at) == 1 }, 5*time.Second, time.Millisecond)
	// sent is behind 80 ms; the next offset from then on is at 60 ms.
	next := sent.Add(-60 * time.Millisecond).Truncate(interval).Add(interval + 60*time.Millisecond)
	require.False(t, at[0].Before(next), "processed at %v, not from %v on", at[0], next)
}

// The override values of a reader come after what it received in time, and
// do not wait.
func TestProcessingOffsetOverrides(t *testing.T) {
	t.Parallel()
	f := processingReader(t, func(r *ua.DataSetReaderDataType) {
		r.MessageReceiveTimeout = 300
		SetTargetVariables(r, &ua.FieldTargetDataType{TargetNodeID: nodeA, AttributeID: ua.AttributeIDValue, OverrideValueHandling: ua.OverrideValueHandlingOverrideValue, OverrideValue: ua.MustVariant(int32(-1))})
	})
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	require.Eventually(t, func() bool { return len(f.rec.writes()) == 2 }, 5*time.Second, time.Millisecond)
	w := f.rec.writes()
	require.Equal(t, int32(1), w[0].Value.Value.Value())
	require.Equal(t, int32(-1), w[1].Value.Value.Value())
}

// What waits is discarded with the reader that is disabled; its override
// values are written.
func TestProcessingOffsetStop(t *testing.T) {
	t.Parallel()
	f := processingReader(t, func(r *ua.DataSetReaderDataType) {
		SetTargetVariables(r, &ua.FieldTargetDataType{TargetNodeID: nodeA, AttributeID: ua.AttributeIDValue, OverrideValueHandling: ua.OverrideValueHandlingOverrideValue, OverrideValue: ua.MustVariant(int32(-1))})
	})
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	waitState(t, f.p, f.rid, ua.PubSubStateOperational)
	ref := f.timer()
	require.NoError(t, f.p.Disable(f.rid))
	f.now.Store(30 * int64(time.Millisecond))
	f.p.processingTimer(f.r, ref)
	require.Eventually(t, f.p.lanesIdle, 5*time.Second, time.Millisecond)
	require.Empty(t, f.rec.dataSets())
	w := f.rec.writes()
	require.Len(t, w, 1)
	require.Equal(t, int32(-1), w[0].Value.Value.Value())

	// The connection unsubscribes and subscribes on its own goroutine: what is
	// sent in between is lost.
	require.Eventually(t, func() bool { return bus.subscribers(f.url) == 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, f.p.Enable(f.rid))
	require.Eventually(t, func() bool { return bus.subscribers(f.url) == 1 }, 5*time.Second, time.Millisecond)
	f.now.Store(10 * int64(time.Millisecond))
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	ref = f.timer()
	require.NoError(t, f.p.Close())
	f.p.lock()
	f.r.proc.timer = ref // it fired before Close
	f.p.unlock()
	f.p.processingTimer(f.r, ref)
	require.Empty(t, f.rec.dataSets())
}

// More than maxProcessing are not collected, and none is lost. A DataSet that
// is received while others are processed is processed after them.
func TestProcessingOffsetBound(t *testing.T) {
	t.Parallel()
	f := processingReader(t, nil)
	var got []int
	var mu sync.Mutex
	for i := range maxProcessing + 1 {
		f.p.lock()
		f.p.process(f.r, 1, 1, func() { mu.Lock(); got = append(got, i); mu.Unlock() })
		f.p.unlock()
	}
	require.Len(t, got, maxProcessing)
	require.IsIncreasing(t, got)
	// The stopped timer, if it fired already, does nothing.
	f.p.processingTimer(f.r, &timerRef{})

	block, entered := make(chan struct{}), make(chan struct{})
	cleanup.Register(t, func() { close(block) })
	f.p.lock()
	f.r.proc.queue[0].f = func() { close(entered); <-block; mu.Lock(); got = append(got, -1); mu.Unlock() }
	f.p.unlock()
	f.now.Store(30 * int64(time.Millisecond))
	<-entered // the timer fires within maxClockWait
	f.p.lock()
	f.p.process(f.r, 1, 1, func() { mu.Lock(); got = append(got, -2); mu.Unlock() })
	f.p.processNow(f.r, func() { mu.Lock(); got = append(got, -3); mu.Unlock() })
	f.p.unlock()
	require.Nil(t, f.timer(), "a second goroutine would change the order")
	block <- struct{}{}
	f.tick(30)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []int{-1, -2, -3}, got[maxProcessing:])
}

// The fields of what waits are bounded in the same way.
func TestProcessingOffsetFieldsBound(t *testing.T) {
	t.Parallel()
	f := processingReader(t, nil)
	n := 0
	for range 2 {
		for range 2 {
			f.p.lock()
			f.p.process(f.r, maxProcessingFields/2, 1, func() { n++ })
			f.p.unlock()
		}
		f.p.lock()
		require.Zero(t, f.r.proc.fields)
		f.p.unlock()
	}
	require.Equal(t, 4, n)
}
