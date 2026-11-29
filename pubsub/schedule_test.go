// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func scheduleOf(interval time.Duration, sampling float64, offsets ...float64) *schedule {
	return newSchedule(interval, &ua.UADPWriterGroupMessageDataType{SamplingOffset: sampling, PublishingOffset: offsets})
}

func TestNewSchedule(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		interval time.Duration
		sampling float64
		offsets  []float64
		ok       bool
	}{
		"nothing configured":        {time.Second, 0, nil, false},
		"negative SamplingOffset":   {time.Second, -1, nil, false},
		"negative PublishingOffset": {time.Second, 0, []float64{1, -1}, false},
		"no interval":               {0, 5, []float64{1}, false},
		"SamplingOffset":            {time.Second, 5, nil, true},
		"PublishingOffset":          {time.Second, -1, []float64{0}, true},
		"a negative PublishingOffset beside a SamplingOffset": {time.Second, 5, []float64{-1, 3}, true},
	} {
		s := scheduleOf(c.interval, c.sampling, c.offsets...)
		require.Equal(t, c.ok, s != nil, name)
	}
	s := scheduleOf(time.Second, 5, -1, 3)
	require.Empty(t, s.offsets)
	require.Equal(t, 5*time.Millisecond, s.sampleOffset())
	// An absurd configuration does not overflow.
	s = scheduleOf(math.MaxInt64, math.MaxFloat64, math.MaxFloat64, math.MaxFloat64)
	now := systemClock()
	begin := s.next(now, math.MinInt64/2)
	require.Zero(t, begin%int64(s.interval))
	require.GreaterOrEqual(t, begin+int64(s.sampleOffset()), now)
}

func TestScheduleSampling(t *testing.T) {
	t.Parallel()
	// Without a SamplingOffset the publisher samples before the first offset.
	s := scheduleOf(100*time.Millisecond, -1, 20, 40)
	require.Equal(t, 19*time.Millisecond, s.sampleOffset())
	s.created(3 * time.Millisecond)
	require.Equal(t, 14*time.Millisecond, s.sampleOffset())
	s.created(time.Second)
	require.Equal(t, -30*time.Millisecond, s.sampleOffset())
	s.created(0)
	require.Equal(t, 19*time.Millisecond, s.sampleOffset())
	require.Equal(t, 7*time.Millisecond, scheduleOf(100*time.Millisecond, 7, 20).sampleOffset())
}

func TestScheduleNext(t *testing.T) {
	t.Parallel()
	const ms = int64(time.Millisecond)
	s := scheduleOf(100*time.Millisecond, 10, 20)
	none := int64(math.MinInt64 / 2)
	for _, c := range []struct{ now, prev, want int64 }{
		{1000, none, 1000},
		{1001, none, 1000},
		{1010, none, 1000},
		{1011, none, 1100},
		{1099, 1000, 1100},
		// A cycle is not run twice, even if the sampling moved.
		{1005, 1000, 1100},
		// Skipped intervals are not made up for.
		{1555, 1000, 1600},
		// The clock was set back by more than an interval.
		{205, 1000, 200},
		{-95, none, -100},
		{-85, none, 0},
	} {
		prev := c.prev
		if prev != none {
			prev *= ms
		}
		require.Equal(t, c.want*ms, s.next(c.now*ms, prev), "%+v", c)
	}
}

func TestScheduleOffset(t *testing.T) {
	t.Parallel()
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		s    *schedule
		want []time.Duration // negative: follows immediately
	}{
		"none":         {scheduleOf(100*ms, 5), []time.Duration{-1, -1}},
		"scalar":       {scheduleOf(100*ms, 0, 30), []time.Duration{30 * ms, -1, -1}},
		"array":        {scheduleOf(100*ms, 0, 10, 20, 40), []time.Duration{10 * ms, 20 * ms, 40 * ms, 60 * ms, 80 * ms, 100 * ms, 100 * ms}},
		"equal":        {scheduleOf(100*ms, 0, 10, 10), []time.Duration{10 * ms, 10 * ms, 10 * ms}},
		"descending":   {scheduleOf(100*ms, 0, 20, 10), []time.Duration{20 * ms, 10 * ms, 10 * ms}},
		"beyond":       {scheduleOf(100*ms, 0, 150, 260), []time.Duration{100 * ms, 100 * ms, 100 * ms}},
		"beyond later": {scheduleOf(100*ms, 0, 0, 101), []time.Duration{0, 100 * ms, 100 * ms}},
	} {
		for n, w := range c.want {
			off, ok := c.s.offset(n)
			require.Equal(t, w >= 0, ok, "%s %d", name, n)
			if ok {
				require.Equal(t, w, off, "%s %d", name, n)
			}
		}
	}
}

func TestScheduleWait(t *testing.T) {
	t.Parallel()
	s := scheduleOf(50*time.Millisecond, 5)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	begin := time.Now()
	require.True(t, s.wait(ctx, systemClock()+int64(10*time.Millisecond)))
	require.GreaterOrEqual(t, time.Since(begin), 10*time.Millisecond)
	// The clock is far behind what it was: not waited for.
	require.True(t, s.wait(ctx, systemClock()+int64(time.Hour)))
	e := &encoder{g: &writerGroup{schedule: scheduleOf(time.Hour, 0, float64(time.Hour/time.Millisecond))}, begin: systemClock()}
	time.AfterFunc(5*time.Millisecond, cancel)
	require.False(t, e.pace(ctx))
	require.False(t, s.wait(ctx, 0))
}

// TestScheduleClockSetBack: a clock that is set back while a cycle is waited
// for does not run it early.
func TestScheduleClockSetBack(t *testing.T) {
	t.Parallel()
	s := scheduleOf(time.Hour, 0, 5)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	s.clock = func() int64 {
		n++
		switch n {
		case 1: // due shortly
			return int64(10 * time.Hour)
		case 2, 3: // set back
			return int64(time.Hour)
		}
		cancel()
		return int64(time.Hour)
	}
	p, err := New(nil)
	require.NoError(t, err)
	p.runSchedule(ctx, &writerGroup{schedule: s}, 0)
	require.GreaterOrEqual(t, n, 4)
}

// TestPublishingOffsets: the NetworkMessages of a group are sent at their
// offsets of the PublishingInterval, which begins at a multiple of the
// interval (Part 14 §6.3.1.1.1 and §6.3.1.1.6).
func TestPublishingOffsets(t *testing.T) {
	t.Parallel()
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		set  func(*ua.UADPWriterGroupMessageDataType)
		want []time.Duration
	}{
		"array": {func(m *ua.UADPWriterGroupMessageDataType) { m.PublishingOffset = []float64{50, 150} }, []time.Duration{50 * ms, 150 * ms, 250 * ms}},
		"scalar": {func(m *ua.UADPWriterGroupMessageDataType) {
			m.PublishingOffset = []float64{100}
			m.SamplingOffset = -1
		}, []time.Duration{100 * ms, 100 * ms, 100 * ms}},
		"SamplingOffset": {func(m *ua.UADPWriterGroupMessageDataType) { m.SamplingOffset = 80 }, []time.Duration{80 * ms, 80 * ms, 80 * ms}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := publisherOnly(t, func(url string) *ua.PubSubConnectionDataType {
				wg := WriterGroup("wg", 1, 2*time.Second, DataSetWriter("w", 1, "pds"), DataSetWriter("w2", 2, "pds"), DataSetWriter("w3", 3, "pds"))
				m := wg.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType)
				m.DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterIDSingle
				c.set(m)
				return AttachWriterGroups(memConnection("c", url, uint16(1)), wg)
			}, []*ua.PublishedDataSetDataType{testPDS("pds")})
			require.Eventually(t, func() bool { return len(bus.sentTo(f.url)) >= 6 }, 20*time.Second, ms)
			requirePhase(t, bus.sentTo(f.url)[:6], 2*time.Second, c.want...)
		})
	}
}

// TestPublishingOffsetChunks: the chunks of a DataSetMessage are
// NetworkMessages with their offsets too.
func TestPublishingOffsetChunks(t *testing.T) {
	t.Parallel()
	const ms = time.Millisecond
	url := memURL(t)
	ds, pds := e2eData(t)
	require.NoError(t, ds.Set(nodeB, strings.Repeat("chunk", 60)))
	wg := WriterGroup("wg", 1, 2*time.Second, DataSetWriter("w", 1, "pds"))
	wg.MaxNetworkMessageSize = 300
	wg.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).PublishingOffset = []float64{50, 250}
	pub := startReal(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)), wg)), WithDataSource(ds))
	require.Eventually(t, func() bool {
		st, err := pub.Status(Root)
		return err == nil && st.Counters.ChunksSent >= 4
	}, 20*time.Second, ms)
	requirePhase(t, bus.sentTo(url)[:4], 2*time.Second, 50*ms, 250*ms)
}

// TestPublishingOffsetStop: a group that stops does not wait for the offset of
// its next chunk.
func TestPublishingOffsetStop(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	require.NoError(t, ds.Set(nodeB, strings.Repeat("chunk", 60)))
	wg := WriterGroup("wg", 1, 4*time.Second, DataSetWriter("w", 1, "pds"))
	wg.MaxNetworkMessageSize = 300
	wg.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).PublishingOffset = []float64{0, 3900}
	pub := startReal(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)), wg)), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > 0 }, 20*time.Second, time.Millisecond)
	within(t, func() { require.NoError(t, pub.Close()) })
}

func TestOffsetsInvalid(t *testing.T) {
	t.Parallel()
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		for name, set := range map[string]func(*ua.UADPWriterGroupMessageDataType){
			"SamplingOffset":   func(m *ua.UADPWriterGroupMessageDataType) { m.SamplingOffset = v },
			"PublishingOffset": func(m *ua.UADPWriterGroupMessageDataType) { m.PublishingOffset = []float64{1, v} },
		} {
			wg := WriterGroup("wg", 1, time.Second, DataSetWriter("w", 1, "pds"))
			set(wg.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType))
			cfg := NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")}, AttachWriterGroups(memConnection("c", memURL(t), uint16(1)), wg))
			require.ErrorContains(t, Validate(cfg), "must be finite", name)
		}
	}
}
