// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// blockingLane is a lane whose handler records the DataSets it gets and
// waits for release on the first one.
type blockingLane struct {
	l       *deliveryLane
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	got     []uint32
	gap     []uint64
}

func (b *blockingLane) gaps() []uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]uint64(nil), b.gap...)
}

func newBlockingLane(p *PubSub) *blockingLane {
	b := &blockingLane{entered: make(chan struct{}), release: make(chan struct{})}
	first := true
	h := func(ds *ReceivedDataSet) {
		if first {
			first = false
			close(b.entered)
			<-b.release
		}
		b.mu.Lock()
		b.got = append(b.got, ds.SequenceNumber)
		b.gap = append(b.gap, ds.Gap)
		b.mu.Unlock()
	}
	p.lock()
	b.l = p.laneLocked(&dataSetReader{base: base{name: "r"}})
	b.l.hs = []DataSetHandler{h}
	p.unlock()
	return b
}

func (b *blockingLane) received() []uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]uint32(nil), b.got...)
}

func seqDataSet(seq uint32) *ReceivedDataSet { return &ReceivedDataSet{SequenceNumber: seq} }

// A lane that falls behind drops its oldest waiting DataSets and counts them;
// the others are delivered in order.
func TestDeliveryLaneOverflow(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	b := newBlockingLane(p)
	p.deliver(b.l, seqDataSet(0))
	<-b.entered
	const extra = 10
	for i := range maxLaneDataSets + extra {
		p.deliver(b.l, seqDataSet(uint32(i+1)))
	}
	p.lock()
	require.Equal(t, uint64(extra), b.l.r.ctr.DataSetsDropped)
	p.unlock()
	close(b.release)
	require.Eventually(t, func() bool { return len(b.received()) == maxLaneDataSets+1 }, 5*time.Second, time.Millisecond)
	got := b.received()
	require.Equal(t, uint32(0), got[0])
	require.Equal(t, []uint64{0, extra, 0}, b.gaps()[:3])
	for i, s := range got[1:] {
		require.Equal(t, uint32(extra+i+1), s)
	}
	require.Eventually(t, func() bool {
		b.l.mu.Lock()
		defer b.l.mu.Unlock()
		return !b.l.running && !b.l.dropping
	}, 5*time.Second, time.Millisecond)
}

// The DataSets that wait are bounded in bytes too.
func TestDeliveryLaneBytes(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	b := newBlockingLane(p)
	p.deliver(b.l, seqDataSet(0))
	<-b.entered
	big := strings.Repeat("x", maxLaneBytes/3)
	for i := range 4 {
		ds := seqDataSet(uint32(i + 1))
		ds.Fields = []ReceivedField{{Value: &ua.DataValue{Value: ua.MustVariant(big)}}}
		p.deliver(b.l, ds)
	}
	p.lock()
	require.Equal(t, uint64(2), b.l.r.ctr.DataSetsDropped)
	p.unlock()
	close(b.release)
	require.Eventually(t, func() bool { return len(b.received()) == 3 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []uint32{0, 3, 4}, b.received())
	require.Equal(t, []uint64{0, 2, 0}, b.gaps())
}

// Close ends a lane: what waits is not delivered, and nothing is delivered
// after it.
func TestDeliveryLaneClose(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	b := newBlockingLane(p)
	p.deliver(b.l, seqDataSet(0))
	<-b.entered
	p.deliver(b.l, seqDataSet(1))
	closed := make(chan error)
	go func() { closed <- p.Close() }()
	require.Eventually(t, p.stopping, 5*time.Second, time.Millisecond)
	close(b.release)
	require.NoError(t, <-closed)
	require.Equal(t, []uint32{0}, b.received())
	p.deliver(b.l, seqDataSet(2))
	require.Equal(t, []uint32{0}, b.received())
	b.l.mu.Lock()
	defer b.l.mu.Unlock()
	require.False(t, b.l.running)
	require.Empty(t, b.l.queue)
}

func TestValueSize(t *testing.T) {
	t.Parallel()
	require.Equal(t, 3, valueSize("abc"))
	require.Equal(t, 2, valueSize([]byte{1, 2}))
	require.Equal(t, 16+1+16+2, valueSize([]string{"a", "bc"}))
	require.Equal(t, 96, valueSize([]int32{1, 2, 3}))
	require.Equal(t, 16+3+16+1, valueSize([][]byte{{1, 2, 3}, {4}}))
	require.Equal(t, 16+32, valueSize([][]int32{{1, 2}}))
	type named []byte
	require.Equal(t, 4, valueSize(named{1, 2, 3, 4}))
	require.Equal(t, 16, valueSize(int32(1)))
	require.Equal(t, 256+8+64+1+16, dataSetSize(&ReceivedDataSet{Changed: []int{0}, Fields: []ReceivedField{{Name: "a", Value: &ua.DataValue{Value: ua.MustVariant(int32(1))}}}}))
}

// A DataSetHandler that does not return does not hold up the receiving
// goroutine of the transport.
func TestDeliveryLaneSlowHandler(t *testing.T) {
	t.Parallel()
	release, done := make(chan struct{}), make(chan struct{})
	var once sync.Once
	fx := subscriberOnly(t, nil, WithDataSetHandler(func(*ReceivedDataSet) {
		once.Do(func() { <-release; close(done) })
	}))
	for seq := uint32(1); seq <= 5; seq++ {
		fx.send(msg(message.DataSetMessageKeyFrame, seq, 1, 2, 3))
	}
	require.Eventually(t, func() bool { return counters(t, fx.p).DataSetMessagesReceived == 5 }, 5*time.Second, time.Millisecond)
	close(release)
	<-done
}
