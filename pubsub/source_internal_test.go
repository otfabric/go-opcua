// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// stuckSource is a DataSource whose reads wait for release, whatever their
// context.
type stuckSource struct {
	entered chan struct{}
	release chan struct{}
}

func (s *stuckSource) ReadPublishedData(_ context.Context, items []*ua.PublishedVariableDataType) []*ua.DataValue {
	s.entered <- struct{}{}
	<-s.release
	out := make([]*ua.DataValue, len(items))
	for i := range out {
		out[i] = &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))}
	}
	return out
}

func sourceGroup(t *testing.T, ds DataSource) (*PubSub, *writerGroup, *dataSetWriter) {
	t.Helper()
	p, err := New(nil, WithDataSource(ds), WithDataSourceTimeout(20*time.Millisecond))
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	w := &dataSetWriter{running: true, pds: &publishedDataSet{items: []*ua.PublishedVariableDataType{{}}}}
	w.state = ua.PubSubStateOperational
	g := &writerGroup{base: base{name: "wg"}, gen: 1, writers: []*dataSetWriter{w, {}}}
	return p, g, w
}

func sourceTimeouts(p *PubSub, g *writerGroup) (uint64, bool, bool) {
	p.lock()
	defer p.unlock()
	return g.ctr.DataSourceTimeouts, g.sourceLate, g.sourceRead != nil
}

// A read that does not return in time gives no values; until it returns,
// the group does not read again. A cycle is counted once; one that reads in
// time has the values.
func TestPresampleTimeout(t *testing.T) {
	t.Parallel()
	s := &stuckSource{entered: make(chan struct{}, 1), release: make(chan struct{})}
	p, g, w := sourceGroup(t, s)
	out := p.presample(context.Background(), g, 1)
	<-s.entered
	require.Len(t, out, 1)
	require.Equal(t, ua.StatusBadNoData, out[w].vals[0].Status)
	n, late, _ := sourceTimeouts(p, g)
	require.Equal(t, uint64(1), n)
	require.True(t, late)
	out = p.presample(context.Background(), g, 1)
	require.Equal(t, ua.StatusBadNoData, out[w].vals[0].Status, "the first still runs")
	n, late, _ = sourceTimeouts(p, g)
	require.Equal(t, uint64(2), n)
	require.True(t, late)
	close(s.release)
	require.Eventually(t, func() bool { _, _, busy := sourceTimeouts(p, g); return !busy }, 5*time.Second, time.Millisecond)
	out = p.presample(context.Background(), g, 1)
	<-s.entered
	require.Equal(t, ua.StatusOK, out[w].vals[0].Status)
	n, late, _ = sourceTimeouts(p, g)
	require.Equal(t, uint64(2), n)
	require.False(t, late)
}

// A cycle whose context ends for another reason than the deadline counts no
// timeout; a group that changed or is held back reads nothing.
func TestPresampleCanceled(t *testing.T) {
	t.Parallel()
	s := &stuckSource{entered: make(chan struct{}, 1), release: make(chan struct{})}
	p, g, w := sourceGroup(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-s.entered; cancel() }()
	out := p.presample(ctx, g, 1)
	require.Equal(t, ua.StatusBadNoData, out[w].vals[0].Status)
	n, late, _ := sourceTimeouts(p, g)
	require.Zero(t, n)
	require.False(t, late)
	// The next read waits for the one of the cycle that ended.
	got := make(chan []*ua.DataValue)
	go func() {
		vals, _ := p.readSource(context.Background(), g, w.pds.items)
		got <- vals
	}()
	require.Never(t, func() bool { return len(s.entered) > 0 }, 20*time.Millisecond, time.Millisecond)
	close(s.release)
	<-s.entered
	require.Len(t, <-got, 1)
	require.Empty(t, p.presample(context.Background(), g, 2))
	g.held = true
	require.Empty(t, p.presample(context.Background(), g, 1))
}

// A cycle whose writers changed since their values were read begins again.
func TestPublishLayoutResamples(t *testing.T) {
	t.Parallel()
	ds, pds := e2eData(t)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", memURL(t), uint16(5)), vGroup(10, 1))), WithDataSource(ds))
	id := wgID(t, p)
	waitState(t, p, id, ua.PubSubStateOperational)
	p.lock()
	g := p.comps[id].(*writerGroup)
	gen := g.gen
	p.unlock()
	require.Eventually(t, func() bool {
		return !p.publishLayout(t.Context(), g, gen, 0, map[*dataSetWriter]sampled{})
	}, 5*time.Second, time.Millisecond)
	require.False(t, sameItems([]*ua.PublishedVariableDataType{{}}, []*ua.PublishedVariableDataType{{}}))
	require.False(t, sameItems([]*ua.PublishedVariableDataType{{}}, nil))
}
