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

func sourceGroup(t *testing.T, ds DataSource) (*PubSub, *writerGroup) {
	t.Helper()
	p, err := New(nil, WithDataSource(ds), WithDataSourceTimeout(20*time.Millisecond))
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	return p, &writerGroup{base: base{name: "wg"}}
}

func sourceTimeouts(p *PubSub, g *writerGroup) uint64 {
	p.lock()
	defer p.unlock()
	return g.ctr.DataSourceTimeouts
}

var sourceItems = []*ua.PublishedVariableDataType{{}}

// A read that does not return in time yields no values; until it returns,
// the group does not read again. One that returns in time has its values.
func TestReadSourceTimeout(t *testing.T) {
	t.Parallel()
	s := &stuckSource{entered: make(chan struct{}, 1), release: make(chan struct{})}
	p, g := sourceGroup(t, s)
	require.Nil(t, p.readSource(context.Background(), g, sourceItems))
	<-s.entered
	require.Equal(t, uint64(1), sourceTimeouts(p, g))
	require.Nil(t, p.readSource(context.Background(), g, sourceItems), "the first still runs")
	require.Equal(t, uint64(2), sourceTimeouts(p, g))
	close(s.release)
	require.Eventually(t, func() bool {
		p.lock()
		defer p.unlock()
		return !g.sourceBusy
	}, 5*time.Second, time.Millisecond)
	vals := p.readSource(context.Background(), g, sourceItems)
	<-s.entered
	require.Len(t, vals, 1)
	p.lock()
	defer p.unlock()
	require.False(t, g.sourceLate)
	require.Equal(t, uint64(2), g.ctr.DataSourceTimeouts)
}

// A cycle whose context ends for another reason than the deadline counts no
// timeout; after Close, nothing is read.
func TestReadSourceCanceled(t *testing.T) {
	t.Parallel()
	s := &stuckSource{entered: make(chan struct{}, 1), release: make(chan struct{})}
	p, g := sourceGroup(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-s.entered; cancel() }()
	require.Nil(t, p.readSource(ctx, g, sourceItems))
	require.Zero(t, sourceTimeouts(p, g))
	close(s.release)
	require.NoError(t, p.Close())
	require.Nil(t, p.readSource(context.Background(), g, sourceItems))
	require.Zero(t, sourceTimeouts(p, g))
}
