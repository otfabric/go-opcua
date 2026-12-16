// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// A lazyLane is made when needed, none while it is closed, and again after
// open; its drops add up over the lanes.
func TestLazyLane(t *testing.T) {
	var l lazyLane[int]
	require.Nil(t, l.get(func() *callback.Lane[int] { return nil }), "mk made none")
	release := make(chan struct{})
	mk := func() *callback.Lane[int] { return callback.NewLane(1, 0, func(int) { <-release }) }
	x := l.get(mk)
	require.NotNil(t, x)
	require.Same(t, x, l.get(mk))
	for i := range 4 {
		x.Push(i, 0)
	}
	require.Eventually(t, func() bool { return l.droppedCount() > 0 }, 5*time.Second, time.Millisecond)
	close(release)
	l.close()
	n := l.droppedCount()
	require.Positive(t, n)
	require.Nil(t, l.get(mk), "closed")
	l.open()
	y := l.get(mk)
	require.NotNil(t, y)
	require.NotSame(t, x, y)
	require.Equal(t, n, l.droppedCount())
	l.close()
	l.close()
}

// lockedBuffer is a log written by the logger lane.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// panicMetrics counts the calls and panics on OnRequest "panic".
type panicMetrics struct{ n atomic.Int64 }

func (m *panicMetrics) OnRequest(svc string) {
	m.n.Add(1)
	if svc == "panic" {
		panic("metrics")
	}
}
func (m *panicMetrics) OnResponse(string, time.Duration)     { m.n.Add(1) }
func (m *panicMetrics) OnError(string, time.Duration, error) { m.n.Add(1) }

// The ServerMetrics are called again after a restart, and a panic of theirs
// is logged.
func TestMetricsAfterRestart(t *testing.T) {
	ctx := context.Background()
	m := &panicMetrics{}
	log := &lockedBuffer{}
	s := rcServer(t, WithMetrics(m), SetLogger(slog.New(slog.NewTextHandler(log, nil))))
	require.NoError(t, s.Start(ctx))
	require.NoError(t, s.Close())
	require.Nil(t, s.metricsLane(), "closed")
	require.NoError(t, s.Start(ctx))
	cleanup.Register(t, func() { _ = s.Close() })
	lane := s.metricsLane()
	require.NotNil(t, lane)
	lane.Push(metricEvent{svc: "panic"}, 0)
	lane.Push(metricEvent{svc: "read"}, 0)
	require.Eventually(t, func() bool { return m.n.Load() == 2 }, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return strings.Contains(log.String(), "recovered from a panic of the ServerMetrics") }, 5*time.Second, time.Millisecond)
	require.Equal(t, uint64(0), s.MetricsDropped())
}
