// SPDX-License-Identifier: MIT

package ua_test

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestCodecDebugDump: with Debug enabled on the default logger, Encode logs
// a hex dump and Decode the decoded length.
func TestCodecDebugDump(t *testing.T) {
	var buf syncBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	cleanup.Register(t, func() { slog.SetDefault(old) })
	l := callback.DefaultLogger()
	require.Eventually(t, func() bool {
		l.Warn("refresh the level snapshot")
		require.NoError(t, l.Flush(context.Background()))
		return l.Enabled(context.Background(), slog.LevelDebug)
	}, 5*time.Second, 50*time.Millisecond)

	b, err := ua.Encode(ua.NewStringNodeID(1, "x"))
	require.NoError(t, err)
	var n ua.NodeID
	_, err = ua.Decode(b, &n)
	require.NoError(t, err)
	require.NoError(t, l.Flush(context.Background()))
	out := buf.String()
	require.Contains(t, out, "msg=dump")
	require.Contains(t, out, "msg=decoded")
}

// syncBuffer is a bytes.Buffer safe for a writer and a reader.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
