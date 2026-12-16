// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// stuckContent is the content of a file of the application whose Close
// waits for release, or panics.
type stuckContent struct {
	FileContent
	release chan struct{}
	panics  bool
	closed  atomic.Bool
}

func (c *stuckContent) Close() error {
	if c.panics {
		panic("close")
	}
	<-c.release
	c.closed.Store(true)
	return nil
}

// TestFileCloseBounded: the server waits for the content of a file of the
// application to close at most fileCloseBound, for all the handles of a
// session at once; a panic of Close is logged.
func TestFileCloseBounded(t *testing.T) {
	old := fileCloseBound
	fileCloseBound = 50 * time.Millisecond
	cleanup.Register(t, func() { fileCloseBound = old })
	f := &FileObject{s: newTestServer()}
	a := &stuckContent{release: make(chan struct{})}
	b := &stuckContent{release: a.release}
	start := time.Now()
	f.awaitShut(f.beginClose(&fileHandle{content: a}, false), f.beginClose(&fileHandle{content: b}, false))
	f.closeHandle(&fileHandle{content: &stuckContent{panics: true}}, false)
	require.Less(t, time.Since(start), 4*fileCloseBound+time.Second, "one bound for both")
	require.False(t, a.closed.Load())
	close(a.release)
	require.Eventually(t, func() bool { return a.closed.Load() && b.closed.Load() }, 5*time.Second, time.Millisecond, "closed all the same")
	require.Nil(t, f.beginClose(&fileHandle{content: a, busy: true}, false), "a busy handle is closed by release")
}

// TestCloseValueWritersBounded: Server.Close waits for a ValueWriter that
// does not return at most writersCloseBound.
func TestCloseValueWritersBounded(t *testing.T) {
	old := writersCloseBound
	writersCloseBound = 50 * time.Millisecond
	cleanup.Register(t, func() { writersCloseBound = old })
	s := newTestServer()
	release := make(chan struct{})
	running := make(chan struct{})
	s.runValueWriters(context.Background(), &session{}, nil, []valueWriteJob{{write: &ValueWrite{}, writer: func(context.Context, *ValueWrite) ua.StatusCode {
		close(running)
		<-release
		return ua.StatusOK
	}}}, make([]ua.StatusCode, 1), func([]ua.StatusCode) {})
	<-running
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Close()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close waited for the ValueWriter")
	}
	close(release)
	require.True(t, waitBounded(&s.writers, 5*time.Second))
}
