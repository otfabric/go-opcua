// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// failingFile is a FileBackend whose next Open, or a method of the content it
// opened, panics or ends the goroutine, as the fields say.
type failingFile struct {
	*MemoryFile
	open, size, close atomic.Int32 // a storeFailure for the next call
	closed            atomic.Int32 // contents closed
}

func (f *failingFile) Open(ctx context.Context, mode ua.OpenFileMode) (FileContent, error) {
	failStore(f.open.Swap(storeReturns))
	c, err := f.MemoryFile.Open(ctx, mode)
	if err != nil {
		return nil, err
	}
	return &failingContent{FileContent: c, f: f}, nil
}

type failingContent struct {
	FileContent
	f *failingFile
}

func (c *failingContent) Size() (int64, error) {
	failStore(c.f.size.Swap(storeReturns))
	return c.FileContent.Size()
}

func (c *failingContent) Close() error {
	c.f.closed.Add(1)
	failStore(c.f.close.Swap(storeReturns))
	return c.FileContent.Close()
}

// endsAbnormally runs f on a goroutine of its own and reports whether f
// panicked or ended the goroutine; a panic is recovered there.
func endsAbnormally(t *testing.T, f func()) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		returned := false
		defer func() {
			_ = recover()
			done <- !returned
		}()
		f()
		returned = true
	}()
	select {
	case abnormal := <-done:
		return abnormal
	case <-time.After(10 * time.Second):
		t.Fatal("blocked")
		return false
	}
}

var fileFailures = map[string]storeFailure{"panics": storePanics, "exits": storeExits}

// TestFile_BackendFailsInOpen checks that a backend that panics or ends the
// goroutine in Open, or in the Size of the content an Append opens, does not
// keep the handle it was opening: a writer can open the file afterwards.
func TestFile_BackendFailsInOpen(t *testing.T) {
	t.Parallel()
	for name, mode := range fileFailures {
		for _, where := range []string{"Open", "Size"} {
			t.Run(where+" "+name, func(t *testing.T) {
				t.Parallel()
				s := newFileServer(t)
				ctx, _ := fileSession(s)
				b := &failingFile{MemoryFile: NewMemoryFile([]byte("data"))}
				f := newTestFile(t, s, FileConfig{Backend: b, Writable: true, MaxHandles: 1})
				openMode := fileModeRead
				if where == "Open" {
					b.open.Store(mode)
				} else {
					b.size.Store(mode)
					openMode = fileModeWrite | fileModeAppend
				}
				require.True(t, endsAbnormally(t, func() { _, _ = f.Open(ctx, openMode) }))
				if where == "Size" {
					require.Equal(t, int32(1), b.closed.Load(), "the content opened was not closed")
				}
				h, sc := f.Open(ctx, fileModeWrite)
				require.Equal(t, ua.StatusOK, sc)
				require.Equal(t, ua.StatusOK, f.Close(ctx, h))
			})
		}
	}
}

// TestFile_ContentFailsInCloseAndTake checks that a content that panics or
// ends the goroutine while CloseAndTake reads it leaves its handle usable.
func TestFile_ContentFailsInCloseAndTake(t *testing.T) {
	t.Parallel()
	for name, mode := range fileFailures {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newFileServer(t)
			ctx, _ := fileSession(s)
			b := &failingFile{MemoryFile: NewMemoryFile([]byte("data"))}
			f := newTestFile(t, s, FileConfig{Backend: b, Writable: true})
			h, sc := f.Open(ctx, fileModeWrite)
			require.Equal(t, ua.StatusOK, sc)
			b.size.Store(mode)
			require.True(t, endsAbnormally(t, func() { _, _ = f.CloseAndTake(ctx, h, nil) }))
			// The handle is not left locked.
			done := make(chan ua.StatusCode, 1)
			go func() { done <- f.Write(ctx, h, []byte("more")) }()
			select {
			case sc := <-done:
				require.Equal(t, ua.StatusOK, sc)
			case <-time.After(10 * time.Second):
				t.Fatal("the handle stayed locked")
			}
			data, sc := f.CloseAndTake(ctx, h, nil)
			require.Equal(t, ua.StatusOK, sc)
			require.Equal(t, "more", string(data))
		})
	}
}

// TestFile_ContentFailsInClose checks that a content that panics or ends the
// goroutine in Close does not keep the FileObject locked, and that the end of
// a session closes the other handles and returns when one of them panics.
func TestFile_ContentFailsInClose(t *testing.T) {
	t.Parallel()
	for name, mode := range fileFailures {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newFileServer(t)
			ctx, sess := fileSession(s)
			changed := make(chan struct{}, 16)
			var calls atomic.Int32
			b := &failingFile{MemoryFile: NewMemoryFile([]byte("data"))}
			f := newTestFile(t, s, FileConfig{Backend: b, OnChange: func() {
				changed <- struct{}{}
				if calls.Add(1) == 1 {
					panic("test: OnChange panics")
				}
			}})
			h, sc := f.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusOK, sc)
			b.close.Store(mode)
			require.True(t, endsAbnormally(t, func() { _ = f.Close(ctx, h) }))
			h, sc = f.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusOK, sc)
			_, sc = f.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusOK, sc)
			require.Equal(t, ua.StatusOK, f.Close(ctx, h))

			// A panic of Close at the end of a session: the other handles
			// are closed all the same.
			_, sc = f.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusOK, sc)
			b.close.Store(storePanics)
			before := b.closed.Load()
			f.sessionEnded(sess.ID)
			require.Equal(t, before+2, b.closed.Load())
			_, sc = f.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusOK, sc)

			// OnChange panicked once, and is called after that.
			for range 2 {
				select {
				case <-changed:
				case <-time.After(10 * time.Second):
					t.Fatal("OnChange was not called")
				}
			}
		})
	}
}
