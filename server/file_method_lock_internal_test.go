// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/modulemethod"
	"github.com/otfabric/go-opcua/ua"
)

// probedBackend is a MemoryFile that records, for each of its calls and those
// of its contents, whether the lock of the requests was held.
type probedBackend struct {
	*MemoryFile
	srv *Server

	mu     sync.Mutex
	called map[string]bool
	held   map[string]bool
}

func newProbedBackend(srv *Server) *probedBackend {
	return &probedBackend{MemoryFile: NewMemoryFile(nil), srv: srv, called: map[string]bool{}, held: map[string]bool{}}
}

func (b *probedBackend) probe(name string) {
	free := b.srv.serviceMu.TryLock()
	if free {
		b.srv.serviceMu.Unlock()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.called[name] = true
	b.held[name] = b.held[name] || !free
}

func (b *probedBackend) Open(ctx context.Context, mode ua.OpenFileMode) (FileContent, error) {
	b.probe("Open")
	c, err := b.MemoryFile.Open(ctx, mode)
	if err != nil {
		return nil, err
	}
	return &probedContent{FileContent: c, b: b}, nil
}

type probedContent struct {
	FileContent
	b *probedBackend
}

func (c *probedContent) ReadAt(p []byte, off int64) (int, error) {
	c.b.probe("ReadAt")
	return c.FileContent.ReadAt(p, off)
}

func (c *probedContent) WriteAt(p []byte, off int64) (int, error) {
	c.b.probe("WriteAt")
	return c.FileContent.WriteAt(p, off)
}

func (c *probedContent) Size() (int64, error) {
	c.b.probe("Size")
	return c.FileContent.Size()
}

func (c *probedContent) Close() error {
	c.b.probe("Close")
	return c.FileContent.Close()
}

// TestFileMethodsOffRequests: the Call service calls the FileType Methods of
// a file of the application, with its FileBackend and Authorize, without the
// lock of the requests.
func TestFileMethodsOffRequests(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	defer func() { _ = srv.Close() }()
	ns := NewNodeNameSpace(srv, "urn:test:files")
	b := newProbedBackend(srv)
	fileID := ua.NewStringNodeID(ns.ID(), "f")
	f, err := srv.AddFile(ua.NewNumericNodeID(0, id.ObjectsFolder), fileID, &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "f"}, FileConfig{
		Backend: b, Writable: true,
		Authorize: func(context.Context, *MethodCaller, ua.OpenFileMode) ua.StatusCode {
			b.probe("Authorize")
			return ua.StatusOK
		},
	})
	require.NoError(t, err)
	_, hdr := activatedSession(t, srv)
	svc := &MethodService{srv: srv}
	call := func(name string, args ...any) *ua.CallMethodResult {
		t.Helper()
		in := make([]*ua.Variant, len(args))
		for i, a := range args {
			in[i] = ua.MustVariant(a)
		}
		srv.serviceMu.Lock()
		defer srv.serviceMu.Unlock()
		resp, err := svc.Call(lockedCtx(srv), nil, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{{
			ObjectID: fileID, MethodID: childPropertyID(fileID, name), InputArguments: in,
		}}}, 1)
		require.NoError(t, err)
		res := resp.(*ua.CallResponse).Results[0]
		require.Equal(t, ua.StatusOK, res.StatusCode, name)
		return res
	}
	h := call("Open", byte(fileModeRead|fileModeWrite)).OutputArguments[0].Value().(uint32)
	call("Write", h, []byte("data"))
	call("SetPosition", h, uint64(1))
	require.Equal(t, uint64(1), call("GetPosition", h).OutputArguments[0].Value())
	require.Equal(t, []byte("ata"), call("Read", h, int32(10)).OutputArguments[0].Value())
	call("Close", h)

	// A file Method of a module of this module is called with the lock.
	held := false
	f.registerFileMethod(fileID, childPropertyID(fileID, "GetPosition"), "GetPosition", func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		held = !srv.serviceMu.TryLock()
		if !held {
			srv.serviceMu.Unlock()
		}
		return []*ua.Variant{ua.MustVariant(uint64(0))}, ua.StatusOK
	}, methodModule)
	call("GetPosition", uint32(1))
	require.True(t, held, "a Method of a module is called with the lock")

	b.mu.Lock()
	defer b.mu.Unlock()
	for _, name := range []string{"Authorize", "Open", "WriteAt", "Size", "ReadAt", "Close"} {
		require.True(t, b.called[name], name)
		require.False(t, b.held[name], "%s called with the lock", name)
	}
}

// gatedContent is the content of a handle whose ReadAt, when reading is
// set, tells it and waits for gate, and that records that it was closed and whether what was written was dropped.
type gatedContent struct {
	bytesContent
	reading chan struct{}
	gate    chan struct{}

	mu                sync.Mutex
	closed, discarded int
}

func (c *gatedContent) ReadAt(p []byte, off int64) (int, error) {
	if c.reading != nil {
		c.reading <- struct{}{}
		<-c.gate
	}
	return c.bytesContent.ReadAt(p, off)
}

func (c *gatedContent) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed++
	return nil
}

func (c *gatedContent) discard() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.discarded++
}

func (c *gatedContent) state() (closed, discarded int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed, c.discarded
}

type gatedBackend struct{ c *gatedContent }

func (b gatedBackend) Open(context.Context, ua.OpenFileMode) (FileContent, error) { return b.c, nil }
func (b gatedBackend) Size() (uint64, error)                                      { return 4, nil }

func newGatedFile(t *testing.T, s *Server, authorize func() ua.StatusCode) (*FileObject, *gatedContent) {
	t.Helper()
	c := &gatedContent{bytesContent: bytesContent{data: []byte("data")}, reading: make(chan struct{}), gate: make(chan struct{})}
	cfg := FileConfig{Backend: gatedBackend{c}, Writable: true}
	if authorize != nil {
		cfg.Authorize = func(context.Context, *MethodCaller, ua.OpenFileMode) ua.StatusCode { return authorize() }
	}
	return newTestFile(t, s, cfg), c
}

// TestFileHandleBusy: an operation reserves its handle until the content
// returns. Another operation on it is refused with Bad_TooManyOperations, and
// a handle closed meanwhile (CloseAll, the end of the session, a refusal of
// Authorize) is closed when the operation ends, not under it: the closer does
// not wait.
func TestFileHandleBusy(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"CloseAll", "session ended", "refused", "session gone"} {
		t.Run(how, func(t *testing.T) {
			s := newFileServer(t)
			var refuse sync.Mutex
			refused := false
			f, c := newGatedFile(t, s, func() ua.StatusCode {
				refuse.Lock()
				defer refuse.Unlock()
				if refused {
					return ua.StatusBadUserAccessDenied
				}
				return ua.StatusOK
			})
			ctx, sess := fileSession(s)
			h, sc := f.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusOK, sc)
			read := make(chan ua.StatusCode, 1)
			go func() {
				_, sc := f.Read(ctx, h, 4)
				read <- sc
			}()
			waitReading(t, c)
			_, sc = f.GetPosition(ctx, h)
			require.Equal(t, ua.StatusBadTooManyOperations, sc, "the handle is busy")

			switch how {
			case "CloseAll":
				f.CloseAll()
			case "session ended":
				f.sessionEnded(sess.ID)
			case "session gone":
				// The FileObject was not told: OpenCount forgets it.
				require.NoError(t, s.sb.Close(sess.AuthTokenID))
			case "refused":
				refuse.Lock()
				refused = true
				refuse.Unlock()
				_, sc = f.GetPosition(ctx, h)
				require.Equal(t, ua.StatusBadUserAccessDenied, sc)
			}
			require.Zero(t, f.OpenCount())
			closed, _ := c.state()
			require.Zero(t, closed, "not closed under the operation")

			close(c.gate)
			select {
			case sc := <-read:
				require.Equal(t, ua.StatusOK, sc)
			case <-time.After(10 * time.Second):
				t.Fatal("Read did not return")
			}
			require.Eventually(t, func() bool { closed, _ := c.state(); return closed == 1 }, 10*time.Second, time.Millisecond, "closed when the operation ended")
			closed, discarded := c.state()
			require.Equal(t, 1, closed)
			require.Equal(t, how == "refused", discarded == 1, "dropped only when refused")
			_, sc = f.GetPosition(ctx, h)
			require.NotEqual(t, ua.StatusOK, sc)
		})
	}
}

// waitReading waits for the ReadAt of c to start.
func waitReading(t *testing.T, c *gatedContent) {
	t.Helper()
	select {
	case <-c.reading:
	case <-time.After(10 * time.Second):
		t.Fatal("ReadAt was not called")
	}
}

// TestFileCloseAndTakeOvertaken: a handle closed while CloseAndTake checks
// what was written is not taken: the result is Bad_InvalidArgument, and the
// content is closed once.
func TestFileCloseAndTakeOvertaken(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"CloseAll", "session ended"} {
		t.Run(how, func(t *testing.T) {
			s := newFileServer(t)
			c := &gatedContent{bytesContent: bytesContent{data: []byte("data")}}
			f := newTestFile(t, s, FileConfig{Backend: gatedBackend{c}, Writable: true})
			ctx, sess := fileSession(s)
			h, sc := f.Open(ctx, fileModeWrite)
			require.Equal(t, ua.StatusOK, sc)
			data, sc := f.CloseAndTake(ctx, h, func([]byte) ua.StatusCode {
				if how == "CloseAll" {
					f.CloseAll()
				} else {
					f.sessionEnded(sess.ID)
				}
				return ua.StatusOK
			})
			require.Equal(t, ua.StatusBadInvalidArgument, sc)
			require.Nil(t, data)
			closed, _ := c.state()
			require.Equal(t, 1, closed)
		})
	}
}

// abortingContent is a content whose ReadAt panics or ends the goroutine.
type abortingContent struct {
	bytesContent
	goexit bool
}

func (c *abortingContent) ReadAt([]byte, int64) (int, error) {
	if c.goexit {
		runtime.Goexit()
	}
	panic("ReadAt")
}

type contentBackend struct{ c FileContent }

func (b contentBackend) Open(context.Context, ua.OpenFileMode) (FileContent, error) { return b.c, nil }
func (b contentBackend) Size() (uint64, error)                                      { return 0, nil }

// TestFileHandleReleasedOnFailure: a content that panics or ends the
// goroutine, in an operation or in the check of CloseAndTake, does not leave
// its handle reserved.
func TestFileHandleReleasedOnFailure(t *testing.T) {
	t.Parallel()
	for _, goexit := range []bool{false, true} {
		for _, take := range []bool{false, true} {
			s := newFileServer(t)
			f := newTestFile(t, s, FileConfig{Backend: contentBackend{&abortingContent{bytesContent: bytesContent{data: []byte("data")}, goexit: goexit}}, Writable: true})
			ctx, _ := fileSession(s)
			h, sc := f.Open(ctx, fileModeRead|fileModeWrite)
			require.Equal(t, ua.StatusOK, sc)
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = recover() }()
				if take {
					_, _ = f.CloseAndTake(ctx, h, nil)
				} else {
					_, _ = f.Read(ctx, h, 4)
				}
			}()
			<-done
			_, sc = f.GetPosition(ctx, h)
			require.Equal(t, ua.StatusOK, sc, "goexit %v, take %v", goexit, take)
		}
	}
}

// countingBackend counts the contents it opened and those closed.
type countingBackend struct {
	mu             sync.Mutex
	opened, closed int
}

func (b *countingBackend) Open(context.Context, ua.OpenFileMode) (FileContent, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.opened++
	return &countedContent{bytesContent: bytesContent{data: []byte("data")}, b: b}, nil
}

func (b *countingBackend) Size() (uint64, error) { return 4, nil }

type countedContent struct {
	bytesContent
	b *countingBackend
}

func (c *countedContent) Close() error {
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	c.b.closed++
	return nil
}

// TestFileConcurrentSessions: sessions open, read and close handles of one
// file while CloseAll and the end of sessions close them; every content
// opened is closed once (run with -race).
func TestFileConcurrentSessions(t *testing.T) {
	t.Parallel()
	s := newFileServer(t)
	b := &countingBackend{}
	f := newTestFile(t, s, FileConfig{Backend: b, MaxHandles: 1000})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 50 {
				ctx, sess := fileSession(s)
				h, sc := f.Open(ctx, fileModeRead)
				if sc != ua.StatusOK {
					continue
				}
				_, _ = f.Read(ctx, h, 2)
				_, _ = f.GetPosition(ctx, h)
				switch i % 3 {
				case 0:
					_ = f.Close(ctx, h)
				case 1:
					f.sessionEnded(sess.ID)
				default:
					f.CloseAll()
				}
			}
		})
	}
	wg.Wait()
	f.CloseAll()
	require.Eventually(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.opened == b.closed
	}, 10*time.Second, time.Millisecond)
	require.Zero(t, f.OpenCount())
}

// TestRegisterFileMethodKinds: the handlers of the FileObject are called
// concurrently, one of the application one call at a time, and those of the
// modules of this module with the lock of the requests.
func TestRegisterFileMethodKinds(t *testing.T) {
	t.Parallel()
	s := newFileServer(t)
	f := newTestFile(t, s, FileConfig{Backend: NewMemoryFile(nil), Writable: true})
	obj := ua.NewStringNodeID(1, "obj")
	h := func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	}
	for i, c := range []struct {
		name    string
		handler MethodHandler
		module  bool
		want    methodKind
	}{
		{"Read", nil, false, methodParallel},
		{"Open", nil, false, methodParallel},
		{"Close", nil, false, methodParallel},
		{"Read", h, false, methodSerial},
		{"Write", h, false, methodSerial},
		{"Read", h, true, methodModule},
		{"Close", h, true, methodModule},
		{"Write", h, true, methodModule},
	} {
		mid := ua.NewNumericNodeID(1, uint32(i+1))
		switch {
		case c.module && c.name == "Write":
			// A module of another package (UAFX).
			modulemethod.RegisterFile(f, obj, mid, c.name, c.handler)
		case c.module:
			f.registerFileMethod(obj, mid, c.name, c.handler, methodModule)
		default:
			f.RegisterFileMethod(obj, mid, c.name, c.handler)
		}
		s.mu.Lock()
		kind := s.methodKinds[methodKey(obj, mid)]
		s.mu.Unlock()
		require.Equal(t, c.want, kind, "%+v", c)
	}
}

// TestFileValidAsksAuthorize: the check of the FileHandle argument of a
// refused Read asks Authorize again, as the operation does: a handle it
// refuses now is not valid, and ends.
func TestFileValidAsksAuthorize(t *testing.T) {
	t.Parallel()
	s := newFileServer(t)
	allowed := true
	f := newTestFile(t, s, FileConfig{Backend: NewMemoryFile([]byte("data")), Authorize: func(context.Context, *MethodCaller, ua.OpenFileMode) ua.StatusCode {
		if allowed {
			return ua.StatusOK
		}
		return ua.StatusBadUserAccessDenied
	}})
	ctx, _ := fileSession(s)
	h, sc := f.Open(ctx, fileModeRead)
	require.Equal(t, ua.StatusOK, sc)
	require.True(t, f.valid(ctx, h))
	allowed = false
	require.False(t, f.valid(ctx, h))
	require.Zero(t, f.OpenCount(), "the refused handle ended")
}
