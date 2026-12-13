// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"io/fs"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// probedDir is a MemoryDirectory that records, for each of its methods,
// whether the lock of the requests or the lock of the FileDirectory was
// held, and that can block, fail or panic in one of them.
type probedDir struct {
	*MemoryDirectory
	srv *Server
	fb  FileBackend // File returns it for the path fbPath
	// fbPath is the path File returns fb for, nilPath the one it returns
	// nil for.
	fbPath, nilPath string

	mu     sync.Mutex
	d      *FileDirectory
	called map[string]bool
	held   map[string]bool
	// blockOp blocks in entered and block; panicOp panics; fail fails the
	// operation "op:path".
	blockOp, panicOp string
	entered, block   chan struct{}
	fail             map[string]error
}

func newProbedDir(srv *Server) *probedDir {
	return &probedDir{
		MemoryDirectory: NewMemoryDirectory(), srv: srv,
		called: map[string]bool{}, held: map[string]bool{}, fail: map[string]error{},
		entered: make(chan struct{}), block: make(chan struct{}),
	}
}

func (p *probedDir) set(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

func (p *probedDir) probe(op, path string) error {
	free := p.srv.serviceMu.TryLock()
	if free {
		p.srv.serviceMu.Unlock()
	}
	p.mu.Lock()
	d, blockOp, panicOp, err := p.d, p.blockOp, p.panicOp, p.fail[op+":"+path]
	p.mu.Unlock()
	if d != nil {
		if d.mu.TryLock() {
			d.mu.Unlock()
		} else {
			free = false
		}
	}
	p.mu.Lock()
	p.called[op] = true
	p.held[op] = p.held[op] || !free
	p.mu.Unlock()
	if op == blockOp {
		p.entered <- struct{}{}
		<-p.block
	}
	if op == panicOp {
		panic("backend " + op)
	}
	return err
}

func (p *probedDir) ReadDir(path string) ([]DirEntry, error) {
	if err := p.probe("ReadDir", path); err != nil {
		return nil, err
	}
	return p.MemoryDirectory.ReadDir(path)
}

func (p *probedDir) Mkdir(path string) error {
	if err := p.probe("Mkdir", path); err != nil {
		return err
	}
	return p.MemoryDirectory.Mkdir(path)
}

func (p *probedDir) CreateFile(path string) error {
	if err := p.probe("CreateFile", path); err != nil {
		return err
	}
	return p.MemoryDirectory.CreateFile(path)
}

func (p *probedDir) File(path string) FileBackend {
	_ = p.probe("File", path)
	if p.fb != nil && path == p.fbPath {
		return p.fb
	}
	if path == p.nilPath {
		return nil
	}
	return p.MemoryDirectory.File(path)
}

func (p *probedDir) Remove(path string) error {
	if err := p.probe("Remove", path); err != nil {
		return err
	}
	return p.MemoryDirectory.Remove(path)
}

func (p *probedDir) Rename(from, to string) error {
	if err := p.probe("Rename", from); err != nil {
		return err
	}
	return p.MemoryDirectory.Rename(from, to)
}

func (p *probedDir) Copy(from, to string) error {
	if err := p.probe("Copy", from); err != nil {
		return err
	}
	return p.MemoryDirectory.Copy(from, to)
}

// newProbedFileDirectory adds a FileDirectory of a probedDir with the
// directory "a" and its file "a/x".
func newProbedFileDirectory(t *testing.T, srv *Server, authorize func(op, path string)) (*FileDirectory, *probedDir) {
	t.Helper()
	p := newProbedDir(srv)
	require.NoError(t, p.MemoryDirectory.Mkdir("a"))
	require.NoError(t, p.WriteFile("a/x", []byte("x")))
	ns, objects := fileNS(t, srv)
	cfg := FileDirectoryConfig{Backend: p, File: FileConfig{Writable: true}}
	if authorize != nil {
		cfg.Authorize = func(_ context.Context, _ *MethodCaller, op, path string) ua.StatusCode {
			authorize(op, path)
			return ua.StatusOK
		}
	}
	d, err := srv.AddFileDirectory(objects, ua.NewStringNodeID(ns.ID(), "fs"), &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "FileSystem"}, cfg)
	require.NoError(t, err)
	p.set(func() { p.d = d })
	return d, p
}

func lookup(t *testing.T, d *FileDirectory, path string) (*ua.NodeID, *FileObject) {
	t.Helper()
	nid, f, ok := d.Lookup(path)
	require.True(t, ok, path)
	return nid, f
}

// TestFileDirectoryMethodsOffRequests: the Methods of a FileDirectory call
// the DirectoryBackend, Authorize and the Open of a new file without the
// lock of the request and without the lock of the directory, and hold the
// lock of the request again when they return.
func TestFileDirectoryMethodsOffRequests(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	var p *probedDir
	d, p := newProbedFileDirectory(t, srv, func(string, string) { _ = p.probe("Authorize", "") })
	fb := newProbedBackend(srv)
	p.set(func() { p.fb, p.fbPath = fb, "y" })
	ctx = context.WithValue(ctx, serviceLockKey{}, &serviceLock{mu: &srv.serviceMu})
	call := func(obj *ua.NodeID, name string, args ...any) []*ua.Variant {
		t.Helper()
		srv.serviceMu.Lock()
		defer srv.serviceMu.Unlock()
		out, sc := methodCall(t, srv, ctx, obj, name, args...)
		require.Equal(t, ua.StatusOK, sc, name)
		require.False(t, srv.serviceMu.TryLock(), "%s returned without the lock", name)
		return out
	}
	root := d.NodeID()
	call(root, "CreateDirectory", "b")
	out := call(root, "CreateFile", "y", true)
	require.NotZero(t, out[1].Value())
	_, y := lookup(t, d, "y")
	sc := y.Close(ctx, out[1].Value().(uint32))
	require.Equal(t, ua.StatusOK, sc)
	a, _ := lookup(t, d, "a")
	b, _ := lookup(t, d, "b")
	call(root, "MoveOrCopy", a, b, true, "")
	yID, _ := lookup(t, d, "y")
	call(root, "MoveOrCopy", yID, root, false, "z")
	zID, _ := lookup(t, d, "z")
	call(root, "Delete", zID)
	lookup(t, d, "b/a/x")

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, op := range []string{"Authorize", "ReadDir", "Mkdir", "CreateFile", "File", "Remove", "Rename", "Copy"} {
		require.True(t, p.called[op], op)
		require.False(t, p.held[op], "%s called with a lock", op)
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	require.True(t, fb.called["Open"])
	require.False(t, fb.held["Open"], "Open called with the lock")
}

// TestFileDirectoryBusy: one Method of a FileDirectory runs at a time; a
// call meanwhile is Bad_TooManyOperations, and the directory is looked up
// meanwhile.
func TestFileDirectoryBusy(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	d, p := newProbedFileDirectory(t, srv, nil)
	p.set(func() { p.blockOp = "Mkdir" })
	root := d.NodeID()
	done := make(chan ua.StatusCode, 1)
	go func() {
		_, sc := methodCall(t, srv, ctx, root, "CreateDirectory", "b")
		done <- sc
	}()
	waitEntered(t, p)
	_, sc := methodCall(t, srv, ctx, root, "CreateFile", "c", false)
	require.Equal(t, ua.StatusBadTooManyOperations, sc)
	lookup(t, d, "a/x")
	p.set(func() { p.blockOp = "" })
	close(p.block)
	require.Equal(t, ua.StatusOK, <-done)
	_, sc = methodCall(t, srv, ctx, root, "CreateFile", "c", false)
	require.Equal(t, ua.StatusOK, sc)
	lookup(t, d, "b")
	lookup(t, d, "c")
}

func waitEntered(t *testing.T, p *probedDir) {
	t.Helper()
	select {
	case <-p.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the backend was not called")
	}
}

// TestFileDirectoryHoldsFiles: a file that Delete or MoveOrCopy deletes,
// moves or copies is not opened meanwhile, and opens again when the Method
// fails.
func TestFileDirectoryHoldsFiles(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"Remove", "Copy", "Rename"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			srv := newFileServer(t)
			ctx, _ := fileSession(srv)
			d, p := newProbedFileDirectory(t, srv, nil)
			p.set(func() { p.blockOp, p.fail[op+":a"] = op, fs.ErrPermission })
			root := d.NodeID()
			a, _ := lookup(t, d, "a")
			_, x := lookup(t, d, "a/x")
			done := make(chan ua.StatusCode, 1)
			go func() {
				var sc ua.StatusCode
				switch op {
				case "Remove":
					_, sc = methodCall(t, srv, ctx, root, "Delete", a)
				default:
					_, sc = methodCall(t, srv, ctx, root, "MoveOrCopy", a, root, op == "Copy", "b")
				}
				done <- sc
			}()
			waitEntered(t, p)
			_, sc := x.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusBadInvalidState, sc)
			p.set(func() { p.blockOp = "" })
			close(p.block)
			require.Equal(t, ua.StatusBadUnexpectedError, <-done)
			h, sc := x.Open(ctx, fileModeRead)
			require.Equal(t, ua.StatusOK, sc)
			sc = x.Close(ctx, h)
			require.Equal(t, ua.StatusOK, sc)
		})
	}
}

// TestFileDirectoryHoldReleased: what a refused MoveOrCopy, a hold that
// meets an open file and a panic of the backend held is released.
func TestFileDirectoryHoldReleased(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	d, p := newProbedFileDirectory(t, srv, nil)
	root := d.NodeID()
	a, _ := lookup(t, d, "a")
	_, x := lookup(t, d, "a/x")
	opens := func() {
		t.Helper()
		h, sc := x.Open(ctx, fileModeRead)
		require.Equal(t, ua.StatusOK, sc)
		sc = x.Close(ctx, h)
		require.Equal(t, ua.StatusOK, sc)
	}

	// The name is taken: the files of a are held, then released.
	_, sc := methodCall(t, srv, ctx, root, "MoveOrCopy", a, root, true, "a")
	require.Equal(t, ua.StatusBadBrowseNameDuplicated, sc)
	opens()

	// The backend panics: the files, the directory and the lock of the
	// request are released.
	p.set(func() { p.panicOp = "Remove" })
	lctx := context.WithValue(ctx, serviceLockKey{}, &serviceLock{mu: &srv.serviceMu})
	srv.serviceMu.Lock()
	require.Panics(t, func() { _, _ = methodCall(t, srv, lctx, root, "Delete", a) })
	require.False(t, srv.serviceMu.TryLock(), "the lock of the request is held again")
	srv.serviceMu.Unlock()
	opens()
	p.set(func() { p.panicOp = "" })
	_, sc = methodCall(t, srv, ctx, root, "Delete", a)
	require.Equal(t, ua.StatusOK, sc)

	// A hold that meets a file with a handle releases what it held.
	f1 := newTestFile(t, srv, FileConfig{Backend: NewMemoryFile(nil)})
	f2 := newTestFile(t, srv, FileConfig{Backend: NewMemoryFile(nil)})
	h, sc := f2.Open(ctx, fileModeRead)
	require.Equal(t, ua.StatusOK, sc)
	e := &dirEntry{file: f1, children: map[string]*dirEntry{"x": {file: f2}}}
	_, ok := holdLocked(e)
	require.False(t, ok)
	h1, sc := f1.Open(ctx, fileModeRead)
	require.Equal(t, ua.StatusOK, sc)
	_ = f1.Close(ctx, h1)
	_ = f2.Close(ctx, h)
}

// TestFileDirectoryScanFails: a backend that fails to list a directory fails
// AddFileDirectory, and a MoveOrCopy of a directory adds what it listed
// before the failure.
func TestFileDirectoryScanFails(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	p := newProbedDir(srv)
	require.NoError(t, p.MemoryDirectory.Mkdir("a"))
	require.NoError(t, p.MemoryDirectory.Mkdir("a/sub"))
	require.NoError(t, p.WriteFile("a/x", nil))
	broken := errors.New("broken")
	p.set(func() { p.fail["ReadDir:a/sub"] = broken })
	ns, objects := fileNS(t, srv)
	_, err := srv.AddFileDirectory(objects, ua.NewStringNodeID(ns.ID(), "fs"), &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "FileSystem"}, FileDirectoryConfig{Backend: p})
	require.ErrorIs(t, err, broken)
	require.Nil(t, srv.Node(ua.NewStringNodeID(ns.ID(), "fs")))

	p.set(func() { delete(p.fail, "ReadDir:a/sub"); p.fail["ReadDir:b/sub"] = broken })
	d, err := srv.AddFileDirectory(objects, ua.NewStringNodeID(ns.ID(), "fs"), &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "FileSystem"}, FileDirectoryConfig{Backend: p})
	require.NoError(t, err)
	a, _ := lookup(t, d, "a")
	_, sc := methodCall(t, srv, ctx, d.NodeID(), "MoveOrCopy", a, d.NodeID(), true, "b")
	require.Equal(t, ua.StatusBadUnexpectedError, sc)
	lookup(t, d, "b/sub")
}

func isHeld(f *FileObject) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held
}

// TestFileDirectoryHoldEndsWithEntry: the files below a directory that a
// Delete or a move removed are no longer held.
func TestFileDirectoryHoldEndsWithEntry(t *testing.T) {
	t.Parallel()
	for _, move := range []bool{false, true} {
		srv := newFileServer(t)
		ctx, _ := fileSession(srv)
		d, _ := newProbedFileDirectory(t, srv, nil)
		a, _ := lookup(t, d, "a")
		_, x := lookup(t, d, "a/x")
		var sc ua.StatusCode
		if move {
			_, sc = methodCall(t, srv, ctx, d.NodeID(), "MoveOrCopy", a, d.NodeID(), false, "b")
			lookup(t, d, "b/x")
		} else {
			_, sc = methodCall(t, srv, ctx, d.NodeID(), "Delete", a)
		}
		require.Equal(t, ua.StatusOK, sc)
		require.False(t, isHeld(x), "move %v", move)
	}
}

// TestFileDirectoryCreateFileOpen: no other session opens a file that
// CreateFile with requestFileOpen created before its creator does, also when
// the Open panics.
func TestFileDirectoryCreateFileOpen(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	other, _ := fileSession(srv)
	p := newProbedDir(srv)
	entered, block := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	gate, explode := true, false
	ns, objects := fileNS(t, srv)
	d, err := srv.AddFileDirectory(objects, ua.NewStringNodeID(ns.ID(), "fs"), &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "FileSystem"}, FileDirectoryConfig{
		Backend: p,
		File: FileConfig{Writable: true, Authorize: func(context.Context, *MethodCaller, ua.OpenFileMode) ua.StatusCode {
			mu.Lock()
			g, e := gate, explode
			gate = false
			mu.Unlock()
			if e {
				panic("authorize")
			}
			if g {
				entered <- struct{}{}
				<-block
			}
			return ua.StatusOK
		}},
	})
	require.NoError(t, err)
	done := make(chan []*ua.Variant, 1)
	go func() {
		out, sc := methodCall(t, srv, ctx, d.NodeID(), "CreateFile", "y", true)
		if sc != ua.StatusOK {
			out = nil
		}
		done <- out
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the Open was not called")
	}
	_, y := lookup(t, d, "y")
	_, sc := y.Open(other, fileModeRead)
	require.Equal(t, ua.StatusBadInvalidState, sc)
	close(block)
	out := <-done
	require.NotNil(t, out)
	require.False(t, isHeld(y))
	require.Equal(t, ua.StatusOK, y.Close(ctx, out[1].Value().(uint32)))

	mu.Lock()
	explode = true
	mu.Unlock()
	require.Panics(t, func() { _, _ = methodCall(t, srv, ctx, d.NodeID(), "CreateFile", "z", true) })
	_, z := lookup(t, d, "z")
	require.False(t, isHeld(z))
	mu.Lock()
	explode = false
	mu.Unlock()
	_, sc = methodCall(t, srv, ctx, d.NodeID(), "CreateDirectory", "c")
	require.Equal(t, ua.StatusOK, sc, "the directory is free again")
}

// TestFileDirectoryAuthorizePanics: a panic of Authorize frees the directory
// and the files it held.
func TestFileDirectoryAuthorizePanics(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	var mu sync.Mutex
	explode := true
	d, _ := newProbedFileDirectory(t, srv, func(string, string) {
		mu.Lock()
		e := explode
		mu.Unlock()
		if e {
			panic("authorize")
		}
	})
	a, _ := lookup(t, d, "a")
	_, x := lookup(t, d, "a/x")
	require.Panics(t, func() { _, _ = methodCall(t, srv, ctx, d.NodeID(), "Delete", a) })
	require.False(t, isHeld(x))
	mu.Lock()
	explode = false
	mu.Unlock()
	_, sc := methodCall(t, srv, ctx, d.NodeID(), "CreateDirectory", "b")
	require.Equal(t, ua.StatusOK, sc)
}

// TestFileDirectoryRemovedDirectory: a Method of a directory admitted before
// the directory was deleted returns Bad_MethodInvalid.
func TestFileDirectoryRemovedDirectory(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	d, _ := newProbedFileDirectory(t, srv, nil)
	a, _ := lookup(t, d, "a")
	srv.mu.Lock()
	h := srv.methods[methodKey(a, childPropertyID(a, "CreateDirectory"))]
	srv.mu.Unlock()
	require.NotNil(t, h)
	_, sc := methodCall(t, srv, ctx, d.NodeID(), "Delete", a)
	require.Equal(t, ua.StatusOK, sc)
	_, sc = h(ctx, a, childPropertyID(a, "CreateDirectory"), []*ua.Variant{ua.MustVariant("b")})
	require.Equal(t, ua.StatusBadMethodInvalid, sc)
}

// TestFileDirectoryCreateFileRemovesOrphan: a file whose FileObject cannot be
// made is removed from the backend again.
func TestFileDirectoryCreateFileRemovesOrphan(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	d, p := newProbedFileDirectory(t, srv, nil)
	p.set(func() { p.nilPath = "n" })
	_, sc := methodCall(t, srv, ctx, d.NodeID(), "CreateFile", "n", false)
	require.Equal(t, ua.StatusBadUnexpectedError, sc)
	es, err := p.MemoryDirectory.ReadDir("")
	require.NoError(t, err)
	for _, e := range es {
		require.NotEqual(t, "n", e.Name)
	}
	_, _, ok := d.Lookup("n")
	require.False(t, ok)
}

// TestFileDirectoryNameSpaceOffLocks: the nodes of a FileDirectory in a
// NameSpace of the application are added and deleted without the lock of the
// request and without the lock of the directory, and a Method of the
// directory called while AddFileDirectory builds it is Bad_TooManyOperations.
func TestFileDirectoryNameSpaceOffLocks(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	ps, _ := newProbedSpace(t, srv)
	md := NewMemoryDirectory()
	require.NoError(t, md.Mkdir("a"))
	require.NoError(t, md.WriteFile("a/x", []byte("x")))
	rootID := ua.NewStringNodeID(ps.ID(), "fs")

	var (
		mu       sync.Mutex
		d        *FileDirectory
		dirHeld  bool
		building = true
		inCall   bool
		duringSC ua.StatusCode
	)
	ps.during = func(method string) {
		// The root has its Methods: the directory below it is being built.
		rootReady := ps.NodeNameSpace.Node(childPropertyID(rootID, "MoveOrCopy")) != nil
		mu.Lock()
		dir, b, in := d, building, inCall
		ask := b && !in && method == "AddNode" && rootReady
		if ask {
			inCall = true
		}
		mu.Unlock()
		if dir != nil {
			if dir.mu.TryLock() {
				dir.mu.Unlock()
			} else {
				mu.Lock()
				dirHeld = true
				mu.Unlock()
			}
		}
		if ask {
			_, sc := methodCall(t, srv, ctx, rootID, "CreateDirectory", "q")
			mu.Lock()
			duringSC = sc
			mu.Unlock()
		}
	}
	got, err := srv.AddFileDirectory(ua.NewNumericNodeID(ps.ID(), id.ObjectsFolder), rootID,
		&ua.QualifiedName{NamespaceIndex: ps.ID(), Name: "FileSystem"}, FileDirectoryConfig{Backend: md, File: FileConfig{Writable: true}})
	require.NoError(t, err)
	mu.Lock()
	d, building = got, false
	require.Equal(t, ua.StatusBadTooManyOperations, duringSC, "a Method while the directory is built")
	mu.Unlock()
	ps.locked()

	lctx := context.WithValue(ctx, serviceLockKey{}, &serviceLock{mu: &srv.serviceMu})
	call := func(name string, args ...any) []*ua.Variant {
		t.Helper()
		srv.serviceMu.Lock()
		defer srv.serviceMu.Unlock()
		out, sc := methodCall(t, srv, lctx, rootID, name, args...)
		require.Equal(t, ua.StatusOK, sc, name)
		require.Empty(t, ps.locked(), name)
		return out
	}
	call("CreateDirectory", "b")
	out := call("CreateFile", "y", true)
	_, y := lookup(t, d, "y")
	require.Equal(t, ua.StatusOK, y.Close(ctx, out[1].Value().(uint32)))
	a, _ := lookup(t, d, "a")
	b, _ := lookup(t, d, "b")
	call("MoveOrCopy", a, b, false, "")
	require.Nil(t, srv.Node(a), "the nodes of the source are deleted")
	bax, _ := lookup(t, d, "b/a/x")
	call("Delete", b)
	require.Nil(t, srv.Node(bax))
	_, _, ok := d.Lookup("b")
	require.False(t, ok)
	mu.Lock()
	defer mu.Unlock()
	require.False(t, dirHeld, "a NameSpace called with the lock of the directory")
}

// TestFileDirectoryBuildFails: an AddFileDirectory whose build fails leaves no
// Node, no Method handler and no Reference of the parent to the root.
func TestFileDirectoryBuildFails(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	p := newProbedDir(srv)
	require.NoError(t, p.MemoryDirectory.Mkdir("a"))
	require.NoError(t, p.WriteFile("a/x", []byte("x")))
	p.set(func() { p.nilPath = "a/x" })
	ns, objects := fileNS(t, srv)
	root := ua.NewStringNodeID(ns.ID(), "fs")
	_, err := srv.AddFileDirectory(objects, root, &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "FileSystem"}, FileDirectoryConfig{Backend: p})
	require.Error(t, err)
	require.Nil(t, srv.Node(root))
	require.Nil(t, srv.Node(ua.NewStringNodeID(ns.ID(), "fs/a")))
	for _, r := range srv.Node(objects).refsSnapshot() {
		require.False(t, r.NodeID.NodeID.Equal(root), "a Reference to the root is left")
	}
	srv.mu.Lock()
	_, ok := srv.methods[methodKey(root, childPropertyID(root, "CreateFile"))]
	srv.mu.Unlock()
	require.False(t, ok, "a handler of the root is left")
}

// TestFileDirectoryNameSpaceHolds: a file that CreateFile with requestFileOpen
// creates in a NameSpace of the application is held before its Nodes are
// added, so that the Open of another session meanwhile is Bad_InvalidState;
// a name whose NodeId the NameSpace has is Bad_InvalidArgument.
func TestFileDirectoryNameSpaceHolds(t *testing.T) {
	t.Parallel()
	srv := newFileServer(t)
	ctx, _ := fileSession(srv)
	other, _ := fileSession(srv)
	ps, _ := newProbedSpace(t, srv)
	rootID := ua.NewStringNodeID(ps.ID(), "fs")
	_, err := srv.AddFileDirectory(ua.NewNumericNodeID(ps.ID(), id.ObjectsFolder), rootID,
		&ua.QualifiedName{NamespaceIndex: ps.ID(), Name: "FileSystem"}, FileDirectoryConfig{Backend: NewMemoryDirectory(), File: FileConfig{Writable: true}})
	require.NoError(t, err)

	yID := ua.NewStringNodeID(ps.ID(), "fs/y")
	var mu sync.Mutex
	opened, asked := ua.StatusOK, false
	ps.during = func(method string) {
		ready := method == "AddNode" && ps.NodeNameSpace.Node(childPropertyID(yID, "Close")) != nil
		mu.Lock()
		ask := ready && !asked
		asked = asked || ready
		mu.Unlock()
		if ask {
			_, sc := methodCall(t, srv, other, yID, "Open", byte(1))
			mu.Lock()
			opened = sc
			mu.Unlock()
		}
	}
	out, sc := methodCall(t, srv, ctx, rootID, "CreateFile", "y", true)
	require.Equal(t, ua.StatusOK, sc)
	mu.Lock()
	require.True(t, asked)
	require.Equal(t, ua.StatusBadInvalidState, opened)
	mu.Unlock()
	require.NotZero(t, out[1].Value())

	ps.addNode(NewFolderNode(ua.NewStringNodeID(ps.ID(), "fs/app"), "app"))
	_, sc = methodCall(t, srv, ctx, rootID, "CreateDirectory", "app")
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
}
