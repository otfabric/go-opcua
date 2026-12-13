// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// FileDirectoryConfig configures a [FileDirectory].
type FileDirectoryConfig struct {
	// Backend is the storage of the directories and files; it is
	// required.
	Backend DirectoryBackend

	// File configures the FileObjects of the files; its Backend is
	// ignored (each file has the backend DirectoryBackend.File returns).
	File FileConfig

	// Authorize, if set, decides whether the caller may call a Method of a
	// directory: op is the BrowseName of the Method (CreateDirectory,
	// CreateFile, Delete, MoveOrCopy) and path the path of the directory or
	// file it creates, removes, reads or changes. CreateDirectory and
	// CreateFile ask for the path they create and Delete for the path it
	// removes. MoveOrCopy asks with op MoveOrCopy for the path of the
	// object it moves or copies (the source) and for the path it creates
	// (the target); a move, which removes the source, also asks with op
	// Delete for the source. The source is asked first, and every question
	// must be allowed. A directory is asked for by its own path, which
	// covers what is below it. ua.StatusOK allows the call; OPC 10000-20
	// §4.3.3 to §4.3.6 give Bad_UserAccessDenied for a refused one, and a
	// status that is neither StatusOK nor Bad refuses with it. It gets a copy
	// of the caller. nil allows every call.
	Authorize func(ctx context.Context, caller *MethodCaller, op, path string) ua.StatusCode
}

// FileDirectory is a file system of OPC 10000-20 §4.3: a FileDirectoryType
// Object whose subdirectories (FileDirectoryType Objects) and files
// (FileType Objects, each a [FileObject]) it Organizes, with the Methods
// CreateDirectory, CreateFile, Delete and MoveOrCopy on each directory.
// [Server.AddFileDirectory] adds one.
//
// The children of a directory have string NodeIds in the namespace of the
// root: "<root>/<path>" where <root> is the identifier of the root (see
// [Node.SetMethodArguments]) and <path> the slash-separated names; a moved
// object gets the NodeId of its new path, which MoveOrCopy returns ("Even
// if the Object is moved, the Server may return a new NodeId", §4.3.6).
//
// The Methods of the directories call the [DirectoryBackend], Authorize
// and, for CreateFile with requestFileOpen, the Open of the new file
// without the server's locks, so that the requests of other sessions are
// served meanwhile. One Method of a FileDirectory runs at a time: a call
// while another one runs returns Bad_TooManyOperations (library
// interpretation). A file that Delete or MoveOrCopy deletes, moves or
// copies, or that CreateFile with requestFileOpen created and has not
// opened yet, is not opened meanwhile: its Open returns Bad_InvalidState.
// The nodes of the directories and files are added to and deleted from
// their NameSpace, and the handles of a deleted file closed, without the
// lock of the directory, and a NameSpace of the application without the
// lock of the request as well. A Method called while AddFileDirectory
// builds the directory returns Bad_TooManyOperations.
type FileDirectory struct {
	s    *Server
	cfg  FileDirectoryConfig
	ns   NameSpace
	base string // the identifier of the root

	mu   sync.Mutex
	root *dirEntry
	byID map[string]*dirEntry
	// busy: a Method of a directory runs, or AddFileDirectory builds it;
	// the entries change only then. That one writer reads them without mu
	// and changes them under it.
	busy bool
}

// dirEntry is a directory or a file of a FileDirectory.
type dirEntry struct {
	path     string
	dir      bool
	parent   *dirEntry
	children map[string]*dirEntry // of a directory
	file     *FileObject          // of a file
	nodes    []*ua.NodeID         // the nodes of the entry, the Object first
	methods  []*ua.NodeID         // the Methods registered on the Object
	gone     bool                 // removed: its Methods are no longer called
}

func (e *dirEntry) id() *ua.NodeID { return e.nodes[0] }

func (e *dirEntry) name() string { _, n := splitPath(e.path); return n }

// dirMethods are the Methods of FileDirectoryType.
var dirMethods = []*uamethod.Method{
	uamethod.FileDirectoryTypeCreateDirectory, uamethod.FileDirectoryTypeCreateFile,
	uamethod.FileDirectoryTypeDelete, uamethod.FileDirectoryTypeMoveOrCopy,
}

// AddFileDirectory adds the root of a file system, a FileDirectoryType
// Object (OPC 10000-20 §4.3.1) with the NodeId nodeID and the BrowseName
// name, as a component of parent, with the directories and files the
// backend has. "The Object representing the root of a file directory
// structure shall have the BrowseName FileSystem" (§4.3.2); a directory
// that is not the root of a file system may have another name.
func (s *Server) AddFileDirectory(parent, nodeID *ua.NodeID, name *ua.QualifiedName, cfg FileDirectoryConfig) (*FileDirectory, error) {
	if cfg.Backend == nil {
		return nil, errors.New("server: AddFileDirectory: Backend is required")
	}
	for _, m := range cfg.File.Modes {
		if sc := validFileMode(m); sc != ua.StatusOK {
			return nil, fmt.Errorf("server: AddFileDirectory: mode %#x is not a mode of OPC 10000-20 §4.2.2: %w", uint32(m), sc)
		}
	}
	p, ns, err := s.newChildObject("AddFileDirectory", parent, nodeID, name)
	if err != nil {
		return nil, err
	}
	// The directory is reserved while it is built: a Method of it called
	// meanwhile is refused with Bad_TooManyOperations (serial).
	d := &FileDirectory{s: s, cfg: cfg, ns: ns, base: childIdentifier(nodeID), byID: map[string]*dirEntry{}, busy: true}
	es, err := d.scan("")
	if err != nil {
		return nil, fmt.Errorf("server: AddFileDirectory: %w", err)
	}
	ctx := context.Background()
	d.root = &dirEntry{dir: true, children: map[string]*dirEntry{}}
	d.addDirNodes(d.root, p, nodeID, name, id.HasComponent)
	d.mu.Lock()
	d.byID[nodeID.String()] = d.root
	d.mu.Unlock()
	if err := d.build(ctx, d.root, es); err != nil {
		d.remove(ctx, d.root)
		p.RemoveRef(ua.NewExpandedNodeID(nodeID, "", 0), ua.NewNumericNodeID(0, id.HasComponent), true)
		return nil, fmt.Errorf("server: AddFileDirectory: %w", err)
	}
	d.mu.Lock()
	d.busy = false
	d.mu.Unlock()
	return d, nil
}

// NodeID returns the NodeId of the root.
func (d *FileDirectory) NodeID() *ua.NodeID { return d.root.id() }

// Lookup returns the NodeId of the directory or file of a path ("" is the
// root) and, for a file, its FileObject.
func (d *FileDirectory) Lookup(p string) (*ua.NodeID, *FileObject, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e := d.root
	if p != "" {
		for _, name := range strings.Split(p, "/") {
			if e = e.children[name]; e == nil {
				return nil, nil, false
			}
		}
	}
	return e.id(), e.file, true
}

// scanned is a directory or file the backend has.
type scanned struct {
	name     string
	dir      bool
	file     FileBackend // of a file
	children []scanned   // of a directory
}

// scan asks the backend for what it has below the directory p, without a
// lock of the directory: it is application code. On an error it returns
// what it found before it.
func (d *FileDirectory) scan(p string) ([]scanned, error) {
	es, err := d.cfg.Backend.ReadDir(p)
	if err != nil {
		return nil, err
	}
	var out []scanned
	for _, e := range es {
		if validName(e.Name) != ua.StatusOK {
			continue // a name the address space cannot have
		}
		c := scanned{name: e.Name, dir: e.Dir}
		cp := joinPath(p, e.Name)
		if e.Dir {
			c.children, err = d.scan(cp)
		} else {
			c.file = d.cfg.Backend.File(cp)
		}
		out = append(out, c)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// build adds the nodes of what scan found below a directory. It is called by
// the one writer of the entries (see FileDirectory).
func (d *FileDirectory) build(ctx context.Context, dir *dirEntry, es []scanned) error {
	for _, e := range es {
		if d.taken(ctx, dir, e.name) {
			d.s.cfg.logger.Warn("file directory: the NodeIds of an entry are those of other nodes", "directory", d.base, "path", childPath(dir, e.name))
			continue
		}
		if _, err := d.addScanned(ctx, dir, e); err != nil {
			return err
		}
	}
	return nil
}

// addScanned adds the nodes of a directory or file scan found, and of what is
// below it.
func (d *FileDirectory) addScanned(ctx context.Context, dir *dirEntry, e scanned) (*dirEntry, error) {
	if !e.dir {
		return d.addFile(ctx, dir, e.name, e.file, false)
	}
	c := d.addDir(ctx, dir, e.name)
	return c, d.build(ctx, c, e.children)
}

// joinPath returns the path of the entry name of the directory p.
func joinPath(p, name string) string {
	if p == "" {
		return name
	}
	return p + "/" + name
}

// childPath returns the path of the entry name of a directory.
func childPath(dir *dirEntry, name string) string { return joinPath(dir.path, name) }

// entryID returns the NodeId of the entry name of dir.
func (d *FileDirectory) entryID(dir *dirEntry, name string) *ua.NodeID {
	return ua.NewStringNodeID(dir.id().Namespace(), d.base+"/"+childPath(dir, name))
}

// entryChildren are the names of the nodes of a directory or file below its
// Object, whose NodeIds are its own and "." and the name (childPropertyID).
var entryChildren = func() map[string]bool {
	names := map[string]bool{}
	for _, p := range fileProperties {
		names[p.name] = true
	}
	for _, m := range slices.Concat(fileMethods, dirMethods) {
		names[m.Name] = true
		names[m.Name+".InputArguments"] = true
		names[m.Name+".OutputArguments"] = true
	}
	return names
}()

// taken reports whether the nodes of an entry name of dir would have the
// NodeIds of other nodes: of the application, or of another entry, as "a.Open"
// has that of the Method Open of "a". The NameSpace of the NodeIds is asked
// without the lock of the request when it is one of the application.
func (d *FileDirectory) taken(ctx context.Context, dir *dirEntry, name string) bool {
	for i := range len(name) {
		if name[i] == '.' && dir.children[name[:i]] != nil && entryChildren[name[i+1:]] {
			return true
		}
	}
	for c := range entryChildren {
		if dir.children[name+"."+c] != nil {
			return true
		}
	}
	nid := d.entryID(dir, name)
	taken := false
	d.s.outsideSpaces(ctx, func(context.Context) {
		taken = d.s.Node(nid) != nil
		for c := range entryChildren {
			taken = taken || d.s.Node(childPropertyID(nid, c)) != nil
		}
	})
	return taken
}

// newEntry returns the entry name of dir, with its NodeId and BrowseName.
func (d *FileDirectory) newEntry(dir *dirEntry, name string, isDir bool) (*dirEntry, *ua.NodeID, *ua.QualifiedName) {
	e := &dirEntry{path: childPath(dir, name), dir: isDir, parent: dir}
	return e, d.entryID(dir, name), &ua.QualifiedName{NamespaceIndex: dir.id().Namespace(), Name: name}
}

// link adds e to its directory.
func (d *FileDirectory) link(e *dirEntry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e.parent.children[e.name()] = e
	d.byID[e.id().String()] = e
}

// addDir adds the nodes of a directory of the backend.
func (d *FileDirectory) addDir(ctx context.Context, dir *dirEntry, name string) *dirEntry {
	e, nid, bn := d.newEntry(dir, name, true)
	e.children = map[string]*dirEntry{}
	d.s.outsideSpaces(ctx, func(context.Context) { d.addDirNodes(e, d.s.Node(dir.id()), nid, bn, id.Organizes) })
	d.link(e)
	return e
}

// addFile adds the nodes of a file of the backend, whose content is fb; a
// file held is held before its nodes are added, so that no other session
// opens it before its creator.
func (d *FileDirectory) addFile(ctx context.Context, dir *dirEntry, name string, fb FileBackend, held bool) (*dirEntry, error) {
	e, nid, bn := d.newEntry(dir, name, false)
	cfg := d.cfg.File
	cfg.Backend = fb
	f, err := d.s.NewFile(cfg)
	if err != nil {
		return nil, err
	}
	if held {
		f.hold()
	}
	e.file = f
	d.s.outsideSpaces(ctx, func(context.Context) {
		e.nodes = d.s.addFileNodes(f, d.ns, d.s.Node(dir.id()), nid, bn, id.Organizes)
		for _, n := range e.nodes[1:] {
			if mn := d.s.Node(n); mn != nil && mn.NodeClass() == ua.NodeClassMethod {
				e.methods = append(e.methods, n)
			}
		}
	})
	d.link(e)
	return e, nil
}

// addDirNodes adds the FileDirectoryType Object of a directory.
func (d *FileDirectory) addDirNodes(e *dirEntry, parent *Node, nid *ua.NodeID, name *ua.QualifiedName, refType uint32) {
	obj := d.s.addObjectNode(d.ns, parent, nid, name, id.FileDirectoryType, refType)
	e.nodes = []*ua.NodeID{obj.ID()}
	handlers := map[string]MethodHandler{
		"CreateDirectory": d.serial(e, d.createDirectory(e)),
		"CreateFile":      d.serial(e, d.createFile(e)),
		"Delete":          d.serial(e, d.delete(e)),
		"MoveOrCopy":      d.serial(e, d.moveOrCopy(e)),
	}
	for _, m := range dirMethods {
		added := d.s.addMethodNode(d.ns, obj, m, handlers[m.Name])
		d.s.registerAuditedModuleMethod(obj.ID(), added[0], handlers[m.Name], nil)
		e.nodes = append(e.nodes, added...)
		e.methods = append(e.methods, added[0])
	}
}

// remove removes the nodes of an entry and of all below it: the entries
// under the lock of the directory; then, without it, the handlers of their
// Methods, the handles of their files (whose FileBackend is called without
// the lock of the request) and their nodes.
func (d *FileDirectory) remove(ctx context.Context, e *dirEntry) {
	var gone []*dirEntry
	d.mu.Lock()
	d.unlinkLocked(e, &gone)
	d.mu.Unlock()
	for _, x := range gone {
		for _, m := range x.methods {
			d.s.unregisterMethod(x.id(), m)
		}
	}
	outside(ctx, func(context.Context) {
		for _, x := range gone {
			if x.file != nil {
				x.file.CloseAll()
			}
		}
	})
	d.s.outsideSpaces(ctx, func(context.Context) {
		for _, x := range gone {
			d.removeNodes(x)
		}
	})
}

// unlinkLocked removes e and all below it from the entries, those below
// first, and appends them to gone. d.mu is held.
func (d *FileDirectory) unlinkLocked(e *dirEntry, gone *[]*dirEntry) {
	for _, c := range e.children {
		d.unlinkLocked(c, gone)
	}
	if e.parent != nil {
		delete(e.parent.children, e.name())
	}
	delete(d.byID, e.id().String())
	e.gone = true
	*gone = append(*gone, e)
}

// removeNodes removes the nodes of an entry that unlinkLocked removed.
func (d *FileDirectory) removeNodes(e *dirEntry) {
	obj := e.id()
	if e.file != nil {
		d.s.files.remove(e.file)
	}
	if e.parent != nil {
		if p := d.s.Node(e.parent.id()); p != nil {
			p.RemoveRef(ua.NewExpandedNodeID(obj, "", 0), ua.NewNumericNodeID(0, id.Organizes), true)
		}
	}
	for i := len(e.nodes) - 1; i >= 0; i-- {
		_ = d.ns.DeleteNode(e.nodes[i]) // a node the directory added
	}
}

// serial makes h, a Method of the directory e, the one Method of the
// FileDirectory that runs: a call while another one runs returns
// Bad_TooManyOperations. The entries change only in a Method, so that what h
// checked stays true while it calls the application without the lock of the
// directory. A call admitted before e was removed returns Bad_MethodInvalid.
func (d *FileDirectory) serial(e *dirEntry, h MethodHandler) MethodHandler {
	return func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		d.mu.Lock()
		if d.busy {
			d.mu.Unlock()
			return nil, ua.StatusBadTooManyOperations
		}
		if e.gone {
			d.mu.Unlock()
			return nil, ua.StatusBadMethodInvalid
		}
		d.busy = true
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			d.busy = false
			d.mu.Unlock()
		}()
		return h(ctx, object, method, args)
	}
}

// holdLocked holds the files at and below e, so that none is opened, unless
// one has a handle: such a file "is locked and thus cannot be deleted",
// moved or copied (OPC 10000-20 §4.3.5, §4.3.6). It returns the files it
// held, and whether it held them all.
func holdLocked(e *dirEntry) ([]*FileObject, bool) {
	var held []*FileObject
	ok := walkFiles(e, func(f *FileObject) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.pruneLocked()
		if len(f.handles) > 0 {
			return false
		}
		f.held = true
		held = append(held, f)
		return true
	})
	if !ok {
		unhold(held)
		return nil, false
	}
	return held, true
}

// unhold releases the files holdLocked held, also those removed since from
// the entries.
func unhold(held []*FileObject) {
	for _, f := range held {
		f.unhold()
	}
}

func (f *FileObject) hold() {
	f.mu.Lock()
	f.held = true
	f.mu.Unlock()
}

func (f *FileObject) unhold() {
	f.mu.Lock()
	f.held = false
	f.mu.Unlock()
}

// walkFiles calls fn for the files at and below e until it returns false,
// and reports whether it never did.
func walkFiles(e *dirEntry, fn func(*FileObject) bool) bool {
	if e.file != nil && !fn(e.file) {
		return false
	}
	for _, c := range e.children {
		if !walkFiles(c, fn) {
			return false
		}
	}
	return true
}

// validName checks the name of a directory or file (library
// interpretation: OPC 10000-20 names no rule): it is the name of a
// BrowseName and of an entry of a file system, so it is not empty, not "."
// or "..", and has no "/", "\" or NUL. Another name is Bad_InvalidArgument.
func validName(name string) ua.StatusCode {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return ua.StatusBadInvalidArgument
	}
	return ua.StatusOK
}

// dirStatus is the status of an error of a DirectoryBackend.
func dirStatus(err error) ua.StatusCode {
	switch {
	case errors.Is(err, fs.ErrExist):
		return ua.StatusBadBrowseNameDuplicated
	case errors.Is(err, fs.ErrNotExist):
		return ua.StatusBadNotFound
	}
	return fileStatus(err, ua.StatusBadUnexpectedError)
}

func (d *FileDirectory) authorize(ctx context.Context, op, p string) ua.StatusCode {
	if d.cfg.Authorize == nil {
		return ua.StatusOK
	}
	c, _ := callerOf(ctx)
	return authorizedBy(ctx, op, decided(d.cfg.Authorize(ctx, c.clone(), op, p)))
}

// checkName checks a name for a new entry of dir, the argument of m:
// "A directory with the name already exists" or a file is
// Bad_BrowseNameDuplicated (OPC 10000-20 §4.3.3, §4.3.4: the name is the
// BrowseName of the Object, which is unique among those dir Organizes). One
// whose nodes would have the NodeIds of others is Bad_InvalidArgument
// (library interpretation). It is called by the one writer of the entries.
func (d *FileDirectory) checkName(ctx context.Context, m *uamethod.Method, argument string, dir *dirEntry, name string) ua.StatusCode {
	if sc := validName(name); sc != ua.StatusOK {
		return methodargs.OutOfRange(ctx, sc, m, argument)
	}
	if _, ok := dir.children[name]; ok {
		return ua.StatusBadBrowseNameDuplicated
	}
	if d.taken(ctx, dir, name) {
		return methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, m, argument)
	}
	return ua.StatusOK
}

// createDirectory is CreateDirectory (OPC 10000-20 §4.3.3).
func (d *FileDirectory) createDirectory(dir *dirEntry) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, sc := unpackArguments[uamethod.FileDirectoryTypeCreateDirectoryInput](ctx, uamethod.FileDirectoryTypeCreateDirectory, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		if sc := d.checkName(ctx, uamethod.FileDirectoryTypeCreateDirectory, "DirectoryName", dir, in.DirectoryName); sc != ua.StatusOK {
			return nil, sc
		}
		p := childPath(dir, in.DirectoryName)
		outside(ctx, func(ctx context.Context) {
			if sc = d.authorize(ctx, "CreateDirectory", p); sc == ua.StatusOK {
				if err := d.cfg.Backend.Mkdir(p); err != nil {
					sc = dirStatus(err)
				}
			}
		})
		if sc != ua.StatusOK {
			return nil, sc
		}
		e := d.addDir(ctx, dir, in.DirectoryName)
		return (&uamethod.FileDirectoryTypeCreateDirectoryOutput{DirectoryNodeID: e.id()}).Pack(), ua.StatusOK
	}
}

// createFile is CreateFile (OPC 10000-20 §4.3.4): with requestFileOpen
// "the new file is opened with the Write and Read bits set in the open mode
// after the creation of the file"; otherwise "the returned value shall be
// 0". A file whose Open fails stays created, and the call returns the
// status of Open.
func (d *FileDirectory) createFile(dir *dirEntry) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, sc := unpackArguments[uamethod.FileDirectoryTypeCreateFileInput](ctx, uamethod.FileDirectoryTypeCreateFile, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		if sc := d.checkName(ctx, uamethod.FileDirectoryTypeCreateFile, "FileName", dir, in.FileName); sc != ua.StatusOK {
			return nil, sc
		}
		p := childPath(dir, in.FileName)
		var fb FileBackend
		outside(ctx, func(ctx context.Context) {
			if sc = d.authorize(ctx, "CreateFile", p); sc == ua.StatusOK {
				if err := d.cfg.Backend.CreateFile(p); err != nil {
					sc = dirStatus(err)
				} else {
					fb = d.cfg.Backend.File(p)
				}
			}
		})
		if sc != ua.StatusOK {
			return nil, sc
		}
		// No other session opens the file before its creator does.
		e, err := d.addFile(ctx, dir, in.FileName, fb, in.RequestFileOpen)
		if err != nil {
			outside(ctx, func(context.Context) { _ = d.cfg.Backend.Remove(p) }) // the error is that of the file
			return nil, dirStatus(err)
		}
		out := &uamethod.FileDirectoryTypeCreateFileOutput{FileNodeID: e.id()}
		if in.RequestFileOpen {
			defer e.file.unhold()
			outside(ctx, func(ctx context.Context) {
				out.FileHandle, sc = e.file.openHolding(ctx, fileModeRead|fileModeWrite, true)
			})
			if sc != ua.StatusOK {
				return nil, sc
			}
		}
		return out.Pack(), ua.StatusOK
	}
}

// childLocked returns the entry of a NodeId that dir Organizes: "A file or
// directory with the provided NodeId is not organized by this object" is
// Bad_NotFound (OPC 10000-20 §4.3.5, §4.3.6).
func (d *FileDirectory) childLocked(dir *dirEntry, nid *ua.NodeID) (*dirEntry, ua.StatusCode) {
	if nid == nil {
		return nil, ua.StatusBadNotFound
	}
	e := d.byID[nid.String()]
	if e == nil || e.parent != dir {
		return nil, ua.StatusBadNotFound
	}
	return e, ua.StatusOK
}

// holdLocked holds the files at and below e (the function holdLocked) and
// returns the function that releases them.
func (d *FileDirectory) holdLocked(e *dirEntry) (release func(), ok bool) {
	held, ok := holdLocked(e)
	if !ok {
		return nil, false
	}
	return func() { unhold(held) }, true
}

// delete is Delete (OPC 10000-20 §4.3.5).
func (d *FileDirectory) delete(dir *dirEntry) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, sc := unpackArguments[uamethod.FileDirectoryTypeDeleteInput](ctx, uamethod.FileDirectoryTypeDelete, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		d.mu.Lock()
		e, sc := d.childLocked(dir, in.ObjectToDelete)
		var release func()
		if sc == ua.StatusOK {
			var ok bool
			if release, ok = d.holdLocked(e); !ok {
				sc = ua.StatusBadInvalidState
			}
		}
		d.mu.Unlock()
		if sc != ua.StatusOK {
			return nil, sc
		}
		defer release()
		outside(ctx, func(ctx context.Context) {
			if sc = d.authorize(ctx, "Delete", e.path); sc == ua.StatusOK {
				if err := d.cfg.Backend.Remove(e.path); err != nil {
					sc = dirStatus(err)
				}
			}
		})
		if sc != ua.StatusOK {
			return nil, sc
		}
		d.remove(ctx, e)
		return nil, ua.StatusOK
	}
}

// authorizeMoveOrCopy asks Authorize about a MoveOrCopy of from to to: the
// source is read by a copy and removed by a move, the target is created.
func (d *FileDirectory) authorizeMoveOrCopy(ctx context.Context, from, to string, createCopy bool) ua.StatusCode {
	if sc := d.authorize(ctx, "MoveOrCopy", from); sc != ua.StatusOK {
		return sc
	}
	if !createCopy {
		if sc := d.authorize(ctx, "Delete", from); sc != ua.StatusOK {
			return sc
		}
	}
	return d.authorize(ctx, "MoveOrCopy", to)
}

// moveOrCopyLocked checks a MoveOrCopy of the child of dir in.ObjectToMoveOrCopy
// and holds its files: it returns the entry, the directory and the name of
// the target.
func (d *FileDirectory) moveOrCopyLocked(ctx context.Context, dir *dirEntry, in *uamethod.FileDirectoryTypeMoveOrCopyInput) (e, target *dirEntry, name string, release func(), sc ua.StatusCode) {
	e, sc = d.childLocked(dir, in.ObjectToMoveOrCopy)
	if sc != ua.StatusOK {
		return nil, nil, "", nil, sc
	}
	if in.TargetDirectory != nil {
		target = d.byID[in.TargetDirectory.String()]
	}
	valid := target != nil && target.dir
	for t := target; t != nil; t = t.parent {
		valid = valid && t != e
	}
	if !valid {
		return nil, nil, "", nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.FileDirectoryTypeMoveOrCopy, "TargetDirectory")
	}
	name = in.NewName
	if name == "" {
		name = e.name()
	}
	release, ok := d.holdLocked(e)
	if !ok {
		return nil, nil, "", nil, ua.StatusBadInvalidState
	}
	return e, target, name, release, ua.StatusOK
}

// moveOrCopy is MoveOrCopy (OPC 10000-20 §4.3.6): "If the file or directory
// is just renamed, the targetDirectory matches the ObjectId passed to the
// method call"; an empty newName keeps the name. A targetDirectory that is
// not a directory of the file system, or a directory moved or copied into
// itself, is Bad_InvalidArgument (library interpretation: §4.3.6 names no
// code for it).
func (d *FileDirectory) moveOrCopy(dir *dirEntry) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, sc := unpackArguments[uamethod.FileDirectoryTypeMoveOrCopyInput](ctx, uamethod.FileDirectoryTypeMoveOrCopy, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		d.mu.Lock()
		e, target, name, release, sc := d.moveOrCopyLocked(ctx, dir, in)
		d.mu.Unlock()
		if sc != ua.StatusOK {
			return nil, sc
		}
		defer release()
		if sc := d.checkName(ctx, uamethod.FileDirectoryTypeMoveOrCopy, "NewName", target, name); sc != ua.StatusOK {
			return nil, sc
		}
		to := childPath(target, name)
		n := scanned{name: name, dir: e.dir}
		var scanErr error
		outside(ctx, func(ctx context.Context) {
			if sc = d.authorizeMoveOrCopy(ctx, e.path, to, in.CreateCopy); sc != ua.StatusOK {
				return
			}
			var err error
			if in.CreateCopy {
				err = d.cfg.Backend.Copy(e.path, to)
			} else {
				err = d.cfg.Backend.Rename(e.path, to)
			}
			if err != nil {
				sc = dirStatus(err)
				return
			}
			if n.dir {
				n.children, scanErr = d.scan(to)
			} else {
				n.file = d.cfg.Backend.File(to)
			}
		})
		if sc != ua.StatusOK {
			return nil, sc
		}
		// The target is there before a moved source is gone.
		c, err := d.addScanned(ctx, target, n)
		if !in.CreateCopy {
			d.remove(ctx, e)
		}
		if err == nil {
			err = scanErr
		}
		if err != nil {
			return nil, dirStatus(err)
		}
		return (&uamethod.FileDirectoryTypeMoveOrCopyOutput{NewNodeID: c.id()}).Pack(), ua.StatusOK
	}
}
