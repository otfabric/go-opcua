// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// This file is the FileType of OPC 10000-20 §4.2: the handles a client
// opens with Open, and the Methods and Properties of a FileType Object. The
// TrustList objects (Part 12 §7.8.2), the PubSubConfiguration object
// (Part 14 §9.1.3.7) and the ConnectionManagerConfiguration of OPC UA FX
// (uafx/fxserver) are files of it with Methods of their own.

// DefaultFileMaxByteStringLength is the most one Read of a FileObject
// returns when FileConfig.MaxByteStringLength is zero.
const DefaultFileMaxByteStringLength = 1 << 20

// defaultFileMaxHandles bounds the handles of a FileObject open at once
// when FileConfig.MaxHandles is zero.
const defaultFileMaxHandles = 32

// FileBackend is the content of a file that a [FileObject] serves.
//
// The methods are called from the goroutines of the requests, without the
// locks of the server and concurrently for the handles of different
// sessions; the methods of the content of one handle are called one at a
// time. A handle that ends while an operation uses it (the end of its
// session, [FileObject.CloseAll], a refusal of Authorize) no longer counts
// at once: the content of a new handle may be opened, also for writing,
// before the content of the ended one is closed when the operation
// returns. A backend is used by one FileObject. Errors may be ua.StatusCode
// values, which the Method returns; another error is Bad_UnexpectedError
// (OPC 10000-20 §4.2.2, Table 4, §4.2.4, Table 6).
type FileBackend interface {
	// Open opens the content for a new handle with the mode of the Open
	// Method, after the FileObject checked the mode and that the handle
	// may be opened (OPC 10000-20 §4.2.2): with EraseExisting the content
	// of the handle is empty. The FileObject reads and writes the content
	// at the position of the handle and closes it with Close, at the end
	// of the session of the handle or with [FileObject.CloseAll]. When Open,
	// or a method of the content, panics or ends the goroutine
	// (runtime.Goexit), the handle is not kept locked or reserved, and a
	// content Open returned is closed; a panic of Close at the end of a
	// session is logged.
	Open(ctx context.Context, mode ua.OpenFileMode) (FileContent, error)

	// Size is the value of the Size Property: "The size of the file in
	// Bytes" (OPC 10000-20 §4.2.1). A ua.StatusCode error is the status of
	// the value, so Bad_NotSupported for a size the backend cannot tell.
	Size() (uint64, error)
}

// FileModTimer is a FileBackend that knows when its content was last
// modified: the LastModifiedTime Property of the FileObject (OPC 10000-20
// §4.2.1).
type FileModTimer interface {
	ModTime() (time.Time, error)
}

// FileContent is the content of an open handle of a FileObject.
type FileContent interface {
	io.ReaderAt
	io.WriterAt
	// Size returns the size of the content in bytes: Append opens at it
	// and SetPosition does not go past it (OPC 10000-20 §4.2.2, §4.2.7).
	Size() (int64, error)
	// Close closes the content: the client closed the handle (Close), or
	// its session ended, which OPC 10000-20 §4.2.5 leaves to the server:
	// "It is server-dependent whether the written data are persistently
	// stored if the session is ended without calling the Close Method".
	Close() error
}

// FileConfig configures a [FileObject].
type FileConfig struct {
	// Backend is the content of the file; it is required.
	Backend FileBackend

	// Writable is the value of the Writable and UserWritable Properties
	// (OPC 10000-20 §4.2.1). Open with the Write bit of a file that is not
	// writable returns Bad_NotWritable.
	Writable bool

	// Modes are the modes Open accepts; nil accepts every mode OPC
	// 10000-20 §4.2.2 allows (Table 4: the reserved bits 4 to 7 zero,
	// EraseExisting only with Write). Another mode is Bad_InvalidArgument
	// ("Mode setting is invalid"). A subtype narrows them: a TrustList
	// takes Read and Write with EraseExisting only (Part 12 §7.8.2.1).
	Modes []ua.OpenFileMode

	// MaxByteStringLength is the most bytes one Read returns and the value
	// of the MaxByteStringLength Property (OPC 10000-20 §4.2.1). Zero is
	// DefaultFileMaxByteStringLength.
	MaxByteStringLength uint32

	// MimeType is the value of the MimeType Property (OPC 10000-20 §4.2.1,
	// "based on RFC 2046"); "" leaves the Property out.
	MimeType string

	// MaxHandles bounds the handles open at once; Open returns
	// Bad_TooManyOperations beyond it. Zero is 32.
	MaxHandles int

	// MaxHandlesPerSource bounds the handles that the sessions of one source
	// have open at once: an IPv4 address, the /64 prefix of an IPv6 address,
	// or all clients without a usable remote address together. Open returns
	// Bad_TooManyOperations beyond it. Zero or a negative value is a quarter
	// of MaxHandles, 8 of the default 32, and MaxHandles itself when that is
	// below 8; MaxHandles or more lifts the bound.
	MaxHandlesPerSource int

	// Authorize, if set, decides whether the caller may open the file with
	// the mode, after the checks of the mode: ua.StatusOK allows it, a Bad
	// status is the result of Open, and another one refuses it with
	// Bad_UserAccessDenied. It gets a copy of the caller. It is asked again, with the
	// caller and the mode of the handle, before each use of a handle of
	// Open: the user identity of the session may have changed (Part 4
	// §5.7.3.1). One it refuses then is the result of the call, and ends
	// the handle; what was written with it and not kept yet is dropped. It
	// is called without the locks of the server, and may be called
	// concurrently for different sessions.
	Authorize func(ctx context.Context, caller *MethodCaller, mode ua.OpenFileMode) ua.StatusCode

	// OnChange, if set, is called in a goroutine of its own after Open or
	// Close changed the OpenCount, and after a handle that was opened for
	// writing is closed (Size and LastModifiedTime may change).
	OnChange func()
}

// FileObject is a file of the FileType of OPC 10000-20 §4.2.1: the handles
// that sessions opened, with their position, and the Methods Open, Close,
// Read, Write, GetPosition and SetPosition on them.
//
// [Server.AddFile] adds a FileType Object to the address space and
// [Server.ServeFile] serves one that exists (an imported NodeSet); with
// [Server.NewFile] the caller attaches the handlers of [FileObject.Method]
// and the values of [FileObject.Property] to nodes of its own, and a
// subtype adds Methods that use the handles ([FileObject.OpenBytes],
// [FileObject.CloseAndTake]).
//
// A handle belongs to the session that opened it: "The fileHandle is
// generated by the server and is unique for the Session. Clients cannot
// transfer the fileHandle to another Session" (OPC 10000-20 §4.2.2). A
// handle of another session is Bad_InvalidArgument, as an unknown one, and
// the handles of a session are closed when the session ends.
type FileObject struct {
	s       *Server
	cfg     FileConfig
	maxRead int

	mu      sync.Mutex
	handles map[uint32]*fileHandle
	next    uint32
	open    int // the handles that are not being opened
	// held: a Method of the FileDirectory of the file deletes, moves or
	// copies it, and no handle is opened meanwhile.
	held bool

	nodes []*ua.NodeID // the Properties that change, notified by notify
}

// fileHandle is an open handle. Its fields are guarded by the mu of the
// FileObject, but content and pos, which the operation that reserved the
// handle (busy) uses without the lock: the content is application code.
type fileHandle struct {
	session *ua.NodeID
	source  string // of the client that created the session
	mode    ua.OpenFileMode
	opening bool // the backend is opening the content
	// authorized: Authorize decides every use, not only the Open.
	authorized bool

	content FileContent
	pos     int64
	// busy: an operation reserved the handle. closing: the handle was
	// removed while it was busy, and the content is closed when the
	// operation ends; discard: what was written is dropped then. closed:
	// the content is closed, or being closed.
	busy, closing, discard, closed bool
}

// The bits of the mode of Open (OPC 10000-20 §4.2.2, Table 4).
const (
	fileModeRead          = ua.OpenFileModeRead
	fileModeWrite         = ua.OpenFileModeWrite
	fileModeEraseExisting = ua.OpenFileModeEraseExisting
	fileModeAppend        = ua.OpenFileModeAppend
	// fileModeReserved are bits 4 to 7, which are "Reserved for future
	// use. Shall always be zero." (Table 4).
	fileModeReserved = ^(fileModeRead | fileModeWrite | fileModeEraseExisting | fileModeAppend)
)

// NewFile returns a FileObject of the server that is not in the address
// space: see [FileObject.Method] and [FileObject.Property].
func (s *Server) NewFile(cfg FileConfig) (*FileObject, error) {
	if s == nil {
		return nil, errors.New("server: NewFile: nil server")
	}
	if cfg.Backend == nil {
		return nil, errors.New("server: NewFile: Backend is required")
	}
	for _, m := range cfg.Modes {
		if sc := validFileMode(m); sc != ua.StatusOK {
			return nil, fmt.Errorf("server: NewFile: mode %#x is not a mode of OPC 10000-20 §4.2.2: %w", uint32(m), sc)
		}
	}
	if cfg.MaxByteStringLength == 0 {
		cfg.MaxByteStringLength = DefaultFileMaxByteStringLength
	}
	if cfg.MaxHandles <= 0 {
		cfg.MaxHandles = defaultFileMaxHandles
	}
	cfg.MaxHandlesPerSource = fileHandlesPerSource(cfg.MaxHandlesPerSource, cfg.MaxHandles)
	cfg.Modes = slices.Clone(cfg.Modes)
	f := &FileObject{s: s, cfg: cfg, handles: map[uint32]*fileHandle{}}
	// Read's length is an Int32.
	f.maxRead = int(min(uint64(cfg.MaxByteStringLength), uint64(1<<31-1)))
	s.files.add(f)
	return f, nil
}

// validFileMode checks a mode against Table 4 of OPC 10000-20 §4.2.2: the
// reserved bits "Shall always be zero", and EraseExisting "can only be set
// if the file is opened for writing".
func validFileMode(m ua.OpenFileMode) ua.StatusCode {
	if m&fileModeReserved != 0 || m&fileModeEraseExisting != 0 && m&fileModeWrite == 0 {
		return ua.StatusBadInvalidArgument
	}
	return ua.StatusOK
}

// Method returns the handler of a Method of FileType by its BrowseName:
// Open, Close, Read, Write, GetPosition or SetPosition (OPC 10000-20 §4.2.2
// to §4.2.7); nil for another name. The arguments are checked against the
// declarations of namespace 0 (package uamethod).
func (f *FileObject) Method(name string) MethodHandler {
	switch name {
	case "Open":
		return f.handleOpen
	case "Close":
		return f.handleClose
	case "Read":
		return f.handleRead
	case "Write":
		return f.handleWrite
	case "GetPosition":
		return f.handleGetPosition
	case "SetPosition":
		return f.handleSetPosition
	}
	return nil
}

// fileMethods are the Methods of FileType.
var fileMethods = []*uamethod.Method{
	uamethod.FileTypeOpen, uamethod.FileTypeClose, uamethod.FileTypeRead,
	uamethod.FileTypeWrite, uamethod.FileTypeGetPosition, uamethod.FileTypeSetPosition,
}

// Property returns the value of a Property of FileType by its BrowseName:
// Size, Writable, UserWritable, OpenCount, MaxByteStringLength, MimeType
// (when FileConfig.MimeType is set) or LastModifiedTime (when the backend
// is a FileModTimer) (OPC 10000-20 §4.2.1); nil for another name.
func (f *FileObject) Property(name string) ValueFunc {
	switch name {
	case "Size":
		return func() *ua.DataValue {
			n, err := f.cfg.Backend.Size()
			if err != nil {
				return badValue(fileStatus(err, ua.StatusBadUnexpectedError))
			}
			return DataValueFromValue(n)
		}
	case "Writable", "UserWritable":
		return static(f.cfg.Writable)
	case "OpenCount":
		return func() *ua.DataValue { return DataValueFromValue(uint16(min(f.OpenCount(), 1<<16-1))) }
	case "MaxByteStringLength":
		return static(f.cfg.MaxByteStringLength)
	case "MimeType":
		if f.cfg.MimeType != "" {
			return static(f.cfg.MimeType)
		}
	case "LastModifiedTime":
		if mt, ok := f.cfg.Backend.(FileModTimer); ok {
			return func() *ua.DataValue {
				t, err := mt.ModTime()
				if err != nil {
					return badValue(fileStatus(err, ua.StatusBadUnexpectedError))
				}
				return DataValueFromValue(t.UTC())
			}
		}
	}
	return nil
}

// fileProperties are the Properties of FileType with their DataType; the
// first four are Mandatory (OPC 10000-20 §4.2.1, Table 1).
var fileProperties = []struct {
	name     string
	dataType uint32
}{
	{"Size", 9}, {"Writable", 1}, {"UserWritable", 1}, {"OpenCount", 5},
	{"MimeType", 12}, {"MaxByteStringLength", 7}, {"LastModifiedTime", 294},
}

// fileStatus returns the status an error of a backend stands for: a
// ua.StatusCode in its chain, else def.
func fileStatus(err error, def ua.StatusCode) ua.StatusCode {
	var sc ua.StatusCode
	if errors.As(err, &sc) && sc != ua.StatusOK {
		return sc
	}
	return def
}

// OpenCount is the number of open handles, the value of the OpenCount
// Property: "the number of currently valid file handles on the file"
// (OPC 10000-20 §4.2.1).
func (f *FileObject) OpenCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneLocked()
	return f.open
}

// openForWriting reports whether a valid handle of the file was opened for
// writing.
func (f *FileObject) openForWriting() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneLocked()
	for _, x := range f.handles {
		if x.mode&fileModeWrite != 0 {
			return true
		}
	}
	return false
}

// CloseAll closes every handle, as the end of their sessions does.
func (f *FileObject) CloseAll() {
	f.mu.Lock()
	var hs []*fileHandle
	for h, x := range f.handles {
		delete(f.handles, h)
		if !x.opening {
			f.open--
			hs = append(hs, x)
		}
	}
	f.mu.Unlock()
	f.closeHandles(hs)
}

// sessionEnded closes the handles of a session that ended.
func (f *FileObject) sessionEnded(session *ua.NodeID) {
	f.mu.Lock()
	var hs []*fileHandle
	for h, x := range f.handles {
		if x.session.Equal(session) {
			delete(f.handles, h)
			if !x.opening {
				f.open--
				hs = append(hs, x)
			}
		}
	}
	f.mu.Unlock()
	f.closeHandles(hs)
}

// pruneLocked forgets the handles of sessions the server no longer has,
// for a session that ended before the FileObject was told.
func (f *FileObject) pruneLocked() {
	var hs []*fileHandle
	for h, x := range f.handles {
		if !x.opening && !f.s.sb.hasID(x.session) {
			delete(f.handles, h)
			f.open--
			hs = append(hs, x)
		}
	}
	if len(hs) > 0 {
		go f.closeHandles(hs)
	}
}

// closeHandles closes the content of removed handles, one after the other
// as before, on a goroutine of its own, and notifies. It waits for them at
// most fileCloseBound in all; the closes go on after that.
func (f *FileObject) closeHandles(hs []*fileHandle) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, x := range hs {
			if c := f.beginClose(x, false); c != nil {
				<-c
			}
		}
	}()
	f.awaitShut(done)
	if len(hs) > 0 {
		f.notify()
	}
}

// closeHandle closes the content of a handle its caller removed, dropping
// what was written with it when discard is set: only the one that removes a
// handle closes it. The content of a handle an operation uses is closed when
// the operation ends (release): it is never closed under the operation, nor
// waited for.
func (f *FileObject) closeHandle(x *fileHandle, discard bool) {
	if c := f.beginClose(x, discard); c != nil {
		f.awaitShut(c)
	}
}

// beginClose starts to close the content of x, unless a call holds it
// (busy; release closes it then): it returns the channel shut closes.
func (f *FileObject) beginClose(x *fileHandle, discard bool) <-chan struct{} {
	f.mu.Lock()
	if x.busy {
		x.closing = true
		x.discard = x.discard || discard
		f.mu.Unlock()
		return nil
	}
	x.closed = true
	f.mu.Unlock()
	return f.shut(x, discard)
}

// fileCloseBound is how long the server waits for the content of files of
// the application to close (FileContent.Close) when a session ends or a
// handle is removed: the session reaper and Server.Close run it.
var fileCloseBound = 5 * time.Second

// awaitShut waits for a close, at most fileCloseBound.
func (f *FileObject) awaitShut(shut <-chan struct{}) {
	t := time.NewTimer(fileCloseBound)
	defer t.Stop()
	select {
	case <-shut:
	case <-t.C:
		f.s.cfg.logger.Warn("server: the content of a file did not close in time", "bound", fileCloseBound)
	}
}

// shut closes the content of x on a goroutine of its own and returns the
// channel closed when it returned. There is nothing to report a failure of
// the backend to: a panic of it is logged, and the other handles are closed
// all the same.
func (f *FileObject) shut(x *fileHandle, discard bool) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				logPanic(f.s.cfg.logger, "closing a file", r)
			}
		}()
		if d, ok := x.content.(fileDiscarder); ok && discard {
			d.discard()
		}
		_ = x.content.Close()
	}()
	return done
}

// release ends the reservation of the handle x; the content of a handle
// removed meanwhile is closed now.
func (f *FileObject) release(x *fileHandle) {
	f.mu.Lock()
	x.busy = false
	shut, discard := x.closing && !x.closed, x.discard
	if shut {
		x.closed = true
	}
	f.mu.Unlock()
	if shut {
		f.awaitShut(f.shut(x, discard))
	}
}

// notify tells OnChange and the monitored items of the Properties that the
// file changed.
func (f *FileObject) notify() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logPanic(f.s.cfg.logger, "notifying a change of a file", r)
			}
		}()
		f.mu.Lock()
		nodes := slices.Clone(f.nodes)
		f.mu.Unlock()
		for _, n := range nodes {
			f.s.ChangeNotification(n)
		}
		if f.cfg.OnChange != nil {
			f.cfg.OnChange()
		}
	}()
}

// fileCaller returns the caller of a Method that has a session.
func fileCaller(ctx context.Context) (*MethodCaller, bool) {
	c, ok := callerOf(ctx)
	return c, ok && c.SessionID != nil
}

// Open is the Open Method (OPC 10000-20 §4.2.2) for the caller of ctx.
func (f *FileObject) Open(ctx context.Context, mode ua.OpenFileMode) (uint32, ua.StatusCode) {
	return f.openHolding(ctx, mode, false)
}

// openHolding is Open; past opens the file while it is held, for the creator of a
// file that CreateFile holds until it is opened.
func (f *FileObject) openHolding(ctx context.Context, mode ua.OpenFileMode, past bool) (uint32, ua.StatusCode) {
	c, ok := fileCaller(ctx)
	if !ok {
		return 0, ua.StatusBadSessionIDInvalid
	}
	if sc := validFileMode(mode); sc != ua.StatusOK {
		return 0, sc
	}
	if f.cfg.Modes != nil && !slices.Contains(f.cfg.Modes, mode) {
		return 0, ua.StatusBadInvalidArgument
	}
	if mode&fileModeWrite != 0 && !f.cfg.Writable {
		return 0, ua.StatusBadNotWritable
	}
	if a := f.cfg.Authorize; a != nil {
		if sc := authorizedBy(ctx, "Open", decided(a(ctx, c.clone(), mode))); sc != ua.StatusOK {
			return 0, sc
		}
	}
	return f.openWith(c.SessionID, mode, true, past, func() (FileContent, error) { return f.cfg.Backend.Open(ctx, mode) })
}

// OpenBytes opens a handle for reading on data, for an Open Method of a
// subtype of FileType whose content is not that of the backend
// (OpenWithMasks of TrustListType, Part 12 §7.8.2.2). The handle is as one
// of Open with the Read bit.
func (f *FileObject) OpenBytes(ctx context.Context, data []byte) (uint32, ua.StatusCode) {
	c, ok := fileCaller(ctx)
	if !ok {
		return 0, ua.StatusBadSessionIDInvalid
	}
	return f.openWith(c.SessionID, fileModeRead, false, false, func() (FileContent, error) {
		return &bytesContent{data: data, readOnly: true}, nil
	})
}

// openWith opens a handle: the rules of OPC 10000-20 §4.2.2 for the handles
// already open, then the content. The handle is reserved while the backend
// opens the content, so that a second writer is refused before the first
// one erased the file.
func (f *FileObject) openWith(sess *ua.NodeID, mode ua.OpenFileMode, authorized, past bool, open func() (FileContent, error)) (uint32, ua.StatusCode) {
	source := sourceOf(f.s.sb.byID(sess))
	f.mu.Lock()
	f.pruneLocked()
	if f.held && !past {
		// Library interpretation: the file is being deleted, moved or
		// copied, which an open handle prevents (OPC 10000-20 §4.3.5,
		// §4.3.6), so no handle is opened meanwhile.
		f.mu.Unlock()
		return 0, ua.StatusBadInvalidState
	}
	for _, o := range f.handles {
		// "Clients can open the same file several times for read. A
		// request to open for writing shall return Bad_NotWritable when
		// the file is already opened. A request to open for reading shall
		// return Bad_NotReadable when the file is already opened for
		// writing." (OPC 10000-20 §4.2.2)
		if mode&fileModeWrite != 0 {
			f.mu.Unlock()
			return 0, ua.StatusBadNotWritable
		}
		if o.mode&fileModeWrite != 0 {
			f.mu.Unlock()
			return 0, ua.StatusBadNotReadable
		}
	}
	if len(f.handles) >= f.cfg.MaxHandles {
		f.mu.Unlock()
		f.s.limitHit(limFileHandleRejected, "", 1)
		return 0, ua.StatusBadTooManyOperations
	}
	ofSource := 0
	for _, o := range f.handles {
		if o.source == source {
			ofSource++
		}
	}
	if ofSource >= f.cfg.MaxHandlesPerSource {
		f.mu.Unlock()
		f.s.limitHit(limFileHandleSourceRefused, "", 1)
		return 0, ua.StatusBadTooManyOperations
	}
	// A handle is never 0: CreateFile returns 0 for no handle (OPC
	// 10000-20 §4.3.4).
	for {
		f.next++
		if _, used := f.handles[f.next]; f.next != 0 && !used {
			break
		}
	}
	h := f.next
	x := &fileHandle{session: sess, source: source, mode: mode, opening: true, authorized: authorized}
	f.handles[h] = x
	f.mu.Unlock()

	// The backend opens the content. When it panics or ends the goroutine,
	// the reserved handle goes, and the content it opened is closed.
	var content FileContent
	opened := false
	defer func() {
		if opened {
			return
		}
		f.mu.Lock()
		if f.handles[h] == x {
			delete(f.handles, h)
		}
		f.mu.Unlock()
		if content != nil {
			_ = content.Close() // nothing to report it to
		}
	}()
	content, err := open()
	var pos int64
	if err == nil && mode&fileModeAppend != 0 {
		// "File is opened at end of the file." (Table 4)
		pos, err = content.Size()
		if err != nil {
			_ = content.Close() // the Open fails with err
		}
	}
	opened = true

	f.mu.Lock()
	if f.handles[h] != x {
		// The session ended, or CloseAll ran, meanwhile.
		f.mu.Unlock()
		if err == nil {
			// The handle was never returned: nothing was written with it.
			if d, ok := content.(fileDiscarder); ok {
				d.discard()
			}
			_ = content.Close() // nothing to report it to
		}
		return 0, ua.StatusBadSessionClosed
	}
	if err != nil {
		delete(f.handles, h)
		f.mu.Unlock()
		return 0, fileStatus(err, ua.StatusBadUnexpectedError)
	}
	x.content, x.pos, x.opening = content, pos, false
	f.open++
	f.mu.Unlock()
	f.notify()
	return h, ua.StatusOK
}

// handle reserves the handle h of the caller of ctx, which release ends:
// "Invalid file handle in call" is Bad_InvalidArgument (OPC 10000-20 §4.2.3
// to §4.2.7). A handle another operation uses is Bad_TooManyOperations: the
// requests of a session are handled one after the other, so only a caller
// of the methods of the FileObject itself meets one.
func (f *FileObject) handle(ctx context.Context, h uint32) (*fileHandle, ua.StatusCode) {
	if sc := f.reauthorize(ctx, h); sc != ua.StatusOK {
		return nil, sc
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	x := f.handleLocked(ctx, h)
	switch {
	case x == nil:
		return nil, ua.StatusBadInvalidArgument
	case x.busy:
		return nil, ua.StatusBadTooManyOperations
	}
	x.busy = true
	return x, ua.StatusOK
}

// valid reports whether the caller of ctx has the handle h, which Authorize
// still allows.
func (f *FileObject) valid(ctx context.Context, h uint32) bool {
	if f.reauthorize(ctx, h) != ua.StatusOK {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.handleLocked(ctx, h) != nil
}

// handleLocked returns the handle h of the caller of ctx, nil when it has
// none.
func (f *FileObject) handleLocked(ctx context.Context, h uint32) *fileHandle {
	c, ok := fileCaller(ctx)
	x := f.handles[h]
	if !ok || x == nil || x.opening || !x.session.Equal(c.SessionID) {
		return nil
	}
	return x
}

// reauthorize asks Authorize whether the caller of ctx may still use its
// handle h: the rights are those of the identity the session has now ("what
// resources the Client has access to during this Session", Part 4
// §5.7.3.2). A refused handle ends.
func (f *FileObject) reauthorize(ctx context.Context, h uint32) ua.StatusCode {
	a := f.cfg.Authorize
	if a == nil {
		return ua.StatusOK
	}
	f.mu.Lock()
	x := f.handleLocked(ctx, h)
	f.mu.Unlock()
	if x == nil || !x.authorized {
		return ua.StatusOK // the caller of reauthorize refuses an unknown one
	}
	c, _ := fileCaller(ctx)
	sc := authorizedBy(ctx, "Open", decided(a(ctx, c.clone(), x.mode)))
	if sc == ua.StatusOK {
		return sc
	}
	f.mu.Lock()
	ended := f.handles[h] == x
	if ended {
		delete(f.handles, h)
		f.open--
	}
	f.mu.Unlock()
	if ended {
		f.closeHandle(x, true)
		f.notify()
	}
	return sc
}

// Close is the Close Method (OPC 10000-20 §4.2.3): "When a client closes a
// file the handle becomes invalid.".
func (f *FileObject) Close(ctx context.Context, h uint32) ua.StatusCode {
	x, sc := f.remove(ctx, h, nil)
	if sc != ua.StatusOK {
		return sc
	}
	return f.closeContent(x)
}

// remove removes the handle h of the caller, after check (if not nil)
// accepted it; the caller closes its content (closeContent).
func (f *FileObject) remove(ctx context.Context, h uint32, check func(*fileHandle) ua.StatusCode) (*fileHandle, ua.StatusCode) {
	x, sc := f.handle(ctx, h)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if check != nil {
		// check reads the content, which may panic or end the goroutine:
		// the handle is not left reserved then.
		checked := false
		defer func() {
			if !checked {
				f.release(x)
			}
		}()
		sc := check(x)
		checked = true
		if sc != ua.StatusOK {
			f.release(x)
			return nil, sc
		}
	}
	f.mu.Lock()
	if f.handles[h] != x {
		// The session ended, or CloseAll ran, meanwhile: release closes
		// the content.
		f.mu.Unlock()
		f.release(x)
		return nil, ua.StatusBadInvalidArgument
	}
	delete(f.handles, h)
	f.open--
	x.busy, x.closed = false, true
	f.mu.Unlock()
	return x, ua.StatusOK
}

// closeContent closes the content of a removed handle.
func (f *FileObject) closeContent(x *fileHandle) ua.StatusCode {
	defer f.notify() // also when Close panics: the handle is gone
	if err := x.content.Close(); err != nil {
		return fileStatus(err, ua.StatusBadUnexpectedError)
	}
	return ua.StatusOK
}

// CloseAndTake closes the handle h of the caller of ctx, which must have
// been opened for writing, and returns what was written: the CloseAndUpdate
// Method of a subtype of FileType (TrustListType, Part 12 §7.8.2.3;
// PubSubConfigurationType, Part 14 §9.1.3.7.6) applies it. A handle that was
// not opened for writing is Bad_InvalidState. check, if not nil, is called
// with the content first: a status other than Good is returned and the
// handle stays open.
func (f *FileObject) CloseAndTake(ctx context.Context, h uint32, check func(data []byte) ua.StatusCode) ([]byte, ua.StatusCode) {
	var data []byte
	x, sc := f.remove(ctx, h, func(x *fileHandle) ua.StatusCode {
		if x.mode&fileModeWrite == 0 {
			return ua.StatusBadInvalidState
		}
		b, sc := readContentAll(x.content)
		if sc != ua.StatusOK {
			return sc
		}
		if check != nil {
			if sc := check(b); sc != ua.StatusOK {
				return sc
			}
		}
		data = b
		return ua.StatusOK
	})
	if sc != ua.StatusOK {
		return nil, sc
	}
	if sc := f.closeContent(x); sc != ua.StatusOK {
		return nil, sc
	}
	return data, ua.StatusOK
}

// readContentAll returns the whole content.
func readContentAll(c FileContent) ([]byte, ua.StatusCode) {
	if b, ok := c.(*bytesContent); ok {
		return b.data, ua.StatusOK
	}
	n, err := c.Size()
	if err != nil {
		return nil, fileStatus(err, ua.StatusBadUnexpectedError)
	}
	b := make([]byte, n)
	k, err := c.ReadAt(b, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fileStatus(err, ua.StatusBadUnexpectedError)
	}
	return b[:k], ua.StatusOK
}

// Read is the Read Method (OPC 10000-20 §4.2.4): up to length bytes from
// the position of the handle, at most MaxByteStringLength; an empty result
// is the end of the file. "Only positive values are allowed" for length:
// zero or less is Bad_InvalidArgument ("non-positive length", Table 6). A
// handle not opened for reading is Bad_InvalidState.
func (f *FileObject) Read(ctx context.Context, h uint32, length int32) ([]byte, ua.StatusCode) {
	x, sc := f.handle(ctx, h)
	if sc != ua.StatusOK {
		return nil, sc
	}
	defer f.release(x)
	if length <= 0 {
		return nil, ua.StatusBadInvalidArgument
	}
	if x.mode&fileModeRead == 0 {
		return nil, ua.StatusBadInvalidState
	}
	size, err := x.content.Size()
	if err != nil {
		return nil, fileStatus(err, ua.StatusBadUnexpectedError)
	}
	n := min(int64(length), int64(f.maxRead), max(size-x.pos, 0))
	b := make([]byte, n)
	k, err := x.content.ReadAt(b, x.pos)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fileStatus(err, ua.StatusBadUnexpectedError)
	}
	x.pos += int64(k)
	return b[:k], ua.StatusOK
}

// Write is the Write Method (OPC 10000-20 §4.2.5): data at the position of
// the handle, which advances by the bytes written. "Writing an empty or null
// ByteString returns a Good result code without any affect on the file." A
// handle not opened for writing is Bad_InvalidState.
func (f *FileObject) Write(ctx context.Context, h uint32, data []byte) ua.StatusCode {
	x, sc := f.handle(ctx, h)
	if sc != ua.StatusOK {
		return sc
	}
	defer f.release(x)
	if x.mode&fileModeWrite == 0 {
		return ua.StatusBadInvalidState
	}
	if len(data) == 0 {
		return ua.StatusOK
	}
	k, err := x.content.WriteAt(data, x.pos)
	x.pos += int64(k)
	if err != nil {
		return fileStatus(err, ua.StatusBadUnexpectedError)
	}
	return ua.StatusOK
}

// GetPosition is the GetPosition Method (OPC 10000-20 §4.2.6).
func (f *FileObject) GetPosition(ctx context.Context, h uint32) (uint64, ua.StatusCode) {
	x, sc := f.handle(ctx, h)
	if sc != ua.StatusOK {
		return 0, sc
	}
	defer f.release(x)
	return uint64(x.pos), ua.StatusOK
}

// SetPosition is the SetPosition Method (OPC 10000-20 §4.2.7), which clamps
// the position: "If the position is higher than the file size the position
// is set to the end of the file." (§4.2.7).
func (f *FileObject) SetPosition(ctx context.Context, h uint32, pos uint64) ua.StatusCode {
	x, sc := f.handle(ctx, h)
	if sc != ua.StatusOK {
		return sc
	}
	defer f.release(x)
	size, err := x.content.Size()
	if err != nil {
		return fileStatus(err, ua.StatusBadUnexpectedError)
	}
	x.pos = int64(min(pos, uint64(max(size, 0))))
	return ua.StatusOK
}

// The Method handlers: the arguments are those of the declarations of
// namespace 0, which the Call service has checked already when the Method
// node has them (validateMethodInputs).

func (f *FileObject) handleOpen(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.FileTypeOpenInput](ctx, uamethod.FileTypeOpen, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	h, sc := f.Open(ctx, ua.OpenFileMode(in.Mode))
	if sc != ua.StatusOK {
		// "Mode setting is invalid" (§4.2.2)
		return nil, methodargs.OutOfRange(ctx, sc, uamethod.FileTypeOpen, "Mode")
	}
	return (&uamethod.FileTypeOpenOutput{FileHandle: h}).Pack(), ua.StatusOK
}

func (f *FileObject) handleClose(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.FileTypeCloseInput](ctx, uamethod.FileTypeClose, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	return nil, fileHandleStatus(ctx, f.Close(ctx, in.FileHandle), uamethod.FileTypeClose)
}

func (f *FileObject) handleRead(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.FileTypeReadInput](ctx, uamethod.FileTypeRead, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	b, sc := f.Read(ctx, in.FileHandle, in.Length)
	if sc != ua.StatusOK {
		// "Invalid file handle in call or non-positive length" (§4.2.4)
		var bad []string
		if !f.valid(ctx, in.FileHandle) {
			bad = append(bad, "FileHandle")
		}
		if in.Length <= 0 {
			bad = append(bad, "Length")
		}
		return nil, methodargs.OutOfRange(ctx, sc, uamethod.FileTypeRead, bad...)
	}
	return (&uamethod.FileTypeReadOutput{Data: b}).Pack(), ua.StatusOK
}

func (f *FileObject) handleWrite(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.FileTypeWriteInput](ctx, uamethod.FileTypeWrite, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	return nil, fileHandleStatus(ctx, f.Write(ctx, in.FileHandle, in.Data), uamethod.FileTypeWrite)
}

func (f *FileObject) handleGetPosition(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.FileTypeGetPositionInput](ctx, uamethod.FileTypeGetPosition, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	pos, sc := f.GetPosition(ctx, in.FileHandle)
	if sc != ua.StatusOK {
		return nil, fileHandleStatus(ctx, sc, uamethod.FileTypeGetPosition)
	}
	return (&uamethod.FileTypeGetPositionOutput{Position: pos}).Pack(), ua.StatusOK
}

func (f *FileObject) handleSetPosition(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.FileTypeSetPositionInput](ctx, uamethod.FileTypeSetPosition, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	return nil, fileHandleStatus(ctx, f.SetPosition(ctx, in.FileHandle, in.Position), uamethod.FileTypeSetPosition)
}

// fileHandleStatus is the result sc of a Method of a file: "Invalid file
// handle in call" is Bad_InvalidArgument (OPC 10000-20 §4.2.3 to §4.2.7).
func fileHandleStatus(ctx context.Context, sc ua.StatusCode, m *uamethod.Method) ua.StatusCode {
	return methodargs.OutOfRange(ctx, sc, m, "FileHandle")
}

// fileRegistry are the FileObjects of a server, whose handles end with
// their session.
type fileRegistry struct {
	mu    sync.Mutex
	files map[*FileObject]struct{}
}

func (r *fileRegistry) add(f *FileObject) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.files == nil {
		r.files = map[*FileObject]struct{}{}
	}
	r.files[f] = struct{}{}
}

func (r *fileRegistry) remove(f *FileObject) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.files, f)
}

// sessionEnded closes the handles of a session in every file.
func (r *fileRegistry) sessionEnded(session *ua.NodeID) {
	r.mu.Lock()
	fs := make([]*FileObject, 0, len(r.files))
	for f := range r.files {
		fs = append(fs, f)
	}
	r.mu.Unlock()
	for _, f := range fs {
		f.sessionEnded(session)
	}
}
