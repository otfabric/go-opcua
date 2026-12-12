// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The audit events of the Methods of FileType (Part 4 §6.5.9, Part 5
// §6.4.27): those that write the file. Read, GetPosition, SetPosition, an
// Open for reading and the Close of a handle for reading do not "modify the
// AddressSpace, write values or modify the state of the system" and report
// none.

// RegisterFileMethod registers the Method of FileType name of the file, for
// one that the caller serves itself ([Server.NewFile]). Its handler is called
// as the Methods of the files of this module are: one call at a time, while
// the requests of other sessions wait, so it must return promptly. It reports
// the audit events of the Methods that write the file: Open for writing,
// Write, and Close of a handle that was opened for writing report an
// AuditUpdateMethodEventType event (Part 4 §6.5.9), also for a call that the
// Call service refuses. The Data of a Write is null in the event. handler is
// the handler of the Method; nil is that of [FileObject.Method].
func (f *FileObject) RegisterFileMethod(objectID, methodID *ua.NodeID, name string, handler MethodHandler) {
	if handler == nil {
		handler = f.Method(name)
	}
	switch name {
	case "Open", "Write", "Close":
	default:
		f.s.registerModuleMethod(objectID, methodID, handler)
		return
	}
	report := func(ctx context.Context, object, method *ua.NodeID, args, out []*ua.Variant, sc ua.StatusCode) {
		f.s.emitMethodAudit(ctx, id.AuditUpdateMethodEventType, name, object, method, "", fileAuditArguments(name, args), out, sc, nil, nil)
	}
	f.s.registerModuleMethod(objectID, methodID, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		// Before the handler: Close forgets the handle.
		audit := f.s.auditing.Load() && f.auditsCall(ctx, name, args)
		out, sc := handler(ctx, object, method, args)
		if audit {
			report(ctx, object, method, args, out, sc)
		}
		return out, sc
	})
	f.s.AuditRefusedCalls(objectID, methodID, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
		if f.auditsCall(ctx, name, args) {
			report(ctx, object, method, args, nil, sc)
		}
	})
}

// auditsCall reports whether a call of Open, Write or Close is one to write
// the file. One whose arguments do not tell is.
func (f *FileObject) auditsCall(ctx context.Context, name string, args []*ua.Variant) bool {
	v := fileAuditArgument(name, args)
	switch name {
	case "Open":
		mode, ok := v.(byte)
		return !ok || ua.OpenFileMode(mode)&fileModeWrite != 0
	case "Close":
		h, ok := v.(uint32)
		if !ok {
			return true
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		x := f.handleLocked(ctx, h)
		return x == nil || x.mode&fileModeWrite != 0
	}
	return true
}

// fileAuditArgument returns the Mode of an Open or the FileHandle of a Write
// or Close; nil when the first argument is not one.
func fileAuditArgument(name string, args []*ua.Variant) any {
	if len(args) == 0 || args[0] == nil {
		return nil
	}
	switch v := args[0].Value().(type) {
	case byte:
		if name == "Open" {
			return v
		}
	case uint32:
		if name != "Open" {
			return v
		}
	}
	return nil
}

// fileAuditArguments returns the InputArguments of the audit event of a call
// of Open, Write or Close: the Mode or the FileHandle, and null for the
// others, which may be the content of the file.
func fileAuditArguments(name string, args []*ua.Variant) []*ua.Variant {
	out := withoutArguments(args)
	if v := fileAuditArgument(name, args); v != nil {
		out[0] = ua.MustVariant(v)
	}
	return out
}
