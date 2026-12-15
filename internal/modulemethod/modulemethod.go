// SPDX-License-Identifier: MIT

// Package modulemethod lets the modules of this module outside the package
// server (the GDS, UAFX) register a Method whose handler the server calls as those
// of its own modules: with the lock of the requests held, so that no other
// request changes the state the handler relies on meanwhile.
package modulemethod

import (
	"context"

	"github.com/otfabric/go-opcua/ua"
)

// Handler is a server.MethodHandler.
type Handler = func(ctx context.Context, objectID, methodID *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)

// Register registers h as a Method of a module of the server srv, a
// *server.Server. The package server sets it.
var Register func(srv any, objectID, methodID *ua.NodeID, h Handler)

// RegisterFile is Register of a Method of FileType name of file, a
// *server.FileObject, as server.FileObject.RegisterFileMethod reports its
// audit events. The package server sets it.
var RegisterFile func(file any, objectID, methodID *ua.NodeID, name string, h Handler)

// Outside calls f without the lock of the requests that ctx, the context of
// a handler of Register, holds: the requests of the other sessions are
// handled meanwhile, and the lock is taken again when f returns. f gets a
// context without the lock. Without one, f is just called. The package
// server sets it.
var Outside func(ctx context.Context, f func(ctx context.Context))

// RegisterAudited is Register of server.RegisterAuditedMethod. The package
// server sets it.
var RegisterAudited func(srv any, objectID, methodID *ua.NodeID, h Handler, redact func(args []*ua.Variant) []*ua.Variant)
