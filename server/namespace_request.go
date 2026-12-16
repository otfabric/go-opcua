// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/ua"
)

// requestSpace is a NameSpace of the application as a request asks it: each
// of its methods is called without the lock of the request (outside), so
// that the requests of other sessions are served while the application
// answers. It is used on the goroutine of the request only.
type requestSpace struct {
	NameSpace
	ctx context.Context
}

// inRequest is ns for a request with the context ctx: ns itself when it is a
// NameSpace of the server, which calls no code of the application but value
// functions, or when ctx holds no lock; a requestSpace otherwise, which
// asks the NameSpace of the application itself, on the goroutine of the
// request, without its lock.
func inRequest(ctx context.Context, ns NameSpace) NameSpace {
	if ownNamespace(ns) {
		return ns
	}
	if l, _ := ctx.Value(serviceLockKey{}).(*serviceLock); l == nil {
		return ns
	}
	if a, ok := ns.(appSpace); ok {
		return requestSpace{NameSpace: a.ns, ctx: ctx}
	}
	return requestSpace{NameSpace: ns, ctx: ctx}
}

// ofApplication reports whether nid is of a NameSpace of the application,
// which the server asks for the Node of nid.
func (s *Server) ofApplication(nid *ua.NodeID) bool {
	if nid == nil || !s.appSpaces.Load() {
		return false
	}
	v := s.nsView.Load()
	if v == nil || int(nid.Namespace()) >= len(*v) {
		return false
	}
	return !ownNamespace((*v)[nid.Namespace()])
}

// outsideFor is outside when nid is of a NameSpace of the application, so
// that the server asks it for the Node without the lock of the request; f is
// called in place otherwise.
func (s *Server) outsideFor(ctx context.Context, nid *ua.NodeID, f func(ctx context.Context)) {
	if s.ofApplication(nid) {
		outside(ctx, f)
		return
	}
	f(ctx)
}

// nodeIn is Server.Node for a request with the context ctx: a NameSpace of
// the application is asked without the lock of the request.
func (s *Server) nodeIn(ctx context.Context, nid *ua.NodeID) (n *Node) {
	s.outsideFor(ctx, nid, func(context.Context) { n = s.Node(nid) })
	return n
}

// outsideSpaces is outside while a NameSpace of the application is added, for
// work that may ask any NameSpace (a path through the address space); f is
// called in place otherwise.
func (s *Server) outsideSpaces(ctx context.Context, f func(ctx context.Context)) {
	if s.appSpaces.Load() {
		outside(ctx, f)
		return
	}
	f(ctx)
}

// ownNamespace reports whether ns is a NameSpace of the server, which calls
// no code of the application but value functions.
func ownNamespace(ns NameSpace) bool {
	switch ns.(type) {
	case *NodeNameSpace, boundNamespace, *boundNode, *MapNamespace, requestSpace, nil:
		return true
	}
	return false
}

func (r requestSpace) Name() (name string) {
	outside(r.ctx, func(context.Context) { name = r.NameSpace.Name() })
	return name
}

func (r requestSpace) AddNode(n *Node) (added *Node) {
	outside(r.ctx, func(context.Context) { added = r.NameSpace.AddNode(n) })
	return added
}

func (r requestSpace) DeleteNode(id *ua.NodeID) (st ua.StatusCode) {
	outside(r.ctx, func(context.Context) { st = r.NameSpace.DeleteNode(id) })
	return st
}

func (r requestSpace) Node(id *ua.NodeID) (n *Node) {
	outside(r.ctx, func(context.Context) { n = r.NameSpace.Node(id) })
	return n
}

func (r requestSpace) Objects() (n *Node) {
	outside(r.ctx, func(context.Context) { n = r.NameSpace.Objects() })
	return n
}

func (r requestSpace) Root() (n *Node) {
	outside(r.ctx, func(context.Context) { n = r.NameSpace.Root() })
	return n
}

func (r requestSpace) Browse(bd *ua.BrowseDescription) (res *ua.BrowseResult) {
	outside(r.ctx, func(context.Context) { res = r.NameSpace.Browse(bd) })
	return res
}

func (r requestSpace) ID() (id uint16) {
	outside(r.ctx, func(context.Context) { id = r.NameSpace.ID() })
	return id
}

func (r requestSpace) SetID(id uint16) {
	outside(r.ctx, func(context.Context) { r.NameSpace.SetID(id) })
}

func (r requestSpace) Attribute(id *ua.NodeID, attr ua.AttributeID) (dv *ua.DataValue) {
	outside(r.ctx, func(context.Context) { dv = r.NameSpace.Attribute(id, attr) })
	return dv
}

func (r requestSpace) SetAttribute(id *ua.NodeID, attr ua.AttributeID, dv *ua.DataValue) (st ua.StatusCode) {
	outside(r.ctx, func(context.Context) { st = r.NameSpace.SetAttribute(id, attr, dv) })
	return st
}
