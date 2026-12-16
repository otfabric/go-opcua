// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strconv"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
)

// appSpace is a NameSpace of the application as the library asks it outside
// a request: each method runs on a goroutine of the server's data executor,
// with a deadline (appSpaceLimit), so that code of the server that holds a
// lock or serves many consumers (the sampler, PubSub, the alarms, the
// modules) never runs the application's code on its own goroutine and
// waits for it at most that long. A request asks the NameSpace itself, on
// its own goroutine and without the lock of the request (inRequest).
//
// A call that does not return in time, panics, ends its goroutine or finds
// no free reservation fails: the Node is unknown, a value or a change is
// Bad_Timeout or Bad_InternalError. A late result is discarded.
type appSpace struct {
	ns  NameSpace // the application's
	s   *Server
	res string // the resource of the executor: one share per NameSpace
}

// appSpaceLimit is how long the library waits for a NameSpace of the
// application outside a request. It is the authorization limit of the
// executor, not the 60 s of a data provider of a request (design §5.3): the
// caller may hold a lock of the server.
var appSpaceLimit = 5 * time.Second

// The budget of the calls of the NameSpaces of the application.
const (
	appSpaceWorkers     = 64
	appSpacePerResource = 16
)

// spaceOf returns how the library asks ns, a NameSpace added at index idx:
// ns itself when it is the server's, an appSpace otherwise.
func (s *Server) spaceOf(ns NameSpace, idx int) NameSpace {
	switch x := ns.(type) {
	case *NodeNameSpace:
		return x
	case *MapNamespace:
		return x
	case nil:
		return nil
	}
	return appSpace{ns: ns, s: s, res: "namespace " + strconv.Itoa(idx)}
}

// dataCalls returns the executor of the NameSpaces of the application,
// made when first needed and again after closeDataCalls.
func (s *Server) dataCalls() *callback.Executor {
	s.dcMu.Lock()
	defer s.dcMu.Unlock()
	if s.dcExec == nil {
		b := callback.DefaultBudgets()
		b[callback.Data] = callback.Budget{Workers: appSpaceWorkers, PerResource: appSpacePerResource, Limit: appSpaceLimit}
		s.dcExec = callback.New(callback.NewAccount(b), callback.Config{})
	}
	return s.dcExec
}

// closeDataCalls closes the executor of the NameSpaces of the application
// within ctx; a restarted server makes a new one.
func (s *Server) closeDataCalls(ctx context.Context) {
	s.dcMu.Lock()
	e := s.dcExec
	s.dcExec = nil
	s.dcMu.Unlock()
	if e != nil {
		_ = e.Close(ctx)
	}
}

// spaceCall runs f with the NameSpace of a on the data executor and returns
// its result, or failed with the status of a call that did not return it.
func spaceCall[T any](a appSpace, what string, f func(NameSpace) T, failed func(ua.StatusCode) T) T {
	ch := make(chan T, 1)
	o := a.s.dataCalls().Do(context.Background(), callback.Data, a.res, "", func(context.Context) error {
		ch <- f(a.ns)
		return nil
	})
	switch o.Kind {
	case callback.Done:
		return <-ch
	case callback.Panicked, callback.Exited:
		a.s.cfg.logger.Error("server: a NameSpace of the application failed", "call", what, "namespace", a.res, "outcome", o.Kind.String())
		return failed(ua.StatusBadInternalError)
	default:
		a.s.cfg.logger.Warn("server: a NameSpace of the application did not answer in time", "call", what, "namespace", a.res, "outcome", o.Kind.String())
		return failed(ua.StatusBadTimeout)
	}
}

func noNode(ua.StatusCode) *Node { return nil }

// introduce asks sp, a NameSpace being added at index idx, for its name,
// gives it its index and asks it for its index (at), in one call; ok is
// false when one of the application did not answer.
func introduce(sp NameSpace, idx int) (name string, at uint16, ok bool) {
	a, app := sp.(appSpace)
	if !app {
		name = sp.Name()
		sp.SetID(uint16(idx))
		return name, sp.ID(), true
	}
	type answer struct {
		name string
		at   uint16
		ok   bool
	}
	r := spaceCall(a, "introduce", func(ns NameSpace) answer {
		n := ns.Name()
		ns.SetID(uint16(idx))
		return answer{n, ns.ID(), true}
	}, func(ua.StatusCode) answer { return answer{} })
	return r.name, r.at, r.ok
}

func (a appSpace) Name() string {
	return spaceCall(a, "Name", func(ns NameSpace) string { return ns.Name() }, func(ua.StatusCode) string { return "" })
}

func (a appSpace) AddNode(n *Node) *Node {
	return spaceCall(a, "AddNode", func(ns NameSpace) *Node { return ns.AddNode(n) }, noNode)
}

func (a appSpace) DeleteNode(id *ua.NodeID) ua.StatusCode {
	return spaceCall(a, "DeleteNode", func(ns NameSpace) ua.StatusCode { return ns.DeleteNode(id) }, func(st ua.StatusCode) ua.StatusCode { return st })
}

func (a appSpace) Node(id *ua.NodeID) *Node {
	return spaceCall(a, "Node", func(ns NameSpace) *Node { return ns.Node(id) }, noNode)
}

func (a appSpace) Objects() *Node {
	return spaceCall(a, "Objects", func(ns NameSpace) *Node { return ns.Objects() }, noNode)
}

func (a appSpace) Root() *Node {
	return spaceCall(a, "Root", func(ns NameSpace) *Node { return ns.Root() }, noNode)
}

func (a appSpace) Browse(bd *ua.BrowseDescription) *ua.BrowseResult {
	return spaceCall(a, "Browse", func(ns NameSpace) *ua.BrowseResult { return ns.Browse(bd) },
		func(st ua.StatusCode) *ua.BrowseResult { return &ua.BrowseResult{StatusCode: st} })
}

func (a appSpace) ID() uint16 {
	return spaceCall(a, "ID", func(ns NameSpace) uint16 { return ns.ID() }, func(ua.StatusCode) uint16 { return 0 })
}

func (a appSpace) SetID(id uint16) {
	spaceCall(a, "SetID", func(ns NameSpace) struct{} { ns.SetID(id); return struct{}{} }, func(ua.StatusCode) struct{} { return struct{}{} })
}

func (a appSpace) Attribute(id *ua.NodeID, attr ua.AttributeID) *ua.DataValue {
	return spaceCall(a, "Attribute", func(ns NameSpace) *ua.DataValue { return ns.Attribute(id, attr) },
		func(st ua.StatusCode) *ua.DataValue {
			return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: st}
		})
}

func (a appSpace) SetAttribute(id *ua.NodeID, attr ua.AttributeID, dv *ua.DataValue) ua.StatusCode {
	return spaceCall(a, "SetAttribute", func(ns NameSpace) ua.StatusCode { return ns.SetAttribute(id, attr, dv) },
		func(st ua.StatusCode) ua.StatusCode { return st })
}
