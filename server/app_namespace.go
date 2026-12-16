// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strconv"
	"sync"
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
// A call waits for one of the appSpacePerResource calls of its NameSpace at
// most appSpaceLimit, and for its answer at most that long again. One that
// does not get a call or an answer in time is Bad_Timeout, one that panics
// or ends its goroutine Bad_InternalError, one the closed or full executor
// refuses Bad_ResourceUnavailable: the Node is then unknown, a value or a
// change that status. A late result is discarded. Name and ID are those the
// NameSpace gave when it was added, without a call.
type appSpace struct {
	ns    NameSpace // the application's
	s     *Server
	res   string // the resource of the executor: one share per NameSpace
	name  string // given when it was added (known)
	at    uint16
	known bool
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
	a := appSpace{ns: ns, s: s, res: "namespace " + strconv.Itoa(idx)}
	if at, ok := s.spaceAt[idx]; ok && idx < len(s.nsURIs) {
		a.name, a.at, a.known = s.nsURIs[idx], at, true
	}
	return a
}

// spaceSlots returns the calls of the NameSpace res that may run at a time.
func (s *Server) spaceSlots(res string) chan struct{} {
	s.dcMu.Lock()
	defer s.dcMu.Unlock()
	if s.dcSlots == nil {
		s.dcSlots = map[string]chan struct{}{}
	}
	c := s.dcSlots[res]
	if c == nil {
		c = make(chan struct{}, appSpacePerResource)
		s.dcSlots[res] = c
	}
	return c
}

// spaceWarn logs a NameSpace of the application that did not answer, at
// most once a second.
func (s *Server) spaceWarn(msg string, args ...any) {
	now := time.Now().UnixNano()
	last := s.spaceWarned.Load()
	if now-last < int64(time.Second) || !s.spaceWarned.CompareAndSwap(last, now) {
		return
	}
	s.cfg.logger.Warn(msg, args...)
}

// dataCalls returns the executor of the NameSpaces of the application,
// made when first needed and again after a restart; a closed one between
// Close and Start (callsClosed).
func (s *Server) dataCalls() *callback.Executor {
	if s.callsClosed.Load() {
		return closedExecutor()
	}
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
	slots := a.s.spaceSlots(a.res)
	t := time.NewTimer(appSpaceLimit)
	defer t.Stop()
	select {
	case slots <- struct{}{}:
	case <-t.C:
		a.s.spaceWarn("server: a NameSpace of the application has no free call", "call", what, "namespace", a.res)
		return failed(ua.StatusBadTimeout)
	}
	sc := &slotCall{slots: slots}
	ch := make(chan T, 1)
	o := a.s.dataCalls().Do(context.Background(), callback.Data, a.res, "", func(context.Context) error {
		sc.run(func() { ch <- f(a.ns) })
		return nil
	})
	if o.Kind != callback.Done {
		sc.giveUp()
	}
	switch o.Kind {
	case callback.Done:
		return <-ch
	case callback.Panicked, callback.Exited:
		a.s.cfg.logger.Error("server: a NameSpace of the application failed", "call", what, "namespace", a.res, "outcome", o.Kind.String())
		return failed(ua.StatusBadInternalError)
	case callback.Rejected, callback.Closed:
		a.s.spaceWarn("server: a NameSpace of the application was not asked", "call", what, "namespace", a.res, "outcome", o.Kind.String())
		return failed(ua.StatusBadResourceUnavailable)
	default:
		a.s.spaceWarn("server: a NameSpace of the application did not answer in time", "call", what, "namespace", a.res, "outcome", o.Kind.String())
		return failed(ua.StatusBadTimeout)
	}
}

// slotCall is a call that holds one of the slots of its NameSpace until it
// returns. One its caller gave up on before it started (the executor did
// not run it, or ran it late) gives the slot back and does not run.
type slotCall struct {
	mu                 sync.Mutex
	slots              chan struct{}
	started, abandoned bool
	released           bool
}

func (c *slotCall) release() {
	if !c.released {
		c.released = true
		<-c.slots
	}
}

// run runs f unless the caller gave up, and then gives the slot back.
func (c *slotCall) run(f func()) {
	c.mu.Lock()
	if c.abandoned {
		c.mu.Unlock()
		return
	}
	c.started = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.release()
		c.mu.Unlock()
	}()
	f()
}

// giveUp gives the slot back of a call that has not started.
func (c *slotCall) giveUp() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started {
		c.abandoned = true
		c.release()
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
	if a.known {
		return a.name
	}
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
	if a.known {
		return a.at
	}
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
