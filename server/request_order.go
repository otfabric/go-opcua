// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/ua"
)

// Sessions served in parallel: "Servers shall ensure that the Sessions
// operate in parallel (for example a long running operation shall not block
// another Session)" (ConformanceUnit Session Multiple, OPC 10000-7). Part 6
// §6.7.1 lets a UASC implementation process the Messages it receives in
// another order than they arrived.
//
// Every request is handled on a goroutine of its own. The requests of one
// session are still handled one after the other, in the order they arrived:
// the services rely on it within a session (a Write and the data change it
// triggers, a CloseSession after the requests before it). Requests without a
// session (GetEndpoints, FindServers, CreateSession, ...) wait for nothing.
// What a channel may have in flight is bounded by its in-flight slots (see
// WithMaxPendingResponses), so the goroutines are too.
//
// The services share the state of the server (the address space, the
// sessions, the subscriptions) and were written for one request at a time.
// A request is therefore handled with Server.serviceMu held, which is
// released where it waits for the application (outside): while a Method
// handler, the value function of a Variable that is read or monitored, a
// history provider, the AccessController of these or a validator of
// certificates or user tokens runs. Those are what a long running operation
// of a session is made of; the rest only computes. A ValueWriter runs off the
// request (value_writer.go), and the samples of MonitoredItems are read
// without the locks of the services (monitored_item_filter.go).

// WithParallelSessions sets whether the requests of different sessions are
// handled in parallel. It is on by default: a slow Method, value function or
// history provider holds up only the session whose request it serves, and the
// application code the server calls ([MethodHandler], [ValueFunc],
// [HistoryProvider], [AccessController], the validators of user tokens) may
// be called concurrently for different sessions. The requests of one session
// are handled one after the other, in the order they arrived.
//
// The [AccessController] and the [Guard]s of the services are called while
// the requests of other sessions are handled: Read, Write, Call, Browse,
// BrowseNext, TranslateBrowsePathsToNodeIds, Query, HistoryRead,
// HistoryUpdate, the NodeManagement services, the MonitoredItem services and
// Publish. What a decision was made for (the session, its user and Roles, the
// permissions, the Nodes and the handler of a Method) is checked again before
// the operation is carried out; an operation whose decision a change
// overtook is refused, not decided again.
//
// A Method of [Server.RegisterSerialMethod], [Server.RegisterAuditedMethod] or
// [FileObject.RegisterFileMethod] with a handler is called while the requests of other sessions are handled too, one call of
// the Method at a time: another call of it is refused with
// Bad_TooManyOperations while the handler runs.
//
// Some application code is still called while other sessions wait, and must
// return promptly: the methods of a [NameSpace] of the application that
// services other than Read, Write, Browse, BrowseNext,
// TranslateBrowsePathsToNodeIds, Query, AddNodes and DeleteNodes call. The
// Methods of a [FileObject] of the application ([Server.AddFile],
// [Server.ServeFile], the files of a FileDirectory,
// [FileObject.RegisterFileMethod]), with its [FileBackend] and Authorize, and
// the [DirectoryBackend] and Authorize of the Methods of a [FileDirectory]
// (CreateDirectory, CreateFile, Delete, MoveOrCopy, one at a time for a
// FileDirectory) are called without the lock. The value
// function of a Variable is called without the lock when a client reads,
// writes or queries the Variable, and for the ViewVersion of a View. The
// [SessionObserver] is called on a goroutine of its own.
//
// WithParallelSessions(false) restores the behaviour of v1.42 and earlier:
// one goroutine handles the requests of every session in turn.
func WithParallelSessions(enabled bool) Option {
	return func(s *serverConfig) error {
		s.serialRequests = !enabled
		return nil
	}
}

// serviceLock is the hold a request has on Server.serviceMu, in the context
// of its handler. out tells that the request let it go (outside).
type serviceLock struct {
	mu  *sync.Mutex
	srv *Server
	out atomic.Bool
}

type serviceLockKey struct{}

// lockService takes serviceMu for a request and returns the context for its
// handler and the function that releases it.
func (s *Server) lockService(ctx context.Context) (context.Context, func()) {
	s.enterClock()
	s.serviceMu.Lock()
	return context.WithValue(ctx, serviceLockKey{}, &serviceLock{mu: &s.serviceMu, srv: s}), func() {
		s.serviceMu.Unlock()
		s.leaveClock() // the timers the request started
	}
}

// outside calls f without the lock of the request ctx belongs to, so that the
// requests of other sessions are handled meanwhile. f gets a context that
// holds no lock. No other lock may be held by the caller; the reservation of
// the Value of a Node (Node.valueMu) may be, as it is never waited for with
// the lock of the request: the one of the request is taken again when f returns.
// Without a request (a service called directly), or within outside, f is just
// called.
func outside(ctx context.Context, f func(ctx context.Context)) {
	l, _ := ctx.Value(serviceLockKey{}).(*serviceLock)
	if l == nil || !l.out.CompareAndSwap(false, true) {
		f(ctx)
		return
	}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock() // no clock here: f or the clock may have panicked
		l.out.Store(false)
	}()
	f(context.WithValue(ctx, serviceLockKey{}, (*serviceLock)(nil)))
	if l.srv != nil { // still without the lock: the clock of the application
		l.srv.leaveClock()
		l.srv.enterClock()
	}
}

// outsideAccess is outside for a call of the AccessController and the Guards.
// The lock is kept when the AccessController is one of this package, there is
// no Guard and no NameSpace of the application, which the check asks for the
// Node: then nothing of the application is asked, and the check only
// computes.
func (s *Server) outsideAccess(ctx context.Context, f func(ctx context.Context)) {
	switch s.cfg.accessController.(type) {
	case DefaultAccessController, *RBACAccessController:
		if len(s.guardList()) == 0 && !s.appSpaces.Load() {
			f(ctx)
			return
		}
	}
	outside(ctx, f)
}

// requestOrder orders the requests of each session: a request waits for the
// one of its session that arrived before it.
type requestOrder struct {
	mu sync.Mutex
	// last holds, per session, the channel the latest request closes when
	// it is done; an entry goes when its request is done and no later one
	// came.
	last map[string]chan struct{}
}

// next returns the channel a new request of the session key waits for (nil:
// none), and the one it closes with finish. The dispatcher calls it in the
// order the requests arrived.
func (o *requestOrder) next(key string) (prev, done chan struct{}) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.last == nil {
		o.last = map[string]chan struct{}{}
	}
	prev, done = o.last[key], make(chan struct{})
	o.last[key] = done
	return prev, done
}

// finish ends the request of the session key that next gave done.
func (o *requestOrder) finish(key string, done chan struct{}) {
	o.mu.Lock()
	if o.last[key] == done {
		delete(o.last, key)
	}
	o.mu.Unlock()
	close(done)
}

// pending is the number of sessions with a request in hand (tests).
func (o *requestOrder) pending() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.last)
}

// nullTokenKey is the null NodeId, the authentication token of a request
// without a session.
var nullTokenKey = ua.NewTwoByteNodeID(0).String()

// sessionOrderKey returns the key that orders the request in with the
// others of its session: its authentication token, "" for a request without
// one (a null NodeId on the wire).
func sessionOrderKey(in inbound) string {
	if in.req == nil {
		return ""
	}
	hdr := in.req.Header()
	if hdr == nil || hdr.AuthenticationToken == nil {
		return ""
	}
	if key := hdr.AuthenticationToken.String(); key != nullTokenKey {
		return key
	}
	return ""
}

// dispatch hands a request to a goroutine of its own, after the requests of
// its session that arrived before it.
func (s *Server) dispatch(ctx context.Context, in inbound) {
	key := sessionOrderKey(in)
	var prev, done chan struct{}
	if key != "" {
		prev, done = s.order.next(key)
	}
	s.requests.Add(1)
	go func() {
		defer s.requests.Add(-1)
		if done != nil {
			defer s.order.finish(key, done)
		}
		// serve recovers from a panic of a handler; this covers what is
		// around it, as superviseMonitor does for the dispatcher.
		defer func() {
			if r := recover(); r != nil {
				logPanic(s.cfg.logger, "dispatching a request", r, "type", fmt.Sprintf("%T", in.req))
			}
		}()
		if prev != nil {
			<-prev
		}
		s.handleRequest(ctx, in)
	}()
}
