// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
)

// A Guard vets the changes clients make to the address space, after the
// [AccessController] allowed them. Where the AccessController decides who
// may do what, a Guard decides what the state of the server allows at the
// time, such as the locks of the LockingServices of OPC 10000-100 §7, which
// reject the modifications of a locked element by other applications with
// Bad_Locked (§7.5).
//
// The server consults its Guards, in the order they were added, for every
// Variable value a client writes (the Write service and [Server.WriteValue]),
// with CheckWrite also for every node that the Node Management services add a
// node or Reference to or remove one from and whose history a client updates, and for every Method a client calls
// (the Call service). A Guard returns
// [ua.StatusOK] to allow the change or the Bad StatusCode to reject it with;
// another code rejects it with Bad_UserAccessDenied.
// The [Session] is that of the request (nil without one, as for the Method of a
// PubSub Action); ctx is that of the
// request, or of the Method call for [Server.WriteValue].
//
// A Guard is called on the goroutine of the request and must not block.
// A Guard that also implements [SessionEndGuard] learns when sessions end,
// one that implements [OperationGuard] when the operations it allowed are
// over.
type Guard interface {
	CheckWrite(ctx context.Context, session *Session, nodeID *ua.NodeID) ua.StatusCode
	CheckCall(ctx context.Context, session *Session, objectID, methodID *ua.NodeID) ua.StatusCode
}

// SessionEndGuard is a [Guard] that is told when a session ended, so that
// it can release what the session held (OPC 10000-100 §7.2: a lock is
// removed when its Session ends).
type SessionEndGuard interface {
	Guard
	SessionEnded(session *Session)
}

// OperationGuard is a [Guard] that is told when a write or call it allowed
// is over, so that it knows which operations are active: OPC 10000-100 §7.2
// rejects a lock request while operations are active that the lock would
// prevent. The server calls WriteDone, with the arguments of CheckWrite,
// at the end of the Write request, of the Node Management operation, of
// [Server.WriteValue] or of the HistoryUpdate operation, once the HistoryProvider
// returned, and CallDone
// when the Method returned; a Guard that allowed an operation another Guard
// rejected is told right away. They must not block.
type OperationGuard interface {
	Guard
	WriteDone(ctx context.Context, session *Session, nodeID *ua.NodeID)
	CallDone(ctx context.Context, session *Session, objectID, methodID *ua.NodeID)
}

// AddGuard adds g to the Guards of the server. Add Guards before the server
// starts.
func (s *Server) AddGuard(g Guard) {
	if g == nil {
		return
	}
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	var gs []Guard
	if p := s.guards.Load(); p != nil {
		gs = append(gs, *p...)
	}
	gs = append(gs, g)
	s.guards.Store(&gs)
}

// guardList returns the Guards of the server.
func (s *Server) guardList() []Guard {
	if p := s.guards.Load(); p != nil {
		return *p
	}
	return nil
}

// noDone is the done of an operation no OperationGuard follows.
func noDone() {}

// operationsOver collects what tells the OperationGuards that the parts of an
// operation are over.
type operationsOver struct{ dones []func() }

func (o *operationsOver) add(done func()) { o.dones = append(o.dones, done) }

// done tells the OperationGuards.
func (o *operationsOver) done() {
	for _, done := range o.dones {
		done()
	}
}

// guardWrite returns the first rejection of a write of nid by a Guard, or
// Good and done, which tells the OperationGuards the write is over.
func (s *Server) guardWrite(ctx context.Context, sess *session, nid *ua.NodeID) (ua.StatusCode, func()) {
	h := sess.handle()
	st, done := s.guard(func(g Guard) ua.StatusCode { return g.CheckWrite(ctx, h, nid) },
		func(g OperationGuard) { g.WriteDone(ctx, h, nid) })
	return s.refusedBy(ctx, DecisionGuard, nid, 0, st), done
}

// guardCall is guardWrite for a call of methodID on objectID.
func (s *Server) guardCall(ctx context.Context, sess *session, objectID, methodID *ua.NodeID) (ua.StatusCode, func()) {
	h := sess.handle()
	st, done := s.guard(func(g Guard) ua.StatusCode { return g.CheckCall(ctx, h, objectID, methodID) },
		func(g OperationGuard) { g.CallDone(ctx, h, objectID, methodID) })
	return s.refusedBy(ctx, DecisionGuard, methodID, 0, st), done
}

// guard asks the Guards with check and returns the first rejection, after
// telling the OperationGuards that allowed the operation that it is over;
// or Good and the func that tells them. A Guard that panics refuses with
// Bad_InternalError; the OperationGuards that allowed the operation are told
// it is over then, and also when a Guard ends the goroutine (runtime.Goexit).
func (s *Server) guard(check func(Guard) ua.StatusCode, done func(OperationGuard)) (st ua.StatusCode, finished func()) {
	guards := s.guardList()
	if len(guards) == 0 {
		return ua.StatusOK, noDone
	}
	var allowed []OperationGuard
	finish := func() {
		for i := len(allowed) - 1; i >= 0; i-- {
			func() {
				defer func() {
					if r := recover(); r != nil {
						logPanic(s.cfg.logger, "telling an OperationGuard an operation is over", r)
					}
				}()
				done(allowed[i])
			}()
		}
	}
	returned := false
	defer func() {
		if returned {
			return
		}
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "asking a Guard", r)
			st, finished, returned = ua.StatusBadInternalError, noDone, true
		}
		finish()
	}()
	for _, g := range guards {
		if st := decided(check(g)); st != ua.StatusOK {
			returned = true
			finish()
			return st, noDone
		}
		if og, ok := g.(OperationGuard); ok {
			allowed = append(allowed, og)
		}
	}
	returned = true
	if len(allowed) == 0 {
		return ua.StatusOK, noDone
	}
	return ua.StatusOK, finish
}

// guardSessionEnded tells the SessionEndGuards that sess ended, on their
// lane: in the order the sessions ended, off the goroutine that ends them
// (a request, or the expiry of the sessions).
func (s *Server) guardSessionEnded(sess *session) {
	var ends []SessionEndGuard
	for _, g := range s.guardList() {
		if e, ok := g.(SessionEndGuard); ok {
			ends = append(ends, e)
		}
	}
	if len(ends) == 0 {
		return
	}
	s.sessionEnds.once.Do(func() {
		s.sessionEnds.lane = callback.NewLane(sessionEndQueue, 0, s.tellSessionEnded)
	})
	s.sessionEnds.lane.Push(sessionEnd{guards: ends, session: sess.handle()}, 0)
}

// sessionEnd is a session that ended, for its SessionEndGuards.
type sessionEnd struct {
	guards  []SessionEndGuard
	session *Session
}

// sessionEndQueue is the number of ended sessions the SessionEndGuards are
// still to be told about; more are dropped and counted.
const sessionEndQueue = 1024

// tellSessionEnded calls the SessionEndGuards of e, each also when one
// before it panicked.
func (s *Server) tellSessionEnded(e sessionEnd) {
	for _, g := range e.guards {
		func() {
			defer func() {
				if r := recover(); r != nil {
					logPanic(s.cfg.logger, "calling SessionEndGuard.SessionEnded", r)
				}
			}()
			g.SessionEnded(e.session)
		}()
	}
}

// sessionEndLane is the lane of the SessionEndGuards, made when a session
// first ends.
type sessionEndLane struct {
	once sync.Once
	lane *callback.Lane[sessionEnd]
}

// close closes the lane, waiting at most callback.DefaultShutdownBound.
func (l *sessionEndLane) close() {
	l.once.Do(func() {})
	_ = l.lane.Close(context.Background())
}
