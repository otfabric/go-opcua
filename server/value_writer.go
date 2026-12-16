// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// ValueWrite is a client's Write of the Value Attribute of a Variable that has
// a [ValueWriter] (Part 4 §5.11.4).
type ValueWrite struct {
	// Session is the session the Write arrived in.
	Session *Session
	// NodeID is the Variable written.
	NodeID *ua.NodeID
	// Value is the DataValue as the client wrote it. Its StatusCode and
	// timestamps, which the server refuses for a value it stores
	// (Bad_WriteNotSupported, Part 4 §5.11.4), are the writer's to take or
	// refuse. With an IndexRange it is the current value with the range
	// replaced, without status or timestamps.
	Value *ua.DataValue
}

// ValueWriter takes a client's Write of the Value of a Variable in place of the
// server. It returns the status of the operation: StatusOK when the value was
// taken, a Bad code otherwise (Bad_OutOfRange, Bad_TypeMismatch,
// Bad_CommunicationError, Bad_UserAccessDenied…).
//
// The server does not store the value: the writer decides what the Variable
// holds afterwards, typically by updating it with [Node.SetAttribute] or its
// value function and calling [Server.ChangeNotification].
//
// A writer may take as long as the application needs, e.g. to write a device
// and read the value back. It runs off the goroutine that handles the
// request, so a slow writer holds up only the Write request it serves. The
// writes of one session reach the writers in the order the session sent them. ctx ends when the server closes or when the TimeoutHint
// of the request elapsed.
type ValueWriter func(ctx context.Context, w *ValueWrite) ua.StatusCode

// SetValueWriter sets the writer that takes clients' Writes of the Value of
// this Variable (nil: the server stores a written value, the default). The
// AccessLevel, UserAccessLevel, AccessRestrictions and the AccessController
// are applied before the writer is called, as for a stored value, and once more
// when the Write waited for an earlier one of its session: it is Bad_SessionClosed
// once the session ended.
func (n *Node) SetValueWriter(fn ValueWriter) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.writer = fn
}

// ValueWriter returns the writer set with SetValueWriter, nil if there is none.
func (n *Node) ValueWriter() ValueWriter {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.writer
}

// laterKey keys the *later of the request the dispatcher is serving.
type laterKey struct{}

// later lets a handler answer its request after it returned: the request
// keeps its in-flight slot until the response is queued.
type later struct {
	srv   *Server
	sc    *uasc.SecureChannel
	w     *channelWriter
	reqID uint32
	kept  bool
	// exit is the answer of the request when application code ends the
	// goroutine that handles it (runtime.Goexit), nil for Bad_InternalError:
	// see answerOnExit.
	exit ua.Response
}

// answerOnExit makes resp the answer of the request of ctx if application
// code ends the goroutine that handles it (runtime.Goexit) from here on, as
// nothing after that runs. A handler calls it once what the request did is
// known: the operations done before stay done and are reported as done. Out
// of a dispatcher (a handler called directly) it does nothing.
func answerOnExit(ctx context.Context, resp ua.Response) {
	if l, _ := ctx.Value(laterKey{}).(*later); l != nil {
		l.exit = resp
	}
}

// answerLater takes the request of ctx out of the dispatcher's hands: the
// handler returns a nil response and calls reply exactly once. It returns
// nil when the request cannot be answered later (no dispatcher in ctx, as in
// unit tests that call a handler directly): the handler then answers now.
func answerLater(ctx context.Context) func(req ua.Request, resp ua.Response) {
	l, _ := ctx.Value(laterKey{}).(*later)
	if l == nil {
		return nil
	}
	l.kept = true
	return func(req ua.Request, resp ua.Response) {
		addDiagnostics(req, resp)
		l.srv.diag.publishResponse(resp)
		if l.w != nil {
			if err := l.w.send(l.reqID, resp); err != nil {
				l.srv.cfg.logger.Debug("response dropped", "error", err)
			}
			return
		}
		if err := l.srv.writeDirect(l.sc, l.reqID, resp); err != nil {
			l.srv.cfg.logger.Debug("response dropped", "error", err)
		}
	}
}

// valueWriteJob is one Write operation that a ValueWriter takes.
type valueWriteJob struct {
	index  int
	writer ValueWriter
	write  *ValueWrite
	// node is the Variable whose writer the Write service took, as it was
	// when the Write was authorized.
	node nodeRef
	// check checks a Write that may have waited again, nil for none. When
	// it allows it, done tells the OperationGuards that the write is over.
	check func(ctx context.Context) (st ua.StatusCode, done func())
}

// writtenNode returns the Variable node of a Write of nid that b authorized
// (b may bind nothing): the one b is bound to, else the one the address space
// holds now if it is node, the Node the Write service found.
func (s *Server) writtenNode(b *decisionBinding, nid *ua.NodeID, node *Node) nodeRef {
	if b.bound && b.nodes[0].tracked {
		return b.nodes[0]
	}
	if ref := s.nodeRefOf(nid); ref.n == node {
		return ref
	}
	return nodeRef{n: node, tracked: true} // replaced already: matches nothing
}

// mayStillWrite checks whether sess may write the Value of the Variable of j
// over sc, as the Write service did before: the AccessController and the Guards
// are asked again, and the Variable must still be the one whose writer j has.
// The Guards were told of the Write, which is not over; done tells those that
// allowed it again that the write is over.
func (s *Server) mayStillWrite(ctx context.Context, sc *uasc.SecureChannel, sess *session, j valueWriteJob) (ua.StatusCode, func()) {
	nid := j.write.NodeID
	if !s.sb.has(sess) {
		return ua.StatusBadSessionClosed, noDone
	}
	// The checks are made again for the Variable whose writer j has, and
	// bound to it. A Variable deleted meanwhile is unknown, also when it
	// is deleted while the binding is made.
	bound := s.bindDecision(sess, ua.PermissionTypeWrite, nid)
	n := s.Node(nid)
	if n == nil {
		return ua.StatusBadNodeIDUnknown, noDone
	}
	if j.node.tracked && bound.nodes[0] != j.node {
		return ua.StatusBadUserAccessDenied, noDone
	}
	if st := s.mayWriteAttribute(ctx, sess, nid, ua.AttributeIDValue); st != ua.StatusOK {
		return st, noDone
	}
	st, done := s.guardWrite(ctx, sess, nid)
	if st == ua.StatusOK {
		st = s.holdsUnlessDeleted(&bound, ua.PermissionTypeWrite)
	}
	if st == ua.StatusOK {
		st = s.checkAccessRestrictions(sc, n)
	}
	if st == ua.StatusOK {
		st = n.AccessStatus(ua.AccessLevelTypeCurrentWrite)
	}
	if st != ua.StatusOK {
		done()
		return st, noDone
	}
	return ua.StatusOK, done
}

// writeQueue orders the deferred Writes of one session.
type writeQueue struct {
	mu   sync.Mutex
	last chan struct{} // closed when the session's latest deferred Write is done
}

// next returns the channel to wait for before a new deferred Write of the
// session runs, and the one that Write closes when it is done.
func (q *writeQueue) next() (prev, done chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	prev, done = q.last, make(chan struct{})
	q.last = done
	return prev, done
}

// writersCloseBound is how long Server.Close waits for the ValueWriters
// still running: their context ended, and one of the application that does
// not return keeps only its own goroutine.
var writersCloseBound = 5 * time.Second

// writerGroup returns the group of the ValueWriters of this run.
func (s *Server) writerGroup() *sync.WaitGroup {
	for {
		if wg := s.writers.Load(); wg != nil {
			return wg
		}
		s.writers.CompareAndSwap(nil, new(sync.WaitGroup))
	}
}

// runValueWriters calls the writers of jobs off the dispatcher, in order and
// after the session's earlier deferred Writes, puts their status into the
// results and calls answer with them.
func (s *Server) runValueWriters(ctx context.Context, sess *session, hdr *ua.RequestHeader, jobs []valueWriteJob, results []ua.StatusCode, answer func([]ua.StatusCode)) {
	prev, done := sess.writes.next()
	wctx, cancel := ctx, context.CancelFunc(func() {})
	if hdr != nil && hdr.TimeoutHint > 0 {
		wctx, cancel = context.WithTimeout(ctx, time.Duration(hdr.TimeoutHint)*time.Millisecond)
	}
	wg := s.writerGroup()
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		// The next Write of the session waits for this one and so for the
		// earlier ones: one that gave up waiting (its TimeoutHint elapsed)
		// still lets the next run only after the writer it waited for
		// returned, so no two writers of a session run at once.
		defer func() {
			if prev != nil {
				<-prev
			}
			close(done)
		}()
		// A writer that ends the goroutine (runtime.Goexit) fails its
		// operation and those after it with Bad_InternalError: the Write is
		// answered with what was written.
		ran := 0
		defer func() {
			if ran < len(jobs) {
				s.cfg.logger.Error("a ValueWriter ended the goroutine of a Write (runtime.Goexit)", "node_id", jobs[ran].write.NodeID)
				for _, j := range jobs[ran:] {
					results[j.index] = ua.StatusBadInternalError
				}
				answer(results)
			}
		}()
		if prev != nil {
			select {
			case <-prev:
			case <-wctx.Done():
			}
		}
		for _, j := range jobs {
			results[j.index] = s.callValueWriter(wctx, j)
			ran++
		}
		answer(results)
	}()
}

// callValueWriter calls one writer, unless its check refuses the Write. A panic fails the operation with
// Bad_InternalError, an expired ctx with Bad_Timeout before the call.
func (s *Server) callValueWriter(ctx context.Context, j valueWriteJob) (st ua.StatusCode) {
	if ctx.Err() != nil {
		return ua.StatusBadTimeout
	}
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "writing a value", r, "node_id", j.write.NodeID)
			st = ua.StatusBadInternalError
		}
	}()
	if j.check != nil {
		st, done := j.check(ctx)
		if st != ua.StatusOK {
			return st
		}
		defer done()
	}
	return j.writer(ctx, j.write)
}
