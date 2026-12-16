// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// The tests of this file cover application code that panics or ends the
// goroutine it is called on (runtime.Goexit) while a request is served: what
// the request did before is answered and audited as done, the operation the
// code was called for fails with Bad_InternalError, and nothing is held.

// exitHow is how application code fails.
type exitHow string

const (
	panics exitHow = "panic"
	exits  exitHow = "goexit"
)

var bothFailures = []exitHow{panics, exits}

// fail panics or ends the goroutine.
func (h exitHow) fail() {
	switch h {
	case panics:
		panic("application code")
	case exits:
		runtime.Goexit()
	}
}

// failOn returns a func that fails as how for the node target.
func failOn(target *ua.NodeID, how exitHow) func(*ua.NodeID) {
	return func(nid *ua.NodeID) {
		if nid.Equal(target) {
			how.fail()
		}
	}
}

// exitingController is an AccessController that calls on for each node it
// is asked about and allows it.
type exitingController struct {
	DefaultAccessController
	on func(nid *ua.NodeID)
}

func (c *exitingController) allow(nid *ua.NodeID) ua.StatusCode {
	if c.on != nil {
		c.on(nid)
	}
	return ua.StatusOK
}

func (c *exitingController) CheckWrite(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	return c.allow(nid)
}

func (c *exitingController) CheckCall(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	return c.allow(nid)
}

// serveExiting serves req as the dispatcher does, on a goroutine of its own,
// and returns the response and whether the goroutine ended before serve
// returned: the response is then the one serve left for handleRequest.
func serveExiting(s *Server, req ua.Request) (resp ua.Response, exited bool) {
	l := &later{srv: s}
	ctx := context.WithValue(context.Background(), laterKey{}, l)
	done := make(chan struct{})
	returned := false
	go func() {
		defer close(done)
		resp = s.serve(ctx, nil, 1, req)
		returned = true
	}()
	<-done
	if !returned {
		return l.exit, true
	}
	return resp, false
}

// int32Value is a DataValue of v.
func int32Value(v int32) *ua.DataValue {
	return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}
}

// nodeValue returns the Value of the node nid.
func nodeValue(t *testing.T, s *Server, nid *ua.NodeID) any {
	t.Helper()
	v, err := s.Node(nid).Attribute(ua.AttributeIDValue)
	require.NoError(t, err)
	return v.Value.Value.Value()
}

// auditStatuses returns the Status fields of the audit events evs.
func auditStatuses(evs []*HistoricalEvent) (good, bad int) {
	for _, ev := range evs {
		if ev.field("Status") == true {
			good++
		} else {
			bad++
		}
	}
	return good, bad
}

// threeNodes adds three Int32 Variables with the value 1.
func threeNodes(ns *NodeNameSpace, prefix string) []*ua.NodeID {
	var ids []*ua.NodeID
	for _, n := range []string{"a", "b", "c"} {
		ids = append(ids, ns.AddNewVariableStringNode(prefix+n, int32(1)).ID())
	}
	return ids
}

// TestCallbackExitWrite: a Write is no transaction. Application code that
// panics fails the operation it was called for; one that ends the goroutine
// fails that one and the rest. The operations before stay done, and are
// answered and audited as done.
func TestCallbackExitWrite(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			ac := &exitingController{}
			s, ns, _, hdr, audits := decisionServer(t, ac)
			nodes := threeNodes(ns, "cbw_")
			ac.on = failOn(nodes[1], how)
			req := &ua.WriteRequest{RequestHeader: hdr}
			for _, nid := range nodes {
				req.NodesToWrite = append(req.NodesToWrite, &ua.WriteValue{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)})
			}
			resp, exited := serveExiting(s, req)
			require.Equal(t, how == exits, exited)
			w := resp.(*ua.WriteResponse)
			require.Equal(t, uint32(7), w.ResponseHeader.RequestHandle)
			require.Equal(t, int32(7), nodeValue(t, s, nodes[0]))
			good, bad := auditStatuses(audits(id.AuditWriteUpdateEventType))
			if how == panics {
				require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusOK}, w.Results)
				require.Equal(t, int32(7), nodeValue(t, s, nodes[2]))
				require.Equal(t, []int{2, 1}, []int{good, bad})
				return
			}
			require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusBadInternalError}, w.Results)
			require.Equal(t, int32(1), nodeValue(t, s, nodes[2]))
			require.Equal(t, []int{1, 2}, []int{good, bad})
		})
	}
}

// TestCallbackExitWriteDeferred: a Write whose ValueWriter is answered off
// the dispatcher fails its deferred operations when application code ends the
// goroutine before the writers ran.
func TestCallbackExitWriteDeferred(t *testing.T) {
	ac := &exitingController{}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	nodes := threeNodes(ns, "cbd_")
	s.Node(nodes[0]).SetValueWriter(func(context.Context, *ValueWrite) ua.StatusCode {
		t.Error("the writer ran")
		return ua.StatusOK
	})
	ac.on = failOn(nodes[1], exits)
	req := &ua.WriteRequest{RequestHeader: hdr}
	for _, nid := range nodes {
		req.NodesToWrite = append(req.NodesToWrite, &ua.WriteValue{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)})
	}
	resp, exited := serveExiting(s, req)
	require.True(t, exited)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInternalError, ua.StatusBadInternalError, ua.StatusBadInternalError}, resp.(*ua.WriteResponse).Results)
}

// TestCallbackExitValueWriter: a ValueWriter that panics fails its operation,
// one that ends the goroutine fails it and the rest; the Write is answered,
// and the next Write of the session runs.
func TestCallbackExitValueWriter(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s, ns, sess, hdr, _ := decisionServer(t, nil)
			nodes := threeNodes(ns, "cbv_")
			ok := func(context.Context, *ValueWrite) ua.StatusCode { return ua.StatusOK }
			failing := func(context.Context, *ValueWrite) ua.StatusCode { how.fail(); return ua.StatusOK }
			jobs := []valueWriteJob{
				{index: 0, writer: ok, write: &ValueWrite{NodeID: nodes[0]}},
				{index: 1, writer: failing, write: &ValueWrite{NodeID: nodes[1]}},
				{index: 2, writer: ok, write: &ValueWrite{NodeID: nodes[2]}},
			}
			got := make(chan []ua.StatusCode, 1)
			answer := func(r []ua.StatusCode) { got <- slices.Clone(r) }
			s.runValueWriters(context.Background(), sess, hdr, jobs, make([]ua.StatusCode, 3), answer)
			want := []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusOK}
			if how == exits {
				want[2] = ua.StatusBadInternalError
			}
			require.Equal(t, want, <-got)
			s.runValueWriters(context.Background(), sess, hdr, jobs[:1], make([]ua.StatusCode, 1), answer)
			require.Equal(t, []ua.StatusCode{ua.StatusOK}, <-got)
		})
	}
}

// TestCallbackExitCall: the same for the methods of a Call.
func TestCallbackExitCall(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			ac := &exitingController{}
			s, ns, _, hdr, _ := decisionServer(t, ac)
			obj := ns.Objects()
			var called []string
			var methods []*ua.NodeID
			req := &ua.CallRequest{RequestHeader: hdr}
			for _, name := range []string{"cbc_a", "cbc_b", "cbc_c"} {
				m := addDecisionMethod(ns, name)
				s.RegisterMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
					called = append(called, name)
					return nil, ua.StatusOK
				})
				methods = append(methods, m.ID())
				req.MethodsToCall = append(req.MethodsToCall, &ua.CallMethodRequest{ObjectID: obj.ID(), MethodID: m.ID()})
			}
			ac.on = failOn(methods[1], how)
			resp, exited := serveExiting(s, req)
			require.Equal(t, how == exits, exited)
			var got []ua.StatusCode
			for _, r := range resp.(*ua.CallResponse).Results {
				got = append(got, r.StatusCode)
			}
			if how == panics {
				require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusOK}, got)
				require.Equal(t, []string{"cbc_a", "cbc_c"}, called)
				return
			}
			require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusBadInternalError}, got)
			require.Equal(t, []string{"cbc_a"}, called)
		})
	}
}

// TestCallbackExitHistoryUpdate: the same for the updates of a
// HistoryUpdate; the update that failed is audited as failed.
func TestCallbackExitHistoryUpdate(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			ac := &exitingController{}
			s, ns, _, hdr, audits := decisionServer(t, ac)
			nodes := threeNodes(ns, "cbh_")
			hp, _ := s.history()
			h := hp.(*Historian)
			req := &ua.HistoryUpdateRequest{RequestHeader: hdr}
			at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			for _, nid := range nodes {
				h.EnableNode(nid, 10)
				req.HistoryUpdateDetails = append(req.HistoryUpdateDetails, ua.NewExtensionObject(&ua.UpdateDataDetails{
					NodeID: nid, PerformInsertReplace: ua.PerformUpdateTypeInsert, UpdateValues: []*ua.DataValue{sample(at, 1)},
				}))
			}
			ac.on = failOn(nodes[1], how)
			resp, exited := serveExiting(s, req)
			require.Equal(t, how == exits, exited)
			var got []ua.StatusCode
			for _, r := range resp.(*ua.HistoryUpdateResponse).Results {
				got = append(got, r.StatusCode)
			}
			good, bad := auditStatuses(audits(id.AuditHistoryValueUpdateEventType))
			if how == panics {
				require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusOK}, got)
				require.Equal(t, []int{2, 1}, []int{good, bad})
				return
			}
			require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusBadInternalError}, got)
			require.Equal(t, []int{1, 1}, []int{good, bad})
		})
	}
}

// TestCallbackExitNodeManagement: the same for the items of the node
// management services.
func TestCallbackExitNodeManagement(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			ac := &exitingController{}
			s, ns, _, hdr, _ := decisionServer(t, ac, EnableNodeManagement())
			nodes := threeNodes(ns, "cbn_")
			ac.on = failOn(nodes[1], how)
			req := &ua.DeleteNodesRequest{RequestHeader: hdr}
			for _, nid := range nodes {
				req.NodesToDelete = append(req.NodesToDelete, &ua.DeleteNodesItem{NodeID: nid})
			}
			resp, exited := serveExiting(s, req)
			require.Equal(t, how == exits, exited)
			got := resp.(*ua.DeleteNodesResponse).Results
			require.Nil(t, s.Node(nodes[0]))
			require.NotNil(t, s.Node(nodes[1]))
			if how == panics {
				require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusOK}, got)
				require.Nil(t, s.Node(nodes[2]))
				return
			}
			require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusBadInternalError}, got)
			require.NotNil(t, s.Node(nodes[2]))
		})
	}
}

// TestCallbackExitNodeManagementResponses: each node management service
// answers with what it did when application code ends the goroutine.
func TestCallbackExitNodeManagementResponses(t *testing.T) {
	ac := &exitingController{}
	s, ns, _, hdr, _ := decisionServer(t, ac, EnableNodeManagement())
	obj := ns.Objects().ID()
	nodes := threeNodes(ns, "cbr_")
	ac.on = func(*ua.NodeID) { runtime.Goexit() }
	ref := ua.NewNumericNodeID(0, id.HasComponent)

	resp, exited := serveExiting(s, &ua.AddNodesRequest{RequestHeader: hdr, NodesToAdd: []*ua.AddNodesItem{{
		ParentNodeID: ua.NewExpandedNodeID(obj, "", 0), ReferenceTypeID: ref,
		RequestedNewNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(ns.ID(), "cbr_new"), "", 0),
		BrowseName:         &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "cbr_new"}, NodeClass: ua.NodeClassObject,
		TypeDefinition: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseObjectType), "", 0),
	}}})
	require.True(t, exited)
	require.Equal(t, ua.StatusBadInternalError, resp.(*ua.AddNodesResponse).Results[0].StatusCode)

	resp, exited = serveExiting(s, &ua.AddReferencesRequest{RequestHeader: hdr, ReferencesToAdd: []*ua.AddReferencesItem{{
		SourceNodeID: nodes[0], ReferenceTypeID: ref, IsForward: true,
		TargetNodeID: ua.NewExpandedNodeID(nodes[1], "", 0), TargetNodeClass: ua.NodeClassVariable,
	}}})
	require.True(t, exited)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInternalError}, resp.(*ua.AddReferencesResponse).Results)

	resp, exited = serveExiting(s, &ua.DeleteReferencesRequest{RequestHeader: hdr, ReferencesToDelete: []*ua.DeleteReferencesItem{{
		SourceNodeID: obj, ReferenceTypeID: ref, IsForward: true,
		TargetNodeID: ua.NewExpandedNodeID(nodes[0], "", 0),
	}}})
	require.True(t, exited)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInternalError}, resp.(*ua.DeleteReferencesResponse).Results)
}

// exitingMetrics fails as how in the method on.
type exitingMetrics struct {
	on    string
	how   exitHow
	mu    sync.Mutex
	calls []string
}

func (m *exitingMetrics) call(method string) {
	m.mu.Lock()
	m.calls = append(m.calls, method)
	m.mu.Unlock()
	if method == m.on {
		m.how.fail()
	}
}

func (m *exitingMetrics) called() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

func (m *exitingMetrics) OnRequest(string)                     { m.call("OnRequest") }
func (m *exitingMetrics) OnResponse(string, time.Duration)     { m.call("OnResponse") }
func (m *exitingMetrics) OnError(string, time.Duration, error) { m.call("OnError") }

// TestCallbackExitServerMetrics: ServerMetrics that panic or end the
// goroutine change no outcome: they run on their lane, which goes on.
func TestCallbackExitServerMetrics(t *testing.T) {
	for _, how := range bothFailures {
		for _, on := range []string{"OnRequest", "OnResponse", "OnError"} {
			t.Run(string(how)+"/"+on, func(t *testing.T) {
				m := &exitingMetrics{on: on, how: how}
				s, ns, _, hdr, audits := decisionServer(t, nil, WithMetrics(m))
				nid := ns.AddNewVariableStringNode("cbm", int32(1)).ID()
				write := &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)}}}
				if on == "OnError" {
					// A Write without a session fails.
					write.RequestHeader = reqHeader()
				}
				resp, exited := serveExiting(s, write)
				require.False(t, exited)
				want := []string{"OnRequest", "OnResponse"}
				switch on {
				case "OnError":
					want = []string{"OnRequest", "OnError"}
					require.Equal(t, ua.StatusBadSessionIDInvalid, resp.Header().ServiceResult)
					require.Equal(t, int32(1), nodeValue(t, s, nid))
				default:
					require.Equal(t, []ua.StatusCode{ua.StatusOK}, resp.(*ua.WriteResponse).Results)
					require.Equal(t, int32(7), nodeValue(t, s, nid))
					good, bad := auditStatuses(audits(id.AuditWriteUpdateEventType))
					require.Equal(t, []int{1, 0}, []int{good, bad})
				}
				require.Eventually(t, func() bool { c := m.called(); return len(c) >= 2 && c[0] == want[0] && slices.Contains(c, want[1]) }, 10*time.Second, time.Millisecond)
			})
		}
	}
}

// exitingGuard is an OperationGuard that fails as how for the node on and
// records the operations it was told are over.
type exitingGuard struct {
	mu   sync.Mutex
	on   *ua.NodeID
	how  exitHow
	done []*ua.NodeID
}

func (g *exitingGuard) CheckWrite(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	if g.on != nil && nid.Equal(g.on) {
		g.how.fail()
	}
	return ua.StatusOK
}

func (g *exitingGuard) CheckCall(context.Context, *Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (g *exitingGuard) WriteDone(_ context.Context, _ *Session, nid *ua.NodeID) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.done = append(g.done, nid)
}

func (g *exitingGuard) CallDone(context.Context, *Session, *ua.NodeID, *ua.NodeID) {}

// TestCallbackExitGuard: a Guard that panics refuses the operation with
// Bad_InternalError, and the OperationGuards that allowed it are told it is
// over, also when the Guard ends the goroutine.
func TestCallbackExitGuard(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s, ns, _, hdr, _ := decisionServer(t, nil)
			nodes := threeNodes(ns, "cbg_")
			first := &exitingGuard{}
			s.AddGuard(first)
			s.AddGuard(&exitingGuard{on: nodes[1], how: how})
			req := &ua.WriteRequest{RequestHeader: hdr}
			for _, nid := range nodes {
				req.NodesToWrite = append(req.NodesToWrite, &ua.WriteValue{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)})
			}
			resp, exited := serveExiting(s, req)
			require.Equal(t, how == exits, exited)
			want := []ua.StatusCode{ua.StatusOK, ua.StatusBadInternalError, ua.StatusOK}
			if how == exits {
				want[2] = ua.StatusBadInternalError
			}
			require.Equal(t, want, resp.(*ua.WriteResponse).Results)
			first.mu.Lock()
			defer first.mu.Unlock()
			require.True(t, slices.ContainsFunc(first.done, nodes[1].Equal), "the OperationGuard was told")
		})
	}
}

// exitingObserver fails as how in OnSessionActivated.
type exitingObserver struct {
	BaseSessionObserver
	how exitHow
}

func (o *exitingObserver) OnSessionActivated(SessionInfo) { o.how.fail() }

// TestCallbackExitSessionObserver: an ActivateSession is answered as it was
// done when the SessionObserver panics or ends the goroutine: it is called
// after the ActivateSession, on a goroutine of its own, and the failure is
// logged.
func TestCallbackExitSessionObserver(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			var log strings.Builder
			obs := &exitingObserver{}
			srv, sess, _, _ := expiryServer(t, []ua.UserTokenType{ua.UserTokenTypeIssuedToken},
				WithSessionObserver(obs), SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)})))
			srv.closeObserverCalls() // the first activation is reported
			obs.how = how
			svc, sc := &SessionService{srv: srv}, scNone()
			l := &later{srv: srv}
			ctx := context.WithValue(context.Background(), laterKey{}, l)
			done := make(chan struct{})
			var resp ua.Response
			var err error
			go func() {
				defer close(done)
				resp, err = svc.ActivateSession(ctx, sc, &ua.ActivateSessionRequest{
					RequestHeader:     &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
					ClientSignature:   &ua.SignatureData{},
					UserIdentityToken: ua.NewExtensionObject(&ua.IssuedIdentityToken{TokenData: []byte("again")}),
				}, 3)
			}()
			<-done
			srv.closeObserverCalls()
			srv.cfg.logger.Settle()
			if how == exits {
				require.Contains(t, log.String(), "OnSessionActivated ended its goroutine")
			} else {
				require.Contains(t, log.String(), "calling SessionObserver.OnSessionActivated")
			}
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, resp.(*ua.ActivateSessionResponse).ResponseHeader.ServiceResult)
			require.True(t, srv.sb.has(sess))
		})
	}
}

// TestCallbackExitSessionReaper: application code told that a session timed
// out that ends the goroutine does not keep the other sessions that timed
// out from being reported.
func TestCallbackExitSessionReaper(t *testing.T) {
	sb := newSessionBroker(callback.NewLogger(slog.New(slog.DiscardHandler)))
	var reported []*session
	sb.removed = func(s *session, _ SessionCloseReason) {
		reported = append(reported, s)
		if len(reported) == 1 {
			runtime.Goexit()
		}
	}
	for range 2 {
		s := sb.NewSession()
		s.setTimeout(time.Second)
		backdate(s, time.Now().Add(-2*time.Second))
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sb.reapExpired(time.Now())
	}()
	<-done
	require.Len(t, reported, 1)
	require.Len(t, sb.reapExpired(time.Now()), 1)
	require.Len(t, reported, 2)
	require.NotEqual(t, reported[0], reported[1])
}

// TestCallbackExitReapSessions: the goroutine that reaps sessions is started
// again when application code ends it.
func TestCallbackExitReapSessions(t *testing.T) {
	t.Parallel()
	var log exitLog
	s := newTestServer()
	s.cfg.logger = callback.NewLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)}))
	reported := make(chan *session, 2)
	first := true
	s.sb.removed = func(sess *session, _ SessionCloseReason) {
		reported <- sess
		if first {
			first = false
			runtime.Goexit()
		}
	}
	a := s.sb.NewSession()
	a.setTimeout(time.Second)
	backdate(a, time.Now().Add(-2*time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.reapSessions(ctx)
	require.Equal(t, a, <-reported)
	b := s.sb.NewSession()
	b.setTimeout(time.Second)
	backdate(b, time.Now().Add(-2*time.Second))
	select {
	case got := <-reported:
		require.Equal(t, b, got)
	case <-time.After(10 * time.Second):
		t.Fatal("the reaper was not started again")
	}
	require.Contains(t, log.String(), "reaps sessions")
}

// TestCallbackExitRoleMapper: a session whose identity expired and whose
// RoleMapper ends the goroutine is closed.
func TestCallbackExitRoleMapper(t *testing.T) {
	both := []ua.UserTokenType{ua.UserTokenTypeAnonymous, ua.UserTokenTypeIssuedToken}
	srv, sess, _, _ := expiryServer(t, both, WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
		if _, ok := tok.(*ua.AnonymousIdentityToken); ok {
			runtime.Goexit()
		}
		return nil
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.expireIdentities(time.Now().Add(2 * time.Hour))
	}()
	<-done
	require.False(t, srv.sb.has(sess))
}

// exitAccess is an AccessController that ends the goroutine when it is asked
// about a node for which exit returns true.
type exitAccess struct {
	DefaultAccessController
	exit  func(*ua.NodeID) bool
	asked atomic.Int32
}

func (a *exitAccess) check(nid *ua.NodeID) ua.StatusCode {
	a.asked.Add(1)
	if a.exit != nil && a.exit(nid) {
		runtime.Goexit()
	}
	return ua.StatusOK
}

func (a *exitAccess) CheckRead(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	return a.check(nid)
}

func (a *exitAccess) CheckReceiveEvents(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	return a.check(nid)
}

// onGoroutine runs f on a goroutine of its own and waits until it ended.
func onGoroutine(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	<-done
}

// TestCallbackExitSampling: a data item whose AccessController ends the
// goroutine of a sample reports Bad_InternalError and is not sampled any
// more; the samples begun with it are taken. A value function that ends its
// goroutine ends only its own (boundedValue): the sample is Bad_InternalError.
func TestCallbackExitSampling(t *testing.T) {
	for _, in := range []string{"access", "value"} {
		t.Run(in, func(t *testing.T) {
			f := newSamplerFixture(t)
			var fail atomic.Bool
			bad := ua.NewStringNodeID(f.ns.ID(), "cbs_bad")
			f.ns.AddNode(NewVariableNode(bad, "cbs_bad", func() *ua.DataValue {
				if in == "value" && fail.Load() {
					runtime.Goexit()
				}
				return DataValueFromValue(int32(1))
			}))
			ac := &exitAccess{exit: func(nid *ua.NodeID) bool { return in == "access" && fail.Load() && nid.Equal(bad) }}
			f.srv.cfg.accessController = ac
			f.sub.Session = f.srv.sb.NewSession()
			item := f.add(1, bad, nil)
			other := f.add(2, f.node("rw_int32"), nil)
			fail.Store(true)

			f.svc.Mu.Lock()
			now := time.Now()
			samples := []itemSample{f.svc.beginRead(item, now, true), f.svc.beginRead(other, now, true)}
			f.svc.Mu.Unlock()
			onGoroutine(func() { f.svc.takeSamples(samples, "sampling") })
			require.Equal(t, in == "access", item.exited.Load())

			// The sample of the other item is taken again by the sampler,
			// as is that of the item, which fails now.
			var got []any
			require.Eventually(t, func() bool {
				got = append(got, f.drain()...)
				return slices.Contains(got, any(ua.StatusBadInternalError)) && slices.Contains(got, any(int32(42)))
			}, 10*time.Second, 5*time.Millisecond)
			if in == "value" {
				return
			}
			asked := ac.asked.Load()
			require.Equal(t, ua.StatusBadInternalError, f.svc.itemAccess(item, accessOnPublish))
			require.Equal(t, asked, ac.asked.Load(), "the AccessController is not asked about the item any more")
		})
	}
}

// TestCallbackExitEventAccess: an event item whose AccessController ends the
// goroutine receives no events any more.
func TestCallbackExitEventAccess(t *testing.T) {
	f := newSamplerFixture(t)
	ac := &exitAccess{exit: func(*ua.NodeID) bool { return true }}
	f.srv.cfg.accessController = ac
	f.sub.Session = f.srv.sb.NewSession()
	f.sub.Session.setRoles(adminRoles())
	item := f.add(1, ua.NewNumericNodeID(0, id.Server), func(mi *MonitoredItem) {
		mi.isEvent = true
		mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
	})
	ev := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.AuditEventType), audit: true}
	onGoroutine(func() { f.srv.mayReceiveNow(item, ev) })
	require.True(t, item.exited.Load())
	asked := ac.asked.Load()
	require.False(t, f.srv.mayReceiveNow(item, ev))
	require.Equal(t, asked, ac.asked.Load())
}

// exitLog is a log that goroutines write to.
type exitLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *exitLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *exitLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestCallbackExitRecheckChannels: a validator that panics refuses the channel
// it was asked about; one that ends the goroutine refuses it and the channels
// it was not asked about yet.
func TestCallbackExitRecheckChannels(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			cb := newChannelBroker(silentLogger(), "opc.tcp://localhost:1", nil)
			var ws []*channelWriter
			for i := range uint32(3) {
				sc := connectedChannel(t, []byte{byte(i)})
				w := newChannelWriter(sc, nil, silentLogger(), 0, 0)
				cb.s[i+1], cb.writers[sc] = sc, w
				ws = append(ws, w)
			}
			onGoroutine(func() {
				cb.recheckChannels(func(cert []byte) certCheck {
					if cert[0] == 1 {
						how.fail()
					}
					return certCheck{}
				}, func([]byte, certCheck) []byte { return nil })
			})
			require.False(t, ws[0].refused.Load())
			require.True(t, ws[1].refused.Load())
			require.Equal(t, how == exits, ws[2].refused.Load())
		})
	}
}

// connectedChannel returns a secure channel over a TCP connection with the
// remote certificate cert. It is not opened.
func connectedChannel(t *testing.T, cert []byte) *uasc.SecureChannel {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, err := uacp.Listen(ctx, "opc.tcp://127.0.0.1:0", nil)
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	endpoint := "opc.tcp://" + l.Addr().String()
	accepted := make(chan *uacp.Conn, 1)
	go func() {
		c, _ := l.Accept(ctx)
		accepted <- c
	}()
	conn, err := uacp.Dial(ctx, endpoint)
	require.NoError(t, err)
	if c := <-accepted; c != nil {
		cleanup.Register(t, func() { _ = c.Close() })
	}
	sc, err := uasc.NewSecureChannel(endpoint, conn, &uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone,
		RemoteCertificate: cert, Logger: silentLogger().Slog(),
	}, make(chan error, 1))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sc.Close() })
	return sc
}

// Allocations of the requests of TestCallbackExitAllocs at v1.50.0, the
// release before the recovery of this file.
const (
	writeAllocsV150       = 48
	readAllocsV150        = 38
	callAllocsV150        = 60
	readMetricsAllocsV150 = 39
)

// countingMetrics counts the calls of the ServerMetrics.
type countingMetrics struct{ n int }

func (m *countingMetrics) OnRequest(string)                     { m.n++ }
func (m *countingMetrics) OnResponse(string, time.Duration)     { m.n++ }
func (m *countingMetrics) OnError(string, time.Duration, error) { m.n++ }

// TestCallbackExitAllocs pins the allocations of a Write, a Read and a Call
// with nothing configured, and of a Read with ServerMetrics: recovering from
// application code that panics or ends the goroutine adds none.
func TestCallbackExitAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts are pinned without the race detector")
	}
	s, ns, _, hdr, _ := decisionServer(t, nil)
	s.SetAuditing(false)
	nid := ua.NewStringNodeID(ns.ID(), "rw_int32")
	ctx := context.Background()
	allocs := func(req ua.Request) float64 {
		return testing.AllocsPerRun(200, func() { _ = s.serve(ctx, nil, 1, req) })
	}
	write := allocs(&ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)}}})
	read := &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{{NodeID: nid, AttributeID: ua.AttributeIDValue}}}
	reads := allocs(read)
	call := allocs(&ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{{ObjectID: ns.Objects().ID(), MethodID: ua.NewStringNodeID(ns.ID(), "nosuch")}}})
	s.cfg.metrics = &countingMetrics{}
	cleanup.Register(t, s.metrics.close)
	metered := allocs(read)
	t.Logf("allocations: Write %v, Read %v, Call %v, Read with ServerMetrics %v", write, reads, call, metered)
	require.LessOrEqual(t, write, float64(writeAllocsV150))
	require.LessOrEqual(t, reads, float64(readAllocsV150))
	require.LessOrEqual(t, call, float64(callAllocsV150))
	require.LessOrEqual(t, metered, float64(readMetricsAllocsV150))
}

// exitingLimits ends the goroutine in OnLimit.
type exitingLimits struct {
	countingMetrics
	calls atomic.Int32
}

func (m *exitingLimits) OnLimit(LimitKind, string) {
	m.calls.Add(1)
	runtime.Goexit()
}

// TestCallbackExitOnLimit: an OnLimit that ends its goroutine does not end
// the goroutine that reached the limit, which OnLimit does not run on; it is
// logged, the limit is counted, and the next calls are made.
func TestCallbackExitOnLimit(t *testing.T) {
	var log exitLog
	m := &exitingLimits{}
	l := newLimitCounters(m, callback.NewLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)})))
	l.hit(0, "opc.tcp", 2)
	l.hit(1, "opc.tcp", 1)
	settleReports(t, l.reports)
	require.Equal(t, uint64(2), l.n[0].Load())
	require.Equal(t, int32(3), m.calls.Load())
	require.Equal(t, 3, strings.Count(log.String(), "OnLimit ended its goroutine"))
	require.Zero(t, l.dropped())

	// Without a logger the exits are not logged, and the calls made.
	l = newLimitCounters(m, nil)
	l.hit(0, "", 1)
	settleReports(t, l.reports)
	require.Equal(t, int32(4), m.calls.Load())
}

// TestCallbackExitOutsideDispatcher: serve called without a dispatcher (no
// later in ctx): an OnRequest that ends its goroutine, on the lane, does not
// keep the request from its handler.
func TestCallbackExitOutsideDispatcher(t *testing.T) {
	s, ns, _, hdr, _ := decisionServer(t, nil, WithMetrics(&exitingMetrics{on: "OnRequest", how: exits}))
	nid := ua.NewStringNodeID(ns.ID(), "rw_int32")
	onGoroutine(func() {
		_ = s.serve(context.Background(), nil, 1, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)}}})
	})
	require.Equal(t, int32(7), nodeValue(t, s, nid))
}

// TestCallbackExitAuditedMethod: the call of an audited Method whose handler
// panics or ends the goroutine is reported as a failed call.
func TestCallbackExitAuditedMethod(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s, ns, _, hdr, audits := decisionServer(t, nil)
			obj := ns.Objects()
			m := addDecisionMethod(ns, "cba")
			s.RegisterAuditedMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				how.fail()
				return nil, ua.StatusOK
			}, nil)
			resp, exited := serveExiting(s, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{{ObjectID: obj.ID(), MethodID: m.ID()}}})
			require.Equal(t, how == exits, exited)
			require.Equal(t, ua.StatusBadInternalError, resp.(*ua.CallResponse).Results[0].StatusCode)
			evs := audits(id.AuditUpdateMethodEventType)
			require.Len(t, evs, 1)
			require.Equal(t, false, evs[0].field("Status"))
		})
	}
}
