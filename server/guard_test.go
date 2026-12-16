// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testGuard rejects the writes and calls of the nodes in deny and records
// what it was asked, the operations that are over and the sessions that
// ended.
type testGuard struct {
	deny   map[string]ua.StatusCode
	asked  []string
	done   []string
	ended  []*Session
	panics bool
}

func (g *testGuard) check(nid *ua.NodeID) ua.StatusCode {
	g.asked = append(g.asked, nid.String())
	if st, ok := g.deny[nid.String()]; ok {
		return st
	}
	return ua.StatusOK
}

func (g *testGuard) CheckWrite(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	return g.check(nid)
}

func (g *testGuard) CheckCall(_ context.Context, _ *Session, _, mid *ua.NodeID) ua.StatusCode {
	return g.check(mid)
}

func (g *testGuard) WriteDone(_ context.Context, _ *Session, nid *ua.NodeID) {
	if g.panics {
		panic("guard")
	}
	g.done = append(g.done, "write "+nid.String())
}

func (g *testGuard) CallDone(_ context.Context, _ *Session, _, mid *ua.NodeID) {
	g.done = append(g.done, "call "+mid.String())
}

func (g *testGuard) SessionEnded(s *Session) {
	if g.panics {
		panic("guard")
	}
	g.ended = append(g.ended, s)
}

// plainGuard is a Guard that is neither a SessionEndGuard nor an
// OperationGuard.
type plainGuard struct{ g testGuard }

func (p *plainGuard) CheckWrite(ctx context.Context, s *Session, nid *ua.NodeID) ua.StatusCode {
	return p.g.CheckWrite(ctx, s, nid)
}

func (p *plainGuard) CheckCall(ctx context.Context, s *Session, oid, mid *ua.NodeID) ua.StatusCode {
	return p.g.CheckCall(ctx, s, oid, mid)
}

func TestGuards(t *testing.T) {
	var logs bytes.Buffer
	srv, err := New(InsecureNoSecurity(), EndPoint("localhost", 4840), SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&logs, nil)})))
	require.NoError(t, err)
	ctx := context.Background()
	a, b := ua.NewNumericNodeID(1, 1), ua.NewNumericNodeID(1, 2)

	// Without Guards everything is allowed.
	st, done := srv.guardWrite(ctx, nil, a)
	assert.Equal(t, ua.StatusOK, st)
	done()
	st, done = srv.guardCall(ctx, nil, a, b)
	assert.Equal(t, ua.StatusOK, st)
	done()
	srv.guardSessionEnded(&session{})

	srv.AddGuard(nil)
	assert.Empty(t, srv.guardList())
	first := &testGuard{deny: map[string]ua.StatusCode{a.String(): ua.StatusBadLocked}}
	second := &testGuard{deny: map[string]ua.StatusCode{b.String(): ua.StatusBadUserAccessDenied}}
	srv.AddGuard(first)
	srv.AddGuard(second)
	plain := &plainGuard{}
	srv.AddGuard(plain)
	require.Len(t, srv.guardList(), 3)

	// The first rejection wins; later Guards are not asked. An
	// OperationGuard that allowed a rejected operation learns it is over.
	st, _ = srv.guardWrite(ctx, nil, a)
	assert.Equal(t, ua.StatusBadLocked, st)
	assert.Equal(t, []string{a.String()}, first.asked)
	assert.Empty(t, second.asked)
	assert.Empty(t, first.done)
	st, _ = srv.guardCall(ctx, nil, a, b)
	assert.Equal(t, ua.StatusBadUserAccessDenied, st)
	assert.Equal(t, []string{b.String()}, second.asked)
	assert.Equal(t, []string{"call " + b.String()}, first.done)

	// An allowed operation: the OperationGuards learn it is over with
	// done, the last added first.
	c := ua.NewNumericNodeID(1, 3)
	first.done = nil
	st, done = srv.guardWrite(ctx, nil, c)
	assert.Equal(t, ua.StatusOK, st)
	assert.Equal(t, []string{"ns=1;i=3"}, plain.g.asked)
	assert.Empty(t, first.done)
	done()
	assert.Equal(t, []string{"write ns=1;i=3"}, first.done)
	assert.Equal(t, []string{"write ns=1;i=3"}, second.done)
	st, done = srv.guardCall(ctx, nil, a, c)
	assert.Equal(t, ua.StatusOK, st)
	done()
	assert.Equal(t, "call ns=1;i=3", first.done[1])

	// A panic of an OperationGuard is logged; the others are still told.
	first.panics = true
	second.done = nil
	_, done = srv.guardWrite(ctx, nil, c)
	done()
	assert.Equal(t, []string{"write ns=1;i=3"}, second.done)
	assert.Contains(t, logs.String(), "OperationGuard")
	first.panics = false

	// SessionEndGuards learn the end; a panic is logged and the others
	// are still told.
	sess := &session{ID: ua.NewNumericNodeID(1, 99)}
	first.panics = true
	srv.guardSessionEnded(sess)
	srv.sessionEnds.close() // on the lane: delivered when it is closed
	assert.Empty(t, first.ended)
	require.Len(t, second.ended, 1)
	assert.Same(t, sess, second.ended[0].s)
	assert.Empty(t, plain.g.ended)
	assert.Contains(t, logs.String(), "SessionEndGuard")
}

func TestSessionClientApplicationURI(t *testing.T) {
	assert.Empty(t, (*Session)(nil).ClientApplicationURI())
	s := &session{}
	assert.Empty(t, s.handle().ClientApplicationURI())
	s.diag.client = &ua.ApplicationDescription{ApplicationURI: "urn:diagnostics"}
	assert.Empty(t, s.handle().ClientApplicationURI(), "that of the session, not of its diagnostics")
	s.applicationURI = "urn:client"
	assert.Equal(t, "urn:client", s.handle().ClientApplicationURI())
}

// TestSessionClientTrusted: ClientTrusted of a Session and of a MethodCaller is
// whether the server validated the client certificate in CreateSession.
func TestSessionClientTrusted(t *testing.T) {
	assert.False(t, (*Session)(nil).ClientTrusted())
	s := &session{}
	assert.False(t, s.handle().ClientTrusted())
	srv := &Server{}
	c, _ := MethodCallerFromContext(srv.withMethodCaller(context.Background(), s, nil))
	assert.False(t, c.ClientTrusted)
	s.clientTrusted = true
	assert.True(t, s.handle().ClientTrusted())
	c, _ = MethodCallerFromContext(srv.withMethodCaller(context.Background(), s, nil))
	assert.True(t, c.ClientTrusted)
}

// guardedHistorian records which operations of g are not over when it is called.
type guardedHistorian struct {
	*Historian
	g      *testGuard
	active []int
}

func (h *guardedHistorian) called() { h.active = append(h.active, len(h.g.asked)-len(h.g.done)) }

func (h *guardedHistorian) UpdateData(n *ua.NodeID, p ua.PerformUpdateType, v []*ua.DataValue) *ua.HistoryUpdateResult {
	h.called()
	return h.Historian.UpdateData(n, p, v)
}

func (h *guardedHistorian) UpdateAnnotations(n *ua.NodeID, p ua.PerformUpdateType, v []*ua.DataValue) *ua.HistoryUpdateResult {
	h.called()
	return h.Historian.UpdateAnnotations(n, p, v)
}

func (h *guardedHistorian) DeleteRawModified(n *ua.NodeID, m bool, from, to time.Time) *ua.HistoryUpdateResult {
	h.called()
	return h.Historian.DeleteRawModified(n, m, from, to)
}

func (h *guardedHistorian) DeleteAtTime(*ua.NodeID, []time.Time) *ua.HistoryUpdateResult {
	h.called()
	panic("history")
}

func (h *guardedHistorian) UpdateEvents(n *ua.NodeID, p ua.PerformUpdateType, ev []*HistoricalEvent) *ua.HistoryUpdateResult {
	h.called()
	return h.Historian.UpdateEvents(n, p, ev)
}

func (h *guardedHistorian) DeleteEvents(n *ua.NodeID, ids [][]byte) *ua.HistoryUpdateResult {
	h.called()
	return h.Historian.DeleteEvents(n, ids)
}

// The OperationGuards learn that a HistoryUpdate is over once the HistoryProvider
// returned, however it did.
func TestGuards_HistoryUpdate(t *testing.T) {
	s, svc, h, v := annotationServer(t)
	src := NewFolderNode(ua.NewStringNodeID(v.ID().Namespace(), "Pump"), "Pump")
	s.Namespaces()[v.ID().Namespace()].(*NodeNameSpace).AddNode(src)
	h.EnableEvents(src.ID(), 0)
	require.NoError(t, s.EnableEventHistory(src.ID(), EventHistoryOptions{Writable: true}))
	g := &testGuard{}
	gh := &guardedHistorian{Historian: h, g: g}
	s.SetHistorian(gh)
	s.AddGuard(g)
	filter := ua.NewEventFilter().Select("EventId").Build()
	for name, tc := range map[string]struct {
		details any
		active  int
	}{
		"data":       {&ua.UpdateDataDetails{NodeID: v.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert, UpdateValues: []*ua.DataValue{sample(annAt(9), 1.0)}}, 1},
		"annotation": {&ua.UpdateStructureDataDetails{NodeID: annotationProp(t, s, v).ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert, UpdateValues: []*ua.DataValue{annValue(1, "a")}}, 2},
		"raw":        {&ua.DeleteRawModifiedDetails{NodeID: v.ID(), StartTime: annAt(0), EndTime: annAt(1)}, 1},
		"event": {&ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: ua.PerformUpdateTypeReplace, Filter: filter,
			EventData: []*ua.HistoryEventFieldList{{EventFields: []*ua.Variant{ua.MustVariant([]byte("x"))}}}}, 1},
		"delete": {&ua.DeleteEventDetails{NodeID: src.ID(), EventIDs: [][]byte{[]byte("x")}}, 1},
	} {
		g.asked, g.done, gh.active = nil, nil, nil
		historyUpdate(t, svc, tc.details)
		require.Equal(t, []int{tc.active}, gh.active, name)
		require.Len(t, g.done, tc.active, name)
	}
	g.asked, g.done, gh.active = nil, nil, nil
	at := &ua.DeleteAtTimeDetails{NodeID: v.ID(), ReqTimes: []time.Time{annAt(1)}}
	// A HistoryProvider that panics fails its update; the OperationGuards
	// are told it is over.
	require.Equal(t, ua.StatusBadInternalError, historyUpdate(t, svc, at)[0].StatusCode)
	require.Equal(t, []int{1}, gh.active)
	require.Len(t, g.done, 1)

	g.deny = map[string]ua.StatusCode{v.ID().String(): ua.StatusBadLocked}
	gh.active, g.done = nil, nil
	require.Equal(t, ua.StatusBadLocked, historyUpdate(t, svc, at)[0].StatusCode)
	require.Empty(t, gh.active)
	require.Empty(t, g.done)
}
