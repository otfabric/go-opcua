// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// TestBoundBrowseAccessOvertaken: the browse check of a View, of Query and of
// model change events refuses once when a change overtook its decision.
func TestBoundBrowseAccessOvertaken(t *testing.T) {
	ac := &hookController{}
	s, ns, sess, _, _ := decisionServer(t, ac)
	nid := ns.Objects().ID()
	require.Equal(t, ua.StatusOK, s.boundBrowseAccess(context.Background(), nil, sess, nid))
	ac.browse = on(nid, s.permissionsChanged)
	require.Equal(t, ua.StatusBadUserAccessDenied, s.boundBrowseAccess(context.Background(), nil, sess, nid))
}

// TestQueryReadStatusOvertaken: a read check of Query whose decision a change
// overtook refuses once.
func TestQueryReadStatusOvertaken(t *testing.T) {
	ac := &hookController{}
	s, ns, sess, _, _ := decisionServer(t, ac)
	v := ns.AddNewVariableStringNode("query_read", int32(0))
	q := &queryScope{ctx: context.Background(), sess: sess}
	require.Equal(t, ua.StatusOK, q.readStatus(s, v.ID(), ua.AttributeIDValue))
	ac.read = on(v.ID(), s.permissionsChanged)
	require.Equal(t, ua.StatusBadUserAccessDenied, q.readStatus(s, v.ID(), ua.AttributeIDValue))
}

// TestCallUnregisteredAfterDecision: a call whose handler was unregistered
// after its decision is not carried out.
func TestCallUnregisteredAfterDecision(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, &decisionController{})
	m := ns.AddNewVariableStringNode("unregistered_method", int32(0))
	ran := 0
	s.RegisterSerialMethod(ns.Objects().ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		ran++
		return nil, ua.StatusOK
	})
	svc := &MethodService{srv: s}
	req := &ua.CallMethodRequest{ObjectID: ns.Objects().ID(), MethodID: m.ID()}
	b := s.bindCall(nil, req.ObjectID, req.MethodID)
	s.mu.Lock()
	s.unregisterKeyLocked(methodKey(req.ObjectID, req.MethodID))
	s.mu.Unlock()
	require.Equal(t, ua.StatusBadMethodInvalid, svc.callMethodDone(context.Background(), req, noDone, &b).StatusCode)
	require.Zero(t, ran)
	s.mu.Lock()
	_, kept := s.methodGens[methodKey(req.ObjectID, req.MethodID)]
	s.mu.Unlock()
	require.False(t, kept, "an unregistered handler keeps no generation")
}

// TestMayReceiveEventOvertaken: an event whose access decision a change
// overtook is not let through, and the decision is not made again.
func TestMayReceiveEventOvertaken(t *testing.T) {
	ac := &hookController{}
	s, ns, sess, _, _ := decisionServer(t, ac)
	src := ns.Objects().ID()
	et := ua.NewNumericNodeID(0, id.BaseEventType)
	require.True(t, s.mayReceiveEvent(context.Background(), sess, channelsec.Security{}, et, src, false))
	ac.events = func(*Session) { s.permissionsChanged() }
	require.False(t, s.mayReceiveEvent(context.Background(), sess, channelsec.Security{}, et, src, false))
}

// TestPathSeesReplacedNode: a path that found a Node replaced since under its
// NodeId is not followed through it.
func TestPathSeesReplacedNode(t *testing.T) {
	s, ns, sess, _, _ := decisionServer(t, &hookController{})
	v := ns.AddNewVariableStringNode("path_node", int32(0))
	svc := &ViewService{srv: s}
	require.True(t, svc.pathSees(context.Background(), nil, sess, v.ID(), v))
	stale := NewVariableNode(v.ID(), "path_node", int32(0))
	require.False(t, svc.pathSees(context.Background(), nil, sess, v.ID(), stale))
}
