// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// TestAuditRefusedCalls_Large: the audit events and the observers of refused
// calls get no large argument, and not many of them.
func TestAuditRefusedCalls_Large(t *testing.T) {
	s, _, audits := auditTestServer(t)
	ns, obj := addTestNamespace(s)
	m := NewNode(ua.NewStringNodeID(ns.ID(), "m"), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "Change"}),
	}, nil, nil)
	ns.AddNode(m)
	require.NoError(t, m.SetMethodArguments([]*ua.Argument{
		{Name: "Data", DataType: n0(id.ByteString), ValueRank: -1}, {Name: "Name", DataType: n0(id.String), ValueRank: -1},
	}, nil))
	method := m.ID()
	s.RegisterAuditedMethod(obj.ID(), method, func(_ context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if args[1].Value() == "ok" {
			return nil, ua.StatusOK
		}
		return nil, ua.StatusBadInvalidState
	}, nil)
	var observed []*ua.Variant
	s.ObserveRefusedCalls(obj.ID(), method, func(_ context.Context, _, _ *ua.NodeID, args []*ua.Variant, _ ua.StatusCode) {
		observed = args
	})
	large := make([]byte, 1<<20)

	// A call that runs, and one that fails.
	require.Equal(t, ua.StatusOK, serviceCall(t, s, obj.ID(), method, large, "ok").StatusCode)
	require.Equal(t, large, fieldOf(audits(id.AuditUpdateMethodEventType)[0], "InputArguments").([]*ua.Variant)[0].Value())
	require.Equal(t, ua.StatusBadInvalidState, serviceCall(t, s, obj.ID(), method, large, "x").StatusCode)
	in := requireRefused(t, audits(id.AuditUpdateMethodEventType), obj.ID(), method, ua.StatusBadInvalidState, 2)
	require.Nil(t, in[0].Value())
	require.Equal(t, "x", in[1].Value())
	require.Nil(t, observed)

	s.cfg.accessController = denyAllController{}
	require.Equal(t, ua.StatusBadUserAccessDenied, serviceCall(t, s, obj.ID(), method, "x", large).StatusCode)
	in = requireRefused(t, audits(id.AuditUpdateMethodEventType), obj.ID(), method, ua.StatusBadUserAccessDenied, 2)
	require.Equal(t, "x", in[0].Value())
	require.Nil(t, in[1].Value())
	require.Len(t, observed, 2)
	require.Nil(t, observed[1].Value())

	many := make([]any, 1000)
	for i := range many {
		many[i] = strings.Repeat("x", maxAuditArgumentBytes/2)
	}
	serviceCall(t, s, obj.ID(), method, many...)
	require.Len(t, observed, maxAuditArguments)
	evs := audits(id.AuditUpdateMethodEventType)
	require.Len(t, evs, 1)
	require.Nil(t, fieldOf(evs[0], "InputArguments"), "more than maxAuditFieldBytes")
}

// TestAuditRefusedCalls_ConditionLarge: the fields that repeat the arguments of
// a refused call of a condition Method have no large one either.
func TestAuditRefusedCalls_ConditionLarge(t *testing.T) {
	s, _, src := alarmTestServer(t)
	s.SetAuditing(true)
	alarm, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID()})
	require.NoError(t, err)
	sub, hdr := newItemTestSub(t, s, 1)
	sub.Session.setRoles(adminRoles())
	item := newEventItem(t, s, hdr, 1, 1000, true)
	s.eventItems.get(item.ID).SelectClauses = []*ua.SimpleAttributeOperand{
		{BrowsePath: []*ua.QualifiedName{{Name: "ConditionEventId"}}, AttributeID: ua.AttributeIDValue},
		{BrowsePath: []*ua.QualifiedName{{Name: "Comment"}}, AttributeID: ua.AttributeIDValue},
		{BrowsePath: []*ua.QualifiedName{{Name: "InputArguments"}}, AttributeID: ua.AttributeIDValue},
	}
	s.cfg.accessController = denyAllController{}
	large := make([]byte, 1<<20)
	for _, call := range []func() ua.StatusCode{
		func() ua.StatusCode {
			return serviceCall(t, s, alarm.NodeID(), uamethod.ConditionTypeAddComment.NodeID(0), large, ua.NewLocalizedText(string(large))).StatusCode
		},
		func() ua.StatusCode { // the handler refuses it
			m := uamethod.ConditionTypeAddComment.NodeID(0)
			_, st := s.methods[methodKey(alarm.NodeID(), m)](callerCtx(nil), alarm.NodeID(), m, []*ua.Variant{ua.MustVariant(large), ua.MustVariant(ua.NewLocalizedText(string(large)))})
			return st
		},
	} {
		require.True(t, isBad(call()))
		ef, ok := nextQueuedEvent(sub)
		require.True(t, ok)
		require.Nil(t, ef.EventFields[0].Value())
		require.Nil(t, ef.EventFields[1].Value())
		for _, v := range ef.EventFields[2].Value().([]*ua.Variant) {
			require.Nil(t, v.Value())
		}
	}
}

// TestBoundedAudit: the event of a Write that failed has no large value.
func TestBoundedAudit(t *testing.T) {
	s, _, audits := auditTestServer(t)
	large := strings.Repeat("ä", 1<<19)
	svc := &AttributeService{srv: s}
	_, err := svc.Write(context.Background(), nil, &ua.WriteRequest{RequestHeader: adminHeader(s), NodesToWrite: []*ua.WriteValue{{
		NodeID: ua.NewStringNodeID(1, large), AttributeID: ua.AttributeIDValue, IndexRange: large,
		Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(large)},
	}}}, 1)
	require.NoError(t, err)
	evs := audits(id.AuditWriteUpdateEventType)
	require.Len(t, evs, 1)
	require.Nil(t, fieldOf(evs[0], "NewValue"))
	require.Nil(t, fieldOf(evs[0], "IndexRange"))
	require.Nil(t, fieldOf(evs[0], "SourceNode"))
	require.LessOrEqual(t, len(auditMessage(evs[0])), maxAuditArgumentBytes)
	require.NotEmpty(t, auditMessage(evs[0]))

	require.Equal(t, []*ua.Variant{nil}, boundedArguments([]*ua.Variant{nil}))
}
