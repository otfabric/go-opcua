// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// alarmContracts are the contracts of every Method a condition can have.
var alarmContracts = []*uamethod.Method{
	uamethod.ConditionTypeEnable, uamethod.ConditionTypeDisable, uamethod.ConditionTypeAddComment,
	uamethod.AcknowledgeableConditionTypeAcknowledge, uamethod.AcknowledgeableConditionTypeConfirm,
	uamethod.DialogConditionTypeRespond, uamethod.DialogConditionTypeRespond2,
	uamethod.AlarmConditionTypeSuppress, uamethod.AlarmConditionTypeSuppress2,
	uamethod.AlarmConditionTypeUnsuppress, uamethod.AlarmConditionTypeUnsuppress2,
	uamethod.AlarmConditionTypeRemoveFromService, uamethod.AlarmConditionTypeRemoveFromService2,
	uamethod.AlarmConditionTypePlaceInService, uamethod.AlarmConditionTypePlaceInService2,
	uamethod.AlarmConditionTypeSilence, uamethod.AlarmConditionTypeReset, uamethod.AlarmConditionTypeReset2,
	uamethod.AlarmConditionTypeGetGroupMemberships,
	uamethod.ShelvedStateMachineTypeUnshelve, uamethod.ShelvedStateMachineTypeUnshelve2,
	uamethod.ShelvedStateMachineTypeOneShotShelve, uamethod.ShelvedStateMachineTypeOneShotShelve2,
	uamethod.ShelvedStateMachineTypeTimedShelve, uamethod.ShelvedStateMachineTypeTimedShelve2,
}

// TestAlarmMethodContracts: every Method of a condition is called through
// the Call service with wrong arguments: too few are Bad_ArgumentsMissing
// and others Bad_InvalidArgument with a result per argument (OPC 10000-4
// §5.12.2.2, §5.12.2.4), and the handlers, called without the Call service,
// answer the same.
func TestAlarmMethodContracts(t *testing.T) {
	s, _, src := alarmTestServer(t)
	alarm, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), Confirmable: true, Shelving: true,
		Suppressible: true, Serviceable: true, Silenceable: true, Latching: true})
	require.NoError(t, err)
	dialog, err := s.AddCondition(ConditionConfig{Name: "D", Source: src.ID(), Type: ua.NewNumericNodeID(0, id.DialogConditionType),
		Dialog: &DialogConfig{ResponseOptions: []string{"Ok"}, Active: true}})
	require.NoError(t, err)
	svc := &MethodService{srv: s}
	for _, m := range alarmContracts {
		obj := alarm.NodeID()
		if m.ObjectType == "DialogConditionType" {
			obj = dialog.NodeID()
		}
		h := s.methods[methodKey(obj, m.NodeID(0))]
		require.NotNil(t, h, m.String())
		in := m.InputArguments()
		if len(in) == 0 {
			continue
		}
		wrong, want := make([]*ua.Variant, len(in)), make([]ua.StatusCode, len(in))
		for i := range in {
			wrong[i], want[i] = ua.MustVariant(true), ua.StatusBadTypeMismatch
		}
		call := func(args []*ua.Variant) *ua.CallMethodResult {
			return svc.callMethod(callerCtx(nil), &ua.CallMethodRequest{ObjectID: obj, MethodID: m.NodeID(0), InputArguments: args})
		}
		res := call(wrong)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, m.String())
		require.Equal(t, want, res.InputArgumentResults, m.String())
		require.Equal(t, ua.StatusBadArgumentsMissing, call(wrong[1:]).StatusCode, m.String())

		ar := &methodargs.Results{N: len(in)}
		_, sc := h(methodargs.With(callerCtx(nil), ar), obj, m.NodeID(0), wrong)
		require.Equal(t, ua.StatusBadInvalidArgument, sc, m.String())
		require.Equal(t, want, ar.Codes, m.String())
		_, sc = h(callerCtx(nil), obj, m.NodeID(0), wrong[1:])
		require.Equal(t, ua.StatusBadArgumentsMissing, sc, m.String())
	}
	// A removed condition has none of them.
	require.NoError(t, s.RemoveCondition(alarm.NodeID()))
	for _, obj := range []*ua.NodeID{alarm.NodeID(), alarm.shelvingID} {
		for _, m := range alarmContracts {
			require.Nil(t, s.methods[methodKey(obj, m.NodeID(0))], m.String())
		}
	}
}

// TestAlarmMethodNulls: a null Variant is the null value of a nullable
// argument (OPC 10000-6 §5.1.9) and the wrong type for a number (Table 1).
func TestAlarmMethodNulls(t *testing.T) {
	ctx := context.Background()
	in, sc := actionAcknowledge.args(ctx, []*ua.Variant{nil, {}})
	require.Equal(t, ua.StatusOK, sc)
	require.Nil(t, in.EventID)
	require.True(t, isNullText(in.Comment))
	require.True(t, isNullText(nil))
	require.False(t, isNullText(ua.NewLocalizedTextWithLocale("", "en")))

	ar := &methodargs.Results{N: 2}
	ctx = methodargs.With(ctx, ar)
	_, sc = respond2Args(ctx, []*ua.Variant{nil, nil})
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTypeMismatch, ua.StatusOK}, ar.Codes)
	_, sc = timedShelve2Args(ctx, []*ua.Variant{{}, {}})
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTypeMismatch, ua.StatusOK}, ar.Codes)
}

// TestAlarmMethodAudit: with auditing on, every call of a Method reports the
// EventTypes of the AlwaysGeneratesEvent references of its declaration in
// the address space, "for all invocations of the Method" (Part 9 §5.5.4):
// the calls here are refused.
func TestAlarmMethodAudit(t *testing.T) {
	s, _, src := alarmTestServer(t)
	s.SetAuditing(true)
	alarm, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), Confirmable: true, Shelving: true,
		Suppressible: true, Serviceable: true, Silenceable: true, Latching: true})
	require.NoError(t, err)
	for _, m := range alarmContracts {
		// The contract has the references of the Method node.
		var want []uint32
		for _, r := range s.Node(m.NodeID(0)).refsSnapshot() {
			if r.IsForward && r.ReferenceTypeID.IntID() == id.AlwaysGeneratesEvent {
				want = append(want, r.NodeID.NodeID.IntID())
			}
		}
		var events []uint32
		for _, e := range m.Events {
			events = append(events, e.ID)
		}
		require.ElementsMatch(t, want, events, m.String())
	}

	sub, hdr := newItemTestSub(t, s, 1)
	sub.Session.setRoles(adminRoles())
	newEventItem(t, s, hdr, 1, 1000, true)
	for _, m := range alarmContracts {
		if m.ObjectType == "DialogConditionType" {
			continue
		}
		for ok := true; ok; {
			_, ok = nextQueuedEvent(sub)
		}
		_, _ = s.methods[methodKey(alarm.NodeID(), m.NodeID(0))](callerCtx(nil), alarm.NodeID(), m.NodeID(0), nil)
		var got, want []uint32
		for ef, ok := nextQueuedEvent(sub); ok; ef, ok = nextQueuedEvent(sub) {
			if et := eventType(ef); et != id.AlarmConditionType {
				got = append(got, et)
			}
		}
		for _, e := range m.Events {
			want = append(want, e.ID)
		}
		require.Equal(t, want, got, m.String())
	}
}
