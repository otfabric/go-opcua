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

// TestShelvingRights: the rights of the ShelvingState and of its Methods decide
// about each way to call them, with the ShelvingState or the Condition as the
// Object and with either Method of the types.
func TestShelvingRights(t *testing.T) {
	restrict := map[string]func(t *testing.T, n *Node) ua.StatusCode{
		"RolePermissions": func(t *testing.T, n *Node) ua.StatusCode {
			grantOnly(t, n, ua.RoleOperator, ua.PermissionTypeBrowse|ua.PermissionTypeCall)
			return ua.StatusBadUserAccessDenied
		},
		"AccessRestrictions": func(t *testing.T, n *Node) ua.StatusCode {
			require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeEncryptionRequired))))
			return ua.StatusBadSecurityModeInsufficient
		},
		"Executable": func(t *testing.T, n *Node) ua.StatusCode {
			if n.NodeClass() != ua.NodeClassMethod {
				t.Skip("of Methods")
			}
			require.NoError(t, n.SetAttribute(ua.AttributeIDExecutable, DataValueFromValue(false)))
			return ua.StatusBadNotExecutable
		},
	}
	methods := []struct {
		method *uamethod.Method
		inst   uint32
	}{
		{uamethod.ShelvedStateMachineTypeUnshelve, id.AlarmConditionTypeShelvingStateUnshelve},
		{uamethod.ShelvedStateMachineTypeOneShotShelve, id.AlarmConditionTypeShelvingStateOneShotShelve},
		{uamethod.ShelvedStateMachineTypeTimedShelve, id.AlarmConditionTypeShelvingStateTimedShelve},
		{uamethod.ShelvedStateMachineTypeTimedShelve2, id.AlarmConditionTypeShelvingStateTimedShelve2},
	}
	for _, m := range methods {
		for kind, set := range restrict {
			for _, on := range []string{"ShelvingState", "Method"} {
				t.Run(m.method.String()+"/"+kind+"/"+on, func(t *testing.T) {
					s, _, src := alarmTestServer(t)
					alarm, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), Shelving: true})
					require.NoError(t, err)
					require.NoError(t, alarm.SetActive(true))
					sess := (&methodObjects{srv: s}).session(ua.RoleAnonymous)
					n := s.Node(alarm.shelvingID)
					if on == "Method" {
						n = s.Node(m.method.NodeID(0))
					}
					want := set(t, n)
					for _, obj := range []*ua.NodeID{alarm.shelvingID, alarm.NodeID()} {
						for _, method := range []*ua.NodeID{m.method.NodeID(0), ua.NewNumericNodeID(0, m.inst)} {
							resp, err := (&MethodService{srv: s}).Call(context.Background(), nil, &ua.CallRequest{
								RequestHeader: &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
								MethodsToCall: []*ua.CallMethodRequest{{ObjectID: obj, MethodID: method}},
							}, 1)
							require.NoError(t, err)
							require.Equal(t, want, resp.(*ua.CallResponse).Results[0].StatusCode, "%s %s", obj, method)
							if kind == "Executable" {
								_, st := s.callActionMethod(context.Background(), obj, method, nil)
								require.Equal(t, want, st, "%s %s", obj, method)
							}
						}
					}
					require.Equal(t, Unshelved, alarm.State().Shelving)
				})
			}
		}
	}
}

// TestShelvingRights_Removed: the calls of a removed condition stand for none.
func TestShelvingRights_Removed(t *testing.T) {
	s, _, src := alarmTestServer(t)
	alarm, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), Shelving: true})
	require.NoError(t, err)
	require.NotEmpty(t, s.alarms.callTargets)
	m := uamethod.ShelvedStateMachineTypeUnshelve.NodeID(0)
	require.Len(t, s.callsOf(alarm.NodeID(), m), 2)
	require.Len(t, s.callsOf(alarm.shelvingID, m), 1, "itself")
	require.Len(t, s.callsOf(nil, m), 1)
	require.NoError(t, s.RemoveCondition(alarm.NodeID()))
	require.Empty(t, s.alarms.callTargets)
}

// TestCommentLimit: a Comment that is too long is refused, and the condition
// keeps the one it has.
func TestCommentLimit(t *testing.T) {
	s, _, src := alarmTestServer(t)
	alarm, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), Shelving: true, Suppressible: true, Serviceable: true, Latching: true, Confirmable: true})
	require.NoError(t, err)
	require.NoError(t, alarm.SetActive(true))
	eventID := alarm.State().EventID
	long := &ua.LocalizedText{EncodingMask: ua.LocalizedTextText | ua.LocalizedTextLocale, Locale: "en", Text: strings.Repeat("x", maxCommentBytes-1)}
	for method, args := range map[*uamethod.Method][]any{
		uamethod.ConditionTypeAddComment:                 {eventID, long},
		uamethod.AcknowledgeableConditionTypeAcknowledge: {eventID, long},
		uamethod.AcknowledgeableConditionTypeConfirm:     {eventID, long},
		uamethod.AlarmConditionTypeSuppress2:             {long},
		uamethod.AlarmConditionTypeRemoveFromService2:    {long},
		uamethod.ShelvedStateMachineTypeTimedShelve2:     {60_000.0, long},
		uamethod.ShelvedStateMachineTypeOneShotShelve2:   {long},
	} {
		res := serviceCall(t, s, alarm.NodeID(), method.NodeID(0), args...)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, method)
		want := make([]ua.StatusCode, len(args))
		want[len(args)-1] = ua.StatusBadOutOfRange
		require.Equal(t, want, res.InputArgumentResults, method)
	}
	require.True(t, isNullText(alarm.State().Comment))
	require.Equal(t, Unshelved, alarm.State().Shelving)

	long.Text = long.Text[1:]
	require.Equal(t, ua.StatusOK, serviceCall(t, s, alarm.NodeID(), uamethod.ConditionTypeAddComment.NodeID(0), eventID, long).StatusCode)
	require.Equal(t, long.Text, alarm.State().Comment.Text)
}
