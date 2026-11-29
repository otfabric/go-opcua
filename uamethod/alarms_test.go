// SPDX-License-Identifier: MIT

package uamethod_test

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/stretchr/testify/require"
)

// The contracts of the Methods of Alarms and Conditions (OPC 10000-9) with
// the EventTypes their AlwaysGeneratesEvent references name.
func TestAlarmContracts(t *testing.T) {
	for _, c := range []struct {
		m         *uamethod.Method
		id, typID uint32
		clause    string
		mandatory bool
		in, out   int
		events    []uint32
	}{
		{uamethod.ConditionTypeDisable, id.ConditionTypeDisable, id.ConditionType, "§5.5.4", true, 0, 0, []uint32{id.AuditConditionEnableEventType}},
		{uamethod.ConditionTypeEnable, id.ConditionTypeEnable, id.ConditionType, "§5.5.5", true, 0, 0, []uint32{id.AuditConditionEnableEventType}},
		{uamethod.ConditionTypeAddComment, id.ConditionTypeAddComment, id.ConditionType, "§5.5.6", true, 2, 0, []uint32{id.AuditConditionCommentEventType}},
		{uamethod.ConditionTypeConditionRefresh, id.ConditionTypeConditionRefresh, id.ConditionType, "§5.5.7", false, 1, 0, []uint32{id.RefreshStartEventType, id.RefreshEndEventType}},
		{uamethod.ConditionTypeConditionRefresh2, id.ConditionTypeConditionRefresh2, id.ConditionType, "§5.5.8", false, 2, 0, []uint32{id.RefreshStartEventType, id.RefreshEndEventType}},
		{uamethod.DialogConditionTypeRespond, id.DialogConditionTypeRespond, id.DialogConditionType, "§5.6.3", true, 1, 0, []uint32{id.AuditConditionRespondEventType}},
		{uamethod.DialogConditionTypeRespond2, id.DialogConditionTypeRespond2, id.DialogConditionType, "§5.6.4", false, 2, 0, []uint32{id.AuditConditionRespondEventType}},
		{uamethod.AcknowledgeableConditionTypeAcknowledge, id.AcknowledgeableConditionTypeAcknowledge, id.AcknowledgeableConditionType, "§5.7.3", true, 2, 0, []uint32{id.AuditConditionAcknowledgeEventType}},
		{uamethod.AcknowledgeableConditionTypeConfirm, id.AcknowledgeableConditionTypeConfirm, id.AcknowledgeableConditionType, "§5.7.4", false, 2, 0, []uint32{id.AuditConditionConfirmEventType}},
		{uamethod.AlarmConditionTypeReset, id.AlarmConditionTypeReset, id.AlarmConditionType, "§5.8.5", false, 0, 0, []uint32{id.AuditConditionResetEventType}},
		{uamethod.AlarmConditionTypeReset2, id.AlarmConditionTypeReset2, id.AlarmConditionType, "§5.8.6", false, 1, 0, []uint32{id.AuditConditionResetEventType}},
		{uamethod.AlarmConditionTypeSilence, id.AlarmConditionTypeSilence, id.AlarmConditionType, "§5.8.7", false, 0, 0, []uint32{id.AuditConditionSilenceEventType}},
		{uamethod.AlarmConditionTypeSuppress, id.AlarmConditionTypeSuppress, id.AlarmConditionType, "§5.8.8", false, 0, 0, []uint32{id.AuditConditionSuppressionEventType}},
		{uamethod.AlarmConditionTypeSuppress2, id.AlarmConditionTypeSuppress2, id.AlarmConditionType, "§5.8.9", false, 1, 0, []uint32{id.AuditConditionSuppressionEventType}},
		{uamethod.AlarmConditionTypeUnsuppress, id.AlarmConditionTypeUnsuppress, id.AlarmConditionType, "§5.8.10", false, 0, 0, []uint32{id.AuditConditionSuppressionEventType}},
		{uamethod.AlarmConditionTypeUnsuppress2, id.AlarmConditionTypeUnsuppress2, id.AlarmConditionType, "§5.8.11", false, 1, 0, []uint32{id.AuditConditionSuppressionEventType}},
		{uamethod.AlarmConditionTypeRemoveFromService, id.AlarmConditionTypeRemoveFromService, id.AlarmConditionType, "§5.8.12", false, 0, 0, []uint32{id.AuditConditionOutOfServiceEventType}},
		{uamethod.AlarmConditionTypeRemoveFromService2, id.AlarmConditionTypeRemoveFromService2, id.AlarmConditionType, "§5.8.13", false, 1, 0, []uint32{id.AuditConditionOutOfServiceEventType}},
		{uamethod.AlarmConditionTypePlaceInService, id.AlarmConditionTypePlaceInService, id.AlarmConditionType, "§5.8.14", false, 0, 0, []uint32{id.AuditConditionOutOfServiceEventType}},
		{uamethod.AlarmConditionTypePlaceInService2, id.AlarmConditionTypePlaceInService2, id.AlarmConditionType, "§5.8.15", false, 1, 0, []uint32{id.AuditConditionOutOfServiceEventType}},
		{uamethod.AlarmConditionTypeGetGroupMemberships, id.AlarmConditionTypeGetGroupMemberships, id.AlarmConditionType, "§5.8.16", false, 0, 1, nil},
		{uamethod.ShelvedStateMachineTypeUnshelve, id.ShelvedStateMachineTypeUnshelve, id.ShelvedStateMachineType, "§5.8.17.2", true, 0, 0, []uint32{id.AuditConditionShelvingEventType}},
		{uamethod.ShelvedStateMachineTypeUnshelve2, id.ShelvedStateMachineTypeUnshelve2, id.ShelvedStateMachineType, "§5.8.17.3", false, 1, 0, []uint32{id.AuditConditionShelvingEventType}},
		{uamethod.ShelvedStateMachineTypeTimedShelve, id.ShelvedStateMachineTypeTimedShelve, id.ShelvedStateMachineType, "§5.8.17.4", true, 1, 0, []uint32{id.AuditConditionShelvingEventType}},
		{uamethod.ShelvedStateMachineTypeTimedShelve2, id.ShelvedStateMachineTypeTimedShelve2, id.ShelvedStateMachineType, "§5.8.17.5", false, 2, 0, []uint32{id.AuditConditionShelvingEventType}},
		{uamethod.ShelvedStateMachineTypeOneShotShelve, id.ShelvedStateMachineTypeOneShotShelve, id.ShelvedStateMachineType, "§5.8.17.6", true, 0, 0, []uint32{id.AuditConditionShelvingEventType}},
		{uamethod.ShelvedStateMachineTypeOneShotShelve2, id.ShelvedStateMachineTypeOneShotShelve2, id.ShelvedStateMachineType, "§5.8.17.7", false, 1, 0, []uint32{id.AuditConditionShelvingEventType}},
		{uamethod.AlarmMetricsTypeReset, id.AlarmMetricsTypeReset, id.AlarmMetricsType, "§9.4", true, 0, 0, []uint32{id.AuditUpdateMethodEventType}},
	} {
		require.Equal(t, c.id, c.m.ID, c.m.String())
		require.Equal(t, c.typID, c.m.ObjectTypeID, c.m.String())
		require.Equal(t, "OPC 10000-9 "+c.clause, c.m.Clause, c.m.String())
		require.Equal(t, c.mandatory, c.m.Mandatory, c.m.String())
		require.Len(t, c.m.InputArguments(), c.in, c.m.String())
		require.Len(t, c.m.OutputArguments(), c.out, c.m.String())
		var events []uint32
		for _, e := range c.m.Events {
			require.Equal(t, "", e.Namespace, c.m.String())
			require.Equal(t, ua.NewNumericNodeID(0, e.ID), e.NodeID(0), c.m.String())
			require.Equal(t, id.ObjectTypeName(e.ID), e.Name, c.m.String())
			events = append(events, e.ID)
		}
		require.Equal(t, c.events, events, c.m.String())
	}
	// Duration is a Double, IntegerId a UInt32.
	require.Equal(t, ua.NewNumericNodeID(0, id.Duration), uamethod.ShelvedStateMachineTypeTimedShelve.InputArguments()[0].DataType)
	require.Equal(t, uint32(0), (&uamethod.ConditionTypeConditionRefreshInput{}).Pack()[0].Value())
	// NewMethod keeps the EventTypes, of its own.
	es := []uamethod.EventType{{Name: "MyEventType", Namespace: "urn:my", ID: 7}}
	m := uamethod.NewMethod(uamethod.Method{Name: "M", Namespace: "urn:my", Events: es}, nil, nil)
	es[0].ID = 8
	require.Equal(t, ua.NewNumericNodeID(2, 7), m.Events[0].NodeID(2))
}

// TestCallAlarms calls each Method of the families: a Good and a Bad result
// and outputs of the wrong count.
func TestCallAlarms(t *testing.T) {
	ctx := context.Background()
	obj := ua.NewNumericNodeID(1, 5)
	n := ua.NewNumericNodeID(1, 6)
	c := &caller{res: &ua.CallMethodResult{}}
	none := []func() error{
		func() error { return uamethod.CallConditionTypeDisable(ctx, c, obj, nil) },
		func() error { return uamethod.CallConditionTypeEnable(ctx, c, obj, nil) },
		func() error { return uamethod.CallConditionTypeAddComment(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallConditionTypeConditionRefresh(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallConditionTypeConditionRefresh2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallDialogConditionTypeRespond(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallDialogConditionTypeRespond2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAcknowledgeableConditionTypeAcknowledge(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAcknowledgeableConditionTypeConfirm(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAlarmConditionTypeSilence(ctx, c, obj, nil) },
		func() error { return uamethod.CallAlarmConditionTypeSuppress(ctx, c, obj, nil) },
		func() error { return uamethod.CallAlarmConditionTypeSuppress2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAlarmConditionTypeUnsuppress(ctx, c, obj, nil) },
		func() error { return uamethod.CallAlarmConditionTypeUnsuppress2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAlarmConditionTypeRemoveFromService(ctx, c, obj, nil) },
		func() error { return uamethod.CallAlarmConditionTypeRemoveFromService2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAlarmConditionTypePlaceInService(ctx, c, obj, nil) },
		func() error { return uamethod.CallAlarmConditionTypePlaceInService2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAlarmConditionTypeReset(ctx, c, obj, nil) },
		func() error { return uamethod.CallAlarmConditionTypeReset2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallShelvedStateMachineTypeTimedShelve(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallShelvedStateMachineTypeTimedShelve2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallShelvedStateMachineTypeUnshelve(ctx, c, obj, nil) },
		func() error { return uamethod.CallShelvedStateMachineTypeUnshelve2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallShelvedStateMachineTypeOneShotShelve(ctx, c, obj, nil) },
		func() error { return uamethod.CallShelvedStateMachineTypeOneShotShelve2(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallAlarmMetricsTypeReset(ctx, c, obj, nil) },
	}
	for i, call := range none {
		require.NoError(t, call(), "call %d", i)
	}
	require.Equal(t, ua.NewNumericNodeID(0, id.AlarmMetricsTypeReset), c.req.MethodID)
	c.res = &ua.CallMethodResult{OutputArguments: []*ua.Variant{ua.MustVariant([]*ua.NodeID{n})}}
	groups, err := uamethod.CallAlarmConditionTypeGetGroupMemberships(ctx, c, obj, nil)
	require.NoError(t, err)
	require.Equal(t, &uamethod.AlarmConditionTypeGetGroupMembershipsOutput{Groups: []*ua.NodeID{n}}, groups)

	calls := append(none, func() error {
		_, err := uamethod.CallAlarmConditionTypeGetGroupMemberships(ctx, c, obj, nil)
		return err
	})
	c.res = &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}
	for i, call := range calls {
		require.ErrorIs(t, call(), ua.StatusBadUserAccessDenied, "call %d", i)
	}
	c.res = &ua.CallMethodResult{OutputArguments: []*ua.Variant{ua.MustVariant(int32(1)), ua.MustVariant(int32(2))}}
	for i, call := range calls {
		require.ErrorIs(t, call(), ua.StatusBadTooManyArguments, "call %d", i)
	}
}
