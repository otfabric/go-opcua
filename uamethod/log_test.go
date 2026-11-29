// SPDX-License-Identifier: MIT

package uamethod_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// The contracts of LogObjectType (OPC 10000-26 §5.2, Table 1: GetRecords is
// Mandatory, ReleaseContinuationPoint Optional) with the arguments of Tables
// 2 and 5.
func TestLogContracts(t *testing.T) {
	get, rel := uamethod.LogObjectTypeGetRecords, uamethod.LogObjectTypeReleaseContinuationPoint
	for _, c := range []struct {
		m         *uamethod.Method
		id        uint32
		clause    string
		mandatory bool
	}{
		{get, id.LogObjectTypeGetRecords, "§5.3", true},
		{rel, id.LogObjectTypeReleaseContinuationPoint, "§5.4", false},
	} {
		require.Equal(t, c.id, c.m.ID, c.m.String())
		require.Equal(t, uint32(id.LogObjectType), c.m.ObjectTypeID, c.m.String())
		require.Equal(t, "OPC 10000-26 "+c.clause, c.m.Clause, c.m.String())
		require.Equal(t, c.mandatory, c.m.Mandatory, c.m.String())
		require.Empty(t, c.m.Events, c.m.String())
	}
	check := func(got []*ua.Argument, want ...any) {
		t.Helper()
		require.Len(t, got, len(want)/2)
		for i, a := range got {
			require.Equal(t, want[2*i], a.Name)
			require.Equal(t, ua.NewNumericNodeID(0, uint32(want[2*i+1].(int))), a.DataType, a.Name)
			require.Equal(t, int32(-1), a.ValueRank, a.Name)
		}
	}
	check(get.InputArguments(), "StartTime", id.DateTime, "EndTime", id.DateTime, "MaxReturnRecords", id.UInt32,
		"MinimumSeverity", id.UInt16, "RequestMask", id.LogRecordMask, "ContinuationPointIn", id.ByteString)
	check(get.OutputArguments(), "Results", id.LogRecordsDataType, "ContinuationPointOut", id.ByteString)
	check(rel.InputArguments(), "ContinuationPointIn", id.ByteString)
	check(rel.OutputArguments())
}

// TestCallLog calls the Methods of LogObjectType.
func TestCallLog(t *testing.T) {
	ctx := context.Background()
	obj := ua.NewNumericNodeID(1, 5)
	want := &uamethod.LogObjectTypeGetRecordsOutput{Results: logRecords, ContinuationPointOut: []byte{1}}
	c := &caller{res: &ua.CallMethodResult{OutputArguments: want.Pack()}}
	in := &uamethod.LogObjectTypeGetRecordsInput{StartTime: time.Unix(1, 0).UTC(), EndTime: time.Unix(2, 0).UTC(), MinimumSeverity: 1}
	out, err := uamethod.CallLogObjectTypeGetRecords(ctx, c, obj, nil, in)
	require.NoError(t, err)
	require.Equal(t, want, out)
	require.Equal(t, uamethod.LogObjectTypeGetRecords.NodeID(0), c.req.MethodID)
	require.Equal(t, in.Pack(), c.req.InputArguments)
	_, err = uamethod.CallLogObjectTypeGetRecords(ctx, c, obj, nil, nil)
	require.NoError(t, err)
	require.Equal(t, new(uamethod.LogObjectTypeGetRecordsInput).Pack(), c.req.InputArguments)

	require.ErrorIs(t, uamethod.CallLogObjectTypeReleaseContinuationPoint(ctx, c, obj, nil, nil), ua.StatusBadTooManyArguments)
	c.res = &ua.CallMethodResult{}
	require.NoError(t, uamethod.CallLogObjectTypeReleaseContinuationPoint(ctx, c, obj, nil,
		&uamethod.LogObjectTypeReleaseContinuationPointInput{ContinuationPointIn: []byte{1}}))
	require.Equal(t, []*ua.Variant{ua.MustVariant([]byte{1})}, c.req.InputArguments)
	_, err = uamethod.CallLogObjectTypeGetRecords(ctx, c, obj, nil, in)
	require.ErrorIs(t, err, ua.StatusBadArgumentsMissing)

	c.res = &ua.CallMethodResult{StatusCode: ua.StatusBadContinuationPointInvalid}
	_, err = uamethod.CallLogObjectTypeGetRecords(ctx, c, obj, nil, in)
	require.ErrorIs(t, err, ua.StatusBadContinuationPointInvalid)
	require.ErrorIs(t, uamethod.CallLogObjectTypeReleaseContinuationPoint(ctx, c, obj, nil, nil), ua.StatusBadContinuationPointInvalid)
}
