// SPDX-License-Identifier: MIT

package uafx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestClientStoredVariables: SetStoredVariables and ClearStoredVariables
// send the Variables and return the status and one result per Variable
// (Part 81 §6.4.6.3, §6.4.6.4).
func TestClientStoredVariables(t *testing.T) {
	ctx := context.Background()
	for name, storeCall := range map[string]func(context.Context, methodClient, *ua.NodeID, []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error){
		"SetStoredVariables": setStored, "ClearStoredVariables": clearStored,
	} {
		f := newFake(name)
		f.call = &ua.CallMethodResult{StatusCode: ua.StatusUncertain, OutputArguments: []*ua.Variant{ua.MustVariant([]ua.StatusCode{ua.StatusBadNotSupported})}}
		sc, res, err := storeCall(ctx, f, fakeAC, []*ua.NodeID{fakeAC})
		require.NoError(t, err, name)
		assert.Equal(t, ua.StatusUncertain, sc)
		assert.Equal(t, []ua.StatusCode{ua.StatusBadNotSupported}, res)
		assert.Equal(t, fakeMethod, f.req.MethodID)
		assert.Equal(t, fakeAC, f.req.ObjectID)
		assert.Equal(t, []*ua.NodeID{fakeAC}, f.req.InputArguments[0].Value())

		// Results may be null (not populated).
		f.call.OutputArguments = []*ua.Variant{ua.MustVariant([]ua.StatusCode(nil))}
		sc, res, err = storeCall(ctx, f, fakeAC, nil)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusUncertain, sc)
		assert.Empty(t, res)
		assert.Equal(t, []*ua.NodeID{}, f.req.InputArguments[0].Value())
		f.call.OutputArguments = []*ua.Variant{{}} // the null Variant
		sc, res, err = storeCall(ctx, f, fakeAC, nil)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusUncertain, sc)
		assert.Nil(t, res)

		for what, out := range map[string][]*ua.Variant{
			"none":   nil,
			"nil":    {nil},
			"type":   {ua.MustVariant("x")},
			"length": {ua.MustVariant([]ua.StatusCode{ua.StatusOK, ua.StatusOK})},
		} {
			f.call.OutputArguments = out
			_, _, err := storeCall(ctx, f, fakeAC, []*ua.NodeID{fakeAC})
			assert.ErrorIs(t, err, ErrCall, what)
		}
		f.callErr = errFake
		_, _, err = storeCall(ctx, f, fakeAC, nil)
		assert.ErrorIs(t, err, ErrCall)
		_, _, err = storeCall(ctx, f, nil, nil)
		assert.ErrorIs(t, err, ErrCall)
	}
}

// TestClientListStoredVariables: ListStoredVariables decodes the
// NodeIdValuePairs of the UAFX Data namespace (§6.4.6.5).
func TestClientListStoredVariables(t *testing.T) {
	ctx := context.Background()
	f := newFake("ListStoredVariables")
	pair := &NodeIDValuePair{Key: &NodeIDArray{Node: fakeAC}, Value: ua.MustVariant(2.5)}
	eo, err := EncodeStructure(pair, NamespaceIndexes{Data: testData})
	require.NoError(t, err)
	f.call = &ua.CallMethodResult{OutputArguments: wire(t, []*ua.Variant{ua.MustVariant([]*ua.ExtensionObject{eo})})}
	got, err := listStored(ctx, f, fakeAC)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, fakeAC, got[0].Key.Node)
	assert.Equal(t, 2.5, got[0].Value.Value())
	assert.Empty(t, f.req.InputArguments)

	f.call.OutputArguments = []*ua.Variant{ua.MustVariant([]*ua.ExtensionObject(nil))}
	got, err = listStored(ctx, f, fakeAC)
	require.NoError(t, err)
	assert.Empty(t, got)

	for what, out := range map[string][]*ua.Variant{
		"none": nil,
		"nil":  {nil},
		"type": {ua.MustVariant("x")},
	} {
		f.call.OutputArguments = out
		_, err := listStored(ctx, f, fakeAC)
		assert.ErrorIs(t, err, ErrCall, what)
	}
	f.callErr = errFake
	_, err = listStored(ctx, f, fakeAC)
	assert.ErrorIs(t, err, ErrCall)
	_, err = listStored(ctx, f, nil)
	assert.ErrorIs(t, err, ErrCall)
}
