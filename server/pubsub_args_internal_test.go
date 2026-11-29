// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// TestPubSubUnpackArguments: called without the argument checks of the Call
// service, the PubSub configuration Methods make those of their contracts
// (OPC 10000-4 §5.12.2.2, §5.12.2.4).
func TestPubSubUnpackArguments(t *testing.T) {
	ar := &argumentResults{n: 4}
	ctx := context.WithValue(context.Background(), argumentResultsKey{}, ar)
	variable := &ua.PublishedVariableDataType{AttributeID: ua.AttributeIDValue}
	valid := &uamethod.DataSetFolderTypeAddPublishedDataItemsInput{
		Name: "p", FieldNameAliases: []string{"a"}, FieldFlags: []uint16{1}, VariablesToAdd: []*ua.PublishedVariableDataType{variable},
	}
	unpack := func(args []*ua.Variant) (*uamethod.DataSetFolderTypeAddPublishedDataItemsInput, ua.StatusCode) {
		ar.results = nil
		return unpackArguments[uamethod.DataSetFolderTypeAddPublishedDataItemsInput](ctx, uamethod.DataSetFolderTypeAddPublishedDataItems, args)
	}
	in, st := unpack(valid.Pack())
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, valid, in)

	// The number of arguments.
	for _, n := range []int{0, 1, 3} {
		_, st = unpack(valid.Pack()[:n])
		require.Equal(t, ua.StatusBadArgumentsMissing, st)
	}
	_, st = unpack(append(valid.Pack(), ua.MustVariant("x")))
	require.Equal(t, ua.StatusBadTooManyArguments, st)
	require.Nil(t, ar.results, "empty unless the result is Bad_InvalidArgument")

	// nil and null Variants are the null values; args is not changed.
	args := []*ua.Variant{nil, nil, {}, {}}
	in, st = unpack(args)
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, &uamethod.DataSetFolderTypeAddPublishedDataItemsInput{}, in)
	require.Nil(t, args[0])

	// Every wrong argument has its result.
	wrong := ua.MustVariant(int32(1))
	_, st = unpack([]*ua.Variant{wrong, wrong, wrong, wrong})
	require.Equal(t, ua.StatusBadInvalidArgument, st)
	bad := ua.StatusBadTypeMismatch
	require.Equal(t, []ua.StatusCode{bad, bad, bad, bad}, ar.results)
	_, st = unpack([]*ua.Variant{ua.MustVariant("p"), wrong, ua.MustVariant([]uint16{}), ua.MustVariant([]*ua.ExtensionObject{nil})})
	require.Equal(t, ua.StatusBadInvalidArgument, st)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, bad, ua.StatusOK, bad}, ar.results)
}

// TestUnpackNullArguments: a null Variant, or none, is refused where the
// DataType has no null value (OPC 10000-6 §5.1.2, Table 1) and for a
// Structure, and is the null value elsewhere; every refused argument has its
// result.
func TestUnpackNullArguments(t *testing.T) {
	ar := &argumentResults{}
	ctx := context.WithValue(context.Background(), argumentResultsKey{}, ar)
	bad := ua.StatusBadTypeMismatch
	for _, null := range []*ua.Variant{nil, {}} {
		ar.n, ar.results = 1, nil
		_, st := unpackArguments[uamethod.PublishSubscribeTypeAddConnectionInput](ctx, uamethod.PublishSubscribeTypeAddConnection, []*ua.Variant{null})
		require.Equal(t, ua.StatusBadInvalidArgument, st)
		require.Equal(t, []ua.StatusCode{bad}, ar.results, "a Structure")

		ar.n, ar.results = 2, nil
		_, st = unpackArguments[uamethod.ConditionTypeConditionRefresh2Input](ctx, uamethod.ConditionTypeConditionRefresh2, []*ua.Variant{null, null})
		require.Equal(t, ua.StatusBadInvalidArgument, st)
		require.Equal(t, []ua.StatusCode{bad, bad}, ar.results, "two numbers")

		ar.results = nil
		_, st = unpackArguments[uamethod.DialogConditionTypeRespond2Input](ctx, uamethod.DialogConditionTypeRespond2, []*ua.Variant{null, null})
		require.Equal(t, ua.StatusBadInvalidArgument, st)
		require.Equal(t, []ua.StatusCode{bad, ua.StatusOK}, ar.results, "a number and a LocalizedText")

		in, st := unpackArguments[uamethod.PublishSubscribeTypeRemoveConnectionInput](ctx, uamethod.PublishSubscribeTypeRemoveConnection, []*ua.Variant{null})
		require.Equal(t, ua.StatusOK, st)
		require.True(t, ua.NewTwoByteNodeID(0).Equal(in.ConnectionID), "the null NodeId")
	}
}

// TestPubSubHandlersUnpack: the Remove Methods, called without the Call
// service, return the status of the argument checks, too.
func TestPubSubHandlersUnpack(t *testing.T) {
	m := &pubsubModel{s: newTestServer()}
	for name, h := range map[string]pubsubHandler{
		"RemoveConnection":       m.removeConnection,
		"RemoveGroup":            m.removeGroup(1),
		"RemoveDataSetWriter":    m.removeWriter(1),
		"RemoveDataSetReader":    m.removeReader(1),
		"RemovePublishedDataSet": m.removePublishedDataSet,
	} {
		_, st := h(context.Background(), nil, nil)
		require.Equal(t, ua.StatusBadArgumentsMissing, st, name)
		_, st = h(context.Background(), nil, []*ua.Variant{ua.MustVariant("x")})
		require.Equal(t, ua.StatusBadInvalidArgument, st, name)
	}
	// A component without an Object has no NodeId.
	require.Nil(t, m.nodeOf(1))
}
