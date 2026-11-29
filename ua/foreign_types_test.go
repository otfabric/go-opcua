// SPDX-License-Identifier: MIT

package ua

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// foreignThing is a structure of index 9 of a server namespace.
type foreignThing struct {
	ID    *NodeID
	Inner *ExtensionObject
}

var foreignThingID = NewNumericNodeID(9, 5001)

func init() { RegisterExtensionObject(foreignThingID, new(foreignThing)) }

// TestKeepForeignTypes: the bodies of ExtensionObjects of other namespaces stay
// encoded, at any depth, until DecodeForeign is called with the mapped TypeId.
func TestKeepForeignTypes(t *testing.T) {
	inner := NewExtensionObject(&Range{Low: 1, High: 2})
	nested := NewExtensionObject(&foreignThing{ID: NewNumericNodeID(1, 2), Inner: inner})
	outer := NewExtensionObject(&foreignThing{ID: NewNumericNodeID(9, 3), Inner: nested})
	b, err := Encode(MustVariant([]*ExtensionObject{outer, inner}))
	require.NoError(t, err)

	v := new(Variant)
	_, err = v.Decode(b)
	require.NoError(t, err)
	require.IsType(t, new(foreignThing), v.Value().([]*ExtensionObject)[0].Value)

	buf := NewBuffer(b)
	buf.KeepForeignTypes()
	v = new(Variant)
	buf.ReadStruct(v)
	require.NoError(t, buf.Error())
	eos := v.Value().([]*ExtensionObject)
	require.Nil(t, eos[0].Value)
	require.NotEmpty(t, eos[0].RawBody)
	require.Equal(t, inner.Value, eos[1].Value, "a type of the OPC UA namespace")
	again, err := Encode(v)
	require.NoError(t, err)
	require.Equal(t, b, again)

	require.NoError(t, eos[0].DecodeForeign())
	require.Nil(t, eos[0].RawBody)
	got := eos[0].Value.(*foreignThing)
	require.Equal(t, NewNumericNodeID(9, 3), got.ID)
	require.Nil(t, got.Inner.Value)
	require.NoError(t, got.Inner.DecodeForeign())
	require.Equal(t, inner.Value, got.Inner.Value.(*foreignThing).Inner.Value)
	require.NoError(t, got.Inner.DecodeForeign(), "a decoded one")

	require.Error(t, (&ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: foreignThingID}, RawBody: []byte{7}}).DecodeForeign())
	for _, eo := range []*ExtensionObject{
		{},
		{EncodingMask: ExtensionObjectBinary, RawBody: []byte{1}},
		{EncodingMask: ExtensionObjectXML, TypeID: &ExpandedNodeID{NodeID: foreignThingID}, RawBody: []byte{1}},
		{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: NewNumericNodeID(8, 1)}, RawBody: []byte{1}},
		{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: foreignThingID}, RawBody: []byte{}},
	} {
		require.NoError(t, eo.DecodeForeign())
		require.Nil(t, eo.Value)
	}
	require.True(t, NewExpandedNodeID(NewNumericNodeID(0, 886), "urn:x", 0).foreign())
}

// TestKeepForeignTypesDepth: the flag does not change the nesting limit.
func TestKeepForeignTypesDepth(t *testing.T) {
	for _, keep := range []bool{false, true} {
		e := []byte{byte(TypeIDInt32), 1, 0, 0, 0}
		for range MaxBinaryNestingDepth + 1 {
			e = append([]byte{byte(TypeIDVariant) | VariantArrayValues, 1, 0, 0, 0}, e...)
		}
		buf := NewBuffer(e)
		if keep {
			buf.KeepForeignTypes()
		}
		buf.ReadStruct(new(Variant))
		require.ErrorIs(t, buf.Error(), StatusBadEncodingLimitsExceeded)
	}
}
