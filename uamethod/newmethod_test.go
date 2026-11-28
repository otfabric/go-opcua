// SPDX-License-Identifier: MIT

package uamethod_test

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

const testNS = "urn:test:model"

// modelMethod is a contract of another model, with an argument of each
// kind UnpackArguments and PackArguments tell apart: a structure of the
// model (an ExtensionObject), structures of namespace 0 (their Go type),
// NodeIds, LocalizedText, BaseDataType and a ValueRank without a Go type.
var modelMethod = uamethod.NewMethod(uamethod.Method{
	Name: "Do", ObjectType: "ThingType", Namespace: testNS, ID: 7, ObjectTypeID: 3,
	Clause: "OPC 10000-99 §1", Mandatory: true,
}, []uamethod.Argument{
	{Name: "Record", DataTypeNamespace: testNS, DataType: 1, ValueRank: -1, BuiltinType: ua.TypeIDExtensionObject, Description: "a record"},
	{Name: "Records", DataTypeNamespace: testNS, DataType: 1, ValueRank: 1, BuiltinType: ua.TypeIDExtensionObject},
	{Name: "Range", DataType: id.Range, ValueRank: -1, BuiltinType: ua.TypeIDExtensionObject},
	{Name: "Ranges", DataType: id.Range, ValueRank: 1, BuiltinType: ua.TypeIDExtensionObject},
	{Name: "Node", DataType: id.NodeID, ValueRank: -1, BuiltinType: ua.TypeIDNodeID},
	{Name: "Nodes", DataType: id.NodeID, ValueRank: 1, BuiltinType: ua.TypeIDNodeID},
	{Name: "Text", DataType: id.LocalizedText, ValueRank: -1, BuiltinType: ua.TypeIDLocalizedText},
	{Name: "Any", DataType: id.BaseDataType, ValueRank: -1},
	{Name: "Time", DataType: id.UtcTime, ValueRank: -1, BuiltinType: ua.TypeIDDateTime},
	{Name: "Name", DataType: id.String, ValueRank: -1, BuiltinType: ua.TypeIDString},
}, []uamethod.Argument{
	{Name: "Matrix", DataType: id.Range, ValueRank: 0, BuiltinType: ua.TypeIDExtensionObject},
	{Name: "Either", DataType: id.Range, ValueRank: -2, BuiltinType: ua.TypeIDExtensionObject},
})

type modelArgs struct {
	Record  *ua.ExtensionObject
	Records []*ua.ExtensionObject
	Range   *ua.Range
	Ranges  []*ua.Range
	Node    *ua.NodeID
	Nodes   []*ua.NodeID
	Text    *ua.LocalizedText
	Any     *ua.Variant
	Time    time.Time
	Name    string
}

func (x *modelArgs) values() []any {
	return []any{x.Record, x.Records, x.Range, x.Ranges, x.Node, x.Nodes, x.Text, x.Any, x.Time, x.Name}
}

func (x *modelArgs) ptrs() []any {
	return []any{&x.Record, &x.Records, &x.Range, &x.Ranges, &x.Node, &x.Nodes, &x.Text, &x.Any, &x.Time, &x.Name}
}

func TestNewMethod(t *testing.T) {
	m := modelMethod
	require.Equal(t, "ThingType.Do", m.String())
	require.Equal(t, ua.NewNumericNodeID(4, 7), m.NodeID(4))
	in, out := m.ArgumentsIn(4)
	require.Len(t, in, 10)
	require.Len(t, out, 2)
	// The DataTypes of the model get the namespace index, those of
	// namespace 0 keep 0.
	require.Equal(t, ua.NewNumericNodeID(4, 1), in[0].DataType)
	require.Equal(t, ua.NewNumericNodeID(0, id.Range), in[2].DataType)
	require.Equal(t, "a record", in[0].Description.Text)
	require.Equal(t, ua.NewNumericNodeID(0, 1), m.InputArguments()[0].DataType)
	require.Equal(t, int32(0), m.OutputArguments()[0].ValueRank)

	none := uamethod.NewMethod(uamethod.Method{Name: "N", ObjectType: "T"}, nil, nil)
	in, out = none.ArgumentsIn(1)
	require.Nil(t, in)
	require.Nil(t, out)
	require.NoError(t, none.UnpackArguments(true, nil))
	vs, err := none.PackArguments(false)
	require.NoError(t, err)
	require.Empty(t, vs)
}

func TestPackUnpackArguments(t *testing.T) {
	m := modelMethod
	rec := ua.NewExtensionObject(&ua.Range{Low: 9})
	full := &modelArgs{
		Record: rec, Records: []*ua.ExtensionObject{rec}, Range: &ua.Range{Low: 1, High: 2},
		Ranges: []*ua.Range{{Low: 3}, nil}, Node: ua.NewNumericNodeID(2, 5), Nodes: []*ua.NodeID{ua.NewNumericNodeID(2, 6)},
		Text: ua.NewLocalizedText("t"), Any: ua.MustVariant(int32(5)), Time: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), Name: "n",
	}
	vs, err := m.PackArguments(false, full.values()...)
	require.NoError(t, err)
	var got modelArgs
	require.NoError(t, m.UnpackArguments(false, vs, got.ptrs()...))
	require.Equal(t, full, &got)

	// The zero values: nil NodeIds are the null NodeId, a nil structure
	// the null ExtensionObject, nil slices the null array, a nil Variant
	// the null Variant.
	zero := &modelArgs{Nodes: []*ua.NodeID{nil}}
	vs, err = m.PackArguments(false, zero.values()...)
	require.NoError(t, err)
	require.Equal(t, ua.NewTwoByteNodeID(0), vs[4].Value())
	require.Equal(t, []*ua.NodeID{ua.NewTwoByteNodeID(0)}, vs[5].Value())
	require.Equal(t, &ua.LocalizedText{}, vs[6].Value())
	require.Equal(t, ua.TypeIDNull, vs[7].Type())
	require.Equal(t, ua.TypeIDExtensionObject, vs[0].Type())
	got = modelArgs{}
	require.NoError(t, m.UnpackArguments(false, vs, got.ptrs()...))
	require.Nil(t, got.Range)
	require.Nil(t, got.Ranges)
	require.Equal(t, ua.NewExtensionObject(nil), got.Record)

	// An untyped nil is the null Variant too.
	out, err := m.PackArguments(true, nil, (*ua.Variant)(nil))
	require.NoError(t, err)
	require.Equal(t, ua.TypeIDNull, out[0].Type())
	require.Equal(t, ua.TypeIDNull, out[1].Type())
}

func TestUnpackArgumentsErrors(t *testing.T) {
	m := modelMethod
	vs, err := m.PackArguments(false, (&modelArgs{Name: "n"}).values()...)
	require.NoError(t, err)

	// The variables.
	var x modelArgs
	require.ErrorContains(t, m.UnpackArguments(false, vs, &x.Record), "1 variables for 10 arguments")
	ptrs := x.ptrs()
	ptrs[3] = x.Ranges
	err = m.UnpackArguments(false, vs, ptrs...)
	require.ErrorContains(t, err, "variable 3 is a []*ua.Range, not a pointer")
	var ae *uamethod.ArgumentError
	require.False(t, errors.As(err, &ae))
	ptrs[3] = (*[]*ua.Range)(nil)
	require.ErrorContains(t, m.UnpackArguments(false, vs, ptrs...), "not a pointer")

	// The count and the type; the variables are unchanged.
	x.Name = "keep"
	require.ErrorIs(t, m.UnpackArguments(false, vs[:9], x.ptrs()...), ua.StatusBadArgumentsMissing)
	bad := append([]*ua.Variant(nil), vs...)
	bad[9] = ua.MustVariant(int32(1))
	require.ErrorIs(t, m.UnpackArguments(false, bad, x.ptrs()...), ua.StatusBadTypeMismatch)
	require.Equal(t, "keep", x.Name)

	at := func(i int, v *ua.Variant) []*ua.Variant {
		b := append([]*ua.Variant(nil), vs...)
		b[i] = v
		return b
	}
	// A structure of another Go type, as a scalar and in an array.
	err = m.UnpackArguments(false, at(2, ua.MustVariant(ua.NewExtensionObject(&ua.EUInformation{}))), x.ptrs()...)
	require.ErrorContains(t, err, "an ExtensionObject of *ua.EUInformation, want *ua.Range")
	err = m.UnpackArguments(false, at(3, ua.MustVariant([]*ua.ExtensionObject{ua.NewExtensionObject(&ua.EUInformation{})})), x.ptrs()...)
	require.ErrorContains(t, err, "element 0: an ExtensionObject of *ua.EUInformation, want *ua.Range")
	// A Variant of the built-in type whose value is not of the Go type.
	var n int64
	ptrs = x.ptrs()
	ptrs[9] = &n
	require.ErrorContains(t, m.UnpackArguments(false, vs, ptrs...), "a value of string, want int64")

	// A ValueRank a Go type does not express, with a pointer to a
	// structure or a slice of them: the value is not the ExtensionObject
	// (or the array of them) they take.
	r := &ua.Range{Low: 1}
	matrix, err := ua.NewVariant([][]*ua.ExtensionObject{{ua.NewExtensionObject(r)}})
	require.NoError(t, err)
	var ranges []*ua.Range
	var one *ua.Range
	err = m.UnpackArguments(true, []*ua.Variant{matrix, ua.MustVariant([]*ua.ExtensionObject{ua.NewExtensionObject(r)})}, &ranges, &one)
	require.ErrorContains(t, err, "want []*ua.ExtensionObject")
	err = m.UnpackArguments(true, []*ua.Variant{ua.MustVariant([]*ua.ExtensionObject{}), ua.MustVariant([]*ua.ExtensionObject{ua.NewExtensionObject(r)})}, &ranges, &one)
	require.ErrorContains(t, err, "want *ua.ExtensionObject")
	var any1, any2 *ua.Variant
	require.NoError(t, m.UnpackArguments(true, []*ua.Variant{matrix, matrix}, &any1, &any2))
	require.Same(t, matrix, any1)
}

func TestPackArgumentsErrors(t *testing.T) {
	m := modelMethod
	vals := (&modelArgs{}).values()
	_, err := m.PackArguments(false, vals[:9]...)
	require.ErrorIs(t, err, ua.StatusBadArgumentsMissing)
	_, err = m.PackArguments(false, append(vals, 1)...)
	require.ErrorIs(t, err, ua.StatusBadTooManyArguments)
	// A value of no built-in type.
	vals[9] = struct{}{}
	_, err = m.PackArguments(false, vals...)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "input argument 9 (Name): a value of struct {}")
	// A value of another built-in type.
	vals[9] = int32(1)
	_, err = m.PackArguments(false, vals...)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "a Int32, want a String")
	// A structure where the declaration has an array of them.
	vals = (&modelArgs{}).values()
	vals[3] = &ua.Range{}
	_, err = m.PackArguments(false, vals...)
	require.ErrorContains(t, err, "want ValueRank 1")
}
