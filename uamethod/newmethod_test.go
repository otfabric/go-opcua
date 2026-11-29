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

// modelsMethod has arguments with the DataTypes of two models, of every
// built-in type NullArguments has a null value of, and arrays of Byte.
var modelsMethod = uamethod.NewMethod(uamethod.Method{
	Name: "Set", ObjectType: "ThingType", Namespace: testNS, ID: 8, ObjectTypeID: 3,
}, []uamethod.Argument{
	{Name: "Own", DataTypeNamespace: testNS, DataType: 1, ValueRank: -1, BuiltinType: ua.TypeIDExtensionObject},
	{Name: "Other", DataTypeNamespace: "urn:test:other", DataType: 2, ValueRank: -1, BuiltinType: ua.TypeIDExtensionObject},
	{Name: "Bytes", DataTypeNamespace: "urn:test:other", DataType: 3, ValueRank: 1, BuiltinType: ua.TypeIDByte},
}, []uamethod.Argument{
	{Name: "Bytes", DataType: id.Byte, ValueRank: 1, BuiltinType: ua.TypeIDByte},
})

// ArgumentsFor gives the index of each namespace, ArgumentsIn that of the
// namespace of the Method.
func TestArgumentsFor(t *testing.T) {
	in, out := modelsMethod.ArgumentsFor(func(uri string) uint16 {
		return map[string]uint16{testNS: 4, "urn:test:other": 6}[uri]
	})
	require.Equal(t, ua.NewNumericNodeID(4, 1), in[0].DataType)
	require.Equal(t, ua.NewNumericNodeID(6, 2), in[1].DataType)
	require.Equal(t, ua.NewNumericNodeID(0, id.Byte), out[0].DataType)
	in, _ = modelsMethod.ArgumentsIn(4)
	require.Equal(t, ua.NewNumericNodeID(4, 1), in[0].DataType)
	require.Equal(t, ua.NewNumericNodeID(0, 2), in[1].DataType)
	require.Equal(t, ua.NewNumericNodeID(0, 1), modelsMethod.InputArguments()[0].DataType)
}

// A server takes a ByteString for an array of Byte (OPC 10000-4 §5.12.2.4,
// Table 62), and only for an array, and a client takes none for an output.
func TestByteStringForBytes(t *testing.T) {
	eo := ua.MustVariant(ua.NewExtensionObject(nil))
	var c ua.ByteArray
	unpack := func(v *ua.Variant) error {
		var a, b *ua.ExtensionObject
		return modelsMethod.UnpackArguments(false, []*ua.Variant{eo, eo, v}, &a, &b, &c)
	}
	require.NoError(t, unpack(ua.MustVariant([]byte{1, 2})))
	require.Equal(t, ua.ByteArray{1, 2}, c)
	require.NoError(t, unpack(ua.MustVariant(ua.ByteArray{3})))
	require.Equal(t, ua.ByteArray{3}, c)
	for _, v := range []*ua.Variant{
		ua.MustVariant(uint8(1)), ua.MustVariant([][]byte{{1}}), ua.MustVariant("a"),
	} {
		require.ErrorIs(t, unpack(v), ua.StatusBadTypeMismatch)
	}
	require.ErrorIs(t, modelsMethod.UnpackArguments(true, []*ua.Variant{ua.MustVariant([]byte{1})}, &c), ua.StatusBadTypeMismatch)

	// By the ValueRank.
	for rank, ok := range map[int32]bool{-3: true, -2: true, -1: false, 0: true, 1: true, 2: false} {
		m := uamethod.NewMethod(uamethod.Method{Name: "B", ObjectType: "T"},
			[]uamethod.Argument{{Name: "B", DataType: id.Byte, ValueRank: rank, BuiltinType: ua.TypeIDByte}}, nil)
		var v *ua.Variant
		err := m.UnpackArguments(false, []*ua.Variant{ua.MustVariant([]byte{1})}, &v)
		require.Equal(t, ok, err == nil, "ValueRank %d: %v", rank, err)
	}
}

// NullArguments: an empty Variant is the null value of an array and of a
// nullable scalar, of every built-in type an argument has.
func TestNullArguments(t *testing.T) {
	zero := func(v any) *ua.Variant { return ua.MustVariant(v) }
	for _, c := range []struct {
		typ           ua.TypeID
		scalar, array *ua.Variant
	}{
		{ua.TypeIDBoolean, nil, zero([]bool(nil))},
		{ua.TypeIDSByte, nil, zero([]int8(nil))},
		{ua.TypeIDByte, nil, zero(ua.ByteArray(nil))},
		{ua.TypeIDInt16, nil, zero([]int16(nil))},
		{ua.TypeIDUint16, nil, zero([]uint16(nil))},
		{ua.TypeIDInt32, nil, zero([]int32(nil))},
		{ua.TypeIDUint32, nil, zero([]uint32(nil))},
		{ua.TypeIDInt64, nil, zero([]int64(nil))},
		{ua.TypeIDUint64, nil, zero([]uint64(nil))},
		{ua.TypeIDFloat, nil, zero([]float32(nil))},
		{ua.TypeIDDouble, nil, zero([]float64(nil))},
		{ua.TypeIDStatusCode, nil, zero([]ua.StatusCode(nil))},
		{ua.TypeIDString, zero(""), zero([]string(nil))},
		{ua.TypeIDDateTime, zero(time.Time{}), zero([]time.Time(nil))},
		{ua.TypeIDByteString, zero([]byte(nil)), zero([][]byte(nil))},
		{ua.TypeIDNodeID, zero(ua.NewTwoByteNodeID(0)), zero([]*ua.NodeID(nil))},
		{ua.TypeIDLocalizedText, zero(&ua.LocalizedText{}), zero([]*ua.LocalizedText(nil))},
		{ua.TypeIDExtensionObject, zero(ua.NewExtensionObject(nil)), zero([]*ua.ExtensionObject(nil))},
		{0, nil, nil}, // BaseDataType
	} {
		for _, output := range []bool{false, true} {
			as := []uamethod.Argument{
				{Name: "Scalar", ValueRank: -1, BuiltinType: c.typ},
				{Name: "Array", ValueRank: 1, BuiltinType: c.typ},
				{Name: "Any", ValueRank: -2, BuiltinType: c.typ},
				{Name: "Nil", ValueRank: 1, BuiltinType: c.typ},
				{Name: "Missing", ValueRank: 1, BuiltinType: c.typ},
			}
			m := uamethod.NewMethod(uamethod.Method{Name: "N", ObjectType: "T"}, as, as)
			args := []*ua.Variant{{}, {}, {}, nil}
			got := m.NullArguments(output, args)
			or := func(v, empty *ua.Variant) *ua.Variant {
				if v == nil {
					return empty
				}
				return v
			}
			require.Equal(t, []*ua.Variant{or(c.scalar, &ua.Variant{}), or(c.array, &ua.Variant{}), {}, c.array}, got, c.typ)
			require.Equal(t, []*ua.Variant{{}, {}, {}, nil}, args, "args is not changed")
		}
	}
	// Values are left as they are.
	vs := []*ua.Variant{ua.MustVariant("x"), ua.MustVariant(int32(1)), ua.MustVariant(ua.ByteArray{1})}
	require.Equal(t, vs, modelsMethod.NullArguments(false, vs))
}
