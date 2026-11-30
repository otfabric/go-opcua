// SPDX-License-Identifier: MIT

package addrspace

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// The optional ConformanceUnits of the client for the Attribute and Method
// Service Sets (docs/profiles.md).

// writeRange writes v to the range rng of the Value of node.
func writeRange(t *testing.T, c *opcua.Client, node *ua.NodeID, rng string, v any) ua.StatusCode {
	t.Helper()
	sts, err := c.WriteValues(context.Background(), &ua.WriteValue{
		NodeID: node, AttributeID: ua.AttributeIDValue, IndexRange: rng,
		Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)},
	})
	require.NoError(t, err)
	require.Len(t, sts, 1)
	return sts[0]
}

// TestAttribute_StringIndexRange: "The NumericRange can also be used to specify
// substrings for ByteString and String values" (Part 4 §7.27), of a String, "a
// Unicode character string" (Part 3 §8.31), in a Read and in a Write.
func TestAttribute_StringIndexRange(t *testing.T) {
	c, f, ctx := setup(t)
	read := func(node *ua.NodeID, rng string) (any, ua.StatusCode) {
		t.Helper()
		res, err := c.ReadMulti(ctx, []opcua.ReadItem{{NodeID: node, AttributeID: ua.AttributeIDValue, IndexRange: rng}})
		require.NoError(t, err)
		if res[0].StatusCode != ua.StatusOK {
			return nil, res[0].StatusCode
		}
		return res[0].DataValue.Value.Value(), ua.StatusOK
	}
	for _, tc := range []struct {
		rng    string
		want   any
		status ua.StatusCode
	}{
		{"0", "a", ua.StatusOK},
		{"2:4", "cde", ua.StatusOK},
		{"8:20", "ij", ua.StatusOK}, // partial results
		{"10", nil, ua.StatusBadIndexRangeNoData},
		{"0,0", nil, ua.StatusBadIndexRangeNoData},
		{"4:2", nil, ua.StatusBadIndexRangeInvalid},
	} {
		got, st := read(f.Text, tc.rng)
		require.Equal(t, tc.status, st, tc.rng)
		require.Equal(t, tc.want, got, tc.rng)
	}
	st, err := c.WriteNodeValue(ctx, f.StringArray, []string{"TestString", "Test", "String"})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, st)
	got, st := read(f.StringArray, "0:1,7:9") // Table 166
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, []string{"ing", ""}, got)

	whole := func() any {
		t.Helper()
		v, st := read(f.Text, "")
		require.Equal(t, ua.StatusOK, st)
		return v
	}
	require.Equal(t, ua.StatusOK, writeRange(t, c, f.Text, "1", "B"))
	require.Equal(t, "aBcdefghij", whole())
	require.Equal(t, ua.StatusOK, writeRange(t, c, f.Text, "3:5", "öäü"))
	require.Equal(t, "aBcöäüghij", whole())
	got, st = read(f.Text, "4:6")
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, "äüg", got)
	// "The size of the array shall match the size specified", and all of it
	// has to be written.
	require.Equal(t, ua.StatusBadIndexRangeDataMismatch, writeRange(t, c, f.Text, "0:2", "xy"))
	require.Equal(t, ua.StatusBadIndexRangeNoData, writeRange(t, c, f.Text, "9:10", "xy"))
	require.Equal(t, "aBcöäüghij", whole())
}

// TestAttribute_WriteQualityAndTimestamps: a Write with the StatusCode and the
// timestamps of the value (Part 4 §5.11.4), to a Variable that takes them, a
// ValueWriter of the application. The client reads them back.
func TestAttribute_WriteQualityAndTimestamps(t *testing.T) {
	c, f, srv, _ := setupWith(t, nil)
	ctx := context.Background()
	node := srv.Node(f.Int32)
	node.SetValueWriter(func(_ context.Context, w *server.ValueWrite) ua.StatusCode {
		if err := node.SetAttribute(ua.AttributeIDValue, w.Value); err != nil {
			return ua.StatusBadInternalError
		}
		return ua.StatusOK
	})
	source := time.Date(2026, 11, 3, 4, 5, 6, 700, time.UTC)
	srvTime := source.Add(time.Second)

	for _, tc := range []struct {
		name  string
		value *ua.DataValue
	}{
		{"StatusCode", &ua.DataValue{EncodingMask: ua.DataValueValue | ua.DataValueStatusCode, Status: ua.StatusUncertainSensorNotAccurate}},
		{"SourceTimestamp", &ua.DataValue{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, SourceTimestamp: source}},
		{"All", &ua.DataValue{
			EncodingMask: ua.DataValueValue | ua.DataValueStatusCode | ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp,
			Status:       ua.StatusUncertainLastUsableValue, SourceTimestamp: source.Add(time.Hour), ServerTimestamp: srvTime,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.value.Value = ua.MustVariant(int32(len(tc.name)))
			st, err := c.WriteValue(ctx, f.Int32, tc.value)
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, st)

			dv, err := c.ReadValue(ctx, f.Int32)
			require.NoError(t, err)
			require.Equal(t, int32(len(tc.name)), dv.Value.Value())
			require.Equal(t, tc.value.Status, dv.Status)
			if tc.value.EncodingMask&ua.DataValueSourceTimestamp != 0 {
				require.True(t, tc.value.SourceTimestamp.Equal(dv.SourceTimestamp), dv.SourceTimestamp)
			}
			if tc.value.EncodingMask&ua.DataValueServerTimestamp != 0 {
				require.True(t, tc.value.ServerTimestamp.Equal(dv.ServerTimestamp), dv.ServerTimestamp)
			}
		})
	}

	// Without a ValueWriter the server refuses them, and the client says so.
	st, err := c.WriteValue(ctx, f.Double, &ua.DataValue{
		EncodingMask: ua.DataValueValue | ua.DataValueStatusCode, Value: ua.MustVariant(1.5), Status: ua.StatusUncertain})
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadWriteNotSupported, st)
}

// TestAttribute_ClientAccessLevelEx: the client reads the flags of the
// AccessLevelEx Attribute of a Variable (Part 3 §8.58): WriteFullArrayOnly
// tells whether a Write with an IndexRange is allowed, NonatomicRead and
// NonatomicWrite whether a Read and a Write are atomic.
func TestAttribute_ClientAccessLevelEx(t *testing.T) {
	c, f, srv, _ := setupWith(t, nil)
	ctx := context.Background()
	flags := func(node *ua.NodeID) ua.AccessLevelExType {
		t.Helper()
		v, err := c.Node(node).Attribute(ctx, ua.AttributeIDAccessLevelEx)
		require.NoError(t, err)
		bits, ok := v.Value().(uint32)
		require.True(t, ok)
		return ua.AccessLevelExType(bits)
	}
	set := func(node *ua.NodeID, bits ua.AccessLevelExType) {
		t.Helper()
		require.NoError(t, srv.Node(node).SetAttribute(ua.AttributeIDAccessLevelEx, server.DataValueFromValue(uint32(
			ua.AccessLevelExTypeCurrentRead|ua.AccessLevelExTypeCurrentWrite|bits))))
	}
	set(f.Int32Array, ua.AccessLevelExTypeWriteFullArrayOnly)
	set(f.DoubleArray, ua.AccessLevelExTypeNonatomicRead)
	set(f.ByteArray, ua.AccessLevelExTypeNonatomicWrite)

	for _, tc := range []struct {
		node                       *ua.NodeID
		full, atomicRead, atomicWr bool
		part                       any
		rangeAnswer                ua.StatusCode
	}{
		{f.Int32Array, true, true, true, []int32{9}, ua.StatusBadWriteNotSupported},
		{f.DoubleArray, false, false, true, []float64{9}, ua.StatusOK},
		{f.ByteArray, false, true, false, []byte{9}, ua.StatusOK},
		{f.StringArray, false, true, true, []string{"z"}, ua.StatusOK},
	} {
		got := flags(tc.node)
		require.Equal(t, tc.full, got&ua.AccessLevelExTypeWriteFullArrayOnly != 0, tc.node)
		require.Equal(t, tc.atomicRead, got&ua.AccessLevelExTypeNonatomicRead == 0, tc.node)
		require.Equal(t, tc.atomicWr, got&ua.AccessLevelExTypeNonatomicWrite == 0, tc.node)
		// What the flag says is what the Write service does.
		require.Equal(t, tc.rangeAnswer, writeRange(t, c, tc.node, "0", tc.part), tc.node)
	}
	st, err := c.WriteNodeValue(ctx, f.Int32Array, []int32{7, 8})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, st, "the whole array is writable")

	// A server of an earlier version, or of a Node of another class, has no
	// AccessLevelEx: the client gets that status.
	_, err = c.Node(f.Plant).Attribute(ctx, ua.AttributeIDAccessLevelEx)
	require.ErrorIs(t, err, ua.StatusBadAttributeIDInvalid)
}

// TestMethod_OptionalArguments: "Fewer arguments than the total number of input
// arguments defined may be passed by the Client when optional input arguments
// are defined", those with a HasOptionalInputArgumentDescription Reference
// (Part 4 §5.12.2.2), which follow the others (Part 3 §5.7.3).
func TestMethod_OptionalArguments(t *testing.T) {
	var method, plain *ua.NodeID
	c, f, _, _ := setupWith(t, func(srv *server.Server, f *testutil.Fixture) {
		method = addSumMethod(srv, f, "SumOptional", 2)
		plain = addSumMethod(srv, f, "SumAll", 0)
	})
	ctx := context.Background()

	// The client learns which are optional from the References of the Method.
	in, _, err := c.MethodArguments(ctx, f.MethodObject, method)
	require.NoError(t, err)
	require.Len(t, in, 3)
	opt, err := c.Node(method).References(ctx, id.HasOptionalInputArgumentDescription, ua.BrowseDirectionForward, ua.NodeClassVariable, true)
	require.NoError(t, err)
	require.Len(t, opt, 2)
	require.Equal(t, []string{in[1].Name, in[2].Name}, []string{opt[0].BrowseName.Name, opt[1].BrowseName.Name})

	for _, tc := range []struct {
		name   string
		method *ua.NodeID
		args   []any
		want   ua.StatusCode
		sum    int32
	}{
		{"All", method, []any{int32(1), int32(2), int32(4)}, ua.StatusOK, 7},
		{"OneLeftOut", method, []any{int32(1), int32(2)}, ua.StatusOK, 3},
		{"AllLeftOut", method, []any{int32(1)}, ua.StatusOK, 1},
		{"RequiredLeftOut", method, nil, ua.StatusBadArgumentsMissing, 0},
		{"TooMany", method, []any{int32(1), int32(2), int32(4), int32(8)}, ua.StatusBadTooManyArguments, 0},
		{"WrongType", method, []any{int32(1), "2"}, ua.StatusBadInvalidArgument, 0},
		{"NoneOptional", plain, []any{int32(1), int32(2)}, ua.StatusBadArgumentsMissing, 0},
		{"NoneOptionalAll", plain, []any{int32(1), int32(2), int32(4)}, ua.StatusOK, 7},
	} {
		res, err := c.CallMethod(ctx, f.MethodObject, tc.method, tc.args...)
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, res.StatusCode, tc.name)
		if tc.want == ua.StatusOK {
			require.Equal(t, tc.sum, res.OutputArguments[0].Value(), tc.name)
		}
		if tc.name == "WrongType" {
			require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadTypeMismatch}, res.InputArgumentResults,
				"the same length as the inputArguments list")
		}
	}

	// "To call one or several Methods."
	resp := mustSendRaw[ua.CallResponse](t, c, &ua.CallRequest{MethodsToCall: []*ua.CallMethodRequest{
		{ObjectID: f.MethodObject, MethodID: method, InputArguments: []*ua.Variant{ua.MustVariant(int32(5))}},
		{ObjectID: f.MethodObject, MethodID: method, InputArguments: []*ua.Variant{ua.MustVariant(int32(5)), ua.MustVariant(int32(6))}},
	}})
	require.Len(t, resp.Results, 2)
	require.Equal(t, int32(5), resp.Results[0].OutputArguments[0].Value())
	require.Equal(t, int32(11), resp.Results[1].OutputArguments[0].Value())
}

// addSumMethod adds a Method that adds up its Int32 input arguments, three of
// which the last n are optional.
func addSumMethod(srv *server.Server, f *testutil.Fixture, name string, n int) *ua.NodeID {
	child := func(parent *server.Node, name string, value any, ref server.RefType) {
		v := server.NewVariableNode(ua.NewStringNodeID(f.NSIndex, parent.ID().StringID()+"."+name), name, value)
		f.NS.AddNode(v)
		parent.AddRef(v, ref, true)
	}
	m := server.NewFolderNode(ua.NewStringNodeID(f.NSIndex, name), name)
	m.SetNodeClass(ua.NodeClassMethod)
	f.NS.AddNode(m)
	srv.Node(f.MethodObject).AddRef(m, id.HasComponent, true)
	var args []*ua.ExtensionObject
	for i, arg := range []string{"A", "B", "C"} {
		args = append(args, ua.NewExtensionObject(&ua.Argument{Name: arg, DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: -1, Description: ua.NewLocalizedText("")}))
		if i >= 3-n {
			child(m, arg, int32(0), id.HasOptionalInputArgumentDescription)
		}
	}
	child(m, "InputArguments", args, id.HasProperty)
	srv.RegisterMethod(f.MethodObject, m.ID(), func(_ context.Context, _, _ *ua.NodeID, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		var sum int32
		for _, v := range in {
			sum += v.Value().(int32)
		}
		return []*ua.Variant{ua.MustVariant(sum)}, ua.StatusOK
	})
	return m.ID()
}
