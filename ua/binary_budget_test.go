// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
)

// budgetArray is the binary encoding of an array of n elements.
func budgetArray(n int, element ...byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, uint32(n)), bytes.Repeat(element, n)...)
}

func budgetEO(typeID byte, body []byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte{1, 0, typeID, 2, 1}, uint32(len(body)))
	return append(b, body...)
}

// TestDecodeBudget: the memory a message takes once it is decoded is bounded by
// its length.
func TestDecodeBudget(t *testing.T) {
	const size = 1 << 20
	variants := append([]byte{byte(TypeIDVariant) | VariantArrayValues}, budgetArray(MaxVariantArrayLength, 0)...)
	chain := bytes.Repeat([]byte{byte(TypeIDDataValue), DataValueValue}, 20) // a Variant in a DataValue in a Variant
	chain = append(chain, 0)
	matrix := []byte{byte(TypeIDBoolean) | VariantArrayValues | VariantArrayDimensions}
	matrix = append(matrix, budgetArray(MaxVariantArrayLength, 1)...)
	matrix = append(matrix, budgetArray(1, byte(maxVariantArrayDimensions), 0, 0, 0)[4:]...)
	matrix = binary.LittleEndian.AppendUint32(matrix, uint32(MaxVariantArrayLength))
	for range maxVariantArrayDimensions - 1 {
		matrix = append(matrix, 1, 0, 0, 0)
	}
	// Values of these types are smaller where a pointer has 32 bits: the memory
	// they take is within the budget there.
	fit32 := map[string]bool{"LocalizedTexts": true, "ExtensionObjects": true, "structures": true}
	for _, tt := range []struct {
		name string
		b    []byte
		v    any
	}{
		{"DataValues", budgetArray(size, 0), new([]*DataValue)},
		{"Variants", budgetArray(size, 0), new([]*Variant)},
		{"DiagnosticInfos", budgetArray(size, 0), new([]*DiagnosticInfo)},
		{"LocalizedTexts", budgetArray(size, 0), new([]*LocalizedText)},
		{"ExtensionObjects", budgetArray(size/3, 0, 0, 0), new([]*ExtensionObject)},
		{"structures", budgetArray(size/3, 0, 0, 0), new([]*NodeTypeDescription)},
		{"in Variants", budgetArray(size/len(variants), variants...), new([]*Variant)},
		{"one in the other", budgetArray(size/len(chain), chain...), new([]*Variant)},
		{"matrices", budgetArray(2, matrix...), new([]*Variant)},
		{"bodies", budgetArray(20, budgetEO(0x92, budgetArray(size/20, 0))...), new([]*ExtensionObject)},
		{"structures without fields", budgetArray(2, budgetArray(MaxVariantArrayLength)...), new([][]*struct{})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			n := allocated(func() { _, err = Decode(tt.b, tt.v) })
			if strconv.IntSize > 32 || !fit32[tt.name] {
				require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded)
			}
			require.Less(t, n, uint64(192<<20))
		})
	}

	// A service request, as a peer sends it.
	req, err := Encode(&CallRequest{RequestHeader: &RequestHeader{}, MethodsToCall: []*CallMethodRequest{{}}})
	require.NoError(t, err)
	msg := append([]byte{1, 0}, binary.LittleEndian.AppendUint16(nil, id.CallRequestEncodingDefaultBinary)...)
	msg = append(msg, req[:len(req)-4]...)
	_, _, err = DecodeService(append(msg, budgetArray(size, 0)...))
	require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded)
}

// What a message may well have is within its budget, also in large messages.
func TestDecodeBudgetMessages(t *testing.T) {
	now := []byte{1, 2, 3, 4, 5, 6, 7, 1}
	for _, tt := range []struct {
		name    string
		n       int
		element []byte
		v       any
	}{
		{"Booleans with a SourceTimestamp", 1 << 18, append([]byte{5, 1, 1}, now...), new([]*DataValue)},
		{"Doubles with a SourceTimestamp", 1 << 18, append(append([]byte{5, 11}, now...), now...), new([]*DataValue)},
		{"Boolean DataValues", 100_000, []byte{1, 1, 1}, new([]*DataValue)},
		{"null DiagnosticInfos", 200_000, []byte{0}, new([]*DiagnosticInfo)},
		{"Int32s", 1 << 19, []byte{1, 2, 3, 4}, new([]int32)},
		{"Doubles in Variants", 1 << 18, append([]byte{11}, now...), new([]*Variant)},
		{"NodeIds of four bytes", 1 << 18, []byte{1, 2, 3, 4}, new([]*NodeID)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := budgetArray(tt.n, tt.element...)
			n, err := Decode(b, tt.v)
			require.NoError(t, err)
			require.Equal(t, len(b), n)
			require.Equal(t, tt.n, reflect.ValueOf(tt.v).Elem().Len())
		})
	}
	var v Variant
	_, err := v.Decode(binaryMatrix(make([]int32, 60000), []int32{30000, 1, 2}))
	require.NoError(t, err)
}

// The values of a Buffer are of one message.
func TestDecodeBudgetOfABuffer(t *testing.T) {
	b := budgetArray(60000, 0)
	buf := NewBuffer(bytes.Repeat(b, 5))
	for range 2 {
		v := new([]*DataValue)
		buf.ReadStruct(v)
		require.NoError(t, buf.Error())
		require.Len(t, *v, 60000)
	}
	buf.ReadStruct(new([]*DataValue))
	if strconv.IntSize == 32 { // smaller values: more of them are within the budget
		for range 2 {
			if buf.Error() == nil {
				buf.ReadStruct(new([]*DataValue))
			}
		}
	}
	require.ErrorIs(t, buf.Error(), StatusBadEncodingLimitsExceeded)
}

// The binary bodies of a document count together.
func TestDecodeBudgetOfBodies(t *testing.T) {
	body := base64.StdEncoding.EncodeToString(budgetArray(60000, 0))
	list := func(element, sep string, n int) string {
		return strings.TrimSuffix(strings.Repeat(element+sep, n), sep)
	}
	for _, tt := range []struct {
		n  int
		ok bool
	}{{1, true}, {8, false}} {
		eo := `{"UaTypeId":"i=658","UaEncoding":1,"UaBody":"` + body + `"}`
		var v Variant
		jerr := DecodeJSON([]byte(`{"UaType":22,"Value":[`+list(eo, ",", tt.n)+`]}`), &v)
		x := `<ExtensionObject><TypeId><Identifier>i=658</Identifier></TypeId><Body><ByteString>` + body + `</ByteString></Body></ExtensionObject>`
		xerr := DecodeXML([]byte(`<Variant><Value><ListOfExtensionObject>`+list(x, "", tt.n)+`</ListOfExtensionObject></Value></Variant>`), &v)
		if tt.ok {
			require.NoError(t, jerr)
			require.NoError(t, xerr)
			continue
		}
		require.ErrorIs(t, jerr, StatusBadEncodingLimitsExceeded)
		require.ErrorIs(t, xerr, StatusBadEncodingLimitsExceeded)
	}
}

// The matrices of a JSON document count as well.
func TestDecodeJSONMatrixBudget(t *testing.T) {
	doc := func(dims string) []byte {
		return []byte(`{"UaType":1,"Value":[` + strings.TrimSuffix(strings.Repeat("true,", 60000), ",") + `],"Dimensions":[` + dims + `]}`)
	}
	var v Variant
	require.NoError(t, DecodeJSON(doc("30000,2"), &v))
	require.ErrorIs(t, DecodeJSON(doc("60000"+strings.Repeat(",1", 20)), &v), StatusBadEncodingLimitsExceeded)
}

func TestSplitSlices(t *testing.T) {
	for _, tt := range []struct {
		dims []int32
		n    int
		want int
	}{
		{nil, 0, 0}, {[]int32{6}, 6, 0}, {[]int32{2, 3}, 6, 2}, {[]int32{2, 3, 1}, 6, 8},
		{[]int32{7, 1}, 6, 0}, {[]int32{-2, 3}, 6, 0}, {[]int32{0, 3}, 6, 0},
	} {
		require.Equal(t, tt.want, splitSlices(tt.dims, tt.n), "%v", tt.dims)
	}
}

func TestDecodedSize(t *testing.T) {
	size := func(v any) int { return int(reflect.TypeOf(v).Size()) }
	ptr := size(&NodeID{})
	for _, tt := range []struct {
		v    any
		want int
	}{
		{"", size("")}, {uint64(0), 8}, {&NodeID{}, ptr + size(NodeID{})}, {&Variant{}, ptr},
		{&ExpandedNodeID{}, ptr + size(ExpandedNodeID{}) + size(NodeID{})},
		{&ReadValueID{}, ptr + size(ReadValueID{}) + size(NodeID{}) + size(QualifiedName{})},
		{budgetTree{}, 2 * size(budgetTree{})},
	} {
		for range 2 { // the second one may be cached
			require.Equal(t, tt.want, decodedSize(reflect.TypeOf(tt.v)), "%T", tt.v)
		}
	}
}

// The elements of an array and the body of an ExtensionObject are counted before
// they are allocated: each budget below that of a value refuses it.
func TestBinaryBudget_Spent(t *testing.T) {
	for _, v := range []depthDecoder{MustVariant([]string{"a", "b", "c", "d"}), NewExtensionObject(&Argument{Name: "a"})} {
		b, err := v.(BinaryEncoder).Encode()
		require.NoError(t, err)
		fresh := func() depthDecoder { return reflect.New(reflect.TypeOf(v).Elem()).Interface().(depthDecoder) }
		const plenty = 1000
		left := plenty
		_, err = fresh().decodeDepth(b, 0, &left)
		require.NoError(t, err)
		need := plenty - left
		require.Greater(t, need, 1)
		for n := range need {
			_, err = fresh().decodeDepth(b, 0, &n)
			require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded, "%d of %d in %T", n, need, v)
		}
	}
}
