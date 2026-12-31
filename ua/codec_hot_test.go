// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/appcall"
)

// hotValue returns a value of t with values that depend on r; pointers and
// slices may be nil.
func hotValue(r *rand.Rand, t reflect.Type) reflect.Value {
	some := func(s ...any) reflect.Value { return reflect.ValueOf(s[r.Intn(len(s))]) }
	v := reflect.New(t).Elem()
	switch t {
	case reflect.TypeFor[time.Time]():
		return some(time.Time{}, time.Unix(1, 200).UTC(), dateTimeLimit)
	case reflect.TypeFor[*NodeID]():
		return some((*NodeID)(nil), NewNumericNodeID(1, 70000), NewStringNodeID(2, "s"), NewTwoByteNodeID(4))
	case reflect.TypeFor[*Variant]():
		return some((*Variant)(nil), MustVariant(1.5), MustVariant([]string{"a", ""}), &Variant{})
	case reflect.TypeFor[*ExtensionObject]():
		return some((*ExtensionObject)(nil), NewExtensionObject(&Argument{Name: "a"}),
			NewExtensionObject(&DataChangeNotification{MonitoredItems: []*MonitoredItemNotification{nil, {ClientHandle: 1}}}),
			&ExtensionObject{TypeID: NewTwoByteExpandedNodeID(9), EncodingMask: ExtensionObjectBinary, RawBody: []byte{1}})
	}
	switch t.Kind() {
	case reflect.Pointer:
		if r.Intn(5) > 0 {
			v.Set(reflect.New(t.Elem()))
			v.Elem().Set(hotValue(r, t.Elem()))
		}
	case reflect.Slice:
		if n := r.Intn(4) - 1; n >= 0 {
			v.Set(reflect.MakeSlice(t, n, n))
			for i := range n {
				v.Index(i).Set(hotValue(r, t.Elem()))
			}
		}
	case reflect.Struct:
		for i := range t.NumField() {
			v.Field(i).Set(hotValue(r, t.Field(i).Type))
		}
	case reflect.String:
		v.SetString([]string{"", "a", "text"}[r.Intn(3)])
	case reflect.Bool:
		v.SetBool(r.Intn(2) == 0)
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(r.Intn(256) - 128))
	default:
		v.SetUint(uint64(r.Intn(256)))
	}
	return v
}

// TestHotStructs: the functions that name the fields of a structure do what the
// ones made from its type do, which are used when the codec is traced. That is
// so for a value that is nil and for each message that ends too early.
func TestHotStructs(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	var types []reflect.Type
	for typ := range hotStructs {
		types = append(types, typ)
	}
	for typ := range hotSlices {
		types = append(types, typ)
	}
	for _, typ := range types {
		// As the field of a structure: also a field that is nil.
		typ = reflect.StructOf([]reflect.StructField{{Name: "F", Type: typ}, {Name: "G", Type: reflect.TypeFor[uint32]()}})
		t.Run(typ.String(), func(t *testing.T) {
			for range 200 {
				v := reflect.New(typ)
				v.Elem().Field(0).Set(hotValue(r, typ.Field(0).Type))
				b, err := encode(v, 0)
				require.NoError(t, err)
				general, err := encode(v, traceCodec)
				require.NoError(t, err)
				require.Equal(t, general, b)
				byValue, err := encode(v.Elem(), 0)
				require.NoError(t, err)
				require.Equal(t, general, byValue)

				for n := range len(b) + 1 {
					x, y := reflect.New(typ), reflect.New(typ)
					nx, ex := decode(b[:n], x, 0, nil)
					ny, ey := decode(b[:n], y, traceCodec, nil)
					require.Equal(t, ny, nx)
					require.Equal(t, ey, ex)
					require.Equal(t, n == len(b), ex == nil, "%d of %d: %v", n, len(b), ex)
					if ex == nil {
						require.Equal(t, y.Interface(), x.Interface())
					}
				}
			}
		})
	}
}

// deepVariant is one Variant too many in each other.
func deepVariant() *Variant {
	v := MustVariant([]*Variant{MustVariant(int32(1))})
	for range MaxBinaryNestingDepth {
		v = MustVariant([]*Variant{v})
	}
	return v
}

// An error of a value ends the encoding, wherever the value is.
func TestHotStructs_Errors(t *testing.T) {
	badID, deep := &NodeID{mask: 9}, deepVariant()
	badEO := &ExtensionObject{EncodingMask: ExtensionObjectBinary, Value: &Argument{}}
	badDV := &DataValue{EncodingMask: DataValueValue, Value: deep}
	header := func(h ResponseHeader) *ResponseHeader { return &h }
	notification := func(v any) *NotificationMessage {
		return &NotificationMessage{NotificationData: []*ExtensionObject{NewExtensionObject(v)}}
	}
	for _, v := range []any{
		&RequestHeader{AuthenticationToken: badID},
		&RequestHeader{AdditionalHeader: badEO},
		header(ResponseHeader{ServiceDiagnostics: deepDiagnosticInfo()}),
		header(ResponseHeader{AdditionalHeader: badEO}),
		&ReadValueID{NodeID: badID},
		&WriteValue{NodeID: badID},
		&WriteValue{Value: badDV},
		&MonitoredItemNotification{Value: badDV},
		&EventFieldList{EventFields: []*Variant{deep}},
		&DataChangeNotification{MonitoredItems: []*MonitoredItemNotification{{Value: badDV}}},
		&DataChangeNotification{DiagnosticInfos: []*DiagnosticInfo{deepDiagnosticInfo()}},
		&PublishResponse{ResponseHeader: header(ResponseHeader{AdditionalHeader: badEO})},
		&PublishResponse{NotificationMessage: notification(&EventFieldList{EventFields: []*Variant{deep}})},
		&PublishResponse{DiagnosticInfos: []*DiagnosticInfo{deepDiagnosticInfo()}},
		NewExpandedNodeID(badID, "urn:x", 1),
		MustVariant([]*NodeID{badID}),
		NewExtensionObject(&PublishResponse{ResponseHeader: header(ResponseHeader{AdditionalHeader: badEO})}),
		&[2]*NodeID{nil, badID},
		&[]*RelativePathElement{{ReferenceTypeID: badID}},
	} {
		b, err := Encode(v)
		require.Error(t, err, "%T", v)
		require.Nil(t, b)
		general, gerr := encode(reflect.ValueOf(v), traceCodec)
		require.Equal(t, err, gerr, "%T", v)
		require.Nil(t, general)
	}
}

func deepDiagnosticInfo() *DiagnosticInfo {
	d := &DiagnosticInfo{}
	for range MaxBinaryNestingDepth {
		d = &DiagnosticInfo{EncodingMask: DiagnosticInfoInnerDiagnosticInfo, InnerDiagnosticInfo: d}
	}
	return d
}

// A Variant whose value did not decode has a type and no value.
func TestVariantWithoutValue(t *testing.T) {
	var v Variant
	_, err := v.Decode([]byte{byte(TypeIDInt32) | VariantArrayValues, 2, 0, 0, 0, 1, 0, 0, 0})
	require.Error(t, err)
	_, err = v.Encode()
	require.ErrorIs(t, err, StatusBadEncodingError)
}

// linked has values of its own type.
type linked struct {
	N    int32
	Next []*linked
}

type namedTime time.Time

// The types of a program that the codec makes functions for.
func TestTypesOfTheProgram(t *testing.T) {
	type program struct {
		L     *linked
		T     namedTime
		P     **int16
		A     [2]uint16
		O     [3]uint8
		D     time.Duration
		F     float32
		B     []bool
		Empty []struct{}
	}
	n := int16(-3)
	p := &n
	in := &program{
		L: &linked{1, []*linked{{2, nil}, {3, []*linked{{N: 4}}}}},
		T: namedTime(time.Unix(5, 0).UTC()), P: &p, A: [2]uint16{1, 2}, O: [3]uint8{7, 8, 9},
		D: time.Second, F: 1.5, B: []bool{true, false}, Empty: make([]struct{}, 3),
	}
	b, err := Encode(in)
	require.NoError(t, err)
	out := new(program)
	out.P = new(*int16)
	require.Panics(t, func() { _, _ = Decode(b, out) }, "a pointer to a nil pointer")

	in.P = nil
	type noPointer struct {
		L     *linked
		T     namedTime
		A     [2]uint16
		O     [3]uint8
		D     time.Duration
		F     float32
		B     []bool
		Empty []struct{}
	}
	want := &noPointer{in.L, in.T, in.A, in.O, in.D, in.F, in.B, in.Empty}
	b, err = Encode(want)
	require.NoError(t, err)
	got := new(noPointer)
	c, err := Decode(b, got)
	require.NoError(t, err)
	require.Equal(t, len(b), c)
	require.Equal(t, want, got)
	for i := range b {
		_, err = Decode(b[:i], new(noPointer))
		require.Error(t, err)
	}
	_, err = Encode(struct{ C chan int }{})
	require.Error(t, err)
	_, err = Decode(b, &struct{ C chan int }{})
	require.Error(t, err)
}

// The guards that no value reaches through Encode and Decode alone.
func TestCodecGuards(t *testing.T) {
	for _, x := range []depthEncoder{&DataValue{}, &ExtensionObject{}, &DiagnosticInfo{}, MustVariant(true)} {
		_, err := x.encodeDepth(MaxBinaryNestingDepth)
		require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded, "%T", x)
	}
	_, err := Encode(&ExtensionObject{TypeID: NewExpandedNodeID(&NodeID{mask: 9}, "", 0), EncodingMask: ExtensionObjectBinary, Value: &Argument{}})
	require.Error(t, err)

	b := NewBuffer([]byte{1, 1})
	b.err = StatusBadDecodingError
	v := new(Variant)
	v.readBinary(b)
	require.Equal(t, StatusBadDecodingError, b.Error())
	require.Zero(t, b.Pos())
	require.Equal(t, new(Variant), v)

	want, err := NewNumericNodeID(1, 2).Encode()
	require.NoError(t, err)
	b = NewBuffer(nil)
	b.WriteStruct(NewNumericNodeID(1, 2))
	require.Equal(t, want, b.Bytes())

	got, err := appendVariantValue(nil, &DiagnosticInfo{EncodingMask: DiagnosticInfoLocale, Locale: 1}, 0)
	require.NoError(t, err)
	require.Equal(t, []byte{DiagnosticInfoLocale, 1, 0, 0, 0}, got)
	got, err = appendVariantValue(nil, MustVariant(true), 0)
	require.NoError(t, err)
	require.Equal(t, []byte{byte(TypeIDBoolean), 1}, got)
	got, err = appendVariantValue(nil, struct{}{}, 0) // not a value a Variant takes
	require.NoError(t, err)
	require.Empty(t, got)
}

// The memory of a message does not grow with the allocations of its values.
func TestEncodeAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops values at random under the race detector")
	}
	n := &DataChangeNotification{}
	for i := range 1000 {
		n.MonitoredItems = append(n.MonitoredItems, &MonitoredItemNotification{
			ClientHandle: uint32(i), Value: &DataValue{EncodingMask: DataValueValue, Value: MustVariant(float64(i))}})
	}
	msg := &PublishResponse{NotificationMessage: &NotificationMessage{NotificationData: []*ExtensionObject{NewExtensionObject(n)}}}
	b, err := Encode(msg)
	require.NoError(t, err)
	require.LessOrEqual(t, testing.AllocsPerRun(100, func() { _, _ = Encode(msg) }), 4.0)
	require.LessOrEqual(t, testing.AllocsPerRun(100, func() { _, _ = Decode(b, new(PublishResponse)) }), 2100.0)
}

// The types of a program that have the methods of the value in them.
type (
	embeddedNodeID         struct{ *NodeID }
	embeddedDataValue      struct{ *DataValue }
	embeddedDiagnosticInfo struct{ *DiagnosticInfo }
)

func TestEmbeddedBuiltInType(t *testing.T) {
	defer appcall.AsApplication()()
	for _, tc := range []struct{ in, out any }{
		{embeddedNodeID{NewStringNodeID(3, "x")}, embeddedNodeID{new(NodeID)}},
		{embeddedDataValue{&DataValue{EncodingMask: DataValueValue, Value: MustVariant(int32(1))}}, embeddedDataValue{new(DataValue)}},
		{embeddedDiagnosticInfo{&DiagnosticInfo{EncodingMask: DiagnosticInfoLocale, Locale: 3}}, embeddedDiagnosticInfo{new(DiagnosticInfo)}},
	} {
		want, err := tc.in.(BinaryEncoder).Encode()
		require.NoError(t, err)
		b, err := Encode(tc.in)
		require.NoError(t, err)
		require.Equal(t, want, b)
		buf := NewBuffer(nil)
		buf.WriteStruct(tc.in)
		require.NoError(t, buf.Error())
		require.Equal(t, want, buf.Bytes())

		buf = NewBuffer(b)
		buf.ReadStruct(tc.out)
		require.NoError(t, buf.Error())
		require.Equal(t, tc.in, tc.out)
		require.Zero(t, buf.Len())
		buf.ReadStruct(tc.out)
		require.Error(t, buf.Error())
		buf.readDecoder(tc.out) // does nothing after an error
		require.Error(t, buf.Error())
	}
}

// A String, ByteString or array whose length is not an Int32 is not encoded,
// wherever it is.
func TestEncodeTooLarge(t *testing.T) {
	size := uint64(math.MaxInt32) + 1
	if size > uint64(math.MaxInt) {
		t.Skip("nothing is longer than MaxInt32 on this platform")
	}
	huge := make([]byte, int(size)) // never written, nor read
	s := unsafe.String(&huge[0], len(huge))
	for _, v := range []any{
		&RequestHeader{AuditEntryID: s},
		&ResponseHeader{StringTable: []string{"", s}},
		&ReadValueID{IndexRange: s},
		&WriteValue{IndexRange: s},
		&LocalizedText{EncodingMask: LocalizedTextLocale | LocalizedTextText, Locale: s},
		&DiagnosticInfo{EncodingMask: DiagnosticInfoAdditionalInfo, AdditionalInfo: s},
		NewExpandedNodeID(NewNumericNodeID(0, 1), s, 0),
		MustVariant([]string{"", s}),
		make([]struct{}, int(size)),
		huge,
	} {
		_, err := Encode(v)
		require.ErrorIs(t, err, errors.ErrArrayTooLarge, "%T", v)
	}
	_, err := appendSlice(nil, make([]struct{}, int(size)), nil, 0)
	require.ErrorIs(t, err, errors.ErrArrayTooLarge)
	require.ErrorIs(t, setLength(huge, 0), errors.ErrArrayTooLarge)
}

// What Encode returns is not part of a buffer that is used again.
func TestEncodeIsNotShared(t *testing.T) {
	a, err := Encode(MustVariant("the first"))
	require.NoError(t, err)
	want := bytes.Clone(a)
	for range 100 {
		_, err = Encode(MustVariant("another"))
		require.NoError(t, err)
	}
	require.Equal(t, want, a)
	big := make([]byte, maxEncodeBuffer+1)
	b, err := Encode(MustVariant(big))
	require.NoError(t, err)
	require.Len(t, b, len(big)+5)
}
