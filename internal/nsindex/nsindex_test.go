// SPDX-License-Identifier: MIT

package nsindex

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// thing is a structure of the namespace urn:things, which is index 2 here.
type thing struct {
	ID     *ua.NodeID
	Name   *ua.QualifiedName
	When   time.Time
	Any    *ua.Variant
	Inner  *ua.ExtensionObject
	Values []*ua.DataValue
	Bytes  []byte
}

var thingID = ua.NewNumericNodeID(2, 5001)

func init() { ua.RegisterExtensionObject(thingID, new(thing)) }

// theirs is the table of a Publisher, ours the one here.
var (
	theirs = Table([]string{"urn:things", "urn:only-theirs", "urn:big"})
	ours   = append(Table([]string{"urn:me", "urn:things"}), make([]string, 298)...)
)

func init() { ours[300] = "urn:big" }

func value(v any) *ua.DataValue {
	return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}
}

// receive encodes and reads v as a Subscriber does.
func receive(t testing.TB, v *ua.DataValue) *ua.DataValue {
	b, err := ua.Encode(v)
	require.NoError(t, err)
	buf := ua.NewBuffer(b)
	buf.KeepForeignTypes()
	dv := new(ua.DataValue)
	buf.ReadStruct(dv)
	require.NoError(t, buf.Error())
	return dv
}

// foreignThing is a thing of a Publisher, in which urn:things is index 1.
func foreignThing(t testing.TB, x *thing) *ua.ExtensionObject {
	body, err := ua.Encode(x)
	require.NoError(t, err)
	return &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(1, 5001)}, RawBody: body}
}

func TestTable(t *testing.T) {
	require.Equal(t, []string{uaURI, "urn:a"}, Table([]string{"urn:a"}))
	require.True(t, New(Table([]string{"urn:a"}), Table([]string{"urn:a", "urn:b"})).Identity())
	require.False(t, New(Table([]string{"urn:a", "urn:b"}), Table([]string{"urn:a"})).Identity())
	require.False(t, New(Table([]string{"urn:b"}), Table([]string{"urn:a", "urn:b"})).Identity())
	m := New(theirs, ours)
	require.Nil(t, m.NodeID(nil))
	require.Nil(t, m.NodeID(ua.NewNumericNodeID(2, 1)))
	require.Equal(t, ua.NewNumericNodeID(2, 1), m.NodeID(ua.NewNumericNodeID(1, 1)))
	// A duplicate and an empty URI are not mapped to.
	d := New(Table([]string{"urn:a", ""}), Table([]string{"urn:a", "urn:a", ""}))
	require.Equal(t, ua.NewNumericNodeID(1, 1), d.NodeID(ua.NewNumericNodeID(1, 1)))
	require.Nil(t, d.NodeID(ua.NewNumericNodeID(2, 1)))
}

func TestTypeID(t *testing.T) {
	m := New(theirs, ours)
	require.Equal(t, ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 5001), "urn:things", 0), m.TypeID(&ua.ExpandedNodeID{NodeID: thingID}))
	for _, n := range []*ua.NodeID{ua.NewNumericNodeID(0, 886), ua.NewNumericNodeID(999, 1)} {
		e := &ua.ExpandedNodeID{NodeID: n}
		require.Same(t, e, m.TypeID(e))
	}
}

// TestReceived: the indexes of every built-in type that has one become those
// here, and a namespace that is not here is in the text of the identifier.
func TestReceived(t *testing.T) {
	m := New(theirs, ours)
	for _, tc := range []struct {
		name      string
		sent, got any
	}{
		{"Int32", int32(5), int32(5)},
		{"NodeId", ua.NewNumericNodeID(1, 70005), ua.NewNumericNodeID(2, 70005)},
		{"OPC UA NodeId", ua.NewNumericNodeID(0, 85), ua.NewNumericNodeID(0, 85)},
		{"FourByte NodeId", ua.NewFourByteNodeID(3, 5), ua.NewNumericNodeID(300, 5)},
		{"String NodeId", ua.NewStringNodeID(1, "x"), ua.NewStringNodeID(2, "x")},
		{"unknown URI", ua.NewNumericNodeID(2, 5), ua.NewStringNodeID(0, "nsu=urn:only-theirs;i=5")},
		{"unknown index", ua.NewNumericNodeID(9, 5), ua.NewStringNodeID(0, "ns=9;i=5")},
		{"ExpandedNodeId", &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(1, 70005)}, &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(2, 70005)}},
		{"ExpandedNodeId with a URI", ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 70005), "urn:x", 4), ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 70005), "urn:x", 4)},
		{"ExpandedNodeId of an unknown URI", ua.NewExpandedNodeID(ua.NewNumericNodeID(2, 70005), "", 4), ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 70005), "urn:only-theirs", 4)},
		{"ExpandedNodeId of an unknown index", &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(9, 70005)}, &ua.ExpandedNodeID{NodeID: ua.NewStringNodeID(0, "ns=9;i=70005")}},
		{"QualifiedName", &ua.QualifiedName{NamespaceIndex: 1, Name: "n"}, &ua.QualifiedName{NamespaceIndex: 2, Name: "n"}},
		{"QualifiedName of an unknown URI", &ua.QualifiedName{NamespaceIndex: 2, Name: "n"}, &ua.QualifiedName{Name: "nsu=urn:only-theirs;n"}},
		{"QualifiedName of an unknown index", &ua.QualifiedName{NamespaceIndex: 9, Name: "n"}, &ua.QualifiedName{Name: "9:n"}},
		{"array", []*ua.NodeID{ua.NewNumericNodeID(1, 70005), ua.NewNumericNodeID(0, 85)}, []*ua.NodeID{ua.NewNumericNodeID(2, 70005), ua.NewNumericNodeID(0, 85)}},
		{"matrix", [][]*ua.QualifiedName{{{NamespaceIndex: 1, Name: "a"}}, {{Name: "b"}}}, [][]*ua.QualifiedName{{{NamespaceIndex: 2, Name: "a"}}, {{Name: "b"}}}},
		{"Variants", []*ua.Variant{ua.MustVariant(ua.NewStringNodeID(1, "x")), ua.MustVariant("s")}, []*ua.Variant{ua.MustVariant(ua.NewStringNodeID(2, "x")), ua.MustVariant("s")}},
		{"DataValue", value(ua.NewStringNodeID(1, "x")), value(ua.NewStringNodeID(2, "x"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dv := receive(t, value(tc.sent))
			require.NoError(t, m.Received(dv))
			want, err := ua.Encode(value(tc.got))
			require.NoError(t, err)
			got, err := ua.Encode(dv)
			require.NoError(t, err)
			require.Equal(t, want, got, "%v", dv.Value.Value())
		})
	}
	require.NoError(t, m.Received(nil))
	require.NoError(t, m.Received(&ua.DataValue{}))
}

// TestReceivedObjects: an ExtensionObject is of the type registered for its
// mapped TypeId, whatever is registered for the index it had.
func TestReceivedObjects(t *testing.T) {
	m := New(theirs, ours)
	inner := &thing{ID: ua.NewNumericNodeID(1, 70009), Any: ua.MustVariant(int32(1))}
	eo := foreignThing(t, &thing{
		ID: ua.NewNumericNodeID(1, 70005), Name: &ua.QualifiedName{NamespaceIndex: 1, Name: "n"}, When: time.Unix(1, 0).UTC(),
		Any: ua.MustVariant(foreignThing(t, inner)), Inner: foreignThing(t, inner), Values: []*ua.DataValue{value(ua.NewStringNodeID(1, "v"))}, Bytes: []byte{1},
	})
	dv := receive(t, value(eo))
	require.NoError(t, m.Received(dv))
	got := dv.Value.Value().(*ua.ExtensionObject)
	require.Equal(t, thingID, got.TypeID.NodeID)
	x := got.Value.(*thing)
	require.Equal(t, ua.NewNumericNodeID(2, 70005), x.ID)
	require.Equal(t, uint16(2), x.Name.NamespaceIndex)
	require.Equal(t, time.Unix(1, 0).UTC(), x.When)
	require.Equal(t, ua.NewStringNodeID(2, "v"), x.Values[0].Value.Value())
	for _, e := range []*ua.ExtensionObject{x.Inner, x.Any.Value().(*ua.ExtensionObject)} {
		require.Equal(t, ua.NewNumericNodeID(2, 70009), e.Value.(*thing).ID)
	}

	// A type that is not here keeps its body.
	other := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(2, 5001)}, RawBody: []byte{1, 2}}
	dv = receive(t, value(other))
	require.NoError(t, m.Received(dv))
	got = dv.Value.Value().(*ua.ExtensionObject)
	require.Equal(t, ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 5001), "urn:only-theirs", 0), got.TypeID)
	require.Equal(t, []byte{1, 2}, got.RawBody)
	require.Nil(t, got.Value)

	// The URI of a namespace that is here, and of one that is not.
	for uri, want := range map[string]*ua.ExpandedNodeID{
		"urn:things": {NodeID: ua.NewNumericNodeID(2, 5001)},
		"urn:x":      ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 5001), "urn:x", 0),
	} {
		e := foreignThing(t, inner)
		e.TypeID = ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 5001), uri, 0)
		require.NoError(t, m.Received(value(e)))
		require.Equal(t, want.String(), e.TypeID.String())
		require.Equal(t, want.NamespaceURI, e.TypeID.NamespaceURI)
		require.Equal(t, uri == "urn:things", e.Value != nil)
	}

	// A body that is not one of its type, at any depth.
	bad := foreignThing(t, inner)
	bad.RawBody = bad.RawBody[:3]
	require.Error(t, m.Received(receive(t, value(bad))))
	require.Error(t, m.Received(receive(t, value(foreignThing(t, &thing{Inner: bad})))))
	require.Error(t, m.Received(receive(t, value([]*ua.ExtensionObject{bad}))))
	require.NoError(t, m.Received(value(&ua.ExtensionObject{})))
	hidden := &struct{ id, ID *ua.NodeID }{ua.NewNumericNodeID(1, 1), ua.NewNumericNodeID(1, 70005)}
	require.NoError(t, m.Received(value(&ua.ExtensionObject{Value: hidden})))
	require.Equal(t, ua.NewNumericNodeID(1, 1), hidden.id)
	require.Equal(t, ua.NewNumericNodeID(2, 70005), hidden.ID)

	// More bodies in each other than a message may have.
	deep := &thing{}
	for range ua.MaxBinaryNestingDepth + 1 {
		deep = &thing{Inner: foreignThing(t, deep)}
	}
	require.ErrorIs(t, m.Received(receive(t, value(foreignThing(t, deep)))), ua.StatusBadEncodingLimitsExceeded)
}

// TestOwnNamespaces: the indexes of a structure with Namespaces are those of
// its own table (OPC 10000-5 §12.31).
func TestOwnNamespaces(t *testing.T) {
	m := New(theirs, ours)
	n := ua.NewNumericNodeID(1, 70005)
	for _, tc := range []struct {
		with, without any
	}{
		{&ua.DataSetMetaDataType{Namespaces: []string{"urn:a"}, Fields: []*ua.FieldMetaData{{DataType: n}}}, &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{DataType: n}}}},
		{&ua.UABinaryFileDataType{Namespaces: []string{"urn:a"}, Body: ua.MustVariant(n)}, &ua.UABinaryFileDataType{Body: ua.MustVariant(n)}},
		{&ua.DataTypeSchemaHeader{Namespaces: []string{"urn:a"}, SimpleDataTypes: []*ua.SimpleTypeDescription{{DataTypeID: n}}}, &ua.DataTypeSchemaHeader{SimpleDataTypes: []*ua.SimpleTypeDescription{{DataTypeID: n}}}},
	} {
		dv := receive(t, value(ua.NewExtensionObject(tc.with)))
		before, err := ua.Encode(dv)
		require.NoError(t, err)
		require.NoError(t, m.Received(dv))
		after, err := ua.Encode(dv)
		require.NoError(t, err)
		require.Equal(t, before, after)

		dv = receive(t, value(ua.NewExtensionObject(tc.without)))
		require.NoError(t, m.Received(dv))
		after, err = ua.Encode(dv)
		require.NoError(t, err)
		mapped, err := ua.Encode(ua.NewNumericNodeID(2, 70005))
		require.NoError(t, err)
		require.True(t, bytes.Contains(after, mapped), "%T", tc.without)
	}
}

// TestSent: a copy has the indexes of the target table; the binary encoding
// has no other form for a namespace that the table does not have.
func TestSent(t *testing.T) {
	m := New(ours, theirs)
	v := value(ua.NewExtensionObject(&thing{ID: ua.NewNumericNodeID(2, 70005), Any: ua.MustVariant([]*ua.NodeID{ua.NewNumericNodeID(300, 1)}),
		Inner: ua.NewExtensionObject(&thing{Name: &ua.QualifiedName{NamespaceIndex: 2, Name: "n"}})}))
	before, err := ua.Encode(v)
	require.NoError(t, err)
	dv, err := m.Sent(v)
	require.NoError(t, err)
	after, err := ua.Encode(v)
	require.NoError(t, err)
	require.Equal(t, before, after)
	eo := dv.Value.Value().(*ua.ExtensionObject)
	require.Equal(t, uint16(1), eo.TypeID.NodeID.Namespace())
	x := eo.Value.(*thing)
	require.Equal(t, ua.NewNumericNodeID(1, 70005), x.ID)
	require.Equal(t, "ns=3;i=1", x.Any.Value().([]*ua.NodeID)[0].String())
	require.Equal(t, uint16(1), x.Inner.Value.(*thing).Name.NamespaceIndex)

	for _, v := range []*ua.DataValue{nil, {}, value("s"), value([]byte{1})} {
		got, err := m.Sent(v)
		require.NoError(t, err)
		require.Same(t, v, got)
	}
	uri := ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 1), "urn:me", 0)
	got, err := m.Sent(value(uri))
	require.NoError(t, err)
	require.Equal(t, uri, got.Value.Value())
	got, err = m.Sent(value(&ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(1, 1)}))
	require.NoError(t, err)
	require.Equal(t, uri, got.Value.Value(), "an ExpandedNodeId has another form")
	byURI := ua.NewExtensionObject(&thing{})
	byURI.TypeID = ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 5001), "urn:me", 0)
	_, err = m.Sent(value(byURI))
	require.NoError(t, err)

	for _, v := range []any{
		ua.NewNumericNodeID(1, 1), ua.NewNumericNodeID(999, 1),
		&ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(999, 1)}, &ua.QualifiedName{NamespaceIndex: 1, Name: "x"},
		[]*ua.NodeID{ua.NewNumericNodeID(1, 1)}, value(ua.NewNumericNodeID(1, 1)),
		&ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(1, 1)}, RawBody: []byte{1}},
		ua.NewExtensionObject(&thing{ID: ua.NewNumericNodeID(1, 1)}),
	} {
		_, err := m.Sent(value(v))
		require.ErrorIs(t, err, ErrNamespace, "%v", v)
	}
	_, err = m.Sent(value(&ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: thingID}, Value: make(chan int)}))
	require.Error(t, err)
	// One of a registered type that is not a value of it cannot be copied.
	_, err = m.Sent(value(&ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: thingID}, RawBody: []byte{1}}))
	require.Error(t, err)
}

// FuzzReceived maps arbitrary received values with arbitrary tables: it does
// not panic, and what it returns can be sent.
func FuzzReceived(f *testing.F) {
	for _, v := range []any{
		ua.NewNumericNodeID(1, 70005), &ua.QualifiedName{NamespaceIndex: 9, Name: "n"}, ua.NewExpandedNodeID(ua.NewNumericNodeID(2, 5), "", 1),
		[]*ua.Variant{ua.MustVariant(ua.NewStringNodeID(2, "x"))}, foreignThing(f, &thing{Inner: foreignThing(f, &thing{ID: ua.NewNumericNodeID(1, 5)})}),
		ua.NewExtensionObject(&ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{DataType: ua.NewNumericNodeID(1, 1)}}}),
	} {
		b, err := ua.Encode(value(v))
		require.NoError(f, err)
		f.Add(b, "urn:things", "urn:other")
	}
	f.Fuzz(func(t *testing.T, b []byte, a, c string) {
		buf := ua.NewBuffer(b)
		buf.KeepForeignTypes()
		dv := new(ua.DataValue)
		if buf.ReadStruct(dv); buf.Error() != nil {
			return
		}
		if New(Table([]string{a, c}), ours).Received(dv) != nil {
			return
		}
		if _, err := ua.Encode(dv); err != nil {
			t.Fatalf("%v of %x", err, b)
		}
		_, _ = New(ours, theirs).Sent(dv)
	})
}

// A copy has the indexes of the target table, or there is none.
func TestCopy(t *testing.T) {
	m := New(theirs, ours)
	x := &thing{ID: ua.NewNumericNodeID(1, 7), Name: &ua.QualifiedName{NamespaceIndex: 3, Name: "n"}, Bytes: []byte{1}}
	cp, err := Copy(m, x)
	require.NoError(t, err)
	require.Equal(t, "ns=2;i=7", cp.ID.String())
	require.Equal(t, uint16(300), cp.Name.NamespaceIndex)
	require.Equal(t, uint16(1), x.ID.Namespace())
	require.Equal(t, uint16(3), x.Name.NamespaceIndex)

	_, err = Copy(m, &thing{ID: ua.NewNumericNodeID(2, 7)})
	require.ErrorIs(t, err, ErrNamespace)
	_, err = Copy(m, &thing{Inner: &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewNumericExpandedNodeID(0, 424242), RawBody: []byte{1}}})
	require.ErrorIs(t, err, ErrNamespace)
	_, err = Copy(m, &thing{Inner: ua.NewExtensionObject(nil)})
	require.NoError(t, err)

	// Not encodable, and not decodable.
	_, err = Copy(m, &thing{Any: ua.MustVariant(&ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewNumericExpandedNodeID(0, 1), Value: make(chan int)})})
	require.Error(t, err)
	_, err = Copy(m, &badCopy{})
	require.ErrorIs(t, err, ua.StatusBadDecodingError)
}

// badCopy is a structure that is encoded but cannot be decoded.
type badCopy struct{}

func (*badCopy) Encode() ([]byte, error)    { return []byte{1}, nil }
func (*badCopy) Decode([]byte) (int, error) { return 0, ua.StatusBadDecodingError }

// Within sees every index of a value.
func TestWithin(t *testing.T) {
	require.True(t, Within(&thing{}, 1))
	for _, x := range []*thing{
		{ID: ua.NewNumericNodeID(3, 7)},
		{Name: &ua.QualifiedName{NamespaceIndex: 3}},
		{Any: ua.MustVariant([]*ua.NodeID{ua.NewNumericNodeID(0, 7), ua.NewNumericNodeID(3, 7)})},
		{Any: ua.MustVariant(ua.NewNumericExpandedNodeID(3, 7))},
		{Inner: &ua.ExtensionObject{TypeID: ua.NewNumericExpandedNodeID(3, 7)}},
		{Inner: ua.NewExtensionObject(&ua.AggregateFilter{AggregateType: ua.NewNumericNodeID(3, 7)})},
	} {
		require.True(t, Within(x, 4))
		require.False(t, Within(x, 3))
	}
	require.True(t, Within(&thing{Any: ua.MustVariant(ua.NewExpandedNodeID(ua.NewNumericNodeID(3, 7), "urn:x", 0))}, 1))
}
