// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/base64"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/stretchr/testify/require"
)

// tidShape is registered with its Default Binary encoding only, without a
// DataTypeInfo.
type tidShape struct{ A int32 }

func (*tidShape) shape() {}

var (
	tidShapeType     = NewNumericNodeID(5, 61000)
	tidShapeEncoding = NewNumericNodeID(5, 61001)
)

func init() { RegisterExtensionObject(tidShapeEncoding, new(tidShape)) }

// tidEncodings are the HasEncoding References {DataType, Default Binary, Default
// XML} of a test.
type tidEncodings [][3]*NodeID

func (e tidEncodings) DataTypeOf(encodingID *NodeID) *NodeID {
	for _, x := range e {
		if encodingID.Equal(x[1]) || encodingID.Equal(x[2]) {
			return x[0]
		}
	}
	return nil
}

func (e tidEncodings) EncodingOf(dataTypeID *NodeID, mask byte) *NodeID {
	for _, x := range e {
		if dataTypeID.Equal(x[0]) {
			return x[mask]
		}
	}
	return nil
}

func tidJSON(t *testing.T, v any, opts ...CodecOption) string {
	t.Helper()
	b, err := EncodeJSON(v, opts...)
	require.NoError(t, err)
	return string(b)
}

// OPC 10000-6 §5.4.2.16 Table 40: "UaTypeId [...] is the NodeId of a DataType
// Node". A DynamicStructure is written in UA Binary.
func TestJSONTypeIDDynamic(t *testing.T) {
	s := dynSet(t)
	v, err := s.New(dynID(dtType2))
	require.NoError(t, err)
	v.Fields = []any{int32(1), int32(2)}
	eo := NewExtensionObject(v)
	require.Equal(t, "ns=2;i=151", eo.TypeID.NodeID.String())

	const body = `"UaEncoding":1,"UaBody":"AQAAAAIAAAA="}`
	const doc = `{"UaTypeId":"ns=2;i=150",` + body
	require.Equal(t, doc, tidJSON(t, eo))
	require.Equal(t, doc, tidJSON(t, eo, WithJSONForm(JSONVerbose)))
	require.Equal(t, `{"UaType":22,"Value":`+doc+`}`, tidJSON(t, MustVariant(eo)))
	require.Equal(t, `{"UaTypeId":"nsu=urn:b;i=150",`+body, tidJSON(t, eo, WithNamespaceArray([]string{namespaceUA, "urn:a", "urn:b"})))
	// The 1.04 form has the encoding (Annex H).
	require.Equal(t, `{"TypeId":{"Id":151,"Namespace":2},"Encoding":1,"Body":"AQAAAAIAAAA="}`, tidJSON(t, eo, WithJSONForm(JSONLegacyReversible)))

	// And back, also the form of releases before v1.43.0, which had the encoding.
	for _, d := range []string{
		doc, `{"UaTypeId":"ns=2;i=151",` + body,
		`{"UaTypeId":"ns=2;i=150","A":1,"B":2}`, `{"UaTypeId":"ns=2;i=151","A":1,"B":2}`,
	} {
		var back ExtensionObject
		require.NoError(t, DecodeJSON([]byte(d), &back, withSet(s)), d)
		require.Equal(t, "ns=2;i=151", back.TypeID.NodeID.String())
		require.NoError(t, s.DecodeExtensionObject(&back))
		require.Equal(t, v.Fields, back.Value.(*DynamicStructure).Fields)
	}
}

// Table 40, UaEncoding and UaBody: "A ByteString containing an UA Binary or UA XML
// encoded Structure", with the UaTypeId of the DataType also then.
func TestJSONTypeIDEncodedBody(t *testing.T) {
	dt, bin, xml := dynID(900), dynID(901), dynID(902)
	enc := WithDataTypeEncodings(tidEncodings{{dt, bin, xml}})
	body := XMLElement("<T><A>1</A></T>")
	xml64 := base64.StdEncoding.EncodeToString([]byte(body))
	for _, tt := range []struct {
		name        string
		eo          *ExtensionObject
		doc, legacy string
	}{
		{"UA Binary", &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: bin}, RawBody: []byte{1, 2, 3}},
			`{"UaTypeId":"ns=2;i=900","UaEncoding":1,"UaBody":"AQID"}`, `{"TypeId":{"Id":901,"Namespace":2},"Encoding":1,"Body":"AQID"}`},
		{"UA XML", &ExtensionObject{EncodingMask: ExtensionObjectXML, TypeID: &ExpandedNodeID{NodeID: xml}, Value: &body},
			`{"UaTypeId":"ns=2;i=900","UaEncoding":2,"UaBody":"` + xml64 + `"}`, ``},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, form := range []JSONForm{JSONCompact, JSONVerbose} {
				require.Equal(t, tt.doc, tidJSON(t, tt.eo, enc, WithJSONForm(form)))
			}
			var back ExtensionObject
			require.NoError(t, DecodeJSON([]byte(tt.doc), &back, enc))
			require.Equal(t, tt.eo.TypeID.NodeID.String(), back.TypeID.NodeID.String())
			require.Equal(t, tidJSON(t, tt.eo, enc), tidJSON(t, &back, enc))
			// What is in UA Binary is the same as before.
			want, err := tt.eo.Encode()
			require.NoError(t, err)
			got, err := back.Encode()
			require.NoError(t, err)
			require.Equal(t, want, got)

			// 1.04 (Annex H): the encoding, and the text of the XML.
			legacy := tidJSON(t, tt.eo, enc, WithJSONForm(JSONLegacyReversible))
			if tt.legacy != "" {
				require.Equal(t, tt.legacy, legacy)
			} else {
				require.Contains(t, legacy, `"Id":902`)
				require.NotContains(t, legacy, xml64)
			}
			require.NoError(t, DecodeJSON([]byte(legacy), &back, enc))
			require.Equal(t, tt.eo.TypeID.NodeID.String(), back.TypeID.NodeID.String())

			// Without the encodings the DataType is the TypeId.
			require.NoError(t, DecodeJSON([]byte(tt.doc), &back))
			require.Equal(t, dt.String(), back.TypeID.NodeID.String())
		})
	}

	// The text of an XML body, and the encoding as UaTypeId, as releases before
	// v1.43.0 wrote them.
	for _, doc := range []string{
		`{"UaTypeId":"ns=2;i=902","UaEncoding":2,"UaBody":"<T><A>1</A></T>"}`,
		`{"UaTypeId":"ns=2;i=900","UaEncoding":2,"UaBody":" \n<T><A>1</A></T>"}`,
	} {
		var eo ExtensionObject
		require.NoError(t, DecodeJSON([]byte(doc), &eo, enc), doc)
		require.Equal(t, xml.String(), eo.TypeID.NodeID.String())
		require.Contains(t, string(*eo.Value.(*XMLElement)), string(body))
	}
	var eo ExtensionObject
	require.NoError(t, DecodeJSON([]byte(`{"UaTypeId":"ns=2;i=901","UaEncoding":1,"UaBody":"AQID"}`), &eo, enc))
	require.Equal(t, bin.String(), eo.TypeID.NodeID.String())
	// The text is no XML, or not base64.
	for _, doc := range []string{
		`{"UaTypeId":"ns=2;i=900","UaEncoding":2,"UaBody":"x*"}`,
		`{"UaTypeId":"ns=2;i=900","UaEncoding":2,"UaBody":1}`,
		`{"UaTypeId":"ns=2;i=900","UaEncoding":1,"UaBody":"<T/>"}`,
	} {
		require.ErrorIs(t, DecodeJSON([]byte(doc), &eo, enc), StatusBadDecodingError, doc)
	}
}

// The types with a Go type need no encodings.
func TestJSONTypeIDRegistered(t *testing.T) {
	const euType, euBinary, euXML = id.EUInformation, id.EUInformationEncodingDefaultBinary, id.EUInformationEncodingDefaultXML
	body := XMLElement("<EUInformation/>")
	xml := &ExtensionObject{EncodingMask: ExtensionObjectXML, TypeID: &ExpandedNodeID{NodeID: ns0(euXML)}, Value: &body}
	doc := tidJSON(t, xml)
	require.Contains(t, doc, `{"UaTypeId":"i=887","UaEncoding":2,`)
	var back ExtensionObject
	require.NoError(t, DecodeJSON([]byte(doc), &back))
	require.True(t, ns0(euXML).Equal(back.TypeID.NodeID))

	raw, err := Encode(&EUInformation{UnitID: 4})
	require.NoError(t, err)
	bin := &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: ns0(euBinary)}, RawBody: raw}
	doc = tidJSON(t, bin)
	require.Contains(t, doc, `{"UaTypeId":"i=887",`)
	for _, n := range []*NodeID{ns0(euType), ns0(euBinary)} {
		d := `{"UaTypeId":"` + n.String() + `","UaEncoding":1,"UaBody":"` + base64.StdEncoding.EncodeToString(raw) + `"}`
		require.NoError(t, DecodeJSON([]byte(d), &back), d)
		require.Equal(t, int32(4), back.Value.(*EUInformation).UnitID)
		require.True(t, ns0(euBinary).Equal(back.TypeID.NodeID))
	}
	// An empty body that is not one of the type keeps the encoding.
	require.NoError(t, DecodeJSON([]byte(`{"UaTypeId":"i=887","UaEncoding":1,"UaBody":""}`), &back))
	require.Nil(t, back.Value)
	require.True(t, ns0(euBinary).Equal(back.TypeID.NodeID))
	// A type without a binary encoding keeps its DataType.
	require.NoError(t, DecodeJSON([]byte(`{"UaTypeId":"i=19312","UaEncoding":1,"UaBody":""}`), &back))
	require.Nil(t, back.Value)
	require.True(t, ns0(id.JSONDataSetMessage).Equal(back.TypeID.NodeID))
}

// A Go type registered with its encoding only.
func TestJSONTypeIDEncodingOnly(t *testing.T) {
	eo := NewExtensionObject(&tidShape{A: 7})
	const byType, byEncoding = `{"UaTypeId":"ns=5;i=61000","A":7}`, `{"UaTypeId":"ns=5;i=61001","A":7}`
	enc := WithDataTypeEncodings(tidEncodings{{tidShapeType, tidShapeEncoding}})
	require.Equal(t, byType, tidJSON(t, eo, enc))
	require.Equal(t, byEncoding, tidJSON(t, eo)) // the DataType is not known

	set := NewDynamicTypes()
	require.NoError(t, set.Add(&DynamicType{DataTypeID: tidShapeType, Name: "Shape", Definition: &StructureDefinition{
		DefaultEncodingID: tidShapeEncoding, Fields: []*StructureField{dynField("A", ns0(id.Int32), -1)}}}))
	for _, opt := range []CodecOption{enc, withSet(set)} {
		for _, doc := range []string{byType, byEncoding, `{"UaTypeId":"ns=5;i=61000","UaEncoding":1,"UaBody":"BwAAAA=="}`} {
			var back ExtensionObject
			require.NoError(t, DecodeJSON([]byte(doc), &back, opt), doc)
			require.Equal(t, &tidShape{A: 7}, back.Value, doc)
			require.Equal(t, tidShapeEncoding.String(), back.TypeID.NodeID.String())
		}
	}
	var back ExtensionObject
	require.Error(t, DecodeJSON([]byte(byType), &back))
	require.NoError(t, DecodeJSON([]byte(byEncoding), &back))

	// In a field that takes subtypes (§5.1.7).
	var h stHolder
	require.NoError(t, DecodeJSON([]byte(`{"Shape":`+byType+`}`), &h, enc))
	require.Equal(t, &tidShape{A: 7}, h.Shape)
	h = stHolder{}
	require.Error(t, DecodeJSON([]byte(`{"Shape":`+byType+`}`), &h))
	require.Error(t, DecodeJSON([]byte(`{"Shape":{"UaTypeId":"nsu=urn:nowhere;i=1"}}`), &h, enc))
}

// TypeIds that name no DataType stay what they are.
func TestJSONTypeIDUnknown(t *testing.T) {
	null := tidEncodings{{NewTwoByteNodeID(0), dynID(901), nil}, {dynID(910), NewTwoByteNodeID(0), NewTwoByteNodeID(0)}}
	for _, opts := range [][]CodecOption{nil, {WithDataTypeEncodings(nil)}, {WithDataTypeEncodings(tidEncodings{})}, {WithDataTypeEncodings(null)}} {
		for _, tt := range []struct {
			id  *ExpandedNodeID
			doc string
		}{
			{&ExpandedNodeID{NodeID: dynID(901)}, `{"UaTypeId":"ns=2;i=901","UaEncoding":1,"UaBody":"AQ=="}`},
			{&ExpandedNodeID{NodeID: dynID(910)}, `{"UaTypeId":"ns=2;i=910","UaEncoding":1,"UaBody":"AQ=="}`},
			// A namespace that is not in the array, and no NodeId.
			{&ExpandedNodeID{NodeID: ns0(901), NamespaceURI: "urn:x"}, `{"UaTypeId":"nsu=urn:x;i=901","UaEncoding":1,"UaBody":"AQ=="}`},
			{&ExpandedNodeID{NamespaceURI: "urn:x"}, ``},
		} {
			eo := &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: tt.id, RawBody: []byte{1}}
			b, err := EncodeJSON(eo, opts...)
			if tt.doc == "" {
				continue // what it is written as does not matter here
			}
			require.NoError(t, err)
			require.Equal(t, tt.doc, string(b))
			if tt.id.NamespaceURI == "" {
				var back ExtensionObject
				require.NoError(t, DecodeJSON(b, &back, opts...))
				require.Equal(t, tt.id.NodeID.String(), back.TypeID.NodeID.String())
			}
		}
	}
}

// The TypeId of a body that a JSON decoder without the DataType kept is the
// DataType.
func TestDynamicDecodeDataTypeID(t *testing.T) {
	s := dynSetJSON(t)
	var eo ExtensionObject
	require.NoError(t, DecodeJSON([]byte(`{"UaTypeId":"ns=2;i=150","UaEncoding":1,"UaBody":"AQAAAAIAAAA="}`), &eo))
	require.Equal(t, dynID(dtType2).String(), eo.TypeID.NodeID.String())
	require.NoError(t, s.DecodeExtensionObject(&eo))
	require.Equal(t, dynID(dtType2+1).String(), eo.TypeID.NodeID.String())
	require.Equal(t, []any{int32(1), int32(2)}, eo.Value.(*DynamicStructure).Fields)
	// Without an encoding it stays.
	eo = ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: dynID(320)}, RawBody: []byte{1}}
	require.ErrorIs(t, s.DecodeExtensionObject(&eo), StatusBadDataTypeIDUnknown)
	require.Equal(t, dynID(320).String(), eo.TypeID.NodeID.String())
}

// OPC 10000-6 §5.3.1.16: "The TypeId should be the NodeId for the DataTypeEncoding
// Node. The NodeId of DataType Node may also be used when the body is encoded with
// the XML encoding".
func TestXMLTypeID(t *testing.T) {
	b, err := EncodeXML(NewExtensionObject(&EUInformation{UnitID: 4}))
	require.NoError(t, err)
	require.Contains(t, string(b), "<Identifier>i="+ns0(id.EUInformationEncodingDefaultXML).String()[2:]+"</Identifier>")
	for _, n := range []*NodeID{ns0(id.EUInformation), ns0(id.EUInformationEncodingDefaultXML)} {
		var eo ExtensionObject
		doc := `<ExtensionObject><TypeId><Identifier>` + n.String() + `</Identifier></TypeId><Body><EUInformation><UnitId>4</UnitId></EUInformation></Body></ExtensionObject>`
		require.NoError(t, DecodeXML([]byte(doc), &eo), doc)
		require.Equal(t, int32(4), eo.Value.(*EUInformation).UnitID)
	}
	// A ByteString body has the Default Binary encoding.
	s := dynSet(t)
	v, err := s.New(dynID(dtType2))
	require.NoError(t, err)
	b, err = EncodeXML(NewExtensionObject(v))
	require.NoError(t, err)
	require.Contains(t, string(b), "<Identifier>ns=2;i=151</Identifier>")
	require.Contains(t, string(b), "<ByteString>AAAAAAAAAAA=</ByteString>")
}
