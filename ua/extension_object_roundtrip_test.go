// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
)

// rtNoFields is a registered structure without fields.
type rtNoFields struct{}

func init() {
	RegisterExtensionObject(NewNumericNodeID(91, 1), new(rtNoFields))
	RegisterDataTypeInfo(new(rtNoFields), DataTypeInfo{DataTypeID: NewNumericNodeID(91, 2)})
}

// The TypeIds of the wire tests.
var (
	rtUnknown  = []byte{0x02, 0x07, 0x00, 0xf0, 0xff, 0xff, 0xff}           // ns=7;i=4294967280
	rtString   = []byte{0x03, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 'a', 'b'} // ns=5;s=ab
	rtKnown    = []byte{0x01, 0x00, 0x41, 0x01}                             // i=321, AnonymousIdentityToken
	rtFieldles = []byte{0x02, 0x5b, 0x00, 0x01, 0x00, 0x00, 0x00}           // ns=91;i=1, rtNoFields
	// i=321 of the namespace "urn:x", and of the server 3: no types of
	// this server.
	rtURI    = append([]byte{0x81, 0x00, 0x41, 0x01, 0x05, 0x00, 0x00, 0x00}, "urn:x"...)
	rtServer = []byte{0x41, 0x00, 0x41, 0x01, 0x03, 0x00, 0x00, 0x00}
	// i=321 of namespace 0 by its URI.
	rtURI0 = append([]byte{0x81, 0x00, 0x41, 0x01, 0x1c, 0x00, 0x00, 0x00}, namespaceUA...)
)

// rtWire returns the bytes of an ExtensionObject; a nil body has the null
// length.
func rtWire(typeID []byte, mask byte, body []byte) []byte {
	b := append(append([]byte{}, typeID...), mask)
	if mask == ExtensionObjectEmpty {
		return b
	}
	if body == nil {
		return append(b, 0xff, 0xff, 0xff, 0xff)
	}
	return append(binary.LittleEndian.AppendUint32(b, uint32(len(body))), body...)
}

// rtCase is an object on the wire and what Decode makes of it.
type rtCase struct {
	name  string
	wire  []byte
	mask  uint8
	value any
	raw   []byte
}

func rtXML(s string) *XMLElement { x := XMLElement(s); return &x }

func rtCases() []rtCase {
	body := []byte{0xaa, 0x00, 0xbb}
	policy := []byte{0x01, 0x00, 0x00, 0x00, 'p'}
	return []rtCase{
		{name: "null", wire: rtWire([]byte{0, 0}, 0, nil)},
		{name: "unknown, no body", wire: rtWire(rtUnknown, 0, nil)},
		{name: "unknown, null length", wire: rtWire(rtUnknown, 1, nil), mask: 1},
		{name: "unknown, zero length", wire: rtWire(rtUnknown, 1, []byte{}), mask: 1, raw: []byte{}},
		{name: "unknown, body", wire: rtWire(rtUnknown, 1, body), mask: 1, raw: body},
		{name: "unknown String id, body", wire: rtWire(rtString, 1, body), mask: 1, raw: body},
		{name: "null type, body", wire: rtWire([]byte{0, 0}, 1, body), mask: 1, raw: body},
		{name: "unknown, body of one NUL", wire: rtWire(rtUnknown, 1, []byte{0}), mask: 1, raw: []byte{0}},

		{name: "known, no body", wire: rtWire(rtKnown, 0, nil)},
		{name: "known, null length", wire: rtWire(rtKnown, 1, nil), mask: 1},
		{name: "known, zero length", wire: rtWire(rtKnown, 1, []byte{}), mask: 1, raw: []byte{}},
		{name: "known, body", wire: rtWire(rtKnown, 1, policy), mask: 1, value: &AnonymousIdentityToken{PolicyID: "p"}},
		{name: "known without fields, no body", wire: rtWire(rtFieldles, 0, nil)},
		{name: "known without fields, null length", wire: rtWire(rtFieldles, 1, nil), mask: 1},
		{name: "known without fields, zero length", wire: rtWire(rtFieldles, 1, []byte{}), mask: 1, value: &rtNoFields{}},

		{name: "XML, null length", wire: rtWire(rtUnknown, 2, nil), mask: 2},
		{name: "XML, zero length", wire: rtWire(rtUnknown, 2, []byte{}), mask: 2, value: rtXML("")},
		{name: "XML, body", wire: rtWire(rtUnknown, 2, []byte("<a>Hot水</a>")), mask: 2, value: rtXML("<a>Hot水</a>")},
		{name: "XML, short body", wire: rtWire(rtUnknown, 2, []byte("<")), mask: 2, value: rtXML("<")},
		{name: "XML, not well-formed", wire: rtWire(rtUnknown, 2, []byte("<a\xff\x00")), mask: 2, value: rtXML("<a\xff\x00")},
		{name: "XML, type with a Go type", wire: rtWire(rtKnown, 2, []byte("<a/>")), mask: 2, value: rtXML("<a/>")},

		{name: "namespace URI, no body", wire: rtWire(rtURI, 0, nil)},
		{name: "namespace URI, body", wire: rtWire(rtURI, 1, policy), mask: 1, raw: policy},
		{name: "namespace URI, XML", wire: rtWire(rtURI, 2, []byte("<a/>")), mask: 2, value: rtXML("<a/>")},
		{name: "server index, body", wire: rtWire(rtServer, 1, policy), mask: 1, raw: policy},
		{name: "namespace 0 by its URI, body", wire: rtWire(rtURI0, 1, policy), mask: 1, value: &AnonymousIdentityToken{PolicyID: "p"}},
	}
}

// TestExtensionObject_WireRoundTrip: what Decode reads, Encode writes back
// byte for byte, in every state an object has on the wire, alone and in
// the values that hold one.
func TestExtensionObject_WireRoundTrip(t *testing.T) {
	for _, c := range rtCases() {
		t.Run(c.name, func(t *testing.T) {
			in := append(bytes.Clone(c.wire), 0xee) // and the stream goes on
			// A used object holds nothing of its previous value.
			eo := &ExtensionObject{EncodingMask: 1, Value: 1, RawBody: []byte{9}}
			n, err := eo.Decode(in)
			require.NoError(t, err)
			require.Equal(t, len(c.wire), n)
			require.Equal(t, c.mask, eo.EncodingMask)
			require.Equal(t, c.value, eo.Value)
			require.Equal(t, c.raw, eo.RawBody)

			// The body is a copy.
			for i := len(c.wire) - len(c.raw); i < len(in); i++ {
				in[i] = 0xdd
			}
			out, err := eo.Encode()
			require.NoError(t, err)
			require.Equal(t, c.wire, out)
			out, err = Encode(eo)
			require.NoError(t, err)
			require.Equal(t, c.wire, out)
			// So are the bytes Encode returns.
			clear(out)
			out, err = eo.Encode()
			require.NoError(t, err)
			require.Equal(t, c.wire, out)
		})
	}

	// One of each, in an array of a Variant of a DataValue, in structures
	// and in an ExtensionObject in an ExtensionObject.
	var arr []byte
	for _, c := range rtCases() {
		arr = append(arr, c.wire...)
	}
	variant := binary.LittleEndian.AppendUint32([]byte{byte(TypeIDExtensionObject) | VariantArrayValues}, uint32(len(rtCases())))
	variant = append(variant, arr...)
	dv := append([]byte{DataValueValue}, variant...)
	same := func(t *testing.T, b []byte, v any) {
		t.Helper()
		n, err := Decode(b, v)
		require.NoError(t, err)
		require.Equal(t, len(b), n)
		out, err := Encode(v)
		require.NoError(t, err)
		require.Equal(t, b, out)
	}
	t.Run("Variant array in a DataValue", func(t *testing.T) { same(t, dv, new(DataValue)) })
	for _, c := range rtCases() {
		t.Run("Variant/"+c.name, func(t *testing.T) {
			same(t, append([]byte{byte(TypeIDExtensionObject)}, c.wire...), new(Variant))
		})
		t.Run("structure/"+c.name, func(t *testing.T) {
			s := &RequestHeader{AuthenticationToken: NewTwoByteNodeID(0), AdditionalHeader: new(ExtensionObject)}
			_, err := s.AdditionalHeader.Decode(c.wire)
			require.NoError(t, err)
			b, err := Encode(s)
			require.NoError(t, err)
			require.True(t, bytes.HasSuffix(b, c.wire))
			same(t, b, new(RequestHeader))
		})
		t.Run("nested/"+c.name, func(t *testing.T) {
			// A HistoryEvent: the event fields of a history read.
			inner, err := Encode(&HistoryEvent{Events: []*HistoryEventFieldList{{EventFields: []*Variant{MustVariant(decodedEO(t, c.wire))}}}})
			require.NoError(t, err)
			require.Contains(t, string(inner), string(c.wire))
			same(t, rtWire([]byte{0x02, 0x00, 0x00, byte(id.HistoryEventEncodingDefaultBinary & 0xff), byte(id.HistoryEventEncodingDefaultBinary >> 8), 0, 0}, 1, inner), new(ExtensionObject))
		})
	}
}

func decodedEO(t *testing.T, b []byte) *ExtensionObject {
	t.Helper()
	eo := new(ExtensionObject)
	_, err := eo.Decode(b)
	require.NoError(t, err)
	return eo
}

// TestExtensionObject_EncodePrecedence: what Encode writes of an object a
// program made.
func TestExtensionObject_EncodePrecedence(t *testing.T) {
	typ := NewNumericExpandedNodeID(7, 0xfffffff0)
	var none *XMLElement
	for name, c := range map[string]struct {
		eo   *ExtensionObject
		want []byte
	}{
		"Value wins":                   {&ExtensionObject{EncodingMask: 1, TypeID: typ, Value: []byte{1}, RawBody: []byte{2}}, rtWire(rtUnknown, 1, []byte{1})},
		"structure Value wins":         {&ExtensionObject{EncodingMask: 1, TypeID: typ, Value: &AnonymousIdentityToken{PolicyID: "p"}, RawBody: []byte{2}}, rtWire(rtUnknown, 1, []byte{1, 0, 0, 0, 'p'})},
		"a nil []byte Value is empty":  {&ExtensionObject{EncodingMask: 1, TypeID: typ, Value: []byte(nil), RawBody: []byte{2}}, rtWire(rtUnknown, 1, []byte{})},
		"no body":                      {&ExtensionObject{TypeID: typ, RawBody: []byte{2}, Value: []byte{1}}, rtWire(rtUnknown, 0, nil)},
		"[]byte as XML":                {&ExtensionObject{EncodingMask: 2, TypeID: typ, Value: []byte("<a/>")}, rtWire(rtUnknown, 2, []byte("<a/>"))},
		"RawBody as XML":               {&ExtensionObject{EncodingMask: 2, TypeID: typ, RawBody: []byte("<a/>")}, rtWire(rtUnknown, 2, []byte("<a/>"))},
		"XMLElement":                   {&ExtensionObject{EncodingMask: 2, TypeID: typ, Value: XMLElement("<a/>")}, rtWire(rtUnknown, 2, []byte("<a/>"))},
		"nil *XMLElement":              {&ExtensionObject{EncodingMask: 2, TypeID: typ, Value: none}, rtWire(rtUnknown, 2, nil)},
		"undefined encoding, no Value": {&ExtensionObject{EncodingMask: 9, TypeID: typ, RawBody: []byte{1}}, rtWire(rtUnknown, 0, nil)},
		"zero":                         {&ExtensionObject{}, []byte{0, 0, 0}},
		"nil":                          {nil, []byte{0, 0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := c.eo.Encode()
			require.NoError(t, err)
			require.Equal(t, c.want, b)
		})
	}

	// Only the zero object is the null one: what has something to encode
	// and no TypeID is an error, as before.
	for name, eo := range map[string]*ExtensionObject{
		"Value":   {Value: int32(1)},
		"RawBody": {RawBody: []byte{}},
		"mask":    {EncodingMask: ExtensionObjectBinary},
	} {
		_, err := eo.Encode()
		require.ErrorIs(t, err, errors.ErrInvalidNodeID, name)
	}

	eo := NewExtensionObject(XMLElement("<a/>"))
	require.Equal(t, uint8(ExtensionObjectXML), eo.EncodingMask)
}

// TestExtensionObject_XMLBodyOfOldForm: the form releases before v1.43.0
// wrote, a second length in the body, is no XML; the bytes are kept.
func TestExtensionObject_XMLBodyOfOldForm(t *testing.T) {
	b := rtWire(rtUnknown, 2, append([]byte{4, 0, 0, 0}, "<a/>"...))
	eo := decodedEO(t, b)
	require.Equal(t, rtXML("\x04\x00\x00\x00<a/>"), eo.Value)
	out, err := eo.Encode()
	require.NoError(t, err)
	require.Equal(t, b, out)
}

// TestExtensionObject_TrailingBytes pins what Decode does with the bytes
// after the structure in the body of a registered type: they are skipped,
// and not kept. OPC 10000-6 §5.2.2.15 does not say what a decoder does with
// them.
func TestExtensionObject_TrailingBytes(t *testing.T) {
	policy := []byte{0x01, 0x00, 0x00, 0x00, 'p'}
	b := rtWire(rtKnown, 1, append(bytes.Clone(policy), 0xaa, 0xbb))
	eo := new(ExtensionObject)
	n, err := eo.Decode(append(bytes.Clone(b), 0xee))
	require.NoError(t, err)
	require.Equal(t, len(b), n)
	require.Equal(t, &AnonymousIdentityToken{PolicyID: "p"}, eo.Value)
	out, err := eo.Encode()
	require.NoError(t, err)
	require.Equal(t, rtWire(rtKnown, 1, policy), out)
}

// TestExtensionObject_JSONXMLRoundTrip: the JSON and the XML DataEncoding
// keep the TypeId and the body of an opaque object, whether it comes from
// the binary decoder (RawBody) or from a program ([]byte Value). What they
// cannot represent is the binary form given here.
func TestExtensionObject_JSONXMLRoundTrip(t *testing.T) {
	zero := rtWire(rtUnknown, 1, []byte{})
	for _, c := range []struct {
		wire, json, xml []byte // json and xml nil: as wire
		jsonDoc, xmlDoc string
	}{
		{wire: []byte{0, 0, 0}, jsonDoc: `null`, xmlDoc: `<ExtensionObject></ExtensionObject>`},
		// JSON has no object with a TypeId and no body.
		{wire: rtWire(rtUnknown, 0, nil), json: []byte{0, 0, 0}, jsonDoc: `null`,
			xmlDoc: `<ExtensionObject><TypeId><Identifier>ns=7;i=4294967280</Identifier></TypeId></ExtensionObject>`},
		// Null and empty are the same (§5.1.11).
		{wire: rtWire(rtUnknown, 1, nil), json: zero, xml: zero, jsonDoc: `{"UaTypeId":"ns=7;i=4294967280","UaEncoding":1,"UaBody":""}`,
			xmlDoc: `<ExtensionObject><TypeId><Identifier>ns=7;i=4294967280</Identifier></TypeId><Body><ByteString></ByteString></Body></ExtensionObject>`},
		{wire: zero, jsonDoc: `{"UaTypeId":"ns=7;i=4294967280","UaEncoding":1,"UaBody":""}`,
			xmlDoc: `<ExtensionObject><TypeId><Identifier>ns=7;i=4294967280</Identifier></TypeId><Body><ByteString></ByteString></Body></ExtensionObject>`},
		{wire: rtWire(rtUnknown, 1, []byte{1, 2}), jsonDoc: `{"UaTypeId":"ns=7;i=4294967280","UaEncoding":1,"UaBody":"AQI="}`,
			xmlDoc: `<ExtensionObject><TypeId><Identifier>ns=7;i=4294967280</Identifier></TypeId><Body><ByteString>AQI=</ByteString></Body></ExtensionObject>`},
		// A known type, an empty body that is none of its type.
		{wire: rtWire(rtKnown, 1, []byte{}), jsonDoc: `{"UaTypeId":"i=319","UaEncoding":1,"UaBody":""}`,
			xmlDoc: `<ExtensionObject><TypeId><Identifier>i=321</Identifier></TypeId><Body><ByteString></ByteString></Body></ExtensionObject>`},
		{wire: rtWire(rtUnknown, 2, []byte("<a>1</a>")), jsonDoc: `{"UaTypeId":"ns=7;i=4294967280","UaEncoding":2,"UaBody":"PGE+MTwvYT4="}`,
			xmlDoc: `<ExtensionObject><TypeId><Identifier>ns=7;i=4294967280</Identifier></TypeId><Body><a>1</a></Body></ExtensionObject>`},
		// An empty Body is no body in XML.
		{wire: rtWire(rtUnknown, 2, []byte{}), xml: rtWire(rtUnknown, 0, nil), jsonDoc: `{"UaTypeId":"ns=7;i=4294967280","UaEncoding":2,"UaBody":""}`,
			xmlDoc: `<ExtensionObject><TypeId><Identifier>ns=7;i=4294967280</Identifier></TypeId></ExtensionObject>`},
		// A TypeId is a NodeId there; a URI that has no index makes it a
		// String NodeId (§5.4.2.10), never the i=321 of namespace 0.
		{wire: rtWire(rtURI, 1, []byte{1}), json: rtWire(append([]byte{0x03, 0, 0, 15, 0, 0, 0}, "nsu=urn:x;i=321"...), 1, []byte{1}),
			xml:     rtWire(append([]byte{0x03, 0, 0, 15, 0, 0, 0}, "nsu=urn:x;i=321"...), 1, []byte{1}),
			jsonDoc: `{"UaTypeId":"nsu=urn:x;i=321","UaEncoding":1,"UaBody":"AQ=="}`,
			xmlDoc:  `<ExtensionObject><TypeId><Identifier>nsu=urn:x;i=321</Identifier></TypeId><Body><ByteString>AQ==</ByteString></Body></ExtensionObject>`},
	} {
		t.Run(c.jsonDoc, func(t *testing.T) {
			want := func(b []byte) []byte {
				if b == nil {
					return c.wire
				}
				return b
			}
			eo := decodedEO(t, c.wire)
			doc, err := EncodeJSON(eo)
			require.NoError(t, err)
			require.Equal(t, c.jsonDoc, string(doc))
			back := NewExtensionObject(nil)
			require.NoError(t, DecodeJSON(doc, &back))
			got, err := back.Encode()
			require.NoError(t, err)
			require.Equal(t, want(c.json), got)

			doc, err = EncodeXML(eo, WithoutXMLNamespace())
			require.NoError(t, err)
			require.Equal(t, c.xmlDoc, string(doc))
			back = new(ExtensionObject)
			require.NoError(t, DecodeXML(doc, back))
			got, err = back.Encode()
			require.NoError(t, err)
			require.Equal(t, want(c.xml), got)
		})
	}

	// A type with a DataType and no XML encoding is named by its DataType.
	nf, err := EncodeXML(NewExtensionObject(&rtNoFields{}), WithoutXMLNamespace())
	require.NoError(t, err)
	require.Equal(t, `<ExtensionObject><TypeId><Identifier>ns=91;i=2</Identifier></TypeId><Body><rtNoFields></rtNoFields></Body></ExtensionObject>`, string(nf))
	nfBack := new(ExtensionObject)
	require.NoError(t, DecodeXML(nf, nfBack))
	require.Equal(t, &rtNoFields{}, nfBack.Value)

	// The 1.04 JSON form, and a field of a structure: an opaque object is
	// not the default value that the compact form leaves out.
	eo := decodedEO(t, rtWire(rtUnknown, 1, []byte{1, 2}))
	doc, err := EncodeJSON(eo, WithJSONForm(JSONLegacyReversible))
	require.NoError(t, err)
	require.Equal(t, `{"TypeId":{"Id":4294967280,"Namespace":7},"Encoding":1,"Body":"AQI="}`, string(doc))
	back := new(ExtensionObject)
	require.NoError(t, DecodeJSON(doc, back))
	got, err := back.Encode()
	require.NoError(t, err)
	require.Equal(t, rtWire(rtUnknown, 1, []byte{1, 2}), got)

	doc, err = EncodeJSON(&RequestHeader{AdditionalHeader: eo})
	require.NoError(t, err)
	var h RequestHeader
	require.NoError(t, DecodeJSON(doc, &h))
	got, err = h.AdditionalHeader.Encode()
	require.NoError(t, err)
	require.Equal(t, rtWire(rtUnknown, 1, []byte{1, 2}), got)

	// No TypeID: the null NodeId.
	doc, err = EncodeJSON(&ExtensionObject{EncodingMask: 1, RawBody: []byte{1}})
	require.NoError(t, err)
	require.Equal(t, `{"UaTypeId":"i=0","UaEncoding":1,"UaBody":"AQ=="}`, string(doc))
	doc, err = EncodeXML(&ExtensionObject{EncodingMask: 1, RawBody: []byte{1}}, WithoutXMLNamespace())
	require.NoError(t, err)
	require.Equal(t, `<ExtensionObject><TypeId><Identifier>i=0</Identifier></TypeId><Body><ByteString>AQ==</ByteString></Body></ExtensionObject>`, string(doc))
}

// TestDynamicTypes_ForeignTypeID: a TypeId of another namespace table is
// no key for the DataTypes of the set.
func TestDynamicTypes_ForeignTypeID(t *testing.T) {
	s := NewDynamicTypes()
	eo := decodedEO(t, rtWire(rtURI, 1, []byte{1}))
	require.ErrorIs(t, s.DecodeExtensionObject(eo), StatusBadDataTypeIDUnknown)
	require.Equal(t, []byte{1}, eo.RawBody)
}
