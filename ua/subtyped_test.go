// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The structures of a namespace whose index is not known here, with fields that
// take subtypes of an abstract DataType (OPC 10000-6 §5.1.7, §5.1.8).

const stURI = "urn:subtyped;%"

// stNSU is stURI in the string form of a NodeId (§5.1.12).
const stNSU = "nsu=urn:subtyped%3B%25;"

type stShape interface{ shape() }

type stCircle struct{ Radius int32 }

func (*stCircle) shape() {}

type stRect struct {
	Link *ExpandedNodeID
	Name string
}

func (*stRect) shape() {}

// stPlain has no NodeId.
type stPlain struct{ A int32 }

func (*stPlain) shape() {}

// stRegistered is registered as an extension object.
type stRegistered struct{ A int32 }

func (*stRegistered) shape()                     {}
func (*stRegistered) Encode() ([]byte, error)    { return []byte{1}, nil }
func (*stRegistered) Decode([]byte) (int, error) { return 1, nil }

// stName is not a structure.
type stName string

func (stName) shape() {}

type stHolder struct {
	Shape    stShape     `opcua:",subtypes"`
	Shapes   []stShape   `opcua:"List,subtypes"`
	Circle   *stCircle   `opcua:",subtypes"`
	Rect     *stRect     `opcua:",subtypes"`
	Circles  []*stCircle `opcua:",subtypes"`
	N        int32       `opcua:",subtypes"` // no effect
	Optional stShape     `opcua:",optional,subtypes"`
	Options  []stShape   `opcua:",optional,subtypes"`
}

type stUnion struct {
	Shape  stShape   `opcua:",subtypes"`
	Shapes []stShape `opcua:",subtypes"`
	Circle *stCircle `opcua:",subtypes"`
}

type stAny struct {
	Any any `opcua:",subtypes"`
}

func init() {
	RegisterDataTypeInfo(new(stCircle), DataTypeInfo{
		Name: "Circle", NamespaceURI: stURI, DataTypeID: NewNumericNodeID(0, 1),
		XMLEncodingID: NewNumericNodeID(0, 2), JSONEncodingID: NewNumericNodeID(0, 3),
	})
	// A second call replaces the description, also under the NodeIds.
	RegisterDataTypeInfo(new(stCircle), DataTypeInfo{Name: "CircleDataType"})
	RegisterDataTypeInfo(new(stRect), DataTypeInfo{NamespaceURI: stURI, DataTypeID: NewStringNodeID(7, "Rect")})
	RegisterDataTypeInfo(new(stUnion), DataTypeInfo{Union: true})
	RegisterExtensionObject(NewStringNodeID(9, "stRegistered"), new(stRegistered))
}

func stValue() *stHolder {
	return &stHolder{
		Shape:   &stCircle{Radius: 1},
		Shapes:  []stShape{&stRect{Link: NewTwoByteExpandedNodeID(0), Name: "r"}, nil, &stCircle{}},
		Circle:  &stCircle{}, // the default value of the structure is not NULL
		Circles: []*stCircle{{Radius: 2}, nil},
		Options: []stShape{},
	}
}

// encodeForm returns an encoder of a JSON form, decodeJSON its decoder.
func stRoundTrip(t *testing.T, v any) {
	t.Helper()
	for _, form := range []JSONForm{JSONCompact, JSONVerbose, JSONLegacyReversible} {
		for _, opts := range [][]CodecOption{nil, {WithNamespaceArray([]string{namespaceUA, "urn:a", stURI})}} {
			b, err := EncodeJSON(v, append(opts, WithJSONForm(form))...)
			require.NoError(t, err)
			got := reflect.New(reflect.TypeOf(v).Elem())
			require.NoError(t, DecodeJSON(b, got.Interface(), opts...), "%s", b)
			require.Equal(t, v, got.Interface(), "%s", b)
		}
	}
	b, err := EncodeXML(v)
	require.NoError(t, err)
	got := reflect.New(reflect.TypeOf(v).Elem())
	require.NoError(t, DecodeXML(b, got.Interface()), "%s", b)
	require.Equal(t, v, got.Interface(), "%s", b)
}

func TestSubtypedRoundTrip(t *testing.T) {
	stRoundTrip(t, stValue())
	stRoundTrip(t, new(stHolder))
	stRoundTrip(t, &stHolder{Shape: &stRegistered{A: 3}, Shapes: []stShape{}, Optional: &stCircle{}, Options: []stShape{&stCircle{Radius: 4}}})
	stRoundTrip(t, &stUnion{Shape: &stCircle{Radius: 1}})
	stRoundTrip(t, &stUnion{Shapes: []stShape{}})
	stRoundTrip(t, &stUnion{Circle: &stCircle{}})
	stRoundTrip(t, new(stUnion))

	// An interface with a nil pointer is NULL.
	b, err := EncodeJSON(&stHolder{Shape: (*stCircle)(nil)}, WithJSONForm(JSONCompact))
	require.NoError(t, err)
	require.JSONEq(t, `{"EncodingMask":0,"Shape":null}`, string(b))
}

func TestSubtypedDocuments(t *testing.T) {
	v := &stHolder{Shape: &stCircle{Radius: 1}, Circles: []*stCircle{{Radius: 2}, nil}, Circle: &stCircle{}}
	for form, want := range map[JSONForm]string{
		JSONCompact:             `{"EncodingMask":0,"Shape":{"UaTypeId":"` + stNSU + `i=1","Radius":1},"Circle":{"UaTypeId":"` + stNSU + `i=1"},"Circles":[{"UaTypeId":"` + stNSU + `i=1","Radius":2},null]}`,
		JSONLegacyReversible:    `{"EncodingMask":0,"Shape":{"TypeId":{"Id":3,"Namespace":"` + stURI + `"},"Body":{"Radius":1}},"Circle":{"TypeId":{"Id":3,"Namespace":"` + stURI + `"},"Body":{}},"Circles":[{"TypeId":{"Id":3,"Namespace":"` + stURI + `"},"Body":{"Radius":2}},null]}`,
		JSONLegacyNonReversible: `{"Shape":{"Radius":1},"List":null,"Circle":{"Radius":0},"Rect":null,"Circles":[{"Radius":2},null],"N":0}`,
		JSONVerbose:             `{"Shape":{"UaTypeId":"` + stNSU + `i=1","Radius":1},"List":null,"Circle":{"UaTypeId":"` + stNSU + `i=1","Radius":0},"Rect":{},"Circles":[{"UaTypeId":"` + stNSU + `i=1","Radius":2},{}],"N":0}`,
	} {
		b, err := EncodeJSON(v, WithJSONForm(form))
		require.NoError(t, err)
		require.JSONEq(t, want, string(b), "%v", form)
	}
	b, err := EncodeXML(&stHolder{Circle: &stCircle{Radius: 1}, Circles: []*stCircle{nil}}, WithoutXMLNamespace())
	require.NoError(t, err)
	require.Contains(t, string(b), `<Circle><TypeId><Identifier>`+stNSU+`i=2</Identifier></TypeId><Body><CircleDataType><Radius>1</Radius></CircleDataType></Body></Circle>`+
		`<Circles><ExtensionObject xsi:nil="true"></ExtensionObject></Circles>`)

	// An ExtensionObject on its own has the NodeIds of the namespace too.
	b, err = EncodeJSON(&ExtensionObject{TypeID: NewTwoByteExpandedNodeID(5), Value: &stCircle{Radius: 1}}, WithJSONForm(JSONCompact))
	require.NoError(t, err)
	require.JSONEq(t, `{"UaTypeId":"`+stNSU+`i=1","Radius":1}`, string(b))
}

func TestSubtypedDecodeJSON(t *testing.T) {
	ns := WithNamespaceArray([]string{namespaceUA, "urn:a", stURI})
	for doc, want := range map[string]*stHolder{
		// A present array that is NULL.
		`{"EncodingMask":2,"Options":null}`: {Options: []stShape{}},
		// "UaTypeId" in any position, by the DataType or an encoding, by URI or
		// NamespaceIndex (§5.4.2.16, §5.1.12).
		`{"Shape":{"Radius":1,"UaTypeId":"` + stNSU + `i=1"}}`:                        {Shape: &stCircle{Radius: 1}},
		`{"Shape":{"Radius":1,"UaTypeId":"ns=2;i=3"}}`:                                {Shape: &stCircle{Radius: 1}},
		`{"Shape":{"TypeId":{"Id":2,"Namespace":2},"Body":{"Radius":1}}}`:             {Shape: &stCircle{Radius: 1}},
		`{"Shape":{"UaTypeId":"ns=2;s=Rect","UaEncoding":0,"UaBody":{"Name":"a"}}}`:   {Shape: &stRect{Link: NewTwoByteExpandedNodeID(0), Name: "a"}},
		`{"Shape":{"UaTypeId":"ns=9;s=stRegistered","UaEncoding":1,"UaBody":"AQ=="}}`: {Shape: &stRegistered{}},
		`{"Circle":{"Radius":3}}`:                                                     {Circle: &stCircle{Radius: 3}}, // as before v1.43.0
		`{"Shape":null,"Circle":{},"Rect":null,"List":null,"Circles":[{},null]}`:      {Circles: []*stCircle{nil, nil}},
	} {
		got := new(stHolder)
		require.NoError(t, DecodeJSON([]byte(doc), got, ns), doc)
		require.Equal(t, want, got, doc)
	}
	for doc, want := range map[string]string{
		`{"Shape":{"Radius":1}}`:                                           "ua.stShape without UaTypeId",
		`{"Shape":{"UaTypeId":null,"Radius":1}}`:                           "ua.stShape without UaTypeId",
		`{"Shape":{"UaTypeId":"` + stNSU + `i=9"}}`:                        "is not a subtype of ua.stShape",
		`{"Shape":{"UaTypeId":"nsu=urn:other;i=1"}}`:                       "nsu=urn:other;i=1 is not a subtype of ua.stShape",
		`{"Shape":{"UaTypeId":"svr=1;ns=2;i=1"}}`:                          "is not a subtype of ua.stShape",
		`{"Shape":{"UaTypeId":"i=884"}}`:                                   "i=884 is not a subtype of ua.stShape", // Range
		`{"Circle":{"UaTypeId":"ns=2;s=Rect"}}`:                            "is not a subtype of *ua.stCircle",
		`{"Shape":{"UaTypeId":"ns=2;i=1","UaEncoding":1,"UaBody":"AQ=="}}`: "is not a decoded ua.stShape",
		`{"Shape":{"UaTypeId":"ns=2;i=1","UaEncoding":1,"UaBody":"!"}}`:    "invalid base64",
		`{"Shape":{"UaTypeId":"ns=2;i=1","UaEncoding":2,"UaBody":"<a/>"}}`: "is not a decoded ua.stShape",
		`{"Shape":{"UaTypeId":"ns=2;i=1","UaBody":[]}}`:                    "stCircle",
		`{"Shape":{"UaTypeId":true}}`:                                      "NodeId",
		`{"Shape":1}`:                                                      "ExtensionObject",
		`{"List":{}}`:                                                      "[]ua.stShape",
		`{"List":[1]}`:                                                     "ExtensionObject",
		`{"Optional":null,"EncodingMask":1}`:                               "unsupported type ua.stShape",
	} {
		require.ErrorContains(t, DecodeJSON([]byte(doc), new(stHolder), ns), want, doc)
	}
	for doc, want := range map[string]string{
		`{"SwitchField":1}`:               "unsupported type ua.stShape",
		`{"SwitchField":3,"Circle":null}`: "unsupported type *ua.stCircle",
	} {
		require.ErrorContains(t, DecodeJSON([]byte(doc), new(stUnion)), want, doc)
	}
	// Whatever the field is, only a structure is a subtype of Structure.
	require.ErrorContains(t, DecodeJSON([]byte(`{"Any":{"UaTypeId":"ns=2;i=1","UaEncoding":2,"UaBody":"<a/>"}}`), new(stAny), ns), "is not a decoded interface {}")
	got := new(stAny)
	require.NoError(t, DecodeJSON([]byte(`{"Any":{"UaTypeId":"i=884","Low":1}}`), got, ns))
	require.Equal(t, &stAny{Any: &Range{Low: 1}}, got)
}

func TestSubtypedDecodeXML(t *testing.T) {
	ns := WithNamespaceArray([]string{namespaceUA, "urn:a", stURI})
	doc := func(fields string) []byte { return []byte("<stHolder>" + fields + "</stHolder>") }
	typeID := func(id string) string { return "<TypeId><Identifier>" + id + "</Identifier></TypeId>" }
	for in, want := range map[string]*stHolder{
		"<Shape>" + typeID("ns=2;i=2") + "<Body><X><Radius>1</Radius></X></Body></Shape>":                                            {Shape: &stCircle{Radius: 1}},
		"<Shape>" + typeID(stNSU+"i=1") + "<Body><X><Radius>1</Radius></X></Body></Shape>":                                           {Shape: &stCircle{Radius: 1}},
		"<Shape>" + typeID("ns=9;s=stRegistered") + "<Body><ByteString>AQ==</ByteString></Body></Shape>":                             {Shape: &stRegistered{}},
		"<Circle><Radius>3</Radius></Circle>":                                                                                        {Circle: &stCircle{Radius: 3}}, // as before v1.43.0
		"<Shape/><Circle>" + typeID("i=0") + "</Circle><Rect xsi:nil='true' xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance'/>": {},
	} {
		got := new(stHolder)
		require.NoError(t, DecodeXML(doc(in), got, ns), in)
		require.Equal(t, want, got, in)
	}
	for in, want := range map[string]string{
		"<Shape><Radius>1</Radius></Shape>":                                                   "ua.stShape without TypeId",
		"<Shape><TypeId/></Shape>":                                                            "ua.stShape without TypeId",
		"<Shape>" + typeID("ns=2;i=9") + "<Body><X/></Body></Shape>":                          "is not a subtype of ua.stShape",
		"<Circle>" + typeID("ns=2;s=Rect") + "<Body><X/></Body></Circle>":                     "is not a subtype of *ua.stCircle",
		"<Shape>" + typeID("ns=2;i=1") + "</Shape>":                                           "is not a decoded ua.stShape",
		"<Shape>" + typeID("ns=2;i=1") + "<Body><X/><X/></Body></Shape>":                      "exactly one element",
		"<Shape>" + typeID("ns=2;i=1") + "<Body><ByteString>AQ==</ByteString></Body></Shape>": "is not a decoded ua.stShape",
		"<List><ExtensionObject><A/></ExtensionObject></List>":                                "ua.stShape without TypeId",
		"<EncodingMask>1</EncodingMask>":                                                      "unsupported type ua.stShape",
	} {
		require.ErrorContains(t, DecodeXML(doc(in), new(stHolder), ns), want, in)
	}
	require.ErrorContains(t, DecodeXML([]byte("<stUnion><SwitchField>3</SwitchField><Circle/></stUnion>"), new(stUnion)), "unsupported type *ua.stCircle")
}

func TestSubtypedEncodeErrors(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want string
	}{
		{&stHolder{Shape: new(stPlain)}, "*ua.stPlain has no NodeId to be the TypeId of an ExtensionObject"},
		{&stHolder{Shapes: []stShape{new(stPlain)}}, "has no NodeId"},
		{&stHolder{Shape: stName("a")}, "ua.stName is not a structure"},
		{&stUnion{Shape: new(stPlain)}, "has no NodeId"},
	} {
		_, err := EncodeJSON(tc.v)
		require.ErrorContains(t, err, tc.want)
		_, err = EncodeXML(tc.v)
		require.ErrorContains(t, err, tc.want)
	}

	// The limit of the nesting depth holds for these fields as well.
	deep := &stAny{}
	for range 10 {
		deep = &stAny{Any: deep}
	}
	RegisterDataTypeInfo(new(stAny), DataTypeInfo{NamespaceURI: stURI, DataTypeID: NewNumericNodeID(0, 40)})
	stRoundTrip(t, &stAny{Any: &stAny{Any: &stCircle{}}})
	_, err := EncodeJSON(deep, WithMaxDepth(5))
	require.Error(t, err)
	_, err = EncodeXML(deep, WithMaxDepth(5))
	require.Error(t, err)
	b, err := EncodeJSON(deep)
	require.NoError(t, err)
	require.Error(t, DecodeJSON(b, new(stAny), WithMaxDepth(5)))
}

// fuzzSubtyped decodes data: whatever is accepted can be encoded and gives the same
// document again.
func fuzzSubtyped(t *testing.T, data []byte, decode func([]byte, interface{}, ...CodecOption) error, encode func(interface{}, ...CodecOption) ([]byte, error)) {
	ns := WithNamespaceArray([]string{namespaceUA, "urn:a", stURI})
	for _, v := range []any{new(stHolder), new(stUnion)} {
		if decode(data, v, ns) != nil {
			continue
		}
		first, err := encode(v)
		require.NoError(t, err)
		again := reflect.New(reflect.TypeOf(v).Elem()).Interface()
		require.NoError(t, decode(first, again), "%s", first)
		second, err := encode(again)
		require.NoError(t, err)
		require.Equal(t, string(first), string(second))
	}
}

func FuzzDecodeJSONSubtyped(f *testing.F) {
	for _, form := range []JSONForm{JSONCompact, JSONVerbose, JSONLegacyReversible, JSONLegacyNonReversible} {
		b, err := EncodeJSON(stValue(), WithJSONForm(form))
		require.NoError(f, err)
		f.Add(b)
	}
	f.Add([]byte(`{"SwitchField":1,"Shape":{"UaTypeId":"ns=2;i=1","UaEncoding":1,"UaBody":"AQ=="}}`))
	f.Add([]byte(`{"Shape":{"UaTypeId":"ns=9;s=stRegistered","UaEncoding":1,"UaBody":"AQ=="},"List":[null,{}]}`))
	f.Fuzz(func(t *testing.T, data []byte) { fuzzSubtyped(t, data, DecodeJSON, EncodeJSON) })
}

func FuzzDecodeXMLSubtyped(f *testing.F) {
	b, err := EncodeXML(stValue())
	require.NoError(f, err)
	f.Add(b)
	b, err = EncodeXML(&stUnion{Shape: &stCircle{Radius: 1}})
	require.NoError(f, err)
	f.Add(b)
	f.Add([]byte(strings.Replace(string(b), "i=2", "i=9", 1)))
	f.Fuzz(func(t *testing.T, data []byte) { fuzzSubtyped(t, data, DecodeXML, EncodeXML) })
}
