// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// optExample is the structure of the example of OPC 10000-6 §5.4.7.
type optExample struct {
	X  int32
	O1 *int32 `opcua:",optional"`
	Y  int8
	O2 *int32 `opcua:",optional"`
}

// unionExample is the union of the example of OPC 10000-6 §5.4.8.
type unionExample struct {
	A *int32
	B *float64
	C *string
}

type optEnum int32

// optAll has an optional field of every kind.
type optAll struct {
	Name   string
	Bool   *bool              `opcua:"IsSet,optional"`
	Time   *time.Time         `opcua:",optional"`
	Enum   *optEnum           `opcua:",optional"`
	Status *StatusCode        `opcua:",optional"`
	Bytes  []byte             `opcua:",optional"`
	Array  []string           `opcua:",optional"`
	Value  uint16             `opcua:",optional"`
	ID     *ExpandedNodeID    `opcua:",optional"`
	Any    *Variant           `opcua:",optional"`
	Body   *ExtensionObject   `opcua:",optional"`
	XML    *XMLElement        `opcua:",optional"`
	Struct *AddReferencesItem `opcua:",optional"`
	Union  *unionExample      `opcua:",optional"`
	Plain  unionExample
	Nested optExample
}

// optUnion is a union of types that have a nil without being a pointer to a
// simple type, and of one that has none.
type optUnion struct {
	Bytes  []byte
	Struct *AddReferencesItem
	Number uint16
	Nested optExample
}

// optInterface has a field of an interface type, which is encoded and not
// decoded.
type optInterface struct {
	V interface{} `opcua:",optional"`
}

type unionInterface struct {
	V interface{}
}

type ptrLoop *ptrLoop

type optLoop struct {
	P ptrLoop `opcua:",optional"`
}

// optRequired has ExpandedNodeIds, one of which is optional, in structures.
type optRequired struct {
	ID    *ExpandedNodeID
	OptID *ExpandedNodeID `opcua:",optional"`
	Ref   *AddReferencesItem
	Opt   *AddReferencesItem `opcua:",optional"`
	Union unionRequired
}

type unionRequired struct {
	ID  *ExpandedNodeID
	Ref *AddReferencesItem
}

// optHidden: only an exported field is optional.
type optHidden struct {
	A      *int32 `opcua:",optional"`
	hidden int32  `opcua:",optional"`
}

func init() {
	for _, v := range []interface{}{new(unionExample), new(optUnion), new(unionInterface), new(unionRequired)} {
		RegisterDataTypeInfo(v, DataTypeInfo{Union: true})
	}
	// what is set stays set
	RegisterDataTypeInfo(new(unionExample), DataTypeInfo{})
}

func ptrTo[T any](v T) *T { return &v }

func optFull() *optAll {
	x := XMLElement("<a/>")
	return &optAll{
		Name:   "n",
		Bool:   ptrTo(false),
		Time:   ptrTo(time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)),
		Enum:   ptrTo(optEnum(3)),
		Status: ptrTo(StatusBadNoData),
		Bytes:  []byte{1},
		Array:  []string{"a", ""},
		Value:  7,
		ID:     NewTwoByteExpandedNodeID(5),
		Any:    MustVariant(int32(4)),
		Body:   NewExtensionObject(&Argument{Name: "a", DataType: NewTwoByteNodeID(6)}),
		XML:    &x,
		Struct: &AddReferencesItem{ReferenceTypeID: NewTwoByteNodeID(1), TargetNodeID: NewTwoByteExpandedNodeID(2)},
		Union:  &unionExample{C: ptrTo("c")},
		Plain:  unionExample{A: ptrTo(int32(0))},
		Nested: optExample{X: 1, O2: ptrTo(int32(0))},
	}
}

var (
	compact = WithJSONForm(JSONCompact)
	verbose = WithJSONForm(JSONVerbose)
)

// TestJSONOptionalFields: the examples and Table 47 of OPC 10000-6 §5.4.7.
func TestJSONOptionalFields(t *testing.T) {
	v := &optExample{X: 1, Y: 2, O2: ptrTo(int32(0))}
	for _, tt := range []struct {
		form JSONForm
		want string
	}{
		{JSONCompact, `{"EncodingMask":2,"X":1,"Y":2}`},
		{JSONVerbose, `{"X":1,"Y":2,"O2":0}`},
		{JSONLegacyReversible, `{"EncodingMask":2,"X":1,"Y":2}`},
		{JSONLegacyNonReversible, `{"X":1,"Y":2,"O2":0}`},
	} {
		b, err := EncodeJSON(v, WithJSONForm(tt.form))
		require.NoError(t, err)
		require.Equal(t, tt.want, string(b))
		got := new(optExample)
		require.NoError(t, DecodeJSON(b, got))
		require.Equal(t, v, got)
	}
	b, err := EncodeJSON(new(optExample), compact)
	require.NoError(t, err)
	require.Equal(t, `{"EncodingMask":0}`, string(b))

	// "Decoders shall accept the EncodingMask in any position", a NULL in the
	// place of an absent field, and unknown members.
	for _, doc := range []string{
		`{"X":1,"O2":0,"Y":2,"EncodingMask":2}`,
		`{"EncodingMask":"2","O1":null,"X":1,"Y":2,"Z":[]}`,
		`{"EncodingMask":2,"X":1,"Y":2,"O2":null}`,
		`{"X":1,"Y":2,"O2":null}`,
		`{"EncodingMask":null,"X":1,"Y":2,"O2":0}`,
	} {
		// an earlier value of an optional field does not stay
		got := &optExample{O1: ptrTo(int32(9))}
		require.NoError(t, DecodeJSON([]byte(doc), got), doc)
		require.Equal(t, v, got, doc)
	}
	got := &struct{ S optExample }{optExample{O1: ptrTo(int32(9))}}
	require.NoError(t, DecodeJSON([]byte(`{"S":{}}`), got))
	require.Nil(t, got.S.O1)

	for doc, want := range map[string]string{
		`{"EncodingMask":1,"O2":3}`: "O2 is not in the EncodingMask",
		`{"EncodingMask":4}`:        "unassigned bits",
		`{"EncodingMask":-1}`:       "not a valid",
		`{"EncodingMask":[]}`:       "cannot decode",
		`{"O1":"x"}`:                "O1",
		`{"O1":true}`:               "O1",
		`[]`:                        "cannot decode",
	} {
		err := DecodeJSON([]byte(doc), new(optExample))
		require.ErrorIs(t, err, StatusBadDecodingError, doc)
		require.ErrorContains(t, err, want, doc)
	}
}

// TestXMLOptionalFields: the example of OPC 10000-6 §5.3.6.
func TestXMLOptionalFields(t *testing.T) {
	v := &optExample{X: 1, Y: 2, O2: ptrTo(int32(0))}
	b, err := EncodeXML(v, WithoutXMLNamespace())
	require.NoError(t, err)
	require.Equal(t, `<optExample><EncodingMask>2</EncodingMask><X>1</X><Y>2</Y><O2>0</O2></optExample>`, string(b))
	for _, doc := range []string{
		string(b),
		`<a><EncodingMask>2</EncodingMask><X>1</X><Y>2</Y></a>`,     // "any field can be omitted"
		`<a><EncodingMask> 254 </EncodingMask><X>1</X><Y>2</Y></a>`, // "shall ignore unused bits"
		`<a><EncodingMask>18446744073709551614</EncodingMask><X>1</X><Y>2</Y></a>`,
		`<a><X>1</X><Y>2</Y><O2>0</O2></a>`,
		`<a xmlns:xsi="x"><EncodingMask>2</EncodingMask><X>1</X><O1 xsi:nil="true"/><Y>2</Y><O2 xsi:nil="true"/></a>`,
		`<a xmlns:xsi="x"><EncodingMask xsi:nil="true"/><X>1</X><Y>2</Y><O2>0</O2><Z/></a>`,
	} {
		got := &optExample{O1: ptrTo(int32(9))}
		require.NoError(t, DecodeXML([]byte(doc), got), doc)
		require.Equal(t, v, got, doc)
	}
	for doc, want := range map[string]string{
		`<a><EncodingMask>1</EncodingMask><O2>3</O2></a>`: "O2 is not in the EncodingMask",
		`<a><EncodingMask>x</EncodingMask></a>`:           "not a valid EncodingMask",
		`<a><O1>x</O1></a>`:                               "O1",
	} {
		err := DecodeXML([]byte(doc), new(optExample))
		require.ErrorIs(t, err, StatusBadDecodingError, doc)
		require.ErrorContains(t, err, want, doc)
	}
}

// TestJSONUnion: the example and Table 48 of OPC 10000-6 §5.4.8.
func TestJSONUnion(t *testing.T) {
	for _, tt := range []struct {
		v                *unionExample
		compact, verbose string
	}{
		{&unionExample{B: ptrTo(3.1415)}, `{"SwitchField":2,"B":3.1415}`, `{"B":3.1415}`},
		{&unionExample{A: ptrTo(int32(0))}, `{"SwitchField":1,"A":0}`, `{"A":0}`},
		{&unionExample{C: ptrTo("")}, `{"SwitchField":3,"C":""}`, `{"C":""}`},
		{&unionExample{}, `{}`, `{}`},
	} {
		for form, want := range map[JSONForm]string{
			JSONCompact: tt.compact, JSONLegacyReversible: tt.compact,
			JSONVerbose: tt.verbose, JSONLegacyNonReversible: tt.verbose,
		} {
			b, err := EncodeJSON(tt.v, WithJSONForm(form))
			require.NoError(t, err)
			require.Equal(t, want, string(b))
			got := &unionExample{A: ptrTo(int32(5)), C: ptrTo("x")}
			require.NoError(t, DecodeJSON(b, got))
			require.Equal(t, tt.v, got)
		}
	}
	for doc, want := range map[string]*unionExample{
		`{"B":0,"SwitchField":2}`:       {B: ptrTo(0.0)},
		`{"SwitchField":2}`:             {B: ptrTo(0.0)},
		`{"SwitchField":3,"C":null}`:    {C: ptrTo("")},
		`{"C":null}`:                    {C: ptrTo("")},
		`{"SwitchField":null,"C":null}`: {C: ptrTo("")},
		`{"SwitchField":0,"X":[1]}`:     {},
		`{"UaTypeId":"i=1","A":"7"}`:    {A: ptrTo(int32(7))},
		`{"SwitchField":"1","Z":0}`:     {A: ptrTo(int32(0))},
		`null`:                          {},
	} {
		got := new(unionExample)
		require.NoError(t, DecodeJSON([]byte(doc), got), doc)
		require.Equal(t, want, got, doc)
	}
	for doc, want := range map[string]string{
		`{"SwitchField":4}`:          "has no field",
		`{"SwitchField":"x"}`:        "SwitchField",
		`{"SwitchField":1,"B":1}`:    "not the only field",
		`{"SwitchField":0,"B":1}`:    "not the only field",
		`{"A":1,"B":null}`:           "not the only field",
		`{"A":"x"}`:                  "A",
		`{"SwitchField":4294967296}`: "SwitchField",
	} {
		err := DecodeJSON([]byte(doc), new(unionExample))
		require.ErrorIs(t, err, StatusBadDecodingError, doc)
		require.ErrorContains(t, err, want, doc)
	}
	_, err := EncodeJSON(&unionExample{A: ptrTo(int32(1)), B: ptrTo(1.0)})
	require.ErrorIs(t, err, StatusBadEncodingError)
}

// TestXMLUnion: OPC 10000-6 §5.3.7.
func TestXMLUnion(t *testing.T) {
	for want, v := range map[string]*unionExample{
		`<u><SwitchField>2</SwitchField><B>3.1415</B></u>`: {B: ptrTo(3.1415)},
		`<u><SwitchField>3</SwitchField><C></C></u>`:       {C: ptrTo("")},
		`<u><SwitchField>0</SwitchField></u>`:              {},
	} {
		b, err := EncodeXML(v, WithoutXMLNamespace(), WithXMLRootName("u"))
		require.NoError(t, err)
		require.Equal(t, want, string(b))
		got := &unionExample{A: ptrTo(int32(5))}
		require.NoError(t, DecodeXML(b, got))
		require.Equal(t, v, got)
	}
	for doc, want := range map[string]*unionExample{
		`<u/>`:                                {},
		`<u><Any> 1 </Any><A>3</A></u>`:       {A: ptrTo(int32(3))}, // "any valid text"
		`<u><SwitchField>2</SwitchField></u>`: {B: ptrTo(0.0)},
		`<u xmlns:xsi="x"><SwitchField>3</SwitchField><C xsi:nil="true"/></u>`: {C: ptrTo("")},
	} {
		got := new(unionExample)
		require.NoError(t, DecodeXML([]byte(doc), got), doc)
		require.Equal(t, want, got, doc)
	}
	for doc, want := range map[string]string{
		`<u><SwitchField>4</SwitchField></u>`:                 "has no field",
		`<u><SwitchField>x</SwitchField></u>`:                 "not a valid SwitchField",
		`<u><SwitchField>1</SwitchField><B>1</B></u>`:         "not of the field",
		`<u><SwitchField>1</SwitchField><A>1</A><B>1</B></u>`: "not of the field",
		`<u><SwitchField>0</SwitchField><A>1</A></u>`:         "not of the field",
		`<u><A>1</A></u>`: "not of the field",
		`<u><SwitchField>1</SwitchField><A>x</A></u>`: "A",
	} {
		err := DecodeXML([]byte(doc), new(unionExample))
		require.ErrorIs(t, err, StatusBadDecodingError, doc)
		require.ErrorContains(t, err, want, doc)
	}
	_, err := EncodeXML(&unionExample{A: ptrTo(int32(1)), B: ptrTo(1.0)})
	require.ErrorIs(t, err, StatusBadEncodingError)
}

// TestOptionalFieldsRoundTrip: what is present stays present, also with the
// default value of its type, and what is absent stays absent.
func TestOptionalFieldsRoundTrip(t *testing.T) {
	defaults := &optAll{
		Bool: new(bool), Time: new(time.Time), Enum: new(optEnum), Status: new(StatusCode),
		Bytes: []byte{}, Array: []string{}, ID: NewTwoByteExpandedNodeID(0), Any: new(Variant),
		Body: NewExtensionObject(nil), XML: new(XMLElement), Struct: &AddReferencesItem{}, Union: &unionExample{},
	}
	full := optFull()
	for name, v := range map[string]interface{}{
		"absent":         &optAll{},
		"full":           full,
		"union bytes":    &optUnion{Bytes: []byte{}},
		"union struct":   &optUnion{Struct: &AddReferencesItem{TargetNodeID: NewTwoByteExpandedNodeID(0)}},
		"union number":   &optUnion{Number: 4},
		"union nested":   &optUnion{Nested: optExample{O1: ptrTo(int32(0))}},
		"optional array": []*optExample{{O1: ptrTo(int32(1))}, {}},
		"union array":    []unionExample{{}, {C: ptrTo("")}},
	} {
		if reflect.TypeOf(v).Kind() == reflect.Slice {
			p := reflect.New(reflect.TypeOf(v))
			p.Elem().Set(reflect.ValueOf(v))
			v = p.Interface()
		}
		for _, form := range []JSONForm{JSONCompact, JSONVerbose, JSONLegacyReversible} {
			doc, err := EncodeJSON(v, WithJSONForm(form))
			require.NoError(t, err, name)
			got := reflect.New(reflect.TypeOf(v).Elem()).Interface()
			require.NoError(t, DecodeJSON(doc, got), "%s %s", name, doc)
			require.Equal(t, v, got, "%s %s", name, doc)
		}
		doc, err := EncodeXML(v)
		require.NoError(t, err, name)
		got := reflect.New(reflect.TypeOf(v).Elem()).Interface()
		require.NoError(t, DecodeXML(doc, got), "%s %s", name, doc)
		require.Equal(t, v, got, "%s %s", name, doc)
	}

	// A field that is present with its default value is in the mask and, in
	// the Compact form, not a member; an empty array or ByteString is not the
	// default value.
	doc, err := EncodeJSON(defaults, compact)
	require.NoError(t, err)
	require.Equal(t, `{"EncodingMask":8127,"Bytes":"","Array":[]}`, string(doc))
	present := func(v *optAll) {
		t.Helper()
		info := codecTypes.structInfo(reflect.TypeOf(*v))
		require.Equal(t, uint32(8127), info.encodingMask(reflect.ValueOf(v).Elem()))
		again, err := EncodeJSON(v, compact)
		require.NoError(t, err)
		require.Equal(t, string(doc), string(again))
	}
	for _, s := range []string{string(doc), `{"EncodingMask":8127}`,
		`{"EncodingMask":8127,"IsSet":null,"Bytes":null,"Array":null,"ID":null,"XML":null,"Struct":null,"Union":null}`} {
		got := new(optAll)
		require.NoError(t, DecodeJSON([]byte(s), got), s)
		present(got)
	}
	verboseDoc, err := EncodeJSON(defaults, verbose)
	require.NoError(t, err)
	xmlDoc, err := EncodeXML(defaults)
	require.NoError(t, err)
	got := new(optAll)
	require.NoError(t, DecodeJSON(verboseDoc, got))
	present(got)
	for _, s := range []string{string(xmlDoc), `<a><EncodingMask>8127</EncodingMask></a>`} {
		got = new(optAll)
		require.NoError(t, DecodeXML([]byte(s), got))
		present(got)
	}
}

// TestOptionalDefaultInStructure: a structure with a present optional field and
// a union with a field are not the default value of their type (OPC 10000-6
// §5.2.8), so that the Compact form does not leave them out.
func TestOptionalDefaultInStructure(t *testing.T) {
	type outer struct {
		S optExample
		U *unionExample
	}
	for want, v := range map[string]*outer{
		`{}`:                             {U: &unionExample{}},
		`{"S":{"EncodingMask":1}}`:       {S: optExample{O1: ptrTo(int32(0))}},
		`{"S":{"EncodingMask":0,"Y":1}}`: {S: optExample{Y: 1}},
		`{"U":{"SwitchField":1,"A":0}}`:  {U: &unionExample{A: ptrTo(int32(0))}},
	} {
		b, err := EncodeJSON(v, compact)
		require.NoError(t, err)
		require.Equal(t, want, string(b))
	}
}

// TestOptionalNotFilled: a missing ExpandedNodeId, which the binary encoder
// needs, is not added where it would be present.
func TestOptionalNotFilled(t *testing.T) {
	want := &optRequired{ID: NewTwoByteExpandedNodeID(0), Ref: &AddReferencesItem{TargetNodeID: NewTwoByteExpandedNodeID(0)}}
	got := new(optRequired)
	require.NoError(t, DecodeJSON([]byte(`{}`), got))
	require.Equal(t, want, got)
	got = new(optRequired)
	require.NoError(t, DecodeXML([]byte(`<a/>`), got))
	require.Equal(t, want, got)

	want.Opt = want.Ref
	got = new(optRequired)
	require.NoError(t, DecodeJSON([]byte(`{"EncodingMask":2}`), got))
	require.Equal(t, want, got)
}

func TestOptionalFieldTypes(t *testing.T) {
	// an interface is encoded, not decoded
	b, err := EncodeJSON(&optInterface{V: "x"}, compact)
	require.NoError(t, err)
	require.Equal(t, `{"EncodingMask":1,"V":"x"}`, string(b))
	for doc, v := range map[string]interface{}{
		`{"V":"x"}`:                   new(optInterface),
		`{"EncodingMask":1}`:          new(optInterface),
		`{"SwitchField":1}`:           new(unionInterface),
		`{"SwitchField":1,"V":"x"}`:   new(unionInterface),
		`{"P":1}`:                     new(optLoop),
		`{"EncodingMask":1,"X":null}`: new(optLoop),
	} {
		require.ErrorContains(t, DecodeJSON([]byte(doc), v), "unsupported type", doc)
	}
	for doc, v := range map[string]interface{}{
		`<a><V>x</V></a>`:                             new(optInterface),
		`<a><EncodingMask>1</EncodingMask></a>`:       new(optInterface),
		`<a><SwitchField>1</SwitchField></a>`:         new(unionInterface),
		`<a><SwitchField>1</SwitchField><V>x</V></a>`: new(unionInterface),
		`<a><P>1</P></a>`:                             new(optLoop),
	} {
		require.ErrorContains(t, DecodeXML([]byte(doc), v), "unsupported type", doc)
	}

	// A pointer to a simple type that is not optional.
	type pointers struct {
		S *string
		E *optEnum
	}
	p := &pointers{S: ptrTo("x"), E: ptrTo(optEnum(2))}
	for _, form := range []JSONForm{JSONCompact, JSONVerbose} {
		b, err := EncodeJSON(p, WithJSONForm(form))
		require.NoError(t, err)
		got := &pointers{}
		require.NoError(t, DecodeJSON(b, got))
		require.Equal(t, p, got)
	}
	b, err = EncodeXML(p)
	require.NoError(t, err)
	got := &pointers{}
	require.NoError(t, DecodeXML(b, got))
	require.Equal(t, p, got)
	require.NoError(t, DecodeJSON([]byte(`{"S":null}`), got))
	require.Nil(t, got.S)

	// more optional fields than the EncodingMask has bits (§5.2.7)
	fields := make([]reflect.StructField, maxOptionalFields+1)
	for i := range fields {
		fields[i] = reflect.StructField{Name: fmt.Sprintf("F%d", i), Type: reflect.TypeOf((*int32)(nil)), Tag: `opcua:",optional"`}
	}
	big := reflect.New(reflect.StructOf(fields)).Interface()
	_, err = EncodeJSON(big)
	require.ErrorIs(t, err, StatusBadEncodingError)
	_, err = EncodeXML(big)
	require.ErrorIs(t, err, StatusBadEncodingError)
	require.ErrorIs(t, DecodeJSON([]byte(`{}`), big), StatusBadDecodingError)
	require.ErrorIs(t, DecodeXML([]byte(`<a/>`), big), StatusBadDecodingError)
	all := reflect.New(reflect.StructOf(fields[:maxOptionalFields])).Interface()
	require.NoError(t, DecodeJSON([]byte(`{"EncodingMask":4294967295}`), all))
	b, err = EncodeJSON(all, compact)
	require.NoError(t, err)
	require.Equal(t, `{"EncodingMask":4294967295}`, string(b))
	require.NoError(t, DecodeXML([]byte(`<a><EncodingMask>4294967295</EncodingMask></a>`), all))

	// only an exported field is optional
	b, err = EncodeJSON(&optHidden{A: ptrTo(int32(math.MaxInt32))}, compact)
	require.NoError(t, err)
	require.Equal(t, `{"EncodingMask":1,"A":2147483647}`, string(b))
	require.Len(t, codecTypes.structInfo(reflect.TypeOf(optHidden{})).optional, 1)
}

func TestParseFieldTag(t *testing.T) {
	for tag, want := range map[string]string{"": "", "A": "A", "A,optional": "A!", ",optional": "!", "optional": "optional", "A,other": "A,other"} {
		name, optional := parseFieldTag(tag)
		if optional {
			name += "!"
		}
		require.Equal(t, want, name, tag)
	}
}

// fuzzOptional decodes data into structures with optional fields and unions:
// whatever is accepted can be encoded, in every form the decoder reads, and
// gives the same document again.
func fuzzOptional(t *testing.T, data []byte,
	decode func([]byte, interface{}, ...CodecOption) error,
	encode func(interface{}, ...CodecOption) ([]byte, error), forms ...CodecOption) {
	for _, target := range []interface{}{new(optAll), new(optUnion), new([]optExample), new(optRequired)} {
		if decode(data, target) != nil {
			continue
		}
		for _, form := range forms {
			doc, err := encode(target, form)
			if err != nil {
				t.Fatalf("%T: accepted a value that cannot be encoded: %v\n%s", target, err, data)
			}
			again := reflect.New(reflect.TypeOf(target).Elem()).Interface()
			if err := decode(doc, again); err != nil {
				t.Fatalf("%T: cannot decode own output: %v\n in:  %s\n out: %s", target, err, data, doc)
			}
			doc2, err := encode(again, form)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(doc, doc2) {
				t.Fatalf("%T: encoding is not stable\n in:  %s\n 1st: %s\n 2nd: %s", target, data, doc, doc2)
			}
		}
	}
}

func FuzzDecodeJSONOptional(f *testing.F) {
	for _, v := range []interface{}{optFull(), &optUnion{Bytes: []byte{}}, &[]optExample{{}, {O1: new(int32)}}, &optRequired{}} {
		for _, form := range []JSONForm{JSONCompact, JSONVerbose} {
			doc, err := EncodeJSON(v, WithJSONForm(form))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(doc)
		}
	}
	f.Add([]byte(`{"EncodingMask":8191,"Union":{"SwitchField":3},"Plain":{"B":null}}`))
	f.Add([]byte(`{"SwitchField":4,"Nested":{"EncodingMask":3}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzOptional(t, data, DecodeJSON, EncodeJSON, compact, verbose)
	})
}

func FuzzDecodeXMLOptional(f *testing.F) {
	for _, v := range []interface{}{optFull(), &optUnion{Bytes: []byte{}}, &[]optExample{{}, {O1: new(int32)}}, &optRequired{}} {
		doc, err := EncodeXML(v)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(doc)
	}
	f.Add([]byte(`<a><EncodingMask>8191</EncodingMask><Union><SwitchField>3</SwitchField></Union></a>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzOptional(t, data, DecodeXML, EncodeXML, WithIndent(""))
	})
}
