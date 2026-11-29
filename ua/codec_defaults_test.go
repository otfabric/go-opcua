// SPDX-License-Identifier: MIT

package ua

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestVariantOfVariant: "The value shall not be a Variant but it could be an
// array of Variants" (OPC 10000-6 §5.2.2.16).
func TestVariantOfVariant(t *testing.T) {
	inner := MustVariant([]int32{1, 2})
	want := binOf(t, inner)
	for name, v := range map[string]*Variant{
		"one level":   MustVariant(inner),
		"four levels": MustVariant(MustVariant(MustVariant(MustVariant(inner)))),
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, want, binOf(t, v))
			require.Equal(t, "01"+want, binOf(t, &DataValue{EncodingMask: DataValueValue, Value: v}))
			require.Equal(t, "9801000000"+want, binOf(t, MustVariant([]*Variant{v})))
			for _, form := range jsonForms {
				a, err := EncodeJSON(inner, WithJSONForm(form))
				require.NoError(t, err)
				b, err := EncodeJSON(v, WithJSONForm(form))
				require.NoError(t, err)
				require.Equal(t, string(a), string(b))
			}
			a, err := EncodeXML(inner)
			require.NoError(t, err)
			b, err := EncodeXML(v)
			require.NoError(t, err)
			require.Equal(t, string(a), string(b))
		})
	}

	// The Variant of a null Variant is the null Variant.
	for name, v := range map[string]*Variant{
		"nil":  MustVariant((*Variant)(nil)),
		"null": MustVariant(&Variant{}),
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, "00", binOf(t, v))
			b, err := EncodeJSON(v)
			require.NoError(t, err)
			require.Equal(t, "null", string(b))
			b, err = EncodeJSON(&DataValue{EncodingMask: DataValueValue, Value: v})
			require.NoError(t, err)
			require.Equal(t, "{}", string(b))
			b, err = EncodeJSON(&KeyValuePair{Value: v})
			require.NoError(t, err)
			require.Equal(t, "{}", string(b))
			a, err := EncodeXML(&Variant{})
			require.NoError(t, err)
			b, err = EncodeXML(v)
			require.NoError(t, err)
			require.Equal(t, string(a), string(b))
			b, err = EncodeXML(&DataValue{EncodingMask: DataValueValue, Value: v})
			require.NoError(t, err)
			require.NotContains(t, string(b), "<Value>")
		})
	}

	// The decoders refuse a Variant in a Variant, an array of them decodes.
	_, err := new(Variant).Decode([]byte{byte(TypeIDVariant), byte(TypeIDBoolean), 1})
	require.ErrorIs(t, err, StatusBadDecodingError)
	require.ErrorIs(t, DecodeJSON([]byte(`{"UaType":24,"Value":{"UaType":1,"Value":true}}`), new(Variant)), StatusBadDecodingError)
	require.ErrorIs(t, DecodeJSON([]byte(`{"Type":24,"Body":{"Type":1,"Body":true}}`), new(Variant)), StatusBadDecodingError)
	require.ErrorIs(t, DecodeJSON([]byte(`{"UaType":24}`), new(Variant)), StatusBadDecodingError)
	require.ErrorIs(t, DecodeXML([]byte(`<Value><Variant><Value><Boolean>true</Boolean></Value></Variant></Value>`), new(Variant)), StatusBadDecodingError)
	array := MustVariant([]*Variant{MustVariant(true)})
	out := new(Variant)
	_, err = out.Decode(mustEncode(t, array))
	require.NoError(t, err)
	require.Equal(t, array, out)
	require.NoError(t, DecodeJSON([]byte(`{"UaType":24,"Value":[{"UaType":1,"Value":true}]}`), out))
	require.Equal(t, array, out)
	require.NoError(t, DecodeXML([]byte(`<Value><ListOfVariant><Variant><Value><Boolean>true</Boolean></Value></Variant></ListOfVariant></Value>`), out))
	require.Equal(t, array, out)
}

// TestJSONDefaultMembers: a member of a DataValue or a DiagnosticInfo that
// holds its default value is not encoded (OPC 10000-6 §5.4.2.18 Table 42,
// §5.4.2.13 Table 38), also if the mask has its bit. Annex H lists no
// difference of the deprecated forms.
func TestJSONDefaultMembers(t *testing.T) {
	const all = DataValueValue | DataValueStatusCode | DataValueSourceTimestamp | DataValueSourcePicoseconds |
		DataValueServerTimestamp | DataValueServerPicoseconds
	noInfo := func() *DiagnosticInfo {
		return &DiagnosticInfo{EncodingMask: 0x7f, SymbolicID: -1, NamespaceURI: -1, Locale: -1, LocalizedText: -1}
	}
	nested := noInfo()
	nested.InnerDiagnosticInfo = noInfo()
	nested.InnerDiagnosticInfo.InnerDiagnosticInfo = &DiagnosticInfo{}
	zero := &DiagnosticInfo{EncodingMask: 0x0f}
	inner := noInfo()
	inner.InnerDiagnosticInfo = zero
	status := noInfo()
	status.InnerStatusCode = StatusBad
	text := noInfo()
	text.AdditionalInfo = "x"
	for _, c := range []struct {
		name string
		v    any
		want string
	}{
		{"DataValue", &DataValue{EncodingMask: all}, `{}`},
		{"DataValue of null", &DataValue{EncodingMask: all, Value: &Variant{}, SourceTimestamp: time.Unix(-1<<40, 0)}, `{}`},
		{"DataValue picoseconds", &DataValue{EncodingMask: all, ServerPicoseconds: 1}, `{}`},
		{"DataValue picoseconds and timestamp", &DataValue{EncodingMask: all, ServerTimestamp: time.Unix(0, 0), ServerPicoseconds: 1},
			`{"ServerTimestamp":"1970-01-01T00:00:00Z","ServerPicoseconds":1}`},
		{"DataValue picoseconds of DateTime.MaxValue", &DataValue{EncodingMask: all, SourceTimestamp: dateTimeLimit, SourcePicoseconds: 1},
			`{"SourceTimestamp":"9999-12-31T23:59:59Z"}`},
		{"DiagnosticInfo", noInfo(), `{}`},
		{"DiagnosticInfo without a field", &DiagnosticInfo{}, `{}`},
		{"DiagnosticInfo nested", nested, `{}`},
		{"DiagnosticInfo index 0", zero, `{"SymbolicId":0,"NamespaceUri":0,"Locale":0,"LocalizedText":0}`},
		{"DiagnosticInfo inner", inner, `{"InnerDiagnosticInfo":{"SymbolicId":0,"NamespaceUri":0,"Locale":0,"LocalizedText":0}}`},
		{"DiagnosticInfo text", text, `{"AdditionalInfo":"x"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, form := range append([]JSONForm{JSONLegacyNonReversible}, JSONCompact, JSONVerbose, JSONLegacyReversible) {
				b, err := EncodeJSON(c.v, WithJSONForm(form))
				require.NoError(t, err)
				require.Equal(t, c.want, string(b), "form %d", form)
			}
		})
	}
	b, err := EncodeJSON(status)
	require.NoError(t, err)
	require.Equal(t, `{"InnerStatusCode":{"Code":2147483648}}`, string(b))

	// What is left out decodes as not there.
	var dv DataValue
	require.NoError(t, DecodeJSON([]byte(`{}`), &dv))
	require.Equal(t, DataValue{}, dv)
	var di DiagnosticInfo
	require.NoError(t, DecodeJSON([]byte(`{}`), &di))
	require.Equal(t, DiagnosticInfo{}, di)

	// The field of a structure that holds only defaults is the default value
	// of its type, which the CompactEncoding omits (§5.4.6) and the
	// VerboseEncoding writes.
	b, err = EncodeJSON(&WriteValue{Value: &DataValue{EncodingMask: all}})
	require.NoError(t, err)
	require.Equal(t, `{}`, string(b))
	b, err = EncodeJSON(&StatusResult{DiagnosticInfo: nested})
	require.NoError(t, err)
	require.Equal(t, `{}`, string(b))
	b, err = EncodeJSON(&StatusResult{DiagnosticInfo: nested}, WithJSONForm(JSONVerbose))
	require.NoError(t, err)
	require.Equal(t, `{"StatusCode":{},"DiagnosticInfo":{}}`, string(b))
	b, err = EncodeJSON(&StatusResult{DiagnosticInfo: inner})
	require.NoError(t, err)
	require.Equal(t, `{"DiagnosticInfo":{"InnerDiagnosticInfo":{"SymbolicId":0,"NamespaceUri":0,"Locale":0,"LocalizedText":0}}}`, string(b))

	// One that holds itself ends at the nesting limit of the encoder.
	loop := &DiagnosticInfo{EncodingMask: DiagnosticInfoInnerDiagnosticInfo}
	loop.InnerDiagnosticInfo = loop
	_, err = EncodeJSON(loop)
	require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded)
}

// TestBinaryDefaultMembers: the bits of the mask are False "if the Value is
// Null", "if the StatusCode is Good" and "if the SourceTimestamp is
// DateTime.MinValue", and the Picoseconds without a timestamp "are ignored"
// (OPC 10000-6 §5.2.2.17 Table 27).
func TestBinaryDefaultMembers(t *testing.T) {
	const all = DataValueValue | DataValueStatusCode | DataValueSourceTimestamp | DataValueSourcePicoseconds |
		DataValueServerTimestamp | DataValueServerPicoseconds
	ts := time.Date(1601, 1, 1, 0, 0, 0, 100, time.UTC)
	for _, c := range []struct {
		name string
		v    *DataValue
		want string
	}{
		{"defaults", &DataValue{EncodingMask: all}, "00"},
		{"null Variant", &DataValue{EncodingMask: all, Value: &Variant{}, SourcePicoseconds: 1, ServerPicoseconds: 2}, "00"},
		{"before 1601", &DataValue{EncodingMask: all, SourceTimestamp: time.Unix(-1<<40, 0), ServerTimestamp: ts}, "280100000000000000" + "0000"},
		{"no bits", &DataValue{Value: MustVariant(true), Status: StatusBad, SourceTimestamp: ts, SourcePicoseconds: 1}, "00"},
		{"picoseconds", &DataValue{EncodingMask: all, Value: MustVariant(true), Status: StatusBad, SourceTimestamp: ts, SourcePicoseconds: 65535, ServerTimestamp: ts, ServerPicoseconds: 10000},
			"3f" + "0101" + "00000080" + "0100000000000000" + "0f27" + "0100000000000000" + "0f27"},
	} {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, binOf(t, c.v))
		})
	}

	// "The decoder shall treat values greater than or equal to 10 000 as the
	// value '9999'."
	var dv DataValue
	_, err := dv.Decode([]byte{0x3c, 1, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x27})
	require.NoError(t, err)
	require.Equal(t, uint16(9999), dv.SourcePicoseconds)
	require.Equal(t, uint16(9999), dv.ServerPicoseconds)
	dv = DataValue{}
	_, err = dv.Decode([]byte{0x30, 1, 0, 2, 0})
	require.NoError(t, err)
	require.Equal(t, DataValue{Value: &Variant{}}, dv)
}

// TestJSONNullExtensionObject: "The default value for an ExtensionObject is
// serialized as an empty JSON object in the VerboseEncoding and omitted in
// the CompactEncoding" (OPC 10000-6 §5.4.2.16); as an element of an array a
// NULL is the literal null in all forms (§5.4.2.1, §5.4.5), and it is null in
// the deprecated ones (§H.7).
func TestJSONNullExtensionObject(t *testing.T) {
	for name, null := range map[string]*ExtensionObject{
		"nil":         nil,
		"no body":     NewExtensionObject(nil),
		"type":        {TypeID: NewTwoByteExpandedNodeID(42)},
		"nil pointer": {Value: (*Range)(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			for _, c := range []struct {
				form                  JSONForm
				alone, field, element string
			}{
				{JSONCompact, `null`, `{"MonitoredItemId":1}`, `[null]`},
				{JSONVerbose, `{}`, `{"StatusCode":{},"MonitoredItemId":1,"RevisedSamplingInterval":0,"RevisedQueueSize":0,"FilterResult":{}}`, `[null]`},
				{JSONLegacyReversible, `null`, `{"MonitoredItemId":1}`, `[null]`},
			} {
				b, err := EncodeJSON(null, WithJSONForm(c.form))
				require.NoError(t, err)
				require.Equal(t, c.alone, string(b))
				b, err = EncodeJSON([]*ExtensionObject{null}, WithJSONForm(c.form))
				require.NoError(t, err)
				require.Equal(t, c.element, string(b))
				field := &MonitoredItemCreateResult{MonitoredItemID: 1, FilterResult: null}
				b, err = EncodeJSON(field, WithJSONForm(c.form))
				require.NoError(t, err)
				require.Equal(t, c.field, string(b))
				var out MonitoredItemCreateResult
				require.NoError(t, DecodeJSON(b, &out))
				require.True(t, isNullExtensionObject(out.FilterResult))
				require.Equal(t, "000000", binOf(t, out.FilterResult))

				array := MustVariant([]*ExtensionObject{null})
				b, err = EncodeJSON(array, WithJSONForm(c.form))
				require.NoError(t, err)
				require.Contains(t, string(b), `:[null]`)
				var v Variant
				require.NoError(t, DecodeJSON(b, &v))
				require.Equal(t, "9601000000000000", binOf(t, &v))
			}
		})
	}
}

// An element that cannot be encoded fails its array.
func TestJSONArrayElementError(t *testing.T) {
	type unencodable struct{ X chan int }
	_, err := EncodeJSON([]*ExtensionObject{{EncodingMask: ExtensionObjectBinary, Value: &unencodable{X: make(chan int)}}})
	require.Error(t, err)
}
