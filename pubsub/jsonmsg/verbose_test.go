// SPDX-License-Identifier: MIT

package jsonmsg

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// verboseCase is a field with its metadata.
type verboseCase struct {
	field *ua.FieldMetaData
	value any
	// encoded with RawData TRUE and FALSE
	raw, full string
	// rawValue is the value decoded from raw, if it is another one.
	rawValue any
}

func dataType(n uint32) *ua.NodeID { return ua.NewNumericNodeID(0, n) }

func matrix(t *testing.T) *ua.Variant {
	t.Helper()
	v, err := ua.NewVariant([][]int32{{1, 2}, {3, 4}})
	require.NoError(t, err)
	return v
}

// TestVerboseEncoding: Part 14 §7.2.5.4.3 Table 186 (RawData TRUE and FALSE)
// and Table 187.
func TestVerboseEncoding(t *testing.T) {
	enumType := ua.NewNumericNodeID(2, 7)
	enums := []*ua.EnumDescription{nil, {DataTypeID: enumType, BuiltInType: 6, EnumDefinition: &ua.EnumDefinition{
		Fields: []*ua.EnumField{nil, {Value: 3, Name: "Suspended"}, {Value: 4, Name: "Not_Running"}}}}}
	version := ua.NewExtensionObject(&ua.ConfigurationVersionDataType{MajorVersion: 1, MinorVersion: 2})
	other := ua.NewExtensionObject(&ua.Argument{Name: "x"})
	nested := ua.NewExtensionObject(&ua.Argument{Name: "y", DataType: dataType(id.Int32), Description: &ua.LocalizedText{}})
	field := func(bt ua.TypeID, dt uint32, rank int32) *ua.FieldMetaData {
		return &ua.FieldMetaData{Name: "f", BuiltInType: byte(bt), DataType: dataType(dt), ValueRank: rank}
	}
	enum := func(rank int32) *ua.FieldMetaData {
		return &ua.FieldMetaData{Name: "f", BuiltInType: byte(ua.TypeIDInt32), DataType: enumType, ValueRank: rank}
	}
	i32 := field(ua.TypeIDInt32, id.Int32, -1)
	const versionID, argumentID = `"UaTypeId":"i=14593"`, `"UaTypeId":"i=296"`
	for name, tc := range map[string]verboseCase{
		"simple scalar":          {field: i32, value: int32(1234), raw: `1234`, full: `1234`},
		"default value":          {field: i32, value: int32(0), raw: `0`, full: `0`},
		"string":                 {field: field(ua.TypeIDString, id.String, -1), value: "Apple", raw: `"Apple"`, full: `"Apple"`},
		"BaseDataType":           {field: field(ua.TypeIDVariant, id.BaseDataType, -1), value: "Apple", raw: `{"Value":"Apple"}`, full: `{"UaType":12,"Value":"Apple"}`},
		"structure":              {field: field(ua.TypeIDExtensionObject, id.ConfigurationVersionDataType, -1), value: version, raw: `{"MajorVersion":1,"MinorVersion":2}`, full: `{"MajorVersion":1,"MinorVersion":2}`},
		"one dimension":          {field: field(ua.TypeIDInt32, id.Int32, 1), value: []int32{1, 2}, raw: `[1,2]`, full: `[1,2]`},
		"two dimensions":         {field: field(ua.TypeIDInt32, id.Int32, 2), value: matrix(t), raw: `{"Value":[1,2,3,4],"Dimensions":[2,2]}`, full: `{"Value":[1,2,3,4],"Dimensions":[2,2]}`},
		"scalar or one, scalar":  {field: field(ua.TypeIDInt32, id.Int32, -3), value: int32(11), raw: `11`, full: `11`},
		"scalar or one, array":   {field: field(ua.TypeIDInt32, id.Int32, -3), value: []int32{1, 2}, raw: `[1,2]`, full: `[1,2]`},
		"one or more, one":       {field: field(ua.TypeIDInt32, id.Int32, 0), value: []int32{1, 2}, raw: `{"Value":[1,2]}`, full: `{"UaType":6,"Value":[1,2]}`},
		"any, scalar":            {field: field(ua.TypeIDInt32, id.Int32, -2), value: int32(11), raw: `{"Value":11}`, full: `{"UaType":6,"Value":11}`},
		"any, matrix":            {field: field(ua.TypeIDInt32, id.Int32, -2), value: matrix(t), raw: `{"Value":[1,2,3,4],"Dimensions":[2,2]}`, full: `{"UaType":6,"Value":[1,2,3,4],"Dimensions":[2,2]}`},
		"enumeration":            {field: enum(-1), value: int32(3), raw: `"Suspended_3"`, full: `"Suspended_3"`},
		"enumeration, _":         {field: enum(-1), value: int32(4), raw: `"Not_Running_4"`, full: `"Not_Running_4"`},
		"enumeration, no name":   {field: enum(-1), value: int32(9), raw: `"9"`, full: `"9"`},
		"enumerations":           {field: enum(1), value: []int32{3, -1}, raw: `["Suspended_3","-1"]`, full: `["Suspended_3","-1"]`},
		"enumeration in Variant": {field: enum(-2), value: int32(3), raw: `{"Value":3}`, full: `{"UaType":6,"Value":3}`},
		"no value":               {field: field(ua.TypeIDString, id.String, -1), raw: `null`, full: `null`},
		"null value":             {field: field(ua.TypeIDByteString, id.ByteString, -1), value: []byte(nil), raw: `null`, full: `null`},
	} {
		t.Run(name, func(t *testing.T) {
			md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{tc.field}, EnumDataTypes: enums}
			v, ok := tc.value.(*ua.Variant)
			if !ok {
				v = ua.MustVariant(tc.value)
			}
			for raw, want := range map[bool]string{true: tc.raw, false: tc.full} {
				got := encodeVerbose(t, md, v, ua.StatusGood, 0, raw)
				require.JSONEq(t, want, got, "RawData %t", raw)
				if tc.value == nil || (raw && tc.field.BuiltInType == byte(ua.TypeIDVariant)) {
					continue
				}
				dv := decodeVerbose(t, md, got)
				want := v
				if b, ok := tc.value.([]byte); ok && b == nil {
					want = nil
				}
				if eo, ok := v.Value().(*ua.ExtensionObject); ok {
					require.Equal(t, eo.Value, dv.Value.Value().(*ua.ExtensionObject).Value)
				} else if want != nil {
					require.Equal(t, want.Value(), dv.Value.Value(), got)
				}
			}
		})
	}

	// DataValues (Table 187), a bad status in place of the value (Table 35),
	// subtypes and structures with nested types.
	md := func(f *ua.FieldMetaData) *ua.DataSetMetaDataType {
		return &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{f}, EnumDataTypes: enums}
	}
	const status = ua.DataSetFieldContentMaskStatusCode
	uncertain := `"Status":{"Code":1073741824,"Symbol":"Uncertain"}`
	base := field(ua.TypeIDVariant, id.BaseDataType, -1)
	require.JSONEq(t, `{"Value":1234,`+uncertain+`}`, encodeVerbose(t, md(i32), ua.MustVariant(int32(1234)), ua.StatusUncertain, status, false))
	require.JSONEq(t, `{"Value":1234}`, encodeVerbose(t, md(i32), ua.MustVariant(int32(1234)), ua.StatusGood, status, true))
	require.JSONEq(t, `{`+uncertain+`}`, encodeVerbose(t, md(i32), nil, ua.StatusUncertain, status, true))
	require.JSONEq(t, `{"UaType":12,"Value":"Apple"}`, encodeVerbose(t, md(base), ua.MustVariant("Apple"), ua.StatusGood, status, false))
	require.JSONEq(t, `{"Value":"Apple"}`, encodeVerbose(t, md(base), ua.MustVariant("Apple"), ua.StatusGood, status, true))
	require.JSONEq(t, `{"Value":["Suspended_3"],`+uncertain+`}`, encodeVerbose(t, md(enum(1)), ua.MustVariant([]int32{3}), ua.StatusUncertain, status, false))
	got := decodeVerbose(t, md(field(ua.TypeIDInt32, id.Int32, 2)), encodeVerbose(t, md(field(ua.TypeIDInt32, id.Int32, 2)), matrix(t), ua.StatusUncertain, status, false))
	require.Equal(t, [][]int32{{1, 2}, {3, 4}}, got.Value.Value())
	require.Equal(t, ua.StatusUncertain, got.Status)

	bad := ua.MustVariant(ua.StatusBadInternalError)
	badJSON := `{"Code":2147614720,"Symbol":"BadInternalError"}`
	for _, f := range []*ua.FieldMetaData{i32, base} {
		require.JSONEq(t, `{"UaType":19,"Value":`+badJSON+`}`, encodeVerbose(t, md(f), bad, ua.StatusGood, 0, false))
		require.JSONEq(t, badJSON, encodeVerbose(t, md(f), bad, ua.StatusGood, 0, true))
		for _, raw := range []bool{false, true} {
			require.Equal(t, ua.StatusBadInternalError, decodeVerbose(t, md(f), encodeVerbose(t, md(f), bad, ua.StatusGood, 0, raw)).Value.Value())
		}
	}

	structure := field(ua.TypeIDExtensionObject, id.Structure, -1)
	require.JSONEq(t, `{`+versionID+`,"MajorVersion":1,"MinorVersion":2}`, encodeVerbose(t, md(structure), ua.MustVariant(version), ua.StatusGood, 0, false))
	require.JSONEq(t, `{"MajorVersion":1,"MinorVersion":2}`, encodeVerbose(t, md(structure), ua.MustVariant(version), ua.StatusGood, 0, true))
	require.JSONEq(t, `{"UaType":22,"Value":{`+versionID+`,"MajorVersion":1,"MinorVersion":2}}`, encodeVerbose(t, md(base), ua.MustVariant(version), ua.StatusGood, 0, false))
	arguments := field(ua.TypeIDExtensionObject, id.ConfigurationVersionDataType, 1)
	b := encodeVerbose(t, md(arguments), ua.MustVariant([]*ua.ExtensionObject{version, other, nil}), ua.StatusGood, 0, false)
	var els []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(b), &els))
	require.JSONEq(t, `{"MajorVersion":1,"MinorVersion":2}`, string(els[0]))
	require.Contains(t, string(els[1]), argumentID, "a subtype")
	require.NotContains(t, encodeVerbose(t, md(arguments), ua.MustVariant([]*ua.ExtensionObject{nested}), ua.StatusGood, 0, true), "UaType")

	// The definition of an option set is none of an Enumeration, and a field
	// without metadata has its UaType.
	enums[1].BuiltInType = byte(ua.TypeIDUint32)
	require.Equal(t, `3`, encodeVerbose(t, md(enum(-1)), ua.MustVariant(int32(3)), ua.StatusGood, 0, false))
	require.JSONEq(t, `{"UaType":6,"Value":3}`, encodeVerbose(t, &ua.DataSetMetaDataType{}, ua.MustVariant(int32(3)), ua.StatusGood, 0, false))
}

func verboseMessage(v *ua.Variant, st ua.StatusCode, fm ua.DataSetFieldContentMask, raw bool) *message.NetworkMessage {
	if raw {
		fm |= ua.DataSetFieldContentMaskRawData
	}
	dv := &ua.DataValue{Status: st}
	if v != nil && v.Value() != nil {
		dv.Value, dv.EncodingMask = v, ua.DataValueValue
	}
	return &message.NetworkMessage{JSONMask: single, Messages: []*message.DataSetMessage{{
		JSONMask: ua.JSONDataSetMessageContentMaskFieldEncoding2, FieldContentMask: fm,
		Fields: []*message.Field{{Name: "f", Value: dv}},
	}}}
}

func encodeVerbose(t *testing.T, md *ua.DataSetMetaDataType, v *ua.Variant, st ua.StatusCode, fm ua.DataSetFieldContentMask, raw bool) string {
	t.Helper()
	b, err := Encode(verboseMessage(v, st, fm, raw), &EncodeOptions{MetaData: lookupOf(md)})
	require.NoError(t, err)
	var payload struct{ F json.RawMessage }
	require.NoError(t, json.Unmarshal(b, &payload))
	if payload.F == nil {
		return "null"
	}
	return string(payload.F)
}

func decodeVerbose(t *testing.T, md *ua.DataSetMetaDataType, field string) *ua.DataValue {
	t.Helper()
	nm, err := Decode([]byte(`{"f":`+field+`}`), &DecodeOptions{MetaData: lookupOf(md)})
	require.NoError(t, err, field)
	return nm.Messages[0].Fields[0].Value
}

func lookupOf(md *ua.DataSetMetaDataType) message.MetaDataLookup {
	return func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType { return md }
}

func TestVerboseEncodingErrors(t *testing.T) {
	bad := ua.MustVariant(&ua.ExtensionObject{Value: make(chan int)})
	md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Name: "f", BuiltInType: byte(ua.TypeIDExtensionObject)}}}
	_, err := Encode(verboseMessage(bad, ua.StatusGood, 0, false), &EncodeOptions{MetaData: lookupOf(md)})
	require.Error(t, err)
}

// TestVerboseEnumerationDecode: what is no Enumeration is refused as before.
func TestVerboseEnumerationDecode(t *testing.T) {
	md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Name: "f", BuiltInType: byte(ua.TypeIDInt32)}}}
	for _, x := range []string{`"x"`, `"x_"`, `"x_99999999999"`, `{"x":"y"}`, `{"Value":["x"]}`, `{"Value":[1,2],"Dimensions":["x"]}`} {
		_, err := Decode([]byte(`{"f":`+x+`}`), &DecodeOptions{MetaData: lookupOf(md)})
		require.Error(t, err, x)
	}
	require.Equal(t, []int32{-5, 7}, decodeVerbose(t, md, `["a_b_-5",7]`).Value.Value())
}

// TestVerboseHeaderStatus: the fields of a DataSetMessage are in the
// VerboseEncoding "if FieldEncoding1 is FALSE" (Table 185).
func TestVerboseHeaderStatus(t *testing.T) {
	for st, want := range map[ua.StatusCode]string{
		ua.StatusGood:      `{"Status":{"Code":0},"Payload":{}}`,
		ua.StatusUncertain: `{"Status":{"Code":1073741824,"Symbol":"Uncertain"},"Payload":{}}`,
	} {
		nm := &message.NetworkMessage{JSONMask: single | dsmHeader, Messages: []*message.DataSetMessage{{Status: st,
			JSONMask: ua.JSONDataSetMessageContentMaskStatus | ua.JSONDataSetMessageContentMaskFieldEncoding2}}}
		b, err := Encode(nm, nil)
		require.NoError(t, err)
		require.Equal(t, want, string(b))
	}
}

// TestKeepAliveWithoutHeader: "an empty JSON object sent for the
// DataSetMessage" (Part 14 §7.2.5.4.1 Table 185).
func TestKeepAliveWithoutHeader(t *testing.T) {
	nm := &message.NetworkMessage{JSONMask: single, Messages: []*message.DataSetMessage{{Type: message.DataSetMessageKeepAlive}}}
	b, err := Encode(nm, nil)
	require.NoError(t, err)
	require.Equal(t, `{}`, string(b))
	out, err := Decode(b, nil)
	require.NoError(t, err)
	require.Equal(t, message.DataSetMessageKeepAlive, out.Messages[0].Type)
}

// The DataSetMetaData is that of the PublisherId of the DataSetMessage, if it
// has one, or of the NetworkMessage.
func TestVerbosePublisherID(t *testing.T) {
	own := message.NewPublisherID(message.PublisherIDUInt16, 2)
	var asked []message.PublisherID
	opts := &EncodeOptions{MetaData: func(p message.PublisherID, _, _ uint16) *ua.DataSetMetaDataType {
		asked = append(asked, p)
		return &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Name: "f", BuiltInType: 6, DataType: dataType(id.Int32), ValueRank: -1}}}
	}}
	nm := &message.NetworkMessage{PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1),
		JSONMask: ua.JSONNetworkMessageContentMaskDataSetMessageHeader}
	for _, p := range []*message.PublisherID{&own, nil} {
		nm.Messages = append(nm.Messages, &message.DataSetMessage{PublisherID: p, Valid: true, JSONMask: ua.JSONDataSetMessageContentMaskFieldEncoding2,
			Fields: []*message.Field{{Name: "f", Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(7))}}}})
	}
	b, err := Encode(nm, opts)
	require.NoError(t, err)
	require.JSONEq(t, `[{"Payload":{"f":7}},{"Payload":{"f":7}}]`, string(b))
	require.Equal(t, []message.PublisherID{own, nm.PublisherID}, asked)
}
