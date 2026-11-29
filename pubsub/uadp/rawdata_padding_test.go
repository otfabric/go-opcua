// SPDX-License-Identifier: MIT

package uadp

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// The DataTypes of the RawData tests.
var (
	rawInner  = ua.NewNumericNodeID(2, 1)
	rawOpts   = ua.NewNumericNodeID(2, 2)
	rawUnion  = ua.NewNumericNodeID(2, 3)
	rawFlags  = ua.NewNumericNodeID(2, 4)
	rawColour = ua.NewNumericNodeID(2, 5)
	rawTag    = ua.NewNumericNodeID(2, 6)
	rawFloat  = ua.NewNumericNodeID(2, 7)
)

func ns0(i uint32) *ua.NodeID { return ua.NewNumericNodeID(0, i) }

func sfield(name string, dt *ua.NodeID) *ua.StructureField {
	return &ua.StructureField{Name: name, DataType: dt, ValueRank: -1}
}

func described(dt *ua.NodeID, t ua.StructureType, fields ...*ua.StructureField) *ua.StructureDescription {
	return &ua.StructureDescription{DataTypeID: dt, StructureDefinition: &ua.StructureDefinition{
		DefaultEncodingID: ua.NewNumericNodeID(2, 100+dt.IntID()), StructureType: t, Fields: fields}}
}

// rawDataTypes describes the DataTypes above.
func rawDataTypes() *ua.DataSetMetaDataType {
	optional := sfield("o", ns0(id.String))
	optional.IsOptional, optional.MaxStringLength = true, 3
	optional2 := sfield("p", ns0(id.UInt16))
	optional2.IsOptional = true
	name := sfield("name", rawTag)
	name.MaxStringLength = 2
	array := sfield("a", ns0(id.Byte))
	array.ValueRank, array.ArrayDimensions = 1, []uint32{3}
	matrix := sfield("m", ns0(id.Int16))
	matrix.ValueRank, matrix.ArrayDimensions = 2, []uint32{2, 2}
	return &ua.DataSetMetaDataType{
		StructureDataTypes: []*ua.StructureDescription{
			nil,
			{},
			described(rawInner, ua.StructureTypeStructure, sfield("c", rawColour), name, array, matrix),
			described(rawOpts, ua.StructureTypeStructureWithOptionalFields, optional, sfield("r", ns0(id.Byte)), optional2),
			described(rawUnion, ua.StructureTypeUnion, sfield("b", ns0(id.Byte)), sfield("i", rawInner), sfield("f", rawFloat)),
		},
		EnumDataTypes: []*ua.EnumDescription{
			nil,
			{DataTypeID: rawColour, EnumDefinition: &ua.EnumDefinition{Fields: []*ua.EnumField{{Value: 1, Name: "Red"}}}},
			{DataTypeID: rawFlags, BuiltInType: uint8(ua.TypeIDExtensionObject), EnumDefinition: &ua.EnumDefinition{Fields: []*ua.EnumField{nil, {Value: 9, Name: "Nine"}, {Value: 1, Name: "One"}}}},
		},
		SimpleDataTypes: []*ua.SimpleTypeDescription{
			nil,
			{DataTypeID: rawTag, BuiltInType: uint8(ua.TypeIDString)},
			{DataTypeID: rawFloat, BuiltInType: uint8(ua.TypeIDFloat)},
		},
	}
}

func rawStruct(dt *ua.NodeID) *ua.FieldMetaData {
	return &ua.FieldMetaData{Name: "s", BuiltInType: uint8(ua.TypeIDExtensionObject), DataType: dt, ValueRank: -1}
}

// opaque is a Structure as a receiver without a Go type for it has it.
func opaque(t testing.TB, dt *ua.NodeID, body string) *ua.ExtensionObject {
	return &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(2, 100+dt.IntID())}, RawBody: h(t, body)}
}

func withField(f *ua.FieldMetaData) *ua.DataSetMetaDataType {
	md := rawDataTypes()
	md.Fields = []*ua.FieldMetaData{f}
	return md
}

// rawInnerBody and its RawData encoding.
const (
	rawInnerBody = "01000000 01000000 78" + " 01000000 07" + " 02000000 01000000 02000000 0100 0200"
	rawInnerRaw  = "01000000 01000000 78 00" + " 01000000 07 0000" + " 02000000 01000000 02000000 0100 0200 0000 0000"
)

// TestRawDataPadding: every field has the size that its ArrayDimensions and
// MaxStringLength, its StructureDefinition and the longest field of a Union
// give it (Part 14 §7.2.4.5.11), so that the last field, a Byte, is always at
// the same place.
func TestRawDataPadding(t *testing.T) {
	f := func(tid ua.TypeID, maxLen uint32, dims ...uint32) *ua.FieldMetaData {
		rank := int32(len(dims))
		if rank == 0 {
			rank = -1
		}
		return &ua.FieldMetaData{Name: "f", BuiltInType: uint8(tid), ValueRank: rank, ArrayDimensions: dims, MaxStringLength: maxLen}
	}
	structs := rawStruct(rawUnion)
	structs.ValueRank, structs.ArrayDimensions = 1, []uint32{2}
	unionZeros := "00000000" + strings.Repeat("00", 37)
	for _, tc := range []struct {
		name  string
		field *ua.FieldMetaData
		value any
		hex   string
	}{
		{"array", f(ua.TypeIDUint16, 0, 3), []uint16{1, 2}, "02000000 0100 0200 0000"},
		{"empty array", f(ua.TypeIDUint16, 0, 3), []uint16{}, "00000000 0000 0000 0000"},
		{"full array", f(ua.TypeIDUint16, 0, 2), []uint16{1, 2}, "02000000 0100 0200"},
		{"matrix", f(ua.TypeIDSByte, 0, 2, 3), [][]int8{{1, 2}}, "02000000 01000000 02000000 01 02 00000000"},
		{"string", f(ua.TypeIDString, 4), "ab", "02000000 6162 0000"},
		{"bytes", f(ua.TypeIDByteString, 2), []byte{1}, "01000000 01 00"},
		{"string array", f(ua.TypeIDString, 2, 2), []string{"a"}, "01000000 01000000 61 00 00000000 0000"},
		{"dates", f(ua.TypeIDDateTime, 0, 2), []time.Time{ts}, "01000000 1054c2949f3ad701 0000000000000000"},
		{"structure", rawStruct(rawInner), opaque(t, rawInner, rawInnerBody), rawInnerRaw},
		{"optional fields", rawStruct(rawOpts), opaque(t, rawOpts, "02000000 05 0600"), "02000000 00000000 000000 05 0600"},
		{"other optional field", rawStruct(rawOpts), opaque(t, rawOpts, "01000000 01000000 78 05"), "01000000 01000000 78 0000 05 0000"},
		{"union", rawStruct(rawUnion), opaque(t, rawUnion, "01000000 09"), "01000000 09" + strings.Repeat("00", 36)},
		{"longest union field", rawStruct(rawUnion), opaque(t, rawUnion, "02000000"+rawInnerBody), "02000000" + rawInnerRaw},
		{"null union", rawStruct(rawUnion), opaque(t, rawUnion, "00000000"), unionZeros},
		{"unions", structs, []*ua.ExtensionObject{opaque(t, rawUnion, "03000000 0000803f")}, "01000000 03000000 0000803f" + strings.Repeat("00", 33) + unionZeros},
		{"option set", rawStruct(rawFlags), ua.NewExtensionObject(&ua.OptionSet{Value: []byte{1, 2}, ValidBits: []byte{3, 4}}), "02000000 0102 02000000 0304"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			md := withField(tc.field)
			md.Fields = append(md.Fields, &ua.FieldMetaData{Name: "end", BuiltInType: uint8(ua.TypeIDByte), ValueRank: -1})
			require.NoError(t, CheckRawData(md))
			nm := &message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingRawData, vf(0, tc.value), vf(1, byte(0xee)))}}
			nm.Messages[0].Fields[0].Name, nm.Messages[0].Fields[1].Name = tc.field.Name, "end"
			b, err := Encode(nm, &EncodeOptions{MetaData: metaLookup(md)})
			require.NoError(t, err)
			require.Equal(t, fmt.Sprintf("%x", h(t, "01 03"+tc.hex+"ee")), fmt.Sprintf("%x", b))
			got, err := Decode(b, &DecodeOptions{MetaData: metaLookup(md)})
			require.NoError(t, err)
			require.Equal(t, nm, got)

			// The default value takes the same room.
			bad := &message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingRawData,
				&message.Field{Value: &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBad}}, vf(1, byte(0xee)))}}
			d, err := Encode(bad, &EncodeOptions{MetaData: metaLookup(md)})
			require.NoError(t, err)
			require.Len(t, d, len(b))
			require.Equal(t, byte(0xee), d[len(d)-1])
			dm, err := Decode(d, &DecodeOptions{MetaData: metaLookup(md)})
			require.NoError(t, err)
			require.Equal(t, byte(0xee), dm.Messages[0].Fields[1].Value.Value.Value())

			// A message cut anywhere is malformed, never a panic.
			for i := 2; i < len(b)-1; i++ {
				if _, err := Decode(b[:i], &DecodeOptions{MetaData: metaLookup(md)}); i > 2 {
					require.ErrorIs(t, err, ErrMalformed, i)
				}
			}
		})
	}
}

// The default value of a field with a Bad status (Part 14 §6.2.4.2 Table 34).
func TestRawDataDefaults(t *testing.T) {
	bad := &message.Field{Value: &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBad}}
	matrixOf := func(f *ua.FieldMetaData) *ua.FieldMetaData {
		f.ValueRank, f.ArrayDimensions = 2, []uint32{1, 2}
		return f
	}
	inner := "00000000 00000000 0000 00000000 000000 02000000 02000000 02000000 0000000000000000"
	for name, tc := range map[string]struct {
		field *ua.FieldMetaData
		hex   string
	}{
		"matrix":             {matrixOf(&ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDByte)}), "02000000 01000000 02000000 0000"},
		"structure":          {rawStruct(rawInner), inner},
		"optional":           {rawStruct(rawOpts), "00000000 00000000 000000 00 0000"},
		"option set":         {rawStruct(rawFlags), "02000000 0000 02000000 0000"},
		"matrix of unions":   {matrixOf(rawStruct(rawUnion)), "02000000 01000000 02000000" + strings.Repeat("00", 82)},
		"registered Go type": {rawStruct(ns0(id.Range)), strings.Repeat("00", 16)},
	} {
		md := withField(tc.field)
		b, err := Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingRawData, bad)}}, &EncodeOptions{MetaData: metaLookup(md)})
		require.NoError(t, err, name)
		require.Equal(t, fmt.Sprintf("%x", h(t, "01 03"+tc.hex)), fmt.Sprintf("%x", b), name)
		_, err = Decode(b, &DecodeOptions{MetaData: metaLookup(md)})
		require.NoError(t, err, name)
	}
	for name, tc := range map[string]struct {
		md  *ua.DataSetMetaDataType
		err error
	}{
		"no metadata":        {nil, ErrUnsupported},
		"no MaxStringLength": {withField(&ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDString), ValueRank: -1}), ErrUnsupported},
		"too large":          {withField(&ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDByteString), ValueRank: -1, MaxStringLength: maxRawSize}), ErrMalformed},
		"too large together": {func() *ua.DataSetMetaDataType {
			md := withField(&ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDByte), ValueRank: 1, ArrayDimensions: []uint32{maxRawSize - 4}})
			return md
		}(), ErrMalformed},
	} {
		_, err := Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingRawData, bad)}}, &EncodeOptions{MetaData: metaLookup(tc.md)})
		require.ErrorIs(t, err, tc.err, name)
	}
}

// scalarOf returns a Structure with one field of a DataType.
func scalarOf(f *ua.StructureField) *ua.DataSetMetaDataType {
	md := withField(rawStruct(ua.NewNumericNodeID(2, 50)))
	md.StructureDataTypes = append(md.StructureDataTypes, described(ua.NewNumericNodeID(2, 50), ua.StructureTypeStructure, f))
	return md
}

// TestCheckRawData: the restrictions of Part 14 §7.2.4.5.11.
func TestCheckRawData(t *testing.T) {
	field := func(tid ua.TypeID, rank int32, dims ...uint32) *ua.FieldMetaData {
		return &ua.FieldMetaData{Name: "f", BuiltInType: uint8(tid), ValueRank: rank, ArrayDimensions: dims}
	}
	typed := func(tid ua.TypeID, dt *ua.NodeID) *ua.FieldMetaData {
		f := field(tid, -1)
		f.DataType = dt
		return f
	}
	arrayOfString := field(ua.TypeIDString, 1, 2)
	arrayOfString.MaxStringLength = 3
	wide := field(ua.TypeIDUint64, 1, math.MaxUint32)
	union := func(f ...*ua.StructureField) *ua.DataSetMetaDataType {
		md := withField(rawStruct(ua.NewNumericNodeID(2, 51)))
		md.StructureDataTypes = append(md.StructureDataTypes, described(ua.NewNumericNodeID(2, 51), ua.StructureTypeUnion, f...))
		return md
	}
	recursive := withField(rawStruct(ua.NewNumericNodeID(2, 60)))
	recursive.StructureDataTypes = append(recursive.StructureDataTypes,
		described(ua.NewNumericNodeID(2, 60), ua.StructureTypeStructure, sfield("a", ua.NewNumericNodeID(2, 61))),
		described(ua.NewNumericNodeID(2, 61), ua.StructureTypeStructure, sfield("b", ua.NewNumericNodeID(2, 60))))
	deep := withField(rawStruct(ua.NewNumericNodeID(2, 1000)))
	for i := range uint32(ua.MaxBinaryNestingDepth) {
		deep.StructureDataTypes = append(deep.StructureDataTypes, described(ua.NewNumericNodeID(2, 1000+i), ua.StructureTypeStructure, sfield("n", ua.NewNumericNodeID(2, 1001+i))))
	}
	manyOptional := make([]*ua.StructureField, 33)
	for i := range manyOptional {
		manyOptional[i] = sfield("o", ns0(id.Byte))
		manyOptional[i].IsOptional = true
	}
	optionals := withField(rawStruct(ua.NewNumericNodeID(2, 52)))
	optionals.StructureDataTypes = append(optionals.StructureDataTypes, described(ua.NewNumericNodeID(2, 52), ua.StructureTypeStructureWithOptionalFields, manyOptional...))
	subtyped := withField(rawStruct(ua.NewNumericNodeID(2, 53)))
	subtyped.StructureDataTypes = append(subtyped.StructureDataTypes, described(ua.NewNumericNodeID(2, 53), ua.StructureTypeStructureWithSubtypedValues, sfield("s", ns0(id.Byte))))
	vector := sfield("v", ns0(id.Byte))
	vector.ValueRank = 1
	anyRank := sfield("v", ns0(id.Byte))
	anyRank.ValueRank = -2
	badEnum := scalarOf(sfield("e", ua.NewNumericNodeID(2, 54)))
	badEnum.EnumDataTypes = append(badEnum.EnumDataTypes, &ua.EnumDescription{DataTypeID: ua.NewNumericNodeID(2, 54), BuiltInType: 40})
	badSimple := scalarOf(sfield("e", ua.NewNumericNodeID(2, 54)))
	badSimple.SimpleDataTypes = append(badSimple.SimpleDataTypes, &ua.SimpleTypeDescription{DataTypeID: ua.NewNumericNodeID(2, 54)})
	noBits := withField(rawStruct(ua.NewNumericNodeID(2, 55)))
	noBits.EnumDataTypes = append(noBits.EnumDataTypes, &ua.EnumDescription{DataTypeID: ua.NewNumericNodeID(2, 55), BuiltInType: uint8(ua.TypeIDExtensionObject), EnumDefinition: &ua.EnumDefinition{}})

	for _, tc := range []struct {
		name string
		md   *ua.DataSetMetaDataType
		err  string // "" for none
	}{
		{"no metadata", nil, "no DataSetMetaData"},
		{"scalar", withField(field(ua.TypeIDInt32, -1)), ""},
		{"guid", withField(field(ua.TypeIDGUID, -1)), ""},
		{"array", withField(field(ua.TypeIDInt32, 2, 2, 3)), ""},
		{"array of strings", withField(arrayOfString), ""},
		{"fixed Go type", withField(rawStruct(ns0(id.Range))), ""},
		{"duration", scalarOf(sfield("d", ns0(id.Duration))), ""},
		{"enumeration", scalarOf(sfield("c", rawColour)), ""},
		{"option set field", scalarOf(sfield("c", rawFlags)), ""},
		{"string without length", withField(field(ua.TypeIDString, -1)), `field "f" has no MaxStringLength`},
		{"array without dimensions", withField(field(ua.TypeIDInt32, 1)), `field "f" has no ArrayDimensions`},
		{"unbounded array", withField(field(ua.TypeIDInt32, 1, 0)), `field "f" has no ArrayDimensions`},
		{"ValueRank 0", withField(field(ua.TypeIDInt32, 0, 1)), "ValueRank 0"},
		{"ValueRank any", withField(field(ua.TypeIDInt32, -2)), "ValueRank -2"},
		{"ValueRank of other dimensions", withField(field(ua.TypeIDInt32, 2, 1)), "ValueRank 2"},
		{"too large", withField(wide), "more than"},
		{"NodeId", withField(field(ua.TypeIDNodeID, -1)), "built-in type 17"},
		{"LocalizedText", withField(field(ua.TypeIDLocalizedText, -1)), "built-in type 21"},
		{"XmlElement", withField(field(ua.TypeIDXMLElement, -1)), "built-in type 16"},
		{"Variant", withField(field(ua.TypeIDVariant, -1)), "built-in type 24"},
		{"abstract Number", withField(typed(ua.TypeIDInt32, ns0(id.Number))), "abstract"},
		{"abstract structure", withField(rawStruct(ns0(id.Structure))), "abstract"},
		{"structure without DataType", withField(rawStruct(nil)), "without DataType"},
		{"structure without definition", withField(rawStruct(ua.NewNumericNodeID(2, 40))), "no StructureDefinition"},
		{"Go type of variable size", withField(rawStruct(ns0(id.EUInformation))), "no StructureDefinition"},
		{"nested string without length", scalarOf(sfield("s", ns0(id.LocaleID))), `field "s" has no MaxStringLength`},
		{"nested array without dimensions", scalarOf(vector), `field "v" has no ArrayDimensions`},
		{"nested ValueRank", scalarOf(anyRank), "ValueRank -2"},
		{"nested abstract", scalarOf(sfield("n", ns0(id.UInteger))), "abstract"},
		{"nested Enumeration", scalarOf(sfield("n", ns0(id.Enumeration))), "abstract"},
		{"nested structure", scalarOf(sfield("n", ns0(id.Structure))), "abstract"},
		{"nested unknown structure", scalarOf(sfield("n", ua.NewNumericNodeID(2, 40))), "no StructureDefinition"},
		{"nested empty Go type", scalarOf(sfield("n", ns0(id.Union))), "without content"},
		{"enumeration of no built-in type", badEnum, "built-in type 40"},
		{"simple type of no built-in type", badSimple, "built-in type 0"},
		{"field without DataType", scalarOf(sfield("n", nil)), "without DataType"},
		{"no field", scalarOf(nil), "without DataType"},
		{"recursive", recursive, "contains itself"},
		{"deep", deep, "nested"},
		{"33 optional fields", optionals, "optional fields"},
		{"subtyped", subtyped, "allow subtypes"},
		{"union of a string", union(sfield("s", ns0(id.String))), "MaxStringLength"},
		{"option set without bits", noBits, "no StructureDefinition"},
	} {
		err := CheckRawData(tc.md)
		if tc.err == "" {
			require.NoError(t, err, tc.name)
			continue
		}
		require.ErrorIs(t, err, ErrRawData, tc.name)
		require.ErrorContains(t, err, tc.err, tc.name)
	}
	// The second look at a type says the same.
	rt := newRawTypes(recursive, nil)
	_, first := rt.field(0)
	_, second := rt.field(0)
	require.EqualError(t, second, first.Error())
	twice := withField(rawStruct(rawInner))
	twice.Fields = append(twice.Fields, rawStruct(rawInner))
	require.NoError(t, CheckRawData(twice))
}

// TestRawDataTooLarge: the padding of absurd bounds is refused, as are the
// fields of an Action that do not fit.
func TestRawDataTooLarge(t *testing.T) {
	md := withField(&ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDString), DataType: ns0(id.String), ValueRank: -1, MaxStringLength: 1 << 31})
	_, err := Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingRawData, vf(0, "x"))}}, &EncodeOptions{MetaData: metaLookup(md)})
	require.ErrorIs(t, err, ErrMalformed)

	nm := actionRequestNM()
	nm.Messages = nm.Messages[:1]
	nm.Messages[0].Fields = nm.Messages[0].Fields[:1]
	nm.Messages[0].FieldEncoding = message.FieldEncodingRawData
	_, err = Encode(nm, &EncodeOptions{MetaData: metaLookup(md)})
	require.ErrorIs(t, err, ErrMalformed)
}

// Values and messages that do not fit the DataSetMetaData.
func TestRawDataMisfits(t *testing.T) {
	go1 := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewFourByteExpandedNodeID(0, id.RangeEncodingDefaultBinary)}
	short, broken := *go1, *go1
	short.Value = []byte{1}
	broken.Value = unencodable{}
	noEncoding := withField(rawStruct(ua.NewNumericNodeID(2, 56)))
	noEncoding.StructureDataTypes = append(noEncoding.StructureDataTypes, &ua.StructureDescription{DataTypeID: ua.NewNumericNodeID(2, 56),
		StructureDefinition: &ua.StructureDefinition{Fields: []*ua.StructureField{sfield("b", ns0(id.Byte))}}})
	encode := func(md *ua.DataSetMetaDataType, v any) ([]byte, error) {
		return Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingRawData, vf(0, v))}}, &EncodeOptions{MetaData: metaLookup(md)})
	}
	for name, tc := range map[string]struct {
		md *ua.DataSetMetaDataType
		v  any
	}{
		"Go type with a short body":  {withField(rawStruct(ns0(id.Range))), &short},
		"value that cannot encode":   {withField(rawStruct(ns0(id.Range))), &broken},
		"bytes behind the structure": {withField(rawStruct(rawInner)), opaque(t, rawInner, rawInnerBody+"00")},
		"string too long":            {withField(rawStruct(rawOpts)), opaque(t, rawOpts, "01000000 04000000 78787878 05")},
		"array too long":             {withField(rawStruct(rawInner)), opaque(t, rawInner, "01000000 01000000 78 04000000 01020304 02000000 01000000 02000000 0100 0200")},
		"switch of no field":         {withField(rawStruct(rawUnion)), opaque(t, rawUnion, "04000000")},
		"truncated switch":           {withField(rawStruct(rawUnion)), opaque(t, rawUnion, "04")},
		"truncated union field":      {withField(rawStruct(rawUnion)), opaque(t, rawUnion, "03000000 00")},
		"mask of no field":           {withField(rawStruct(rawOpts)), opaque(t, rawOpts, "04000000 05")},
		"truncated mask":             {withField(rawStruct(rawOpts)), opaque(t, rawOpts, "0400")},
		"option set too long":        {withField(rawStruct(rawFlags)), ua.NewExtensionObject(&ua.OptionSet{Value: []byte{1, 2, 3}})},
	} {
		_, err := encode(tc.md, tc.v)
		require.ErrorIs(t, err, ErrMalformed, name)
	}
	// An OptionSet is brought to its length, a null value as well.
	b, err := encode(withField(rawStruct(rawFlags)), ua.NewExtensionObject(&ua.OptionSet{Value: []byte{1}}))
	require.NoError(t, err)
	require.Equal(t, h(t, "01 03 02000000 0100 02000000 0000"), b)
	// Without a DefaultEncodingId a Structure can be sent, not received.
	b, err = encode(noEncoding, opaque(t, rawInner, "07"))
	require.NoError(t, err)
	require.Equal(t, h(t, "01 03 07"), b)
	_, err = Decode(b, &DecodeOptions{MetaData: metaLookup(noEncoding)})
	require.ErrorIs(t, err, ErrUnsupported)

	// A definition that is not that of the Go type.
	other := withField(rawStruct(ua.NewNumericNodeID(2, 58)))
	other.StructureDataTypes = append(other.StructureDataTypes, &ua.StructureDescription{DataTypeID: ua.NewNumericNodeID(2, 58),
		StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ns0(id.RangeEncodingDefaultBinary), Fields: []*ua.StructureField{sfield("b", ns0(id.Byte))}}})
	_, err = Decode(h(t, "01 03 07"), &DecodeOptions{MetaData: metaLookup(other)})
	require.ErrorIs(t, err, ErrMalformed)
	// A registered Go type that does not fit.
	_, err = Decode(h(t, "01 03 07"), &DecodeOptions{MetaData: metaLookup(withField(rawStruct(ns0(id.Range))))})
	require.ErrorIs(t, err, ErrMalformed)

	// Without bounds there is no padding.
	unbounded := scalarOf(sfield("s", ns0(id.String)))
	unbounded.StructureDataTypes = append(unbounded.StructureDataTypes,
		described(ua.NewNumericNodeID(2, 57), ua.StructureTypeUnion, sfield("s", ns0(id.String)), sfield("b", ns0(id.Byte))))
	b, err = encode(unbounded, opaque(t, ua.NewNumericNodeID(2, 50), "01000000 78"))
	require.NoError(t, err)
	require.Equal(t, h(t, "01 03 01000000 78"), b)
	unbounded.Fields[0] = rawStruct(ua.NewNumericNodeID(2, 57))
	b, err = encode(unbounded, opaque(t, ua.NewNumericNodeID(2, 57), "02000000 05"))
	require.NoError(t, err)
	require.Equal(t, h(t, "01 03 02000000 05"), b)

	// A null array is received as an empty one.
	nm, err := Decode(h(t, "01 03 ffffffff 0000"), &DecodeOptions{MetaData: metaLookup(withField(&ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDUint16), ValueRank: 1, ArrayDimensions: []uint32{1}}))})
	require.NoError(t, err)
	require.Equal(t, []uint16{}, nm.Messages[0].Fields[0].Value.Value.Value())
}

// unencodable is a Structure whose encoding fails.
type unencodable struct{}

func (unencodable) Encode() ([]byte, error) { return nil, ua.StatusBadEncodingError }
func (unencodable) Decode([]byte) (int, error) {
	return 0, ua.StatusBadDecodingError
}

// goTypes with and without parts of a variable size.
func TestRawDataGoSize(t *testing.T) {
	type nested struct {
		A bool
		B *ua.Range
		C time.Time
		D *ua.GUID
		E ua.StatusCode
	}
	type loop struct{ L *loop }
	for _, tc := range []struct {
		v    any
		size int64
	}{
		{nested{}, 1 + 16 + 8 + 16 + 4},
		{struct{ A int16 }{}, 2},
		{ua.EUInformation{}, -1},
		{struct{ A *ua.NodeID }{}, -1},
		{struct{ A *int32 }{}, -1},
		{loop{}, -1},
	} {
		require.Equal(t, tc.size, goSize(reflect.TypeOf(tc.v), 0), "%T", tc.v)
	}
}

// TestPicoSeconds: a decoder treats PicoSeconds of 10 000 and more as 9999, an
// encoder leaves them out without a Timestamp (Part 14 Tables 154 and 162).
func TestPicoSeconds(t *testing.T) {
	m := keyFrame(message.FieldEncodingVariant, vf(0, int32(1)))
	m.UADPMask = ua.UADPDataSetMessageContentMaskPicoSeconds | ua.UADPDataSetMessageContentMaskTimestamp
	m.PicoSeconds, m.Timestamp = 10000, ts
	nm := &message.NetworkMessage{UADPMask: ua.UADPNetworkMessageContentMaskPicoSeconds | ua.UADPNetworkMessageContentMaskTimestamp, PicoSeconds: math.MaxUint16, Timestamp: ts,
		Messages: []*message.DataSetMessage{m}}
	b, err := Encode(nm, nil)
	require.NoError(t, err)
	got, err := Decode(b, nil)
	require.NoError(t, err)
	require.Equal(t, uint16(9999), got.PicoSeconds)
	require.Equal(t, uint16(9999), got.Messages[0].PicoSeconds)

	nm.UADPMask, m.UADPMask = ua.UADPNetworkMessageContentMaskPicoSeconds, ua.UADPDataSetMessageContentMaskPicoSeconds
	b, err = Encode(nm, nil)
	require.NoError(t, err)
	require.Equal(t, h(t, "01 01 0100 0601000000"), b)
}

// TestMessageError: a DataSetMessage that cannot be decoded costs only itself:
// the Sizes say where the next one is.
func TestMessageError(t *testing.T) {
	// RawData without DataSetMetaData, a reserved DataSetMessage type,
	// reserved DataSetFlags2 bits and a good one.
	b := h(t, "41 04 0a00 0b00 0c00 0d00 0200 0200 0300 0800 03aa 8104 814000 01 0100 06 01000000")
	var ids []uint16
	var errs []error
	nm, err := Decode(b, &DecodeOptions{MessageError: func(i int, id uint16, err error) {
		require.Equal(t, len(ids), i)
		ids, errs = append(ids, id), append(errs, err)
	}})
	require.NoError(t, err)
	require.Equal(t, []uint16{10, 11, 12}, ids)
	require.ErrorIs(t, errs[0], ErrNoMetaData)
	require.ErrorIs(t, errs[1], ErrUnsupported)
	require.ErrorIs(t, errs[2], ErrMalformed)
	require.Equal(t, []*message.DataSetMessage{nil, nil, nil}, nm.Messages[:3])
	require.Equal(t, int32(1), nm.Messages[3].Fields[0].Value.Value.Value())

	_, err = Decode(b, nil)
	require.ErrorIs(t, err, ErrNoMetaData)

	// The only one, or one of an action message, fails the message.
	fail := &DecodeOptions{MessageError: func(int, uint16, error) { t.Error("MessageError") }}
	_, err = Decode(h(t, "41 01 0a00 03aa"), fail)
	require.ErrorIs(t, err, ErrNoMetaData)
}
