// SPDX-License-Identifier: MIT

package ua

import (
	"math"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/stretchr/testify/require"
)

// dynSetJSON is dynSet with the DataTypes only the JSON tests have.
func dynSetJSON(t testing.TB) *DynamicTypes {
	t.Helper()
	s := dynSet(t)
	optional := func(name string, dataType *NodeID, rank int32) *StructureField {
		f := dynField(name, dataType, rank)
		f.IsOptional = true
		return f
	}
	for _, dt := range []*DynamicType{
		dynStructure(300, StructureTypeStructureWithOptionalFields,
			optional("Arr", ns0(id.Int32), 1), optional("M", ns0(id.Int32), 2), optional("In", dynID(dtInner), -1),
			optional("EU", ns0(id.EUInformation), -1), optional("OS", dynID(dtOptionSet), -1)),
		dynStructure(310, StructureTypeStructure, dynField("In", dynID(dtInner), -1)),
		{DataTypeID: dynID(320), Name: "NoEncoding", Definition: &StructureDefinition{}},
	} {
		require.NoError(t, s.Add(dt))
	}
	return s
}

// withSet is the option that gives the set.
func withSet(s *DynamicTypes) CodecOption {
	return WithDynamicTypes(func(*NodeID) *DynamicTypes { return s })
}

// dynJSON decodes an ExtensionObject of DataType n with the members.
func dynJSON(s *DynamicTypes, n uint32, members string) (*DynamicStructure, error) {
	eo := new(ExtensionObject)
	typeID := `{"UaTypeId":"` + dynID(n).String() + `"`
	if members != "" {
		typeID += ","
	}
	if err := DecodeJSON([]byte(typeID+members+"}"), eo, withSet(s)); err != nil {
		return nil, err
	}
	return eo.Value.(*DynamicStructure), nil
}

// OPC 10000-6 §5.4.6, §5.4.2.16: a Structure the program has no type for, in every
// form of a field.
func TestDynamicTypesJSON(t *testing.T) {
	s := dynSetJSON(t)
	const eu = `{"NamespaceUri":"urn:eu","UnitId":4,"DisplayName":{"Text":"C"}}`
	v, err := dynJSON(s, dtOuter, `
		"I":-7, "S":"pump", "LT":{"Locale":"de","Text":"Pumpe"}, "Unknown":{"x":1},
		"In":{"A":1,"B":"one"}, "Arr":[1,2,3], "Ins":[{"A":2},null,{"B":"three"}],
		"M":{"Array":[1.5,2,3,4,5,6],"Dimensions":[2,3]},
		"V":{"UaType":5,"Value":9}, "N":{"UaType":11,"Value":3.5},
		"St":{"UaTypeId":"i=887","NamespaceUri":"urn:eu","UnitId":4},
		"Dec":{"Scale":2,"Value":"12345"}, "EU":`+eu+`, "E":"On_1",
		"OS":{"Value":"BQ==","ValidBits":"Bw=="}, "U":5, "Str":"simple",
		"Abs":{"UaTypeId":"ns=2;i=100","A":4,"B":"four"}, "Opt":{"Value":"AQ=="},
		"EUs":[`+eu+`], "Time":"2026-11-28T12:00:00Z"`)
	require.NoError(t, err)
	field := func(name string) any {
		t.Helper()
		x, ok := v.Field(name)
		require.True(t, ok, name)
		return x
	}
	require.Equal(t, int32(-7), field("I"))
	require.Equal(t, "Pumpe", field("LT").(*LocalizedText).Text)
	require.Equal(t, []any{int32(1), "one"}, field("In").(*DynamicStructure).Fields)
	require.Equal(t, []int32{1, 2, 3}, field("Arr"))
	ins := field("Ins").([]*DynamicStructure)
	require.Len(t, ins, 3)
	require.Equal(t, []any{int32(2), ""}, ins[0].Fields)
	require.Equal(t, []any{nil, nil}, ins[1].Fields)
	require.Equal(t, &DynamicMatrix{Dimensions: []int32{2, 3}, Values: []float64{1.5, 2, 3, 4, 5, 6}}, field("M"))
	require.Equal(t, uint16(9), field("V").(*Variant).Value())
	require.Equal(t, int32(4), field("St").(*ExtensionObject).Value.(*EUInformation).UnitID)
	require.Equal(t, []byte{2, 0, 0x39, 0x30}, field("Dec").(*ExtensionObject).Value)
	require.Equal(t, int32(1), field("E"))
	require.Equal(t, []byte{5}, field("OS").(*OptionSet).Value)
	require.Equal(t, uint32(5), field("U"))
	require.Equal(t, []any{int32(4), "four"}, field("Abs").(*ExtensionObject).Value.(*DynamicStructure).Fields)
	require.Len(t, field("EUs"), 1)

	// It is encoded in UA Binary with the Default Binary encoding, and back.
	eo := NewExtensionObject(v)
	require.Equal(t, dynID(dtOuter+1).String(), eo.TypeID.NodeID.String())
	back, err := dynDecode(t, s, dynEncode(t, v))
	require.NoError(t, err)
	require.Equal(t, dynEncode(t, v), dynEncode(t, back.Value.(*DynamicStructure)))

	// "fields with default values are omitted" in the Compact form: what is missing
	// has its default value.
	v, err = dynJSON(s, dtOuter, "")
	require.NoError(t, err)
	zero, err := s.New(dynID(dtOuter))
	require.NoError(t, err)
	got, want := dynEncode(t, v), dynEncode(t, zero)
	require.Equal(t, want, got)
}

// The forms of the ExtensionObject (OPC 10000-6 §5.4.2.16): members in place, a body
// of the 1.04 encoding, a Variant and a binary body.
func TestDynamicTypesJSONForms(t *testing.T) {
	s := dynSetJSON(t)
	for _, doc := range []string{
		`{"UaTypeId":"ns=2;i=100","A":1,"B":"x"}`,
		`{"UaTypeId":"ns=2;i=100","UaBody":{"A":1,"B":"x"}}`,
		`{"TypeId":{"Id":100,"Namespace":2},"Body":{"A":1,"B":"x"}}`,
	} {
		var eo ExtensionObject
		require.NoError(t, DecodeJSON([]byte(doc), &eo, withSet(s)), doc)
		require.Equal(t, []any{int32(1), "x"}, eo.Value.(*DynamicStructure).Fields, doc)
		require.Error(t, DecodeJSON([]byte(doc), &eo), doc)
	}
	var v Variant
	require.NoError(t, DecodeJSON([]byte(`{"UaType":22,"Value":[{"UaTypeId":"ns=2;i=100","A":1}]}`), &v, withSet(s)))
	require.Equal(t, int32(1), v.Value().([]*ExtensionObject)[0].Value.(*DynamicStructure).Fields[0])

	// The UaTypeId is the DataType: the binary body gets the Id of its encoding.
	var eo ExtensionObject
	binary := `{"UaTypeId":"ns=2;i=150","UaEncoding":1,"UaBody":"AQAAAAIAAAA="}`
	require.NoError(t, DecodeJSON([]byte(binary), &eo, withSet(s)))
	require.Equal(t, dynID(dtType2+1).String(), eo.TypeID.NodeID.String())
	require.NoError(t, s.DecodeExtensionObject(&eo))
	require.Equal(t, []any{int32(1), int32(2)}, eo.Value.(*DynamicStructure).Fields)
	require.NoError(t, DecodeJSON([]byte(binary), &eo))
	require.Equal(t, dynID(dtType2).String(), eo.TypeID.NodeID.String())

	for _, doc := range []string{
		`{"UaTypeId":"ns=2;i=999","A":1}`,       // not in the set
		`{"UaTypeId":"ns=2;i=120","A":1}`,       // not a Structure
		`{"UaTypeId":"ns=2;i=320","A":1}`,       // without a Default Binary encoding
		`{"TypeId":{"Id":100,"Namespace":2}}`,   // no Body
		`{"UaTypeId":"ns=2;i=100","UaBody":[]}`, // not an object
	} {
		require.ErrorIs(t, DecodeJSON([]byte(doc), &eo, withSet(s)), StatusBadDecodingError, doc)
	}
	nothing := WithDynamicTypes(func(*NodeID) *DynamicTypes { return nil })
	require.Error(t, DecodeJSON([]byte(`{"UaTypeId":"ns=2;i=100"}`), &eo, nothing))
}

// OPC 10000-6 §5.4.7 and §5.4.8: the EncodingMask and the SwitchField.
func TestDynamicTypesJSONOptional(t *testing.T) {
	s := dynSetJSON(t)
	for _, tc := range []struct {
		members string
		want    []any
	}{
		{`"X":1,"Y":2,"O1":3`, []any{int32(1), int32(3), int8(2), nil}},
		{`"EncodingMask":1,"O1":3`, []any{int32(0), int32(3), int8(0), nil}},
		{`"EncodingMask":2,"O1":null`, []any{int32(0), nil, int8(0), int32(0)}},
		{`"EncodingMask":0`, []any{int32(0), nil, int8(0), nil}},
	} {
		v, err := dynJSON(s, dtTypeA, tc.members)
		require.NoError(t, err, tc.members)
		require.Equal(t, tc.want, v.Fields, tc.members)
	}
	// A present field that is left out has its default value (Table 47).
	v, err := dynJSON(s, 300, `"EncodingMask":31`)
	require.NoError(t, err)
	require.Equal(t, []int32{}, v.Fields[0])
	require.Equal(t, &DynamicMatrix{Dimensions: []int32{0, 0}}, v.Fields[1])
	require.IsType(t, (*DynamicStructure)(nil), v.Fields[2])
	require.IsType(t, (*EUInformation)(nil), v.Fields[3])
	require.IsType(t, (*OptionSet)(nil), v.Fields[4])
	_, err = dynDecode(t, s, dynEncode(t, v))
	require.NoError(t, err)

	for _, tc := range []struct {
		members string
		sw      uint32
		want    any
	}{
		{``, 0, nil},
		{`"SwitchField":0`, 0, nil},
		{`"SwitchField":1,"Field1":7`, 1, int32(7)},
		{`"Field1":7`, 1, int32(7)},
		{`"SwitchField":1`, 1, int32(0)},
	} {
		u, err := dynJSON(s, dtType1, tc.members)
		require.NoError(t, err, tc.members)
		require.Equal(t, tc.sw, u.Switch, tc.members)
		require.Equal(t, tc.want, u.Fields[0], tc.members)
	}
	// Subtyped values are a Variant or an ExtensionObject.
	v, err = dynJSON(s, dtSubtyped, `"V":{"UaTypeId":"ns=2;i=100","A":1},"W":{"UaType":6,"Value":2},"X":3`)
	require.NoError(t, err)
	require.Equal(t, int32(2), v.Fields[1].(*Variant).Value())
	require.IsType(t, (*DynamicStructure)(nil), v.Fields[0].(*ExtensionObject).Value)

	for _, tc := range []struct {
		n       uint32
		members string
	}{
		{dtTypeA, `"EncodingMask":"x"`},
		{dtTypeA, `"EncodingMask":4`},
		{dtTypeA, `"EncodingMask":1,"O2":3`},
		{dtTypeA, `"O2":"x"`},
		{dtType1, `"SwitchField":"x"`},
		{dtType1, `"SwitchField":3`},
		{dtType1, `"SwitchField":0,"Field1":1`},
		{dtType1, `"SwitchField":2,"Field1":1`},
		{dtType1, `"Field1":1,"Field2":{}`},
		{dtType1, `"Field1":"x"`},
		{dtUnknownFld, ``},
		{dtOuter, `"Arr":3`},
		{dtOuter, `"Arr":["x"]`},
		{dtOuter, `"In":3`},
		{dtOuter, `"E":"On"`},
		{dtOuter, `"E":"On_4294967296"`},
		{dtOuter, `"Str":3`},
		{dtOuter, `"M":[1]`},
		{dtOuter, `"M":{"Array":[1],"Dimensions":1}`},
		{dtOuter, `"M":{"Array":[1],"Dimensions":[1]}`},
		{dtOuter, `"M":{"Array":[1],"Dimensions":[1,2]}`},
		{dtOuter, `"M":{"Array":[1],"Dimensions":[1,-1]}`},
		{dtOuter, `"M":{"Array":[1],"Dimensions":[2147483647,2147483647]}`},
		{dtOuter, `"M":{"Array":{},"Dimensions":[0,0]}`},
		{dtOuter, `"M":{"Array":["x"],"Dimensions":[1,1]}`},
	} {
		_, err := dynJSON(s, tc.n, tc.members)
		require.Error(t, err, tc.members)
	}
	v, err = dynJSON(s, dtOuter, `"M":{"Array":null,"Dimensions":[0,3]},"E":1`)
	require.NoError(t, err)
	m, _ := v.Field("M")
	require.Equal(t, &DynamicMatrix{Dimensions: []int32{0, 3}, Values: []float64{}}, m)
}

// OPC 10000-6 §5.4.3: a Decimal as a field and in a Variant.
func TestDynamicTypesJSONDecimal(t *testing.T) {
	s := dynSetJSON(t)
	for value, want := range map[string][]byte{
		`"0"`: {0}, `"127"`: {127}, `"128"`: {128, 0}, `"-1"`: {0xff}, `"-128"`: {0x80, 0xff},
		`"-129"`: {0x7f, 0xff}, `"12345"`: {0x39, 0x30}, `12345`: {0x39, 0x30}, `null`: {0},
	} {
		v, err := dynJSON(s, dtOuter, `"Dec":{"Scale":-2,"Value":`+value+`}`)
		require.NoError(t, err, value)
		dec, _ := v.Field("Dec")
		require.Equal(t, append([]byte{0xfe, 0xff}, want...), dec.(*ExtensionObject).Value, value)
	}
	for _, doc := range []string{`null`, `{}`, `{"UaTypeId":"i=50","UaEncoding":1,"UaBody":"AAAB"}`, `{"UaTypeId":"i=50","Value":"1"}`} {
		_, err := dynJSON(s, dtOuter, `"Dec":`+doc)
		require.NoError(t, err, doc)
	}
	var v Variant
	require.NoError(t, DecodeJSON([]byte(`{"UaType":22,"Value":{"UaTypeId":"i=50","Scale":1,"Value":"5"}}`), &v))
	require.Equal(t, []byte{1, 0, 5}, v.Value().(*ExtensionObject).Value)
	for _, doc := range []string{`1`, `{"Scale":40000}`, `{"Value":true}`, `{"Value":"1.5"}`, `{"Value":"` + strings.Repeat("9", maxDecimalDigits+1) + `"}`} {
		_, err := dynJSON(s, dtOuter, `"Dec":`+doc)
		require.Error(t, err, doc)
	}
}

// A document of elements that leave out every field is bounded.
func TestDynamicTypesJSONLimit(t *testing.T) {
	s := dynSetJSON(t)
	wide := make([]*StructureField, 4096)
	for i := range wide {
		wide[i] = dynField("F"+strings.Repeat("x", i%7), ns0(id.Byte), -1)
	}
	require.NoError(t, s.Add(dynStructure(330, StructureTypeStructure, wide...)))
	require.NoError(t, s.Add(dynStructure(340, StructureTypeStructure, dynField("W", dynID(330), 1))))
	_, err := dynJSON(s, 340, `"W":[`+strings.Repeat("null,", 1024)+`null]`)
	require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded)
	_, err = dynJSON(s, 340, `"W":[`+strings.Repeat("null,", 512)+`{}]`)
	require.NoError(t, err)
	d := &jsonDecoder{o: newCodecOptions(nil), dynamicFields: maxDynamicJSONFields}
	_, err = d.dynamicStructure(s, s.Type(dynID(dtInner)), &jsonNode{kind: jsonObject})
	require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded)
}

// FuzzDynamicTypesJSON checks that a decoded value has a UA Binary encoding that
// decodes to the same value.
func FuzzDynamicTypesJSON(f *testing.F) {
	s := dynSetJSON(f)
	ids := []uint32{dtOuter, dtTypeA, dtType1, dtSubtyped, dtSubUnion, dtRecursive, dtEmpty, 300, 310}
	for i, members := range []string{
		`"I":1,"Arr":[1],"M":{"Array":[1],"Dimensions":[1,1]},"Dec":{"Value":"-1"},"E":"On_1"`,
		`"EncodingMask":1,"O1":3`, `"Field2":{"A":1}`, `"W":{"UaType":6,"Value":2}`, `"SwitchField":1`,
		`"Next":[{"Next":[]},null]`, ``, `"EncodingMask":31`, `"In":null`,
	} {
		f.Add(uint8(i), `{`+members+`}`)
	}
	f.Fuzz(func(t *testing.T, n uint8, doc string) {
		dt := ids[int(n)%len(ids)]
		eo := new(ExtensionObject)
		if DecodeJSON([]byte(`{"UaTypeId":"`+dynID(dt).String()+`","UaBody":`+doc+`}`), eo, withSet(s)) != nil {
			return
		}
		v, ok := eo.Value.(*DynamicStructure)
		if !ok {
			return // the document has an encoding of its own
		}
		b, err := v.Encode()
		if err != nil || len(b) > math.MaxUint16 {
			return // a String that is too long, a nested value without an encoding
		}
		back := &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: dynID(dt + 1)}, RawBody: b}
		if err := s.DecodeExtensionObject(back); err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		again, err := back.Value.(*DynamicStructure).Encode()
		if err != nil || string(again) != string(b) {
			t.Fatalf("%s: %x, then %x, %v", doc, b, again, err)
		}
	})
}
