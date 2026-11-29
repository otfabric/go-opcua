// SPDX-License-Identifier: MIT

package jsonmsg

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// verboseInfo has RegisterDataTypeInfo, verbosePlain only its encoding.
type verboseInfo struct{ X int32 }

func (*verboseInfo) String() string { return "" }

type verbosePlain struct{ X int32 }

func (*verbosePlain) String() string { return "" }

var (
	verboseInfoType  = ua.NewNumericNodeID(3, 70101)
	verboseInfoEnc   = ua.NewNumericNodeID(3, 70102)
	verbosePlainType = ua.NewNumericNodeID(3, 70103)
	verbosePlainEnc  = ua.NewNumericNodeID(3, 70104)
)

func init() {
	ua.RegisterExtensionObject(verboseInfoEnc, new(verboseInfo))
	ua.RegisterDataTypeInfo(new(verboseInfo), ua.DataTypeInfo{DataTypeID: verboseInfoType})
	ua.RegisterExtensionObject(verbosePlainEnc, new(verbosePlain))
}

// TestVerboseOwnNamespaces: the DataTypes of a DataSetMetaData are of its own
// namespaces (OPC 10000-5 §12.31), those of the values of the NamespaceArray.
func TestVerboseOwnNamespaces(t *testing.T) {
	array := []string{opcuaNamespace, "urn:server", "urn:other", "urn:types"}
	structure := func(dt *ua.NodeID, rank int32, defs ...*ua.StructureDescription) *ua.DataSetMetaDataType {
		return &ua.DataSetMetaDataType{
			Namespaces:         []string{"urn:types"},
			StructureDataTypes: defs,
			Fields:             []*ua.FieldMetaData{{Name: "f", BuiltInType: byte(ua.TypeIDExtensionObject), DataType: dt, ValueRank: rank}},
		}
	}
	encode := func(md *ua.DataSetMetaDataType, v any) string {
		t.Helper()
		b, err := Encode(verboseMessage(ua.MustVariant(v), ua.StatusGood, 0, false), &EncodeOptions{MetaData: lookupOf(md), NamespaceArray: array})
		require.NoError(t, err)
		return string(b)
	}
	decode := func(md *ua.DataSetMetaDataType, doc string) (any, error) {
		t.Helper()
		nm, err := Decode([]byte(doc), &DecodeOptions{MetaData: lookupOf(md), NamespaceArray: array})
		if err != nil {
			return nil, err
		}
		return nm.Messages[0].Fields[0].Value.Value.Value(), nil
	}

	own := structure(ua.NewNumericNodeID(1, 70101), -1)
	x := ua.NewExtensionObject(&verboseInfo{X: 7})
	doc := encode(own, x)
	require.JSONEq(t, `{"f":{"X":7}}`, doc)
	got, err := decode(own, doc)
	require.NoError(t, err)
	require.Equal(t, x.Value, got.(*ua.ExtensionObject).Value)

	// Not the index the values have, and not the DataType of another namespace.
	require.JSONEq(t, `{"f":{"UaTypeId":"nsu=urn:types;i=70101","X":7}}`, encode(structure(verboseInfoType, -1), x))
	other := structure(ua.NewNumericNodeID(1, 70101), -1)
	other.Namespaces = []string{"urn:other"}
	require.Contains(t, encode(other, x), "UaTypeId")
	none := structure(nil, -1)
	require.Contains(t, encode(none, x), "UaTypeId")
	_, err = decode(none, `{"f":{"X":7}}`)
	require.Error(t, err)
	_, err = decode(other, `{"f":{"X":7}}`)
	require.ErrorContains(t, err, "70101")

	// Without a NamespaceArray both have the Namespaces of the DataSetMetaData.
	b, err := Encode(verboseMessage(ua.MustVariant(x), ua.StatusGood, 0, false), &EncodeOptions{MetaData: lookupOf(structure(verboseInfoType, -1))})
	require.NoError(t, err)
	require.JSONEq(t, `{"f":{"X":7}}`, string(b))

	// A Go type known by its encoding only: the StructureDescription names it.
	plain := ua.NewExtensionObject(&verbosePlain{X: 8})
	require.Contains(t, encode(structure(ua.NewNumericNodeID(1, 70103), -1), plain), "UaTypeId")
	defs := []*ua.StructureDescription{nil, {DataTypeID: ua.NewNumericNodeID(1, 70103)},
		{DataTypeID: ua.NewNumericNodeID(1, 70103), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewTwoByteNodeID(0)}},
		{DataTypeID: ua.NewNumericNodeID(1, 70103), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(1, 70104)}},
		{DataTypeID: ua.NewNumericNodeID(1, 70101), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(1, 70102)}},
	}
	described := structure(ua.NewNumericNodeID(1, 70103), 1, defs...)
	doc = encode(described, []*ua.ExtensionObject{plain, nil, x})
	require.JSONEq(t, `{"f":[{"X":8},null,{"UaTypeId":"nsu=urn:types;i=70101","X":7}]}`, doc)
	got, err = decode(described, doc)
	require.NoError(t, err)
	els := got.([]*ua.ExtensionObject)
	require.Equal(t, plain.Value, els[0].Value)
	require.Nil(t, els[1].Value)
	require.Equal(t, x.Value, els[2].Value)

	// A body in another encoding keeps its UaTypeId (OPC 10000-6 §5.4.2.16
	// Table 40).
	opaque := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: verbosePlainEnc}, Value: []byte{9, 0, 0, 0}}
	described.Fields[0].ValueRank = -1
	doc = encode(described, opaque)
	require.JSONEq(t, `{"f":{"UaTypeId":"nsu=urn:types;i=70104","UaEncoding":1,"UaBody":"CQAAAA=="}}`, doc)
	got, err = decode(described, doc)
	require.NoError(t, err)
	require.Equal(t, &verbosePlain{X: 9}, got.(*ua.ExtensionObject).Value)
	// ... and without one the DataType is not added to a value that is none.
	_, err = decode(described, `{"f":5}`)
	require.Error(t, err)
}

// TestDecodeStructures: arrays of structures without UaTypeId, and those of
// OPC 10000-6 1.04.
func TestDecodeStructures(t *testing.T) {
	md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{
		Name: "f", BuiltInType: byte(ua.TypeIDExtensionObject), DataType: dataType(id.ConfigurationVersionDataType), ValueRank: 1,
	}}}
	version := &ua.ConfigurationVersionDataType{MajorVersion: 1, MinorVersion: 2}
	for _, doc := range []string{
		`[{"MajorVersion":1,"MinorVersion":2}]`,
		`[{"UaTypeId":"i=14593","MajorVersion":1,"MinorVersion":2}]`,
		`[{"TypeId":{"Id":14593},"Body":{"MajorVersion":1,"MinorVersion":2}}]`,
		`{"Value":[{"MajorVersion":1,"MinorVersion":2}]}`,
	} {
		v := decodeVerbose(t, md, doc).Value.Value().([]*ua.ExtensionObject)
		require.Equal(t, version, v[0].Value, doc)
	}
	// {} of an array is the null ExtensionObject (OPC 10000-6 §5.4.2.16).
	v := decodeVerbose(t, md, `[{ },{"MajorVersion":1}]`).Value.Value().([]*ua.ExtensionObject)
	require.Nil(t, v[0].Value)
	_, err := Decode([]byte(`{"f":[{"MajorVersion":1,"MajorVersion":2}]}`), &DecodeOptions{MetaData: lookupOf(md)})
	require.Error(t, err)
	_, err = Decode([]byte(`{"f":[[{}],7,null]}`), &DecodeOptions{MetaData: lookupOf(md)})
	require.Error(t, err)
}
