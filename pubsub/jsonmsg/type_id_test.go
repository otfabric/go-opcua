// SPDX-License-Identifier: MIT

package jsonmsg

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// typeEncodings are the HasEncoding References {DataType, Default Binary} of a test.
type typeEncodings [][2]*ua.NodeID

func (e typeEncodings) DataTypeOf(encodingID *ua.NodeID) *ua.NodeID {
	for _, x := range e {
		if encodingID.Equal(x[1]) {
			return x[0]
		}
	}
	return nil
}

func (e typeEncodings) EncodingOf(dataTypeID *ua.NodeID, mask byte) *ua.NodeID {
	for _, x := range e {
		if dataTypeID.Equal(x[0]) && mask == ua.ExtensionObjectBinary {
			return x[1]
		}
	}
	return nil
}

// TestUaTypeID: the UaTypeId of a Structure without a Go type is its DataType (OPC
// 10000-6 §5.4.2.16 Table 40), of the StructureDescriptions of the DataSetMetaData
// or of the application.
func TestUaTypeID(t *testing.T) {
	node := func(n uint32) *ua.NodeID { return ua.NewNumericNodeID(2, 70200+n) }
	opaque := func(n uint32) *ua.ExtensionObject {
		return &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: node(n)}, Value: []byte{1}}
	}
	description := func(ns uint16) *ua.StructureDescription {
		return &ua.StructureDescription{DataTypeID: ua.NewNumericNodeID(ns, 70201), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(ns, 70202)}}
	}
	meta := func(ns uint16, uris ...string) message.MetaDataLookup {
		return lookupOf(&ua.DataSetMetaDataType{Namespaces: uris, StructureDataTypes: []*ua.StructureDescription{description(ns)},
			Fields: []*ua.FieldMetaData{{Name: "f", BuiltInType: byte(ua.TypeIDExtensionObject)}}})
	}
	array := []string{opcuaNamespace, "urn:app", "urn:types"}
	app := typeEncodings{{node(3), node(4)}}
	for _, tt := range []struct {
		name         string
		enc          EncodeOptions
		encoding, dt uint32 // the last digit of the TypeID and of the UaTypeId
	}{
		{"metadata", EncodeOptions{MetaData: meta(2)}, 2, 1},
		{"metadata with Namespaces", EncodeOptions{MetaData: meta(2, "urn:x", "urn:types")}, 2, 1},
		{"metadata and NamespaceArray", EncodeOptions{MetaData: meta(1, "urn:types"), NamespaceArray: array}, 2, 1},
		{"metadata before the application", EncodeOptions{MetaData: meta(1, "urn:types"), NamespaceArray: array, Encodings: typeEncodings{{node(9), node(2)}}}, 2, 1},
		{"application", EncodeOptions{NamespaceArray: array, Encodings: app}, 4, 3},
		{"application, not in the metadata", EncodeOptions{MetaData: meta(1, "urn:types"), NamespaceArray: array, Encodings: app}, 4, 3},
		// The indexes of the application are not those of the messages.
		{"application without NamespaceArray", EncodeOptions{Encodings: app}, 4, 4},
		{"of another namespace", EncodeOptions{MetaData: meta(1, "urn:other"), NamespaceArray: array}, 2, 2},
		{"not known", EncodeOptions{MetaData: meta(2)}, 6, 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nm := verboseMessage(ua.MustVariant(opaque(tt.encoding)), ua.StatusGood, 0, false)
			dec := &DecodeOptions{MetaData: tt.enc.MetaData, NamespaceArray: tt.enc.NamespaceArray, Encodings: tt.enc.Encodings}
			for _, mask := range []ua.JSONDataSetMessageContentMask{ua.JSONDataSetMessageContentMaskFieldEncoding2,
				ua.JSONDataSetMessageContentMaskFieldEncoding1 | ua.JSONDataSetMessageContentMaskFieldEncoding2} {
				nm.Messages[0].JSONMask = mask
				b, err := Encode(nm, &tt.enc)
				require.NoError(t, err)
				require.Contains(t, string(b), "i="+node(tt.dt).String()[len("ns=2;i="):]+`","UaEncoding":1,"UaBody":"AQ=="`)
				got, err := Decode(b, dec)
				require.NoError(t, err, string(b))
				eo := got.Messages[0].Fields[0].Value.Value.Value().(*ua.ExtensionObject)
				require.Equal(t, node(tt.encoding).String(), eo.TypeID.NodeID.String(), string(b))
			}
		})
	}

	// The DataSetMetaData has the Default Binary encoding only.
	typed := func(types ...*ua.StructureDescription) *encodings {
		return &encodings{x: newMetaDataIndex(&ua.DataSetMetaDataType{StructureDataTypes: types}, nil)}
	}
	e := typed(description(2))
	require.Nil(t, e.EncodingOf(node(1), ua.ExtensionObjectXML))
	require.Equal(t, node(2), e.EncodingOf(node(1), ua.ExtensionObjectBinary))

	// The first description of a type that names the other NodeId.
	e = typed(nil, &ua.StructureDescription{}, &ua.StructureDescription{StructureDefinition: &ua.StructureDefinition{}},
		&ua.StructureDescription{DataTypeID: node(1), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewTwoByteNodeID(0)}},
		description(2), description(2))
	require.Equal(t, node(2), e.EncodingOf(node(1), ua.ExtensionObjectBinary))
	require.Equal(t, node(1), e.DataTypeOf(node(2)))
	require.Nil(t, e.DataTypeOf(node(3)))
	require.Nil(t, e.DataTypeOf(nil))

	// The fields of an Action.
	nm := actionRequest()
	nm.Messages[0].Fields = []*message.Field{actionField("a", opaque(4))}
	b, err := Encode(nm, &EncodeOptions{NamespaceArray: array, Encodings: app})
	require.NoError(t, err)
	require.True(t, strings.Contains(string(b), `"nsu=urn:types;i=70203"`), string(b))
	got, err := Decode(b, &DecodeOptions{NamespaceArray: array, Encodings: app})
	require.NoError(t, err)
	require.Equal(t, node(4).String(), got.Messages[0].Fields[0].Value.Value.Value().(*ua.ExtensionObject).TypeID.NodeID.String())
}
