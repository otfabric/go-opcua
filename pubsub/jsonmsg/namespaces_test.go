// SPDX-License-Identifier: MIT

package jsonmsg

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// TestValueNamespaces: the NodeIds and QualifiedNames of a DataSetMessage have
// the URIs of the NamespaceArray (OPC 10000-6 §5.4.2.10, §5.4.2.14), without one
// those of the Namespaces of the DataSetMetaData (Part 14 §6.2.3.2.2), and become
// indexes of those of the decoder.
func TestValueNamespaces(t *testing.T) {
	nm := &message.NetworkMessage{
		Type:     message.NetworkMessageDataSet,
		JSONMask: ua.JSONNetworkMessageContentMaskDataSetMessageHeader | ua.JSONNetworkMessageContentMaskSingleDataSetMessage,
		Messages: []*message.DataSetMessage{{
			Type:     message.DataSetMessageKeyFrame,
			JSONMask: ua.JSONDataSetMessageContentMaskFieldEncoding1 | ua.JSONDataSetMessageContentMaskFieldEncoding2,
			Fields: []*message.Field{
				{Name: "n", Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(ua.NewNumericNodeID(1, 70005))}},
				{Name: "q", Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(&ua.QualifiedName{NamespaceIndex: 2, Name: "x"})}},
			},
		}},
	}
	md := func(uris ...string) message.MetaDataLookup {
		return lookupOf(&ua.DataSetMetaDataType{Namespaces: uris, Fields: []*ua.FieldMetaData{{Name: "n"}, {Name: "q"}}})
	}
	for _, tc := range []struct {
		name string
		enc  EncodeOptions
		dec  DecodeOptions
		node *ua.NodeID
		qn   *ua.QualifiedName
	}{
		{"indexes", EncodeOptions{}, DecodeOptions{NamespaceArray: []string{opcuaNamespace, "urn:a"}}, ua.NewNumericNodeID(1, 70005), &ua.QualifiedName{NamespaceIndex: 2, Name: "x"}},
		{"metadata without Namespaces", EncodeOptions{MetaData: md()}, DecodeOptions{MetaData: md()}, ua.NewNumericNodeID(1, 70005), &ua.QualifiedName{NamespaceIndex: 2, Name: "x"}},
		{"arrays", EncodeOptions{NamespaceArray: []string{opcuaNamespace, "urn:a", "urn:b"}, MetaData: md("urn:other")},
			DecodeOptions{NamespaceArray: []string{opcuaNamespace, "urn:me", "urn:b", "urn:a"}, MetaData: md("urn:other")}, ua.NewNumericNodeID(3, 70005), &ua.QualifiedName{NamespaceIndex: 2, Name: "x"}},
		{"the Namespaces of the metadata", EncodeOptions{MetaData: md("urn:a", "urn:b")}, DecodeOptions{MetaData: md("urn:b", "urn:a")}, ua.NewNumericNodeID(2, 70005), &ua.QualifiedName{NamespaceIndex: 1, Name: "x"}},
		{"the metadata to the array", EncodeOptions{MetaData: md("urn:a", "urn:b")}, DecodeOptions{MetaData: md("urn:b", "urn:a"), NamespaceArray: []string{opcuaNamespace, "urn:me", "urn:b", "urn:a"}},
			ua.NewNumericNodeID(3, 70005), &ua.QualifiedName{NamespaceIndex: 2, Name: "x"}},
		{"unknown to the decoder", EncodeOptions{MetaData: md("urn:a", "urn:b")}, DecodeOptions{}, ua.NewStringNodeID(0, "nsu=urn:a;i=70005"), &ua.QualifiedName{Name: "nsu=urn:b;x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Encode(nm, &tc.enc)
			require.NoError(t, err)
			got, err := Decode(b, &tc.dec)
			require.NoError(t, err, string(b))
			f := got.Messages[0].Fields
			require.Equal(t, tc.node, f[0].Value.Value.Value(), string(b))
			require.Equal(t, tc.qn, f[1].Value.Value.Value(), string(b))
		})
	}
}

// TestMetaDataNamespaces: the NamespaceIndexes of a DataSetMetaData are those of
// its own Namespaces, if it has any (OPC 10000-5 §12.31), else of the array.
func TestMetaDataNamespaces(t *testing.T) {
	md := func(uris ...string) *ua.DataSetMetaDataType {
		return &ua.DataSetMetaDataType{Namespaces: uris, Fields: []*ua.FieldMetaData{{Name: "f", DataType: ua.NewNumericNodeID(1, 70005)}}}
	}
	enc := &EncodeOptions{NamespaceArray: []string{opcuaNamespace, "urn:server"}}
	dec := &DecodeOptions{NamespaceArray: []string{opcuaNamespace, "urn:me", "urn:server", "urn:a"}}
	for _, tc := range []struct {
		md   *ua.DataSetMetaDataType
		text string
		want *ua.NodeID
	}{
		{md("urn:a"), "nsu=urn:a;i=70005", ua.NewNumericNodeID(1, 70005)},
		{md(), "nsu=urn:server;i=70005", ua.NewNumericNodeID(2, 70005)},
	} {
		b, err := EncodeMetaData(&MetaDataMessage{MetaData: tc.md}, enc)
		require.NoError(t, err)
		require.Contains(t, string(b), tc.text)
		m, err := DecodeMetaData(b, dec)
		require.NoError(t, err)
		require.Equal(t, tc.want, m.MetaData.Fields[0].DataType)

		b, err = EncodeActionMetaData(&ActionMetaDataMessage{Request: tc.md, Response: tc.md,
			ActionTargets: []*ua.ActionTargetDataType{{ActionTargetID: 1}},
			ActionMethods: []*ua.ActionMethodDataType{{ObjectID: ua.NewNumericNodeID(1, 70007)}}}, enc)
		require.NoError(t, err)
		am, err := DecodeActionMetaData(b, dec)
		require.NoError(t, err)
		require.Equal(t, tc.want, am.Request.Fields[0].DataType)
		require.Equal(t, tc.want, am.Response.Fields[0].DataType)
		require.Equal(t, ua.NewNumericNodeID(2, 70007), am.ActionMethods[0].ObjectID)
	}
	bad := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Properties: []*ua.KeyValuePair{{Value: ua.MustVariant(&ua.ExtensionObject{Value: make(chan int)})}}}}}
	_, err := EncodeMetaData(&MetaDataMessage{MetaData: bad}, nil)
	require.Error(t, err)
	_, err = EncodeActionMetaData(&ActionMetaDataMessage{Request: bad, Response: md()}, nil)
	require.Error(t, err)
	_, err = EncodeActionMetaData(&ActionMetaDataMessage{Request: md(), Response: bad}, nil)
	require.Error(t, err)
	for _, doc := range []string{
		`{"MessageType":"ua-action-metadata","Request":{"Fields":1},"Response":{}}`,
		`{"MessageType":"ua-action-metadata","Request":{},"Response":{"Fields":1}}`,
	} {
		_, err := DecodeActionMetaData([]byte(doc), nil)
		require.Error(t, err, doc)
	}
}
