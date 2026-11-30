// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubNamespaceArray: the NodeIds in the JSON messages of a server have the
// URIs of its NamespaceArray (Part 6 §5.4.2.10).
func TestPubSubNamespaceArray(t *testing.T) {
	b := mqttbroker.New(mqttbroker.Options{})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	src := ua.NewStringNodeID(2, "source")
	pds := pubsub.PublishedDataItems("pds", pubsub.Var("n", src, ua.TypeIDNodeID))
	srv, _ := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{pds}, pubsub.AttachWriterGroups(
		pubsub.MQTTConnection("pub", b.URL(), uint16(5), pubsub.MappingJSON),
		pubsub.JSONWriterGroup("wg", 1, 10*time.Millisecond, "ns", pubsub.SetWriterQueue(pubsub.DataSetWriter("w", 1, "pds"), "ns", ""))))))
	for ns := server.NewNodeNameSpace(srv, "urn:test:values"); ; ns = server.NewNodeNameSpace(srv, "urn:test:more") {
		if ns.ID() == src.Namespace() {
			ns.AddNewVariableStringNode("source", ua.NewNumericNodeID(ns.ID(), 70000))
			break
		}
		require.Less(t, ns.ID(), src.Namespace())
	}
	uri := srv.Namespaces()[src.Namespace()].Name()

	got := make(chan *ua.NodeID, 1)
	sub, err := pubsub.New(pubsub.NewConfiguration(nil, pubsub.AttachReaderGroups(pubsub.MQTTConnection("sub", b.URL(), nil, pubsub.MappingJSON),
		pubsub.ReaderGroup("rg", pubsub.SetReaderQueue(pubsub.DataSetReader("r", uint16(5), 0, 1, pubsub.DataSetMetaDataOf(pds)), "ns", "")))),
		pubsub.WithNamespaceArray(func() []string { return []string{"http://opcfoundation.org/UA/", "urn:a", "urn:b", "urn:c", uri} }),
		pubsub.WithDataSetHandler(func(ds *pubsub.ReceivedDataSet) {
			if f := ds.Field("n"); f != nil && f.Value != nil {
				if n, ok := f.Value.Value().(*ua.NodeID); ok {
					select {
					case got <- n:
					default:
					}
				}
			}
		}))
	require.NoError(t, err)
	require.NoError(t, sub.Start(context.Background()))
	cleanup.Register(t, func() { _ = sub.Close() })
	require.Eventually(t, func() bool {
		select {
		case n := <-got:
			return ua.NewNumericNodeID(4, 70000).Equal(n)
		default:
			return false
		}
	}, 10*time.Second, 2*time.Millisecond)
}

// TestPubSubDataTypeEncodings: the UaTypeId in the JSON messages of a server is the
// DataType (Part 6 §5.4.2.16 Table 40), of the HasEncoding References of its
// address space.
func TestPubSubDataTypeEncodings(t *testing.T) {
	b := mqttbroker.New(mqttbroker.Options{})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	src := ua.NewStringNodeID(4, "source")
	pds := pubsub.PublishedDataItems("pds", pubsub.Var("x", src, ua.TypeIDExtensionObject))
	srv, _ := testutil.NewTestServer(t, server.WithPubSub(pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{pds}, pubsub.AttachWriterGroups(
		pubsub.MQTTConnection("pub", b.URL(), uint16(5), pubsub.MappingJSON),
		pubsub.JSONWriterGroup("wg", 1, 10*time.Millisecond, "ids", pubsub.SetWriterQueue(pubsub.DataSetWriter("w", 1, "pds"), "ids", ""))))))
	const uri = "urn:test:ids"
	require.NoError(t, srv.ImportNodeSetXML([]byte(`<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>`+uri+`</Uri></NamespaceUris>
  <UADataType NodeId="ns=1;i=3001" BrowseName="1:T">
    <DisplayName>T</DisplayName>
    <References><Reference ReferenceType="i=45" IsForward="false">i=22</Reference></References>
  </UADataType>
  <UAObject NodeId="ns=1;i=5001" BrowseName="Default Binary">
    <DisplayName>Default Binary</DisplayName>
    <References>
      <Reference ReferenceType="i=38" IsForward="false">ns=1;i=3001</Reference>
      <Reference ReferenceType="i=40">i=76</Reference>
    </References>
  </UAObject>
</UANodeSet>`)))
	var encoding *ua.ExpandedNodeID
	for i, ns := range srv.Namespaces() {
		if ns.Name() == uri {
			encoding = ua.NewNumericExpandedNodeID(uint16(i), 5001)
		}
	}
	require.NotNil(t, encoding)
	for ns := server.NewNodeNameSpace(srv, "urn:test:values"); ; ns = server.NewNodeNameSpace(srv, "urn:test:more") {
		if ns.ID() == src.Namespace() {
			ns.AddNewVariableStringNode("source", &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: encoding, Value: []byte{1}})
			break
		}
		require.Less(t, ns.ID(), src.Namespace())
	}

	got := make(chan *ua.NodeID, 1)
	sub, err := pubsub.New(pubsub.NewConfiguration(nil, pubsub.AttachReaderGroups(pubsub.MQTTConnection("sub", b.URL(), nil, pubsub.MappingJSON),
		pubsub.ReaderGroup("rg", pubsub.SetReaderQueue(pubsub.DataSetReader("r", uint16(5), 0, 1, pubsub.DataSetMetaDataOf(pds)), "ids", "")))),
		pubsub.WithNamespaceArray(func() []string { return []string{"http://opcfoundation.org/UA/", uri} }),
		pubsub.WithDataSetHandler(func(ds *pubsub.ReceivedDataSet) {
			if f := ds.Field("x"); f != nil && f.Value != nil {
				if eo, ok := f.Value.Value().(*ua.ExtensionObject); ok && eo.TypeID != nil {
					select {
					case got <- eo.TypeID.NodeID:
					default:
					}
				}
			}
		}))
	require.NoError(t, err)
	require.NoError(t, sub.Start(context.Background()))
	cleanup.Register(t, func() { _ = sub.Close() })
	require.Eventually(t, func() bool {
		select {
		case n := <-got:
			return ua.NewNumericNodeID(1, 3001).Equal(n)
		default:
			return false
		}
	}, 10*time.Second, 2*time.Millisecond)
}
