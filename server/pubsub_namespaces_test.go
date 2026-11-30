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
