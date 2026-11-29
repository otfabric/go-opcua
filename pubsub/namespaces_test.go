// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/ua"
)

// TestNamespaceArray: the NodeIds of JSON messages have the URIs of the
// NamespaceArray of the Publisher, and become indexes of the array of the
// Subscriber, or of the Namespaces of the DataSetMetaData without one.
func TestNamespaceArray(t *testing.T) {
	t.Parallel()
	b := mqttbroker.New(mqttbroker.Options{})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	ds := NewMemoryDataSource()
	require.NoError(t, ds.Set(nodeA, ua.NewNumericNodeID(2, 5)))
	pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDNodeID))
	pds.DataSetMetaData.Namespaces = []string{"urn:a"}
	uris := func(u ...string) Option {
		return WithNamespaceArray(func() []string { return append([]string{"http://opcfoundation.org/UA/"}, u...) })
	}
	w := SetWriterQueue(DataSetWriter("w", 1, "pds"), "ns", "ns/meta")
	cfg := NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(
		MQTTConnection("pub", b.URL(), uint16(5), MappingJSON), JSONWriterGroup("wg", 1, 10*time.Millisecond, "ns", w)))
	sub := func(opts ...Option) *recorder {
		rec := &recorder{}
		p, err := New(NewConfiguration(nil, AttachReaderGroups(MQTTConnection("sub", b.URL(), nil, MappingJSON),
			ReaderGroup("rg", SetReaderQueue(DataSetReader("r", uint16(5), 0, 1, nil), "ns", "ns/meta")))), append(opts, WithDataSetHandler(rec.handler))...)
		require.NoError(t, err)
		require.NoError(t, p.Start(context.Background()))
		cleanup.Register(t, func() { _ = p.Close() })
		return rec
	}
	with, without := sub(uris("urn:x", "urn:y", "urn:a")), sub()
	p, err := New(cfg, WithDataSource(ds), uris("urn:pub", "urn:a"))
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	for rec, want := range map[*recorder]*ua.NodeID{with: ua.NewNumericNodeID(3, 5), without: ua.NewNumericNodeID(1, 5)} {
		require.Eventually(t, func() bool {
			for _, d := range rec.dataSets() {
				if f := d.Field("a"); d.Complete && f != nil && want.Equal(f.Value.Value().(*ua.NodeID)) {
					return true
				}
			}
			return false
		}, 5*time.Second, 2*time.Millisecond, "%v", want)
	}
}

// TestNamespaceArrayUADP: the NamespaceIndexes of UADP messages are those of the
// Namespaces of the DataSetMetaData, and become indexes of the array of the
// Subscriber (Part 14 §6.2.3.2.2).
func TestNamespaceArrayUADP(t *testing.T) {
	t.Parallel()
	for name, mask := range map[string]ua.DataSetFieldContentMask{"Variant": 0, "DataValue": ua.DataSetFieldContentMaskStatusCode} {
		t.Run(name, func(t *testing.T) {
			b := mqttbroker.New(mqttbroker.Options{})
			require.NoError(t, b.Start())
			cleanup.Register(t, b.Close)
			ds := NewMemoryDataSource()
			require.NoError(t, ds.Set(nodeA, ua.NewNumericNodeID(2, 5)))
			require.NoError(t, ds.Set(nodeB, ua.NewNumericNodeID(1, 5)))
			pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDNodeID), Var("b", nodeB, ua.TypeIDNodeID))
			pds.DataSetMetaData.Namespaces = []string{"urn:a"}
			uris := func(u ...string) Option {
				return WithNamespaceArray(func() []string { return append([]string{"http://opcfoundation.org/UA/"}, u...) })
			}
			w := DataSetWriter("w", 1, "pds")
			w.DataSetFieldContentMask = mask
			w = SetWriterQueue(w, "ns", "ns/meta")
			p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(
				MQTTConnection("pub", b.URL(), uint16(5), MappingUADP), WriterGroup("wg", 1, 10*time.Millisecond, w))), WithDataSource(ds), uris("urn:pub", "urn:a"))
			require.NoError(t, err)
			rec := &recorder{}
			sub, err := New(NewConfiguration(nil, AttachReaderGroups(MQTTConnection("sub", b.URL(), nil, MappingUADP),
				ReaderGroup("rg", SetReaderQueue(DataSetReader("r", uint16(5), 0, 1, pds.DataSetMetaData), "ns", "ns/meta")))),
				uris("urn:x", "urn:y", "urn:a"), WithDataSetHandler(rec.handler))
			require.NoError(t, err)
			for _, x := range []*PubSub{sub, p} {
				require.NoError(t, x.Start(context.Background()))
				cleanup.Register(t, func() { _ = x.Close() })
			}
			require.Eventually(t, func() bool { return len(rec.dataSets()) > 0 }, 5*time.Second, 2*time.Millisecond)
			d := rec.dataSets()[0]
			require.Equal(t, ua.NewNumericNodeID(3, 5), d.Field("a").Value.Value())
			require.Equal(t, ua.StatusBadEncodingError, d.Field("b").Status, "urn:pub is not one of the Namespaces")
		})
	}
}

// A panic of the application is counted, and the array empty.
func TestNamespaceArrayPanic(t *testing.T) {
	p, err := New(nil, WithNamespaceArray(func() []string { panic("boom") }))
	require.NoError(t, err)
	require.Nil(t, p.namespaceArray())
	require.Equal(t, uint64(1), p.panics.Load())
}
