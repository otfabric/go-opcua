// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/appcall"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/pubsub/message"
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

// testEncodings is the DataType and its encoding.
type testEncodings [2]*ua.NodeID

func (e testEncodings) DataTypeOf(n *ua.NodeID) *ua.NodeID {
	if n.Equal(e[1]) {
		return e[0]
	}
	panic("boom")
}

func (e testEncodings) EncodingOf(n *ua.NodeID, _ byte) *ua.NodeID {
	if n.Equal(e[0]) {
		return e[1]
	}
	panic("boom")
}

// WithDataTypeEncodings maps the UaTypeIds of JSON messages (OPC 10000-6 §5.4.2.16).
// A panic of the application is counted, and the encoding not known. Those
// of the application run with a deadline (internal/appcall).
func TestDataTypeEncodings(t *testing.T) {
	testDataTypeEncodings(t)
	cleanup.Register(t, appcall.AsApplication())
	testDataTypeEncodings(t)
}

func testDataTypeEncodings(t *testing.T) {
	t.Helper()
	dt, enc := ua.NewNumericNodeID(1, 70301), ua.NewNumericNodeID(1, 70302)
	p, err := New(nil, WithDataTypeEncodings(testEncodings{dt, enc}), WithNamespaceArray(func() []string { return []string{"http://opcfoundation.org/UA/", "urn:a"} }))
	require.NoError(t, err)
	c := p.defaultCodecs(encJSON)
	for i, tc := range []struct {
		typeID *ua.NodeID
		doc    string
	}{{enc, `"nsu=urn:a;i=70301"`}, {ua.NewNumericNodeID(1, 70303), `"nsu=urn:a;i=70303"`}} {
		eo := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: tc.typeID}, Value: []byte{1}}
		nm := &message.NetworkMessage{JSONMask: ua.JSONNetworkMessageContentMaskSingleDataSetMessage, Messages: []*message.DataSetMessage{{
			JSONMask: ua.JSONDataSetMessageContentMaskFieldEncoding1 | ua.JSONDataSetMessageContentMaskFieldEncoding2,
			Fields:   []*message.Field{{Name: "f", Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(eo)}}},
		}}}
		b, err := c.Encode(nm, nil)
		require.NoError(t, err)
		require.Contains(t, string(b), tc.doc)
		for _, opts := range []*decodeOptions{nil, {}} {
			got, err := c.Decode(b, opts)
			require.NoError(t, err)
			back := got.Messages[0].Fields[0].Value.Value.Value().(*ua.ExtensionObject)
			require.Equal(t, tc.typeID.String(), back.TypeID.NodeID.String())
		}
		require.Equal(t, uint64(3*i), p.panics.Load())
	}
	p, err = New(nil)
	require.NoError(t, err)
	require.Nil(t, p.dataTypeEncodings())
}

// TestAnnouncedNamespaces: a Subscriber learns the Namespaces that the runtime
// of the Publisher filled in, and maps the indexes of the messages with them.
func TestAnnouncedNamespaces(t *testing.T) {
	t.Parallel()
	for _, mapping := range []MessageMapping{MappingUADP, MappingJSON} {
		b := mqttbroker.New(mqttbroker.Options{})
		require.NoError(t, b.Start())
		cleanup.Register(t, b.Close)
		ds := NewMemoryDataSource()
		require.NoError(t, ds.Set(nodeA, ua.NewNumericNodeID(2, 5)))
		require.NoError(t, ds.Set(nodeB, ua.NewNumericNodeID(1, 5)))
		pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDNodeID), Var("b", nodeB, ua.TypeIDNodeID))
		uris := func(u ...string) Option {
			return WithNamespaceArray(func() []string { return append([]string{"http://opcfoundation.org/UA/"}, u...) })
		}
		wg := WriterGroup("wg", 1, 10*time.Millisecond, SetWriterQueue(DataSetWriter("w", 1, "pds"), "ns", "ns/meta"))
		if mapping == MappingJSON {
			wg = JSONWriterGroup("wg", 1, 10*time.Millisecond, "ns", SetWriterQueue(DataSetWriter("w", 1, "pds"), "ns", "ns/meta"))
		}
		p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(MQTTConnection("pub", b.URL(), uint16(5), mapping), wg)),
			WithDataSource(ds), uris("urn:pub", "urn:a"))
		require.NoError(t, err)
		rec := &recorder{}
		sub, err := New(NewConfiguration(nil, AttachReaderGroups(MQTTConnection("sub", b.URL(), nil, mapping),
			ReaderGroup("rg", SetReaderQueue(DataSetReader("r", uint16(5), 0, 1, nil), "ns", "ns/meta")))),
			uris("urn:x", "urn:y", "urn:a"), WithDataSetHandler(rec.handler))
		require.NoError(t, err)
		for _, x := range []*PubSub{sub, p} {
			require.NoError(t, x.Start(context.Background()))
			cleanup.Register(t, func() { _ = x.Close() })
		}
		require.Eventually(t, func() bool {
			for _, d := range rec.dataSets() {
				if a, b := d.Field("a"), d.Field("b"); d.Complete && a != nil && b != nil {
					return ua.NewNumericNodeID(3, 5).Equal(a.Value.Value().(*ua.NodeID)) &&
						ua.NewStringNodeID(0, "nsu=urn:pub;i=5").Equal(b.Value.Value().(*ua.NodeID))
				}
			}
			return false
		}, 5*time.Second, 2*time.Millisecond)
	}
}

// TestFillNamespaces: a DataSetMetaData without Namespaces gets those of the
// NamespaceArray when the runtime starts (Part 14 §6.2.3.2.2, Part 5 §12.31),
// before it is published, and keeps them with its ConfigurationVersion.
func TestFillNamespaces(t *testing.T) {
	uris := []string{"http://opcfoundation.org/UA/", "urn:a", "urn:b"}
	version := &ua.ConfigurationVersionDataType{MajorVersion: 3, MinorVersion: 4}
	items := PublishedDataItems("items", Var("a", nodeA, ua.TypeIDNodeID))
	items.DataSetMetaData.ConfigurationVersion = version
	own := PublishedDataItems("own", Var("a", nodeA, ua.TypeIDNodeID))
	own.DataSetMetaData.Namespaces = []string{"urn:own"}
	in := []Field{{Name: "A", Type: ua.TypeIDInt32}}
	target := ActionTargetOf(1, "Run")
	cfg := NewConfiguration([]*ua.PublishedDataSetDataType{items, own, PublishedActions("actions", in, in, target),
		PublishedActionMethods("methods", in, in, []*ua.ActionTargetDataType{target}, []*ua.ActionMethodDataType{ActionMethodOf(nodeA, nodeB)})})
	p, err := New(cfg, WithNamespaceArray(func() []string { return uris }))
	require.NoError(t, err)
	first := p
	cleanup.Register(t, func() { _ = first.Close() })
	metaData := func(name string) []*ua.DataSetMetaDataType {
		id, ok := p.Lookup(KindPublishedDataSet, Root, name)
		require.True(t, ok)
		c, err := p.PublishedDataSetConfig(id)
		require.NoError(t, err)
		out := []*ua.DataSetMetaDataType{c.DataSetMetaData}
		switch src := c.DataSetSource.Value.(type) {
		case *ua.PublishedActionDataType:
			out = append(out, src.RequestDataSetMetaData)
		case *ua.PublishedActionMethodDataType:
			out = append(out, src.RequestDataSetMetaData)
		}
		return out
	}
	check := func(name string, want ...string) {
		t.Helper()
		for _, md := range metaData(name) {
			require.Equal(t, want, md.Namespaces, name)
		}
	}
	check("items")
	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, p.Start(ctx))
	// The array grows, and its order changes.
	uris = []string{"http://opcfoundation.org/UA/", "urn:b", "urn:a", "urn:c"}
	checkAll := func() {
		t.Helper()
		for _, name := range []string{"items", "actions", "methods"} {
			check(name, "urn:a", "urn:b")
		}
		check("own", "urn:own")
		require.Equal(t, version, metaData("items")[0].ConfigurationVersion)
	}
	checkAll()
	_, err = p.AddPublishedDataSet(PublishedDataItems("added", Var("a", nodeA, ua.TypeIDNodeID)))
	require.NoError(t, err)
	check("added", "urn:b", "urn:a", "urn:c")
	cancel()
	require.NoError(t, p.Start(context.Background()))
	checkAll()
	check("added", "urn:b", "urn:a", "urn:c")

	// Without the array, and with that of a server without namespaces.
	for _, opts := range [][]Option{nil, {WithNamespaceArray(func() []string { return uris[:1] })}} {
		p, err = New(NewConfiguration([]*ua.PublishedDataSetDataType{items}), opts...)
		require.NoError(t, err)
		require.NoError(t, p.Start(context.Background()))
		check("items")
		require.NoError(t, p.Close())
	}
}
