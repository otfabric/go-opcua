// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// pubsubModelServer is a server with the PubSub configuration cfg and its
// information model, which is not started.
func pubsubModelServer(t *testing.T, cfg *ua.PubSubConfigurationDataType, opts ...Option) *Server {
	t.Helper()
	s, err := New(append([]Option{EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(cfg)}, opts...)...)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	require.NoError(t, s.BuildPubSubModel())
	return s
}

// TestPubSubMethodsNeedASession: the configuration Methods refuse a call without
// a Session, as the target of a PublishedActionMethod, and change nothing.
func TestPubSubMethodsNeedASession(t *testing.T) {
	t.Parallel()
	pds := pubsub.PublishedDataItems("pds", pubsub.Var("time", n0(id.ServerServerStatusCurrentTime), ua.TypeIDDateTime))
	s := pubsubModelServer(t, pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		pubsub.AttachReaderGroups(pubsub.AttachWriterGroups(pubsub.UDPConnection("conn", "opc.udp://239.0.0.1:4840", uint16(4)),
			pubsub.WriterGroup("wg", 2, time.Hour)), pubsub.ReaderGroup("rg"))))
	ids := s.componentsByPath()
	obj := func(kind pubsub.ComponentKind, names ...string) *ua.NodeID {
		n, ok := s.PubSubNodeID(ids[componentPathKey(kind, names)].id)
		require.True(t, ok, names)
		return n
	}
	conn, wg, rg := obj(pubsub.KindConnection, "conn"), obj(pubsub.KindWriterGroup, "conn", "wg"), obj(pubsub.KindReaderGroup, "conn", "rg")
	find := func(n *ua.NodeID, name string) *ua.NodeID {
		for _, r := range s.Node(n).refsSnapshot() {
			if r.IsForward && r.BrowseName.Name == name {
				return r.NodeID.NodeID
			}
		}
		t.Fatalf("%v has no %s", n, name)
		return nil
	}
	root, sets := n0(id.PublishSubscribe), n0(id.PublishSubscribePublishedDataSets)
	variable := &ua.PublishedVariableDataType{PublishedVariable: n0(id.ServerServerStatusCurrentTime), AttributeID: ua.AttributeIDValue}
	before := s.PubSub().Configuration()
	for _, x := range []struct {
		name        string
		obj, method *ua.NodeID
		args        []any
	}{
		{"AddConnection", root, n0(id.PublishSubscribeAddConnection), []any{pubsub.UDPConnection("c2", "opc.udp://239.0.0.1:4841", uint16(5))}},
		{"RemoveConnection", root, n0(id.PublishSubscribeRemoveConnection), []any{conn}},
		{"AddWriterGroup", conn, n0(id.PubSubConnectionTypeAddWriterGroup), []any{pubsub.WriterGroup("wg2", 3, time.Hour)}},
		{"AddReaderGroup", conn, n0(id.PubSubConnectionTypeAddReaderGroup), []any{pubsub.ReaderGroup("rg2")}},
		{"AddDataSetWriter", wg, n0(id.WriterGroupTypeAddDataSetWriter), []any{pubsub.DataSetWriter("w2", 9, "pds")}},
		{"AddDataSetReader", rg, n0(id.ReaderGroupTypeAddDataSetReader), []any{pubsub.DataSetReader("r2", uint16(4), 2, 3, nil)}},
		{"AddPublishedDataItems", sets, n0(id.DataSetFolderTypeAddPublishedDataItems),
			[]any{"d2", []string{"t"}, []uint16{}, []*ua.ExtensionObject{ua.NewExtensionObject(variable)}}},
		{"AddPublishedDataItemsTemplate", sets, n0(id.DataSetFolderTypeAddPublishedDataItemsTemplate),
			[]any{"d3", pds.DataSetMetaData, []*ua.ExtensionObject{ua.NewExtensionObject(variable)}}},
		{"Enable", find(conn, "Status"), n0(id.PubSubStatusTypeEnable), nil},
		{"Reset", find(conn, "Diagnostics"), n0(id.PubSubDiagnosticsTypeReset), nil},
	} {
		var args []*ua.Variant
		for _, a := range x.args {
			switch a.(type) {
			case *ua.PubSubConnectionDataType, *ua.WriterGroupDataType, *ua.ReaderGroupDataType, *ua.DataSetWriterDataType, *ua.DataSetReaderDataType, *ua.DataSetMetaDataType:
				a = ua.NewExtensionObject(a)
			}
			args = append(args, ua.MustVariant(a))
		}
		method := x.method
		if s.methods[methodKey(x.obj, method)] == nil {
			method = find(x.obj, x.name)
		}
		_, st := s.callActionMethod(context.Background(), x.obj, method, args)
		require.Equal(t, ua.StatusBadUserAccessDenied, st, x.name)
	}
	require.Equal(t, before, s.PubSub().Configuration())

	// A Method of the application is called.
	o, m := NewFolderNode(ua.NewStringNodeID(0, "app.obj"), "obj"), NewFolderNode(ua.NewStringNodeID(0, "app.run"), "run")
	m.SetNodeClass(ua.NodeClassMethod)
	ns, err := s.Namespace(0)
	require.NoError(t, err)
	ns.AddNode(o)
	ns.AddNode(m)
	o.AddRef(m, RefType(id.HasComponent), true)
	s.RegisterMethod(o.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	})
	_, st := s.callActionMethod(context.Background(), o.ID(), m.ID(), nil)
	require.Equal(t, ua.StatusOK, st)
}

// TestPubSubMirrorVariables: the mirror of a reader has the Variables of the
// fields of its DataSetMetaData, and a number of others that has a limit.
func TestPubSubMirrorVariables(t *testing.T) {
	t.Parallel()
	s := pubsubModelServer(t, pubsub.NewConfiguration(nil,
		pubsub.AttachReaderGroups(pubsub.UDPConnection("conn", "opc.udp://239.0.0.1:4840", uint16(4)),
			pubsub.ReaderGroup("rg", pubsub.SetMirror(pubsub.DataSetReader("r", uint16(4), 2, 3, nil), "M")))))
	rid := s.componentsByPath()[componentPathKey(pubsub.KindDataSetReader, []string{"conn", "rg", "r"})].id
	c := s.ps.model.comps[rid]
	write := func(md *ua.DataSetMetaDataType, changed []int, names ...string) {
		t.Helper()
		mw := &pubsub.MirrorWrite{Reader: rid, Mirror: &ua.SubscribedDataSetMirrorDataType{ParentNodeName: "M"}, MetaData: md, Changed: changed}
		for _, n := range names {
			mw.Fields = append(mw.Fields, pubsub.ReceivedField{Name: n, Value: DataValueFromValue(int32(1))})
		}
		require.NoError(t, s.writeMirror(mw))
	}
	vars := func() []string {
		var out []string
		for _, r := range c.mirror.refsSnapshot() {
			if r.IsForward && r.NodeClass == ua.NodeClassVariable {
				out = append(out, r.BrowseName.Name)
				require.NotNil(t, s.Node(r.NodeID.NodeID))
			}
		}
		require.Len(t, c.mvars, len(out))
		return out
	}
	var before int
	var gone *ua.NodeID
	for k := range 50 {
		md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Name: "same"}, {Name: fmt.Sprint("f", k)}, {}, {}}}
		write(md, []int{0, 1, 2, 3}, "same", fmt.Sprint("f", k), "", "")
		require.ElementsMatch(t, []string{"same", fmt.Sprint("f", k), "Field2", "Field3"}, vars())
		switch k {
		case 0:
			before, gone = len(c.nodes), c.mvars["f0"].ID()
		default:
			require.Len(t, c.nodes, before)
			require.Nil(t, s.Node(gone))
		}
		// Fields that are not in the message keep their Variables.
		write(md, []int{0}, "same")
		require.Len(t, vars(), 4)
	}
	same := c.mvars["same"]

	// Without DataSetMetaData.
	write(nil, []int{0}, "same")
	require.Equal(t, []string{"same"}, vars())
	require.Same(t, same, c.mvars["same"])
	write(nil, []int{0}, "other")
	require.Len(t, vars(), 2)
	for i := range maxMirrorVariables {
		c.mvars[fmt.Sprint("x", i)] = same
	}
	write(nil, []int{0}, "last")
	require.Len(t, c.mvars, 1)
}

// TestComponentPathKey: components with other names have other keys.
func TestComponentPathKey(t *testing.T) {
	t.Parallel()
	require.NotEqual(t, componentPathKey(pubsub.KindWriterGroup, []string{"a", "b\x00c"}), componentPathKey(pubsub.KindWriterGroup, []string{"a\x00b", "c"}))
}
