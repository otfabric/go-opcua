// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestNodeNameSpace_Nodes(t *testing.T) {
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "http://example.com/ns")
	n := ns.AddNewVariableStringNode("temp", float64(21.5))

	nodes := ns.Nodes()
	require.GreaterOrEqual(t, len(nodes), 1)
	var found bool
	for _, node := range nodes {
		if node.ID().String() == n.ID().String() {
			found = true
			break
		}
	}
	require.True(t, found)
}

func TestMapNamespace_Nodes(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns")
	ns.SetValue("a", int32(1))
	ns.SetValue("b", int32(2))

	nodes := ns.Nodes()
	require.Len(t, nodes, 2)
}

func TestIsSubtypeOf(t *testing.T) {
	srv := newTestServer()
	rootNS, err := srv.Namespace(0)
	require.NoError(t, err)

	base := rootNS.Node(ua.NewNumericNodeID(0, id.BaseDataVariableType))
	require.NotNil(t, base)

	custom := NewNode(
		ua.NewStringNodeID(2, "CustomType"),
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassVariableType)),
		},
		nil, nil,
	)
	customNS := NewNodeNameSpace(srv, "http://example.com/custom")
	customNS.AddNode(custom)
	base.AddRef(custom, id.HasSubtype, true)

	require.True(t, srv.isSubtypeOf(custom.ID(), base.ID()))
	require.True(t, srv.isSubtypeOf(custom.ID(), custom.ID()))
	require.False(t, srv.isSubtypeOf(base.ID(), custom.ID()))
}

func TestNodeTypeDefinition(t *testing.T) {
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "http://example.com/td")
	v := ns.AddNewVariableStringNode("v", int32(1))
	typedef := rootNSNode(srv, id.BaseDataVariableType)
	require.NotNil(t, typedef)
	v.AddRef(typedef, id.HasTypeDefinition, true)

	got := nodeTypeDefinition(v)
	require.NotNil(t, got)
	require.Equal(t, uint32(id.BaseDataVariableType), got.IntID())
}

func rootNSNode(srv *Server, numericID uint32) *Node {
	rootNS, err := srv.Namespace(0)
	if err != nil {
		return nil
	}
	return rootNS.Node(ua.NewNumericNodeID(0, numericID))
}

// TestSubtypes: the subtypes of a type are found once for each state of the type
// tree, and change with it.
func TestSubtypes(t *testing.T) {
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "http://example.com/types")
	newType := func(name string, refs ...*ua.ReferenceDescription) *Node {
		return ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), name), map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassObjectType)),
			ua.AttributeIDBrowseName: DataValueFromValue(attrs.BrowseName(name)),
		}, refs, nil))
	}
	a, b, c := newType("a"), newType("b"), newType("c")
	subtypes := func(n *Node) []string {
		ids := []string{}
		for _, x := range getSubRefs(srv, n.ID()) {
			ids = append(ids, x.StringID())
		}
		set := srv.subtypesOf(n.ID())
		require.Len(t, set.set, len(ids))
		require.Same(t, set, srv.subtypesOf(n.ID()), "it is found once")
		return ids
	}
	require.Empty(t, subtypes(a))

	a.AddRef(b, id.HasSubtype, true)
	require.Equal(t, []string{"b"}, subtypes(a))
	b.AddReference(c, hasSubtype, true)
	require.Equal(t, []string{"b", "c"}, subtypes(a))
	require.True(t, srv.isSubtypeOf(c.ID(), a.ID()))
	require.False(t, srv.isSubtypeOf(nil, a.ID()))

	// Other references, and instances, are no change.
	set := srv.subtypesOf(a.ID())
	a.AddRef(c, id.Organizes, true)
	ns.AddNewVariableStringNode("v", int32(1))
	require.Same(t, set, srv.subtypesOf(a.ID()))

	// A caller may append to what it got.
	_ = append(getSubRefs(srv, a.ID()), a.ID())
	require.Len(t, getSubRefs(srv, a.ID()), 2)

	require.True(t, b.RemoveRef(ua.NewExpandedNodeID(c.ID(), "", 0), hasSubtype, true))
	require.Equal(t, []string{"b"}, subtypes(a))

	// A node with references to subtypes, in place of one without.
	ref := refTo(c, hasSubtype, true)
	newType("b", ref)
	require.Equal(t, []string{"b", "c"}, subtypes(a))
	newType("b")
	require.Equal(t, []string{"b"}, subtypes(a))
	newType("b", ref)
	require.Equal(t, ua.StatusGood, ns.DeleteNode(b.ID()))
	require.Equal(t, []string{"b"}, subtypes(a), "the reference of a stays")

	// A type of another server.
	far := ua.NewExpandedNodeID(ua.NewStringNodeID(ns.ID(), "far"), "", 1)
	d := newType("d", &ua.ReferenceDescription{ReferenceTypeID: hasSubtype, IsForward: true, NodeID: far})
	require.Equal(t, []string{"far"}, subtypes(d))
	require.True(t, d.removeRefEnd(far, hasSubtype, true))
	require.Empty(t, subtypes(d))

	// removeRefsTo.
	d.AddRef(c, id.HasSubtype, true)
	require.Equal(t, []string{"c"}, subtypes(d))
	d.removeRefsTo(map[string]bool{c.ID().String(): true})
	require.Empty(t, subtypes(d))

	// A loop.
	x, y := newType("x"), newType("y")
	x.AddRef(y, id.HasSubtype, true)
	y.AddRef(x, id.HasSubtype, true)
	require.Equal(t, []string{"y", "x"}, subtypes(x))

	// Neither the types that are not there, nor those of a namespace that does
	// not tell its changes, are kept.
	require.NotSame(t, srv.subtypesOf(ua.NewStringNodeID(ns.ID(), "none")), srv.subtypesOf(ua.NewStringNodeID(ns.ID(), "none")))
	require.NotSame(t, srv.subtypesOf(ua.NewStringNodeID(99, "none")), srv.subtypesOf(ua.NewStringNodeID(99, "none")))
	own := &ownNodes{NodeNameSpace: NewNodeNameSpace(srv, "http://example.com/own")}
	srv.mu.Lock()
	srv.namespaces[own.ID()] = own
	srv.publishNamespaces()
	srv.mu.Unlock()
	d.AddRef(own.AddNewVariableStringNode("o", int32(1)), id.HasSubtype, true)
	require.NotSame(t, srv.subtypesOf(d.ID()), srv.subtypesOf(d.ID()))
}

// ownNodes is a NameSpace of an application.
type ownNodes struct{ *NodeNameSpace }

// TestSubtypes_Bound: the index of the subtypes has a bound, and nothing that
// changed while it was made.
func TestSubtypes_Bound(t *testing.T) {
	srv := newTestServer()
	base := ua.NewNumericNodeID(0, id.BaseEventType)
	set := srv.subtypesOf(base)
	require.Equal(t, 1+len(set.ids), srv.types.size)
	srv.types.size = maxIndexedSubtypes
	folder := ua.NewNumericNodeID(0, id.FolderType)
	srv.subtypesOf(folder)
	require.Equal(t, 1+len(srv.subtypesOf(folder).ids), srv.types.size)
	require.NotSame(t, set, srv.subtypesOf(base))

	state := srv.types.changes.Load()
	srv.noteTypes()
	srv.types.keep("k", set, state)
	require.Nil(t, srv.types.sets["k"])
	(*Server)(nil).noteTypes()
}

// BenchmarkIsSubtypeOf: an answer takes no walk of the type tree.
func BenchmarkIsSubtypeOf(b *testing.B) {
	srv := newTestServer()
	base, typ := ua.NewNumericNodeID(0, id.BaseEventType), ua.NewNumericNodeID(0, id.AuditSessionEventType)
	for b.Loop() {
		if !srv.isSubtypeOf(typ, base) {
			b.Fatal("no subtype")
		}
	}
}
