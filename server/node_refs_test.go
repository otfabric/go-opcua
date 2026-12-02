// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// countRefs counts the references of n of type rt and direction to target.
func countRefs(n *Node, target *ua.NodeID, rt uint32, forward bool) int {
	c := 0
	for _, r := range n.refsSnapshot() {
		if r != nil && r.IsForward == forward && r.ReferenceTypeID != nil && r.ReferenceTypeID.IntID() == rt &&
			r.NodeID != nil && r.NodeID.NodeID.String() == target.String() {
			c++
		}
	}
	return c
}

// AddRef records a reference on both ends (Part 3 §7.1), once, whichever
// end adds it and however often.
func TestAddRefRecordsBothEnds(t *testing.T) {
	ns := NewNameSpace("urn:test")
	parent := NewFolderNode(ua.NewStringNodeID(1, "Parent"), "Parent")
	child := NewFolderNode(ua.NewStringNodeID(1, "Child"), "Child")
	ns.AddNode(parent)
	ns.AddNode(child)

	parent.AddRef(child, id.Organizes, true)
	require.Equal(t, 1, countRefs(parent, child.ID(), id.Organizes, true))
	require.Equal(t, 1, countRefs(child, parent.ID(), id.Organizes, false))
	inv := child.refsSnapshot()[1]
	require.Equal(t, "Parent", inv.BrowseName.Name)
	require.Equal(t, ua.NodeClassObject, inv.NodeClass)
	require.NotNil(t, inv.TypeDefinition)

	// Again, and from the other end: no duplicates.
	parent.AddRef(child, id.Organizes, true)
	child.AddRef(parent, id.Organizes, false)
	require.Equal(t, 1, countRefs(parent, child.ID(), id.Organizes, true))
	require.Equal(t, 1, countRefs(child, parent.ID(), id.Organizes, false))

	// Inverse first: the forward end is recorded too.
	other := NewFolderNode(ua.NewStringNodeID(1, "Other"), "Other")
	other.AddRef(parent, id.HasComponent, false)
	require.Equal(t, 1, countRefs(parent, other.ID(), id.HasComponent, true))
	parent.AddRef(other, id.HasComponent, true)
	require.Equal(t, 1, countRefs(parent, other.ID(), id.HasComponent, true))
	require.Equal(t, 1, countRefs(other, parent.ID(), id.HasComponent, false))

	// Another reference type between the same nodes is another reference.
	parent.AddRef(child, id.HasComponent, true)
	require.Equal(t, 1, countRefs(child, parent.ID(), id.HasComponent, false))

	// A reference of a node to itself has both directions on the node.
	parent.AddRef(parent, id.HasNotifier, true)
	parent.AddRef(parent, id.HasNotifier, true)
	require.Equal(t, 1, countRefs(parent, parent.ID(), id.HasNotifier, true))
	require.Equal(t, 1, countRefs(parent, parent.ID(), id.HasNotifier, false))
}

// The inverse end of a HasTypeDefinition added from the type side gives the
// instance its type definition.
func TestAddRefInverseTypeDefinition(t *testing.T) {
	typ := NewFolderNode(ua.NewNumericNodeID(1, 9000), "T")
	typ.SetNodeClass(ua.NodeClassObjectType)
	inst := NewFolderNode(ua.NewStringNodeID(1, "I"), "I")
	require.Equal(t, ua.NewNumericNodeID(0, id.FolderType).String(), inst.typeDefinition().NodeID.String())
	typ.AddRef(inst, id.HasTypeDefinition, false)
	require.Equal(t, typ.ID().String(), inst.typeDefinition().NodeID.String())
}

// An Object "shall have exactly one type definition" (Part 3 §5.5.1): FolderType
// is that of a folder until it gets another one, and a Node of another NodeClass
// has none.
func TestNewFolderNode_TypeDefinition(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:test:folder")
	typeRefs := func(n *Node) (out []uint32) {
		for _, r := range n.refsSnapshot() {
			if isTypeDefinitionRef(r) {
				out = append(out, r.NodeID.NodeID.IntID())
			}
		}
		return out
	}
	n := ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "F"), "F"))
	require.Equal(t, []uint32{id.FolderType}, typeRefs(n))
	res := ns.Browse(&ua.BrowseDescription{NodeID: n.ID(), BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)})
	require.Len(t, res.References, 1)
	require.Equal(t, "FolderType", res.References[0].BrowseName.Name)
	require.Equal(t, ua.NodeClassObjectType, res.References[0].NodeClass)
	_, err := ua.Encode(res)
	require.NoError(t, err)

	n.AddRef(s.Node(ua.NewNumericNodeID(0, id.BaseObjectType)), id.HasTypeDefinition, true)
	require.Equal(t, []uint32{id.BaseObjectType}, typeRefs(n))
	require.Equal(t, ua.NewNumericNodeID(0, id.BaseObjectType).String(), n.typeDefinition().NodeID.String())

	// FolderType from either end is the one reference of the folder.
	folderType := s.Node(ua.NewNumericNodeID(0, id.FolderType))
	for i, forward := range []bool{true, false} {
		n := ns.AddNode(NewFolderNode(ua.NewNumericNodeID(ns.ID(), uint32(1000+i)), "F"))
		if forward {
			n.AddRef(folderType, id.HasTypeDefinition, true)
		} else {
			folderType.AddRef(n, id.HasTypeDefinition, false)
		}
		require.Equal(t, []uint32{id.FolderType}, typeRefs(n))
	}

	m := NewFolderNode(ua.NewStringNodeID(ns.ID(), "M"), "M")
	require.NotNil(t, m.typeDefinition())
	m.SetNodeClass(ua.NodeClassObject)
	require.NotNil(t, m.typeDefinition())
	m.SetNodeClass(ua.NodeClassMethod)
	require.Empty(t, typeRefs(m))
	require.Nil(t, m.typeDefinition())

	// The copies of AddObject and AddVariable.
	o := n.AddObject(NewFolderNode(ua.NewStringNodeID(ns.ID(), "O"), "O"))
	require.Equal(t, []uint32{id.FolderType}, typeRefs(o))
	o.AddRef(s.Node(ua.NewNumericNodeID(0, id.BaseObjectType)), id.HasTypeDefinition, true)
	require.Equal(t, []uint32{id.BaseObjectType}, typeRefs(o))
	v := n.AddVariable(NewFolderNode(ua.NewStringNodeID(ns.ID(), "V"), "V"))
	require.Equal(t, []uint32{id.BaseDataVariableType}, typeRefs(v))
}

// A Variable "shall have exactly one type definition" (Part 3 §5.6.2):
// BaseDataVariableType, or PropertyType for the target of a HasProperty
// Reference (§5.6.3), until it gets another one.
func TestNewVariableNode_TypeDefinition(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:test:variable")
	typeRefs := func(n *Node) (out []uint32) {
		for _, r := range n.refsSnapshot() {
			if isTypeDefinitionRef(r) {
				out = append(out, r.NodeID.NodeID.IntID())
			}
		}
		return out
	}
	folder := ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "F"), "F"))
	typ := func(i uint32) *Node { return s.Node(ua.NewNumericNodeID(0, i)) }

	n := ns.AddNewVariableStringNode("V", 1.5)
	folder.AddRef(n, id.HasComponent, true)
	require.Equal(t, []uint32{id.BaseDataVariableType}, typeRefs(n))
	res := ns.Browse(&ua.BrowseDescription{NodeID: n.ID(), BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)})
	require.Len(t, res.References, 1)
	require.Equal(t, "BaseDataVariableType", res.References[0].BrowseName.Name)
	require.Equal(t, ua.NodeClassVariableType, res.References[0].NodeClass)
	_, err := ua.Encode(res)
	require.NoError(t, err)
	n.AddRef(typ(id.AnalogItemType), id.HasTypeDefinition, true)
	require.Equal(t, []uint32{id.AnalogItemType}, typeRefs(n))

	// A Property, from either end, with its type definition added or not.
	for i, forward := range []bool{true, false} {
		p := ns.AddNode(NewVariableNode(ua.NewNumericNodeID(ns.ID(), uint32(1000+i)), "P", "x"))
		if forward {
			folder.AddRef(p, id.HasProperty, true)
		} else {
			p.AddRef(folder, id.HasProperty, false)
		}
		require.Equal(t, []uint32{id.PropertyType}, typeRefs(p))
		require.Equal(t, uint32(id.PropertyType), p.typeDefinition().NodeID.IntID())
		p.AddRef(typ(id.PropertyType), id.HasTypeDefinition, true)
		require.Equal(t, []uint32{id.PropertyType}, typeRefs(p))
	}
	// One that has a type definition of its own keeps it.
	n = ns.AddNewVariableStringNode("W", 1.5)
	n.AddRef(typ(id.PropertyType), id.HasTypeDefinition, true)
	folder.AddRef(n, id.HasProperty, true)
	require.Equal(t, []uint32{id.PropertyType}, typeRefs(n))

	// The copies of AddVariable and AddObject.
	v := folder.AddVariable(NewVariableNode(ua.NewStringNodeID(ns.ID(), "C"), "C", 1.5))
	require.Equal(t, []uint32{id.BaseDataVariableType}, typeRefs(v))
	o := folder.AddObject(NewVariableNode(ua.NewStringNodeID(ns.ID(), "O"), "O", 1.5))
	require.Equal(t, []uint32{id.BaseObjectType}, typeRefs(o))
}

// Deleting a node removes the inverse ends of its forward references from
// their targets, so the type nodes do not keep references to deleted
// instances; the references of which it is the target stay with their source.
func TestDeleteNodeUnlinksTargets(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:test:delete")
	typ := s.Node(ua.NewNumericNodeID(0, id.BaseObjectType))
	require.NotNil(t, typ)
	parent := NewFolderNode(ua.NewStringNodeID(ns.ID(), "Parent"), "Parent")
	child := NewFolderNode(ua.NewStringNodeID(ns.ID(), "Child"), "Child")
	ns.AddNode(parent)
	ns.AddNode(child)
	parent.AddRef(child, id.HasComponent, true)
	child.AddRef(typ, id.HasTypeDefinition, true)
	require.Equal(t, 1, countRefs(typ, child.ID(), id.HasTypeDefinition, false))

	require.Equal(t, ua.StatusGood, ns.DeleteNode(child.ID()))
	require.Zero(t, countRefs(typ, child.ID(), id.HasTypeDefinition, false))
	require.Equal(t, 1, countRefs(parent, child.ID(), id.HasComponent, true), "the parent removes its own reference")
	require.Equal(t, ua.StatusBadNodeIDUnknown, ns.DeleteNode(child.ID()))
}

// removeRefEnd finds the reference from both ends of the list, removes only
// the one that matches, and keeps the order of the others.
func TestRemoveRefEndKeepsOrder(t *testing.T) {
	ns := NewNameSpace("urn:test:order")
	hub := NewFolderNode(ua.NewStringNodeID(1, "Hub"), "Hub")
	ns.AddNode(hub)
	var kids []*Node
	for _, name := range []string{"A", "B", "C", "D", "E", "F", "G"} {
		k := NewFolderNode(ua.NewStringNodeID(1, name), name)
		ns.AddNode(k)
		hub.AddRef(k, id.Organizes, true)
		kids = append(kids, k)
	}
	// The references to the children, in order; the HasTypeDefinition of
	// the folder comes first.
	names := func() []string {
		var out []string
		for _, r := range hub.refsSnapshot() {
			switch {
			case r == nil:
				out = append(out, "nil")
			case r.ReferenceTypeID.IntID() == id.Organizes:
				out = append(out, r.NodeID.NodeID.StringID())
			}
		}
		return out
	}
	exp := func(n *Node) *ua.ExpandedNodeID { return ua.NewExpandedNodeID(n.ID(), "", 0) }
	organizes := ua.NewNumericNodeID(0, id.Organizes)
	require.Equal(t, uint32(id.HasTypeDefinition), hub.refsSnapshot()[0].ReferenceTypeID.IntID())

	// A reference that does not match in direction or type stays, and a
	// nil entry is passed over.
	hub.mu.Lock()
	hub.refs = slices.Insert(hub.refs, 2, nil)
	hub.mu.Unlock()
	require.Equal(t, []string{"A", "nil", "B", "C", "D", "E", "F", "G"}, names())
	require.False(t, hub.removeRefEnd(exp(kids[2]), organizes, false))
	require.False(t, hub.removeRefEnd(exp(kids[2]), ua.NewNumericNodeID(0, id.HasComponent), true))
	require.Equal(t, []string{"A", "nil", "B", "C", "D", "E", "F", "G"}, names())

	require.True(t, hub.removeRefEnd(exp(kids[5]), organizes, true), "found from the end")
	require.Equal(t, []string{"A", "nil", "B", "C", "D", "E", "G"}, names())
	require.True(t, hub.removeRefEnd(exp(kids[1]), organizes, true), "found from the start")
	require.Equal(t, []string{"A", "nil", "C", "D", "E", "G"}, names())
	require.True(t, hub.removeRefEnd(exp(kids[6]), organizes, true), "the last")
	require.Equal(t, []string{"A", "nil", "C", "D", "E"}, names())
	require.True(t, hub.removeRefEnd(exp(kids[0]), organizes, true), "the first child")
	require.Equal(t, []string{"nil", "C", "D", "E"}, names())
	require.True(t, hub.removeRefEnd(exp(kids[2]), organizes, true), "where both ends meet")
	require.Equal(t, []string{"nil", "D", "E"}, names())
	require.False(t, hub.removeRefEnd(exp(kids[2]), organizes, true), "already removed")
	require.Equal(t, 1, countRefs(kids[2], hub.ID(), id.Organizes, false), "the other end keeps its reference")
	require.Equal(t, uint32(id.HasTypeDefinition), hub.refsSnapshot()[0].ReferenceTypeID.IntID())
}

// AddNodes and AddReferences give the new reference its inverse end: the
// added node is browsable back to its parent.
func TestNodeManagementInverseReferences(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	srv.cfg.nodeManagement = true
	svc := &NodeManagementService{srv: srv}
	nid := ua.NewStringNodeID(ns.ID(), "added")
	resp, err := svc.AddNodes(context.Background(), nil, &ua.AddNodesRequest{
		RequestHeader: reqHeader(),
		NodesToAdd: []*ua.AddNodesItem{{
			ParentNodeID:       ua.NewExpandedNodeID(obj.ID(), "", 0),
			ReferenceTypeID:    ua.NewNumericNodeID(0, id.Organizes),
			RequestedNewNodeID: ua.NewExpandedNodeID(nid, "", 0),
			BrowseName:         &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "added"},
			NodeClass:          ua.NodeClassObject,
			TypeDefinition:     ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseObjectType), "", 0),
		}},
	}, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusGood, resp.(*ua.AddNodesResponse).Results[0].StatusCode)
	added := ns.Node(nid)
	require.NotNil(t, added)
	require.Equal(t, 1, countRefs(added, obj.ID(), id.Organizes, false))

	view := &ViewService{srv: srv}
	br, err := view.Browse(context.Background(), nil, &ua.BrowseRequest{
		RequestHeader: reqHeader(),
		NodesToBrowse: []*ua.BrowseDescription{{
			NodeID: nid, BrowseDirection: ua.BrowseDirectionInverse,
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true,
			ResultMask: uint32(ua.BrowseResultMaskAll),
		}},
	}, 2)
	require.NoError(t, err)
	res := br.(*ua.BrowseResponse).Results[0]
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Len(t, res.References, 1)
	require.Equal(t, obj.ID().String(), res.References[0].NodeID.NodeID.String())
	require.False(t, res.References[0].IsForward)
}

// Concurrent AddRef calls between the same nodes are race free.
func TestAddRefConcurrent(t *testing.T) {
	a := NewFolderNode(ua.NewStringNodeID(1, "A"), "A")
	nodes := make([]*Node, 16)
	for i := range nodes {
		nodes[i] = NewFolderNode(ua.NewNumericNodeID(1, uint32(100+i)), "N")
	}
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Add(2)
		go func() { defer wg.Done(); a.AddRef(n, id.Organizes, true) }()
		go func() { defer wg.Done(); n.AddRef(a, id.HasComponent, false) }()
	}
	wg.Wait()
	for _, n := range nodes {
		require.Equal(t, 1, countRefs(a, n.ID(), id.Organizes, true))
		require.Equal(t, 1, countRefs(n, a.ID(), id.Organizes, false))
		require.Equal(t, 1, countRefs(a, n.ID(), id.HasComponent, true))
	}
}

// RemoveRef removes what AddRef added: both ends, whichever end removes it.
func TestRemoveRefRemovesBothEnds(t *testing.T) {
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "urn:test:removeref")
	nsi := ns.ID()
	parent := NewFolderNode(ua.NewStringNodeID(nsi, "Parent"), "Parent")
	child := NewFolderNode(ua.NewStringNodeID(nsi, "Child"), "Child")
	ns.AddNode(parent)
	ns.AddNode(child)
	organizes := ua.NewNumericNodeID(0, id.Organizes)
	exp := func(n *Node) *ua.ExpandedNodeID { return ua.NewExpandedNodeID(n.ID(), "", 0) }

	parent.AddRef(child, id.Organizes, true)
	require.True(t, parent.RemoveRef(exp(child), organizes, true))
	require.Zero(t, countRefs(parent, child.ID(), id.Organizes, true))
	require.Zero(t, countRefs(child, parent.ID(), id.Organizes, false))
	require.False(t, parent.RemoveRef(exp(child), organizes, true), "already removed")

	// From the other end.
	parent.AddRef(child, id.Organizes, true)
	require.True(t, child.RemoveRef(exp(parent), organizes, false))
	require.Zero(t, countRefs(parent, child.ID(), id.Organizes, true))
	require.Zero(t, countRefs(child, parent.ID(), id.Organizes, false))

	// Only the other end holds it (a NodeSet or a one-sided
	// DeleteReferences left it so): it is removed there.
	parent.AddRef(child, id.Organizes, true)
	require.True(t, parent.removeRefEnd(exp(child), organizes, true))
	require.True(t, parent.RemoveRef(exp(child), organizes, true))
	require.Zero(t, countRefs(child, parent.ID(), id.Organizes, false))

	// Other references between the same nodes stay.
	parent.AddRef(child, id.Organizes, true)
	parent.AddRef(child, id.HasComponent, true)
	require.True(t, parent.RemoveRef(exp(child), ua.NewNumericNodeID(0, id.HasComponent), true))
	require.Equal(t, 1, countRefs(child, parent.ID(), id.Organizes, false))

	// A reference of a node to itself loses both directions.
	parent.AddRef(parent, id.HasNotifier, true)
	require.True(t, parent.RemoveRef(exp(parent), ua.NewNumericNodeID(0, id.HasNotifier), true))
	require.Zero(t, countRefs(parent, parent.ID(), id.HasNotifier, true))
	require.Zero(t, countRefs(parent, parent.ID(), id.HasNotifier, false))

	// A reference type of another namespace is matched with its namespace.
	custom := ua.NewNumericNodeID(nsi, id.Organizes)
	require.True(t, parent.addRef(child, custom, true))
	require.False(t, parent.RemoveRef(exp(child), ua.NewNumericNodeID(0, 4711), true))
	require.True(t, parent.RemoveRef(exp(child), custom, true))
	require.Equal(t, 1, countRefs(child, parent.ID(), id.Organizes, false), "the ns=0 Organizes stays")

	// A node in no namespace of a server has no way to the other end.
	loose := NewFolderNode(ua.NewStringNodeID(nsi, "Loose"), "Loose")
	loose.AddRef(child, id.HasComponent, true)
	require.True(t, loose.RemoveRef(exp(child), ua.NewNumericNodeID(0, id.HasComponent), true))
	require.Equal(t, 1, countRefs(child, loose.ID(), id.HasComponent, false))
	// Nor does a target on another server.
	remote := ua.NewExpandedNodeID(child.ID(), "", 1)
	require.False(t, parent.RemoveRef(remote, organizes, true))
	require.False(t, parent.RemoveRef(nil, organizes, true))
	require.False(t, parent.RemoveRef(exp(child), nil, true))
}
