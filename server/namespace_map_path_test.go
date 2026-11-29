// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// mapPathFixture is a Server with the Reference top -HasComponent-> the Objects
// Object of a MapNamespace with the key "key".
func mapPathFixture(t *testing.T) (p *pathTest, top *Node, m *MapNamespace) {
	t.Helper()
	p = newPathTest(t)
	m = NewMapNamespace(p.srv, "urn:test:map")
	m.Data["key"] = int32(5)
	top = p.object("top", "top", p.srv.Node(ua.NewNumericNodeID(0, id.FolderType)))
	top.AddRef(m.Objects(), id.HasComponent, true)
	return p, top, m
}

func mapHops(m *MapNamespace, names ...string) []*ua.RelativePathElement {
	out := hops(names...)
	for _, e := range out {
		e.TargetName.NamespaceIndex = m.ID()
	}
	return out
}

// A path follows the References to and from the Nodes of a MapNamespace (Part 4
// §7.30): they are Nodes of the AddressSpace as others are.
func TestTranslate_MapNamespace(t *testing.T) {
	p, top, m := mapPathFixture(t)
	key := ua.NewStringNodeID(m.ID(), "key")
	target := func(n *ua.NodeID) []*ua.BrowsePathTarget {
		return []*ua.BrowsePathTarget{{TargetID: ua.NewExpandedNodeID(n, "", 0), RemainingPathIndex: allElementsProcessed}}
	}
	objects := m.Objects()
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: m.ID(), Name: "urn:test:map"}, objects.BrowseName())

	res := p.translate(top, mapHops(m, "urn:test:map")...)
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Equal(t, target(objects.ID()), res.Targets)
	res = p.translate(top, mapHops(m, "urn:test:map", "key")...)
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Equal(t, target(key), res.Targets)
	res = p.translate(objects, mapHops(m, "key")...)
	require.Equal(t, target(key), res.Targets)

	require.Equal(t, ua.StatusBadNoMatch, p.translate(objects, mapHops(m, "none")...).StatusCode)
	require.Equal(t, ua.StatusBadNoMatch, p.translate(objects, mapHops(m, "key", "key")...).StatusCode)
	inverse := mapHops(m, "key")
	inverse[0].IsInverse = true
	require.Equal(t, ua.StatusBadNoMatch, p.translate(objects, inverse...).StatusCode)
	gone, st := p.srv.relativePathTargets(ua.NewStringNodeID(m.ID(), "gone"), &ua.RelativePath{Elements: hops("x")}, nil)
	require.Equal(t, ua.StatusBadNodeIDUnknown, st)
	require.Empty(t, gone)
	_, st = p.srv.relativePathTargets(ua.NewStringNodeID(99, "gone"), &ua.RelativePath{Elements: hops("x")}, nil)
	require.Equal(t, ua.StatusBadNodeIDUnknown, st)

	// The Browse permission holds for them.
	_, st = p.srv.relativePathTargets(top.ID(), &ua.RelativePath{Elements: mapHops(m, "urn:test:map", "key")},
		func(n *ua.NodeID) bool { return n.Namespace() != m.ID() })
	require.Equal(t, ua.StatusBadNoMatch, st)

	// They have no type definition.
	require.Nil(t, (&pathWalk{srv: p.srv}).declaration(p.srv.pathNode(objects.ID()), pathElement{}))

	// The References of a walk are limited.
	w := &pathWalk{srv: p.srv, left: 1}
	require.Nil(t, w.matches(p.srv.pathNode(objects.ID()), pathElement{RelativePathElement: mapHops(m, "key")[0]}))
	require.Negative(t, w.left)

	// A NameSpace without Attributes has no Nodes.
	p.srv.AddNamespace(&silentNameSpace{MapNamespace: m})
	require.Nil(t, p.srv.pathNode(ua.NewStringNodeID(uint16(len(p.srv.Namespaces())-1), "x")))
}

// Query reads a value of a MapNamespace over a path.
func TestQuery_MapNamespacePath(t *testing.T) {
	p, top, m := mapPathFixture(t)
	p.srv.cfg.query = true
	q := &QueryService{srv: p.srv, cps: newCPStore[queryContinuation]()}
	for _, filter := range []*ua.ContentFilter{nil, {Elements: []*ua.ContentFilterElement{{
		FilterOperator: ua.FilterOperatorEquals,
		FilterOperands: []*ua.ExtensionObject{
			ua.NewExtensionObject(&ua.AttributeOperand{NodeID: top.ID(), BrowsePath: &ua.RelativePath{Elements: mapHops(m, "urn:test:map", "key")}, AttributeID: ua.AttributeIDValue}),
			ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(int32(5))}),
		},
	}}}} {
		resp, err := q.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
			RequestHeader: reqHeader(), Filter: filter,
			NodeTypes: []*ua.NodeTypeDescription{{TypeDefinitionNode: ua.NewNumericExpandedNodeID(0, id.FolderType),
				DataToReturn: []*ua.QueryDataDescription{{RelativePath: &ua.RelativePath{Elements: mapHops(m, "urn:test:map", "key")}, AttributeID: ua.AttributeIDValue}}}},
		}, 1)
		require.NoError(t, err)
		var got any
		for _, d := range resp.(*ua.QueryFirstResponse).QueryDataSets {
			if d.NodeID.NodeID.Equal(top.ID()) {
				got = d.Values[0].Value()
			}
		}
		require.EqualValues(t, 5, got)
	}
}

// The Nodes of a MapNamespace that Browse is asked for are its own, and the
// References those the description selects (Part 4 §5.9.2.2).
func TestMapNamespace_BrowseSelects(t *testing.T) {
	_, _, m := mapPathFixture(t)
	browse := func(n *ua.NodeID, change func(*ua.BrowseDescription)) *ua.BrowseResult {
		d := &ua.BrowseDescription{NodeID: n, ReferenceTypeID: ua.NewTwoByteNodeID(0), ResultMask: uint32(ua.BrowseResultMaskAll)}
		if change != nil {
			change(d)
		}
		return m.Browse(d)
	}
	objects := m.Objects().ID()
	children := func(d *ua.BrowseDescription) {
		d.ReferenceTypeID, d.IncludeSubtypes = ua.NewNumericNodeID(0, id.HierarchicalReferences), true
	}
	require.Equal(t, []string{"key"}, refNames(browse(objects, children).References))
	require.Empty(t, browse(objects, func(d *ua.BrowseDescription) { d.BrowseDirection = ua.BrowseDirectionInverse }).References)
	require.Empty(t, browse(objects, func(d *ua.BrowseDescription) { d.NodeClassMask = uint32(ua.NodeClassObject) }).References)
	require.Empty(t, browse(objects, func(d *ua.BrowseDescription) { d.ReferenceTypeID = ua.NewNumericNodeID(0, id.Organizes) }).References)
	require.Equal(t, ua.StatusGood, browse(ua.NewStringNodeID(m.ID(), "key"), nil).StatusCode)
	require.Equal(t, ua.StatusBadNodeIDUnknown, browse(ua.NewStringNodeID(m.ID(), "gone"), nil).StatusCode)
	root := browse(m.Root().ID(), children)
	require.Len(t, root.References, 1)
	require.Equal(t, m.Objects().BrowseName(), root.References[0].BrowseName)

	// The BrowseName of a key is the one of the References to it.
	dv := m.Attribute(ua.NewStringNodeID(m.ID(), "key"), ua.AttributeIDBrowseName)
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: m.ID(), Name: "key"}, dv.Value.Value())
	for _, a := range []ua.AttributeID{ua.AttributeIDNodeClass, ua.AttributeIDBrowseName, ua.AttributeIDValue} {
		require.Equal(t, ua.StatusBadNodeIDUnknown, m.Attribute(ua.NewStringNodeID(m.ID(), "gone"), a).Status)
	}
}

// The Objects Object of a namespace is a Node of it, and its BrowseName as well.
func TestNodeNameSpace_ObjectsBrowseName(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:test:objects")
	want := &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "urn:test:objects"}
	require.Equal(t, want, ns.Objects().BrowseName())

	// "Each Object shall have exactly one type definition" (Part 3 §5.5.1).
	res := ns.Browse(&ua.BrowseDescription{
		NodeID:          ns.Objects().ID(),
		BrowseDirection: ua.BrowseDirectionForward,
		ReferenceTypeID: ua.NewTwoByteNodeID(0),
		ResultMask:      uint32(ua.BrowseResultMaskAll),
	})
	require.Len(t, res.References, 1)
	requireTypeRef(t, res.References[0], id.FolderType, ua.NodeClassObjectType)
}
