// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// TestDeleteNodes_MethodHandlers: a deleted Method, or a Method of a deleted
// Object, cannot be called.
func TestDeleteNodes_MethodHandlers(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	srv.cfg.nodeManagement = true
	nodes := &NodeManagementService{srv: srv}
	methods := &MethodService{srv: srv}
	del := func(n *Node) ua.StatusCode {
		t.Helper()
		resp, err := nodes.DeleteNodes(context.Background(), nil, &ua.DeleteNodesRequest{RequestHeader: reqHeader(), NodesToDelete: []*ua.DeleteNodesItem{{NodeID: n.ID(), DeleteTargetReferences: true}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.DeleteNodesResponse).Results[0]
	}
	call := func(obj, method *Node) ua.StatusCode {
		return methods.callMethod(context.Background(), &ua.CallMethodRequest{ObjectID: obj.ID(), MethodID: method.ID()}).StatusCode
	}
	node := func(name string, class ua.NodeClass) *Node {
		return ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), name), Attributes{
			ua.AttributeIDNodeClass:  DataValueFromValue(uint32(class)),
			ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: name}),
		}, nil, nil))
	}
	handler := func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	}
	obj, other := node("obj", ua.NodeClassObject), node("other", ua.NodeClassObject)
	typ, super := node("type", ua.NodeClassObjectType), node("super", ua.NodeClassObjectType)
	super.AddRef(typ, RefType(id.HasSubtype), true)
	obj.AddRef(typ, RefType(id.HasTypeDefinition), true)
	m, m2 := node("m", ua.NodeClassMethod), node("m2", ua.NodeClassMethod)
	obj.AddRef(m, RefType(id.HasComponent), true)
	obj.AddRef(m2, RefType(id.HasComponent), true)
	other.AddRef(m2, RefType(id.HasComponent), true)
	// The Method of the supertype with the BrowseName of m.
	decl := ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), "decl"), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName: DataValueFromValue(m.BrowseName()),
	}, nil, nil))
	super.AddRef(decl, RefType(id.HasComponent), true)
	for _, c := range [][2]*Node{{obj, m}, {obj, m2}, {other, m2}, {obj, decl}} {
		srv.RegisterMethod(c[0].ID(), c[1].ID(), handler)
		require.Equal(t, ua.StatusOK, call(c[0], c[1]))
	}

	require.Equal(t, ua.StatusOK, del(m))
	require.Equal(t, ua.StatusBadMethodInvalid, call(obj, m))
	require.Equal(t, ua.StatusBadMethodInvalid, call(obj, decl))
	require.Equal(t, ua.StatusOK, call(obj, m2))
	ns.AddNode(m)
	require.Equal(t, ua.StatusBadMethodInvalid, call(obj, m), "also when the node is added again")

	require.Equal(t, ua.StatusOK, del(obj))
	ns.AddNode(obj)
	require.Equal(t, ua.StatusBadMethodInvalid, call(obj, m2))
	require.Equal(t, ua.StatusOK, call(other, m2))
	require.Nil(t, srv.methodKeysOf(nil))

	// References to what is not there.
	lost := node("lost", ua.NodeClassMethod)
	lost.refs = References{nil, {ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), NodeID: ua.NewStringExpandedNodeID(ns.ID(), "none")}}
	require.Empty(t, srv.methodKeysOf(lost))
}

// TestDeleteNode_MethodHandlers: NodeNameSpace.DeleteNode unregisters the
// handler of a Method, too.
func TestDeleteNode_MethodHandlers(t *testing.T) {
	f := newMethodObjects(t)
	none := ua.MessageSecurityModeNone
	require.Equal(t, ua.StatusOK, f.call(t, none, nil, f.a, f.m))
	ns, ok := f.m.nodeNamespace()
	require.True(t, ok)
	require.Equal(t, ua.StatusGood, ns.DeleteNode(f.m.ID()))
	require.Equal(t, ua.StatusBadMethodInvalid, f.call(t, none, nil, f.a, f.m))
	require.Equal(t, ua.StatusBadNodeIDUnknown, ns.DeleteNode(f.m.ID()))
}
