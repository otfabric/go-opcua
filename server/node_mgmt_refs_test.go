// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// DeleteReferences removes the source end, and the target end only with
// deleteBidirectional (Part 4 §5.8.5).
func TestNodeManagementService_DeleteReferencesEnds(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	srv.cfg.nodeManagement = true
	svc := &NodeManagementService{srv: srv}
	hasComponent := ua.NewNumericNodeID(0, id.HasComponent)
	del := func(target *Node, bidirectional bool) ua.StatusCode {
		resp, err := svc.DeleteReferences(context.Background(), nil, &ua.DeleteReferencesRequest{
			RequestHeader: reqHeader(),
			ReferencesToDelete: []*ua.DeleteReferencesItem{{
				SourceNodeID: obj.ID(), ReferenceTypeID: hasComponent, IsForward: true,
				TargetNodeID: ua.NewExpandedNodeID(target.ID(), "", 0), DeleteBidirectional: bidirectional,
			}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.DeleteReferencesResponse).Results[0]
	}

	one := ns.Node(ua.NewStringNodeID(ns.ID(), "rw_int32"))
	require.Equal(t, ua.StatusOK, del(one, false))
	require.Zero(t, countRefs(obj, one.ID(), id.HasComponent, true))
	require.Equal(t, 1, countRefs(one, obj.ID(), id.HasComponent, false), "the target keeps its end")

	both := ns.Node(ua.NewStringNodeID(ns.ID(), "ro_bool"))
	require.Equal(t, ua.StatusOK, del(both, true))
	require.Zero(t, countRefs(obj, both.ID(), id.HasComponent, true))
	require.Zero(t, countRefs(both, obj.ID(), id.HasComponent, false))
	require.Equal(t, ua.StatusBadNotFound, del(both, true))
}

// DeleteNodes removes the references of which the node is the target from
// their sources with deleteTargetReferences, and leaves them otherwise
// (Part 4 §5.8.4). Those of which it is the source go either way.
func TestNodeManagementService_DeleteNodesTargetReferences(t *testing.T) {
	for _, deleteTarget := range []bool{false, true} {
		srv := newTestServer()
		ns, obj := addTestNamespace(srv)
		srv.cfg.nodeManagement = true
		svc := &NodeManagementService{srv: srv}
		n := ns.Node(ua.NewStringNodeID(ns.ID(), "rw_int32"))
		child := ns.AddNewVariableStringNode("child", int32(1))
		n.AddRef(child, id.HasProperty, true)

		resp, err := svc.DeleteNodes(context.Background(), nil, &ua.DeleteNodesRequest{
			RequestHeader: reqHeader(),
			NodesToDelete: []*ua.DeleteNodesItem{{NodeID: n.ID(), DeleteTargetReferences: deleteTarget}},
		}, 1)
		require.NoError(t, err)
		require.Equal(t, ua.StatusGood, resp.(*ua.DeleteNodesResponse).Results[0])

		require.Zero(t, countRefs(child, n.ID(), id.HasProperty, false), "deleteTargetReferences=%v", deleteTarget)
		want := 1
		if deleteTarget {
			want = 0
		}
		require.Equal(t, want, countRefs(obj, n.ID(), id.HasComponent, true), "deleteTargetReferences=%v", deleteTarget)
	}
}

// TestNodeManagementService_DeleteNodesRemoteSource: "The Server was not able to
// delete all target references" when one is from a node on another server (Part
// 4 §5.8.4.4); the node and the references from local nodes go.
func TestNodeManagementService_DeleteNodesRemoteSource(t *testing.T) {
	for _, deleteTarget := range []bool{false, true} {
		srv := newTestServer()
		ns, obj := addTestNamespace(srv)
		srv.cfg.nodeManagement = true
		svc := &NodeManagementService{srv: srv}
		n := ns.Node(ua.NewStringNodeID(ns.ID(), "rw_int32"))
		// A node on another server with the NodeId of a local one, which does
		// not lose its own reference.
		local := ns.AddNewVariableStringNode("local", int32(1))
		local.appendRef(refTo(n, ua.NewNumericNodeID(0, id.Organizes), true))
		remote := refTo(local, ua.NewNumericNodeID(0, id.Organizes), false)
		remote.NodeID = ua.NewExpandedNodeID(local.ID(), "", 1)
		n.appendRef(remote)
		// A node that the server does not have.
		n.appendRef(refTo(NewVariableNode(ua.NewStringNodeID(ns.ID(), "gone"), "gone", 1), ua.NewNumericNodeID(0, id.Organizes), false))

		resp, err := svc.DeleteNodes(context.Background(), nil, &ua.DeleteNodesRequest{
			RequestHeader: reqHeader(),
			NodesToDelete: []*ua.DeleteNodesItem{{NodeID: n.ID(), DeleteTargetReferences: deleteTarget}},
		}, 1)
		require.NoError(t, err)
		want, refs := ua.StatusOK, 1
		if deleteTarget {
			want, refs = ua.StatusUncertainReferenceNotDeleted, 0
		}
		require.Equal(t, want, resp.(*ua.DeleteNodesResponse).Results[0])
		require.Nil(t, srv.Node(n.ID()))
		require.Equal(t, refs, countRefs(obj, n.ID(), id.HasComponent, true))
		require.Equal(t, 1, countRefs(local, n.ID(), id.Organizes, true))
	}
}

// AddReferences refuses a Reference that the NodeClasses of its ends do not
// allow (Part 3 §7.3, §7.7, §7.8, §7.10, §7.12, §7.13) with
// Bad_ReferenceNotAllowed, "it violates constraints imposed by the data
// model on this Server" (Part 4 §5.8.3.4), and a hierarchical Reference of a
// Node to itself with Bad_InvalidSelfReference. The constraints of a
// ReferenceType hold for its subtypes, and an inverse Reference is checked
// from its SourceNode.
func TestNodeManagementService_AddReferencesDataModel(t *testing.T) {
	type nodes struct {
		obj, obj2, v, v2, prop, method, objType, objType2, dataType, mandatory, optional *Node
		refType, refType2, subRefType                                                    *Node
	}
	setup := func() (*NodeManagementService, *nodes) {
		srv := newTestServer()
		ns, _ := addTestNamespace(srv)
		srv.cfg.nodeManagement = true
		newNode := func(name string, class ua.NodeClass) *Node {
			n := NewFolderNode(ua.NewStringNodeID(ns.ID(), name), name)
			if class != ua.NodeClassObject {
				n.SetNodeClass(class)
			}
			ns.AddNode(n)
			return n
		}
		n := &nodes{
			obj:       newNode("dm_obj", ua.NodeClassObject),
			obj2:      newNode("dm_obj2", ua.NodeClassObject),
			v:         ns.AddNewVariableStringNode("dm_v", int32(1)),
			v2:        ns.AddNewVariableStringNode("dm_v2", int32(2)),
			prop:      ns.AddNewVariableStringNode("dm_prop", int32(3)),
			method:    newNode("dm_method", ua.NodeClassMethod),
			objType:   newNode("dm_type", ua.NodeClassObjectType),
			objType2:  newNode("dm_type2", ua.NodeClassObjectType),
			dataType:  srv.Node(ua.NewNumericNodeID(0, id.Int32)),
			mandatory: srv.Node(ua.NewNumericNodeID(0, id.ModellingRuleMandatory)),
			optional:  srv.Node(ua.NewNumericNodeID(0, id.ModellingRuleOptional)),
		}
		n.refType = newNode("dm_rt", ua.NodeClassReferenceType)
		n.refType2 = newNode("dm_rt2", ua.NodeClassReferenceType)
		n.subRefType = newNode("dm_subrt", ua.NodeClassReferenceType)
		n.obj.AddRef(n.prop, id.HasProperty, true)
		n.refType.AddRef(n.subRefType, id.HasSubtype, true)
		return &NodeManagementService{srv: srv}, n
	}
	add := func(svc *NodeManagementService, src, tgt *Node, typ uint32, forward bool) ua.StatusCode {
		t.Helper()
		resp, err := svc.AddReferences(context.Background(), nil, &ua.AddReferencesRequest{
			RequestHeader: reqHeader(),
			ReferencesToAdd: []*ua.AddReferencesItem{{
				SourceNodeID: src.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, typ), IsForward: forward,
				TargetNodeID: ua.NewExpandedNodeID(tgt.ID(), "", 0),
			}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.AddReferencesResponse).Results[0]
	}
	notAllowed := ua.StatusBadReferenceNotAllowed
	for _, tc := range []struct {
		name    string
		ref     func(*nodes) (src, tgt *Node)
		typ     uint32
		forward bool
		want    ua.StatusCode
	}{
		{"property of an object", func(n *nodes) (*Node, *Node) { return n.obj, n.v }, id.HasProperty, true, ua.StatusOK},
		{"property of a variable", func(n *nodes) (*Node, *Node) { return n.v, n.v2 }, id.HasProperty, true, ua.StatusOK},
		{"property that is an object", func(n *nodes) (*Node, *Node) { return n.obj, n.obj2 }, id.HasProperty, true, notAllowed},
		{"property of a property", func(n *nodes) (*Node, *Node) { return n.prop, n.v }, id.HasProperty, true, notAllowed},
		{"inverse property", func(n *nodes) (*Node, *Node) { return n.v, n.obj }, id.HasProperty, false, ua.StatusOK},
		{"inverse property of a variable to an object", func(n *nodes) (*Node, *Node) { return n.obj, n.v }, id.HasProperty, false, notAllowed},
		{"organizes from a property", func(n *nodes) (*Node, *Node) { return n.prop, n.obj }, id.Organizes, true, notAllowed},
		{"self organizes", func(n *nodes) (*Node, *Node) { return n.obj, n.obj }, id.Organizes, true, ua.StatusBadInvalidSelfReference},
		{"component variable of an object", func(n *nodes) (*Node, *Node) { return n.obj, n.v }, id.HasComponent, true, ua.StatusOK},
		{"component variable of a variable", func(n *nodes) (*Node, *Node) { return n.v, n.v2 }, id.HasComponent, true, ua.StatusOK},
		{"component variable of an object type", func(n *nodes) (*Node, *Node) { return n.objType, n.v }, id.HasComponent, true, ua.StatusOK},
		{"component variable of a method", func(n *nodes) (*Node, *Node) { return n.method, n.v }, id.HasComponent, true, notAllowed},
		{"component method of an object", func(n *nodes) (*Node, *Node) { return n.obj, n.method }, id.HasComponent, true, ua.StatusOK},
		{"component method of a variable", func(n *nodes) (*Node, *Node) { return n.v, n.method }, id.HasComponent, true, notAllowed},
		{"component object type", func(n *nodes) (*Node, *Node) { return n.obj, n.objType }, id.HasComponent, true, notAllowed},
		{"ordered component object of an object", func(n *nodes) (*Node, *Node) { return n.obj, n.obj2 }, id.HasOrderedComponent, true, ua.StatusOK},
		{"ordered component object of a variable", func(n *nodes) (*Node, *Node) { return n.v, n.obj2 }, id.HasOrderedComponent, true, notAllowed},
		{"subtype of an object type", func(n *nodes) (*Node, *Node) { return n.objType, n.objType2 }, id.HasSubtype, true, ua.StatusOK},
		{"subtype of another node class", func(n *nodes) (*Node, *Node) { return n.objType, n.dataType }, id.HasSubtype, true, notAllowed},
		{"subtype of an object", func(n *nodes) (*Node, *Node) { return n.obj, n.obj2 }, id.HasSubtype, true, notAllowed},
		{"subtype of a reference type", func(n *nodes) (*Node, *Node) { return n.refType, n.refType2 }, id.HasSubtype, true, ua.StatusOK},
		{"second supertype of a reference type", func(n *nodes) (*Node, *Node) { return n.refType2, n.subRefType }, id.HasSubtype, true, notAllowed},
		{"modelling rule of a variable", func(n *nodes) (*Node, *Node) { return n.v, n.mandatory }, id.HasModellingRule, true, ua.StatusOK},
		{"modelling rule of an object type", func(n *nodes) (*Node, *Node) { return n.objType, n.mandatory }, id.HasModellingRule, true, notAllowed},
		{"modelling rule that is no ModellingRule", func(n *nodes) (*Node, *Node) { return n.v, n.obj }, id.HasModellingRule, true, notAllowed},
		{"type definition replaces the default", func(n *nodes) (*Node, *Node) { return n.obj, n.objType }, id.HasTypeDefinition, true, ua.StatusOK},
		{"type definition of an object that is a variable type", func(n *nodes) (*Node, *Node) {
			return n.obj, n.obj.server().Node(ua.NewNumericNodeID(0, id.BaseDataVariableType))
		}, id.HasTypeDefinition, true, notAllowed},
		{"type definition of a method", func(n *nodes) (*Node, *Node) { return n.method, n.objType }, id.HasTypeDefinition, true, notAllowed},
		{"non-hierarchical reference to itself", func(n *nodes) (*Node, *Node) { return n.obj, n.obj }, id.GeneratesEvent, true, ua.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, n := setup()
			src, tgt := tc.ref(n)
			require.Equal(t, tc.want, add(svc, src, tgt, tc.typ, tc.forward))
		})
	}

	t.Run("one modelling rule", func(t *testing.T) {
		svc, n := setup()
		require.Equal(t, ua.StatusOK, add(svc, n.v, n.mandatory, id.HasModellingRule, true))
		require.Equal(t, notAllowed, add(svc, n.v, n.optional, id.HasModellingRule, true))
	})
	t.Run("one type definition", func(t *testing.T) {
		svc, n := setup()
		require.Equal(t, ua.StatusOK, add(svc, n.obj, n.objType, id.HasTypeDefinition, true))
		require.Equal(t, notAllowed, add(svc, n.obj, n.objType2, id.HasTypeDefinition, true))
	})
}
