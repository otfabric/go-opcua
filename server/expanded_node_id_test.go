// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The NamespaceUri of an ExpandedNodeId of a request names the namespace, "the
// NamespaceIndex inside the NodeId shall be ignored" (OPC 10000-6 §5.2.2.10).
func TestExpandedNodeIDNamespaceURI(t *testing.T) {
	s := newTestServer()
	ns, obj := addTestNamespace(s)
	s.cfg.nodeManagement = true
	s.cfg.query = true
	svc := &NodeManagementService{srv: s}
	ctx := context.Background()
	// byURI is n as it arrives: with the namespace index 0, or any other.
	byURI := func(n *ua.NodeID, index uint16, uri string) *ua.ExpandedNodeID {
		cp := ua.NewNodeIDFromExpandedNodeID(ua.NewExpandedNodeID(n, "", 0))
		_ = cp.SetNamespace(index)
		return &ua.ExpandedNodeID{NodeID: cp, NamespaceURI: uri}
	}
	uri := ns.Name()

	add := func(parent, requested, typ *ua.ExpandedNodeID) *ua.AddNodesResult {
		t.Helper()
		resp, err := svc.AddNodes(ctx, nil, &ua.AddNodesRequest{RequestHeader: reqHeader(), NodesToAdd: []*ua.AddNodesItem{{
			ParentNodeID: parent, ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes), RequestedNewNodeID: requested,
			BrowseName: &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: requested.NodeID.String()}, NodeClass: ua.NodeClassObject, TypeDefinition: typ,
		}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.AddNodesResponse).Results[0]
	}
	parent := byURI(obj.ID(), 0, uri)
	const guid = "72962B91-FA75-4AE6-8D28-B404DC7DAF63"
	for _, n := range []*ua.NodeID{ua.NewTwoByteNodeID(7), ua.NewFourByteNodeID(9, 300), ua.NewNumericNodeID(9, 70000),
		ua.NewStringNodeID(9, "n"), ua.NewGUIDNodeID(9, guid), ua.NewByteStringNodeID(9, []byte{1})} {
		res := add(parent, &ua.ExpandedNodeID{NodeID: n, NamespaceURI: uri}, &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(5, id.FolderType), NamespaceURI: "http://opcfoundation.org/UA/"})
		require.Equal(t, ua.StatusOK, res.StatusCode, "%v", n)
		require.Equal(t, ns.ID(), res.AddedNodeID.Namespace())
		require.False(t, res.AddedNodeID.URIFlag())
		require.NotNil(t, s.Node(res.AddedNodeID))
		require.True(t, hasForwardRef(obj, res.AddedNodeID, id.Organizes))
	}
	gone := &ua.ExpandedNodeID{NodeID: ua.NewStringNodeID(ns.ID(), "x"), NamespaceURI: "urn:gone"}
	fresh := byURI(ua.NewStringNodeID(0, "fresh"), 0, uri)
	require.Equal(t, ua.StatusBadParentNodeIDInvalid, add(gone, fresh, nil).StatusCode)
	require.Equal(t, ua.StatusBadNodeIDRejected, add(parent, gone, nil).StatusCode)
	require.Equal(t, ua.StatusBadTypeDefinitionInvalid, add(parent, fresh, gone).StatusCode)

	target := ua.NewStringNodeID(ns.ID(), "n")
	for _, tc := range []struct {
		target *ua.ExpandedNodeID
		want   ua.StatusCode
	}{{byURI(target, 0, uri), ua.StatusOK}, {gone, ua.StatusBadTargetNodeIDInvalid}} {
		resp, err := svc.AddReferences(ctx, nil, &ua.AddReferencesRequest{RequestHeader: reqHeader(), ReferencesToAdd: []*ua.AddReferencesItem{{
			SourceNodeID: obj.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IsForward: true, TargetNodeID: tc.target}}}, 1)
		require.NoError(t, err)
		require.Equal(t, tc.want, resp.(*ua.AddReferencesResponse).Results[0])
	}
	require.True(t, hasForwardRef(obj, target, id.HasComponent))
	for _, tc := range []struct {
		target *ua.ExpandedNodeID
		want   ua.StatusCode
	}{{byURI(target, 0, uri), ua.StatusOK}, {gone, ua.StatusBadTargetNodeIDInvalid}} {
		resp, err := svc.DeleteReferences(ctx, nil, &ua.DeleteReferencesRequest{RequestHeader: reqHeader(), ReferencesToDelete: []*ua.DeleteReferencesItem{{
			SourceNodeID: obj.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IsForward: true, TargetNodeID: tc.target, DeleteBidirectional: true}}}, 1)
		require.NoError(t, err)
		require.Equal(t, tc.want, resp.(*ua.DeleteReferencesResponse).Results[0])
	}
	require.False(t, hasForwardRef(obj, target, id.HasComponent))

	q := &QueryService{srv: s, cps: newCPStore[queryContinuation]()}
	for _, tc := range []struct {
		typ  *ua.ExpandedNodeID
		want ua.StatusCode
	}{
		{byURI(ua.NewNumericNodeID(0, id.FolderType), 4, "http://opcfoundation.org/UA/"), ua.StatusOK},
		{gone, ua.StatusBadTypeDefinitionInvalid},
	} {
		resp, err := q.QueryFirst(ctx, nil, &ua.QueryFirstRequest{RequestHeader: reqHeader(), NodeTypes: []*ua.NodeTypeDescription{{TypeDefinitionNode: tc.typ}}}, 1)
		require.NoError(t, err)
		require.Equal(t, tc.want, resp.(*ua.QueryFirstResponse).ParsingResults[0].StatusCode)
	}
}
