// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// addRef runs AddReferences for one item.
func (f *addNodesFixture) addRef(t *testing.T, item *ua.AddReferencesItem) ua.StatusCode {
	t.Helper()
	resp, err := f.svc.AddReferences(context.Background(), nil, &ua.AddReferencesRequest{RequestHeader: reqHeader(), ReferencesToAdd: []*ua.AddReferencesItem{item}}, 1)
	require.NoError(t, err)
	return resp.(*ua.AddReferencesResponse).Results[0]
}

func (f *addNodesFixture) deleteRef(t *testing.T, item *ua.DeleteReferencesItem) ua.StatusCode {
	t.Helper()
	resp, err := f.svc.DeleteReferences(context.Background(), nil, &ua.DeleteReferencesRequest{RequestHeader: reqHeader(), ReferencesToDelete: []*ua.DeleteReferencesItem{item}}, 1)
	require.NoError(t, err)
	return resp.(*ua.DeleteReferencesResponse).Results[0]
}

func (f *addNodesFixture) serverArray(t *testing.T) []string {
	t.Helper()
	return f.srv.Node(ua.NewNumericNodeID(0, id.ServerServerArray)).Value().Value.Value().([]string)
}

// AddReferences with a TargetServerUri adds the server to the ServerArray and a
// Reference to its Node (Part 4 §5.8.3).
func TestAddReferences_Remote(t *testing.T) {
	f := newAddNodesFixture(t)
	f.srv.cfg.applicationURI = "urn:this"
	f.srv.bindServerObject()
	f.ns.AddNodeVersion(f.obj)
	rec := recordChanges(t, f.srv)
	organizes := ua.NewNumericNodeID(0, id.Organizes)
	far := ua.NewExpandedNodeID(ua.NewStringNodeID(0, "far"), "urn:far:ns", 0)
	item := func(uri string, target *ua.ExpandedNodeID) *ua.AddReferencesItem {
		return &ua.AddReferencesItem{SourceNodeID: f.obj.ID(), ReferenceTypeID: organizes, IsForward: true, TargetServerURI: uri, TargetNodeID: target, TargetNodeClass: ua.NodeClassObject}
	}
	require.Equal(t, ua.StatusOK, f.addRef(t, item("urn:far", far)))
	evs := rec.take(t)
	require.Len(t, evs, 1)
	require.Equal(t, map[string]ua.ModelChangeStructureVerbMask{f.obj.ID().String(): ua.ModelChangeStructureVerbMaskReferenceAdded}, verbsOf(evs[0].changes))
	require.Equal(t, []string{f.srv.cfg.applicationURI, "urn:far"}, f.serverArray(t))

	// The ReferenceDescription has what is known of the Node (Part 4 §7.29).
	browse := func(mask ua.NodeClass, results ua.BrowseResultMask) References {
		return f.ns.Browse(&ua.BrowseDescription{NodeID: f.obj.ID(), ReferenceTypeID: organizes, NodeClassMask: uint32(mask), ResultMask: uint32(results)}).References
	}
	refs := browse(0, ua.BrowseResultMaskAll)
	require.Len(t, refs, 1)
	require.Equal(t, ua.NewExpandedNodeID(ua.NewStringNodeID(0, "far"), "urn:far:ns", 1), refs[0].NodeID)
	require.Equal(t, ua.NodeClassObject, refs[0].NodeClass)
	require.NotEmpty(t, refs[0].DisplayName.Text)
	require.Empty(t, refs[0].BrowseName.Name)
	require.True(t, isNullNodeID(refs[0].TypeDefinition.NodeID))
	_, err := ua.Encode(refs[0])
	require.NoError(t, err)
	require.Empty(t, browse(ua.NodeClassVariable, ua.BrowseResultMaskAll))

	// "If the NodeClass is unknown for a remote Node, the nodeClassMask is
	// ignored" (Part 4 §5.9.2.2).
	unknown := item("urn:far", ua.NewExpandedNodeID(ua.NewStringNodeID(0, "unknown"), "urn:far:ns", 9))
	unknown.TargetNodeClass = 99
	require.Equal(t, ua.StatusOK, f.addRef(t, unknown))
	require.Len(t, browse(ua.NodeClassVariable, ua.BrowseResultMaskAll), 1)
	require.Len(t, browse(0, ua.BrowseResultMaskAll), 2)

	// The server of an index of the ServerArray, the second one, a namespace of
	// this server and namespace 0.
	require.Equal(t, ua.StatusBadDuplicateReferenceNotAllowed, f.addRef(t, item("urn:far", far)))
	require.Equal(t, ua.StatusBadDuplicateReferenceNotAllowed, f.addRef(t, item("", ua.NewExpandedNodeID(ua.NewStringNodeID(7, "far"), "urn:far:ns", 1))))
	require.Equal(t, ua.StatusOK, f.addRef(t, item("urn:further", far)))
	require.Equal(t, ua.StatusOK, f.addRef(t, item("", ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.Server), "", 2))))
	require.Equal(t, ua.StatusOK, f.addRef(t, item("", ua.NewExpandedNodeID(ua.NewStringNodeID(0, "near"), f.ns.Name(), 2))))
	require.Equal(t, []string{f.srv.cfg.applicationURI, "urn:far", "urn:further"}, f.serverArray(t))
	require.Len(t, browse(0, ua.BrowseResultMaskAll), 5)

	// The own URI "overrides the serverIndex" (Part 4 §5.8.3.2).
	local := ua.NewStringNodeID(f.ns.ID(), "rw_int32")
	own := item(f.srv.cfg.applicationURI, ua.NewExpandedNodeID(local, "", 3))
	own.TargetNodeClass = ua.NodeClassVariable
	require.Equal(t, ua.StatusOK, f.addRef(t, own))
	require.True(t, f.obj.hasRefTo(local, organizes, true))

	rec.take(t)
	for name, tc := range map[string]struct {
		item *ua.AddReferencesItem
		want ua.StatusCode
	}{
		"no URI":          {item("no uri", far), ua.StatusBadServerURIInvalid},
		"malformed URI":   {item("urn:\x00", far), ua.StatusBadServerURIInvalid},
		"too long":        {item("urn:"+strings.Repeat("x", maxServerURILength), far), ua.StatusBadServerURIInvalid},
		"unknown index":   {item("", ua.NewExpandedNodeID(ua.NewStringNodeID(0, "far"), "urn:far:ns", 3)), ua.StatusBadTargetNodeIDInvalid},
		"no NamespaceUri": {item("urn:far", ua.NewExpandedNodeID(ua.NewStringNodeID(1, "far"), "", 0)), ua.StatusBadTargetNodeIDInvalid},
		"no target":       {item("urn:far", nil), ua.StatusBadTargetNodeIDInvalid},
		"no source":       {&ua.AddReferencesItem{SourceNodeID: ua.NewStringNodeID(f.ns.ID(), "gone"), ReferenceTypeID: organizes, TargetServerURI: "urn:far", TargetNodeID: far}, ua.StatusBadSourceNodeIDInvalid},
		"no type":         {&ua.AddReferencesItem{SourceNodeID: f.obj.ID(), TargetServerURI: "urn:far", TargetNodeID: far}, ua.StatusBadReferenceTypeIDInvalid},
		"abstract":        {&ua.AddReferencesItem{SourceNodeID: f.obj.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), TargetServerURI: "urn:far", TargetNodeID: far}, ua.StatusBadReferenceNotAllowed},
		"unknown target":  {&ua.AddReferencesItem{SourceNodeID: f.obj.ID(), ReferenceTypeID: organizes, TargetNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(f.ns.ID(), "gone"), "", 0)}, ua.StatusBadTargetNodeIDInvalid},
		"another class": {&ua.AddReferencesItem{SourceNodeID: f.obj.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IsForward: true,
			TargetNodeID: ua.NewExpandedNodeID(local, "", 0), TargetNodeClass: ua.NodeClassObject}, ua.StatusBadNodeClassInvalid},
	} {
		require.Equal(t, tc.want, f.addRef(t, tc.item), name)
	}
	require.Empty(t, rec.take(t))
	require.Len(t, f.serverArray(t), 3)

	// The targets of a path in another server (Part 4 §5.9.4.2) need a
	// BrowseName, which a Reference to one that was added has none of.
	targets, st := f.srv.relativePathTargets(f.obj.ID(), &ua.RelativePath{Elements: hops("far")}, nil)
	require.Equal(t, ua.StatusBadNoMatch, st)
	require.Empty(t, targets)

	// A namespace that the server does not know of a Reference of the
	// application is not namespace 0.
	foreign := &ua.ReferenceDescription{ReferenceTypeID: organizes, IsForward: true, NodeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(99, 7), "", 1)}
	require.True(t, f.obj.addRemoteRef(foreign))
	require.False(t, f.obj.addRemoteRef(foreign))
	require.Equal(t, ua.StatusOK, f.addRef(t, item("", ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 7), "", 1))))

	// The ServerArray is limited.
	for i := len(f.serverArray(t)); i <= maxRemoteServers; i++ {
		_, ok := f.srv.serverIndex(fmt.Sprintf("urn:server:%d", i))
		require.True(t, ok)
	}
	require.Equal(t, ua.StatusBadServerURIInvalid, f.addRef(t, item("urn:one:more", far)))
	require.Len(t, f.serverArray(t), maxRemoteServers+1)
	require.Equal(t, ua.StatusBadDuplicateReferenceNotAllowed, f.addRef(t, item("urn:further", far)))
}

// DeleteReferences and DeleteNodes of References to Nodes of other servers (Part
// 4 §5.8.4, §5.8.5).
func TestDeleteReferences_Remote(t *testing.T) {
	f := newAddNodesFixture(t)
	f.ns.AddNodeVersion(f.obj)
	organizes := ua.NewNumericNodeID(0, id.Organizes)
	for _, forward := range []bool{true, false} {
		require.Equal(t, ua.StatusOK, f.addRef(t, &ua.AddReferencesItem{SourceNodeID: f.obj.ID(), ReferenceTypeID: organizes, IsForward: forward,
			TargetServerURI: "urn:far", TargetNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(0, "far"), "urn:far:ns", 0)}))
	}
	// One that the application added.
	app := ua.NewExpandedNodeID(ua.NewStringNodeID(0, "app"), "urn:far:ns", 1)
	f.obj.appendRef(&ua.ReferenceDescription{ReferenceTypeID: organizes, IsForward: true, NodeID: app, BrowseName: &ua.QualifiedName{}, DisplayName: &ua.LocalizedText{}, TypeDefinition: ua.NewTwoByteExpandedNodeID(0)})
	require.Equal(t, ua.StatusBadDuplicateReferenceNotAllowed, f.addRef(t, &ua.AddReferencesItem{SourceNodeID: f.obj.ID(), ReferenceTypeID: organizes, IsForward: true, TargetNodeID: app}))
	require.False(t, f.obj.hasRefTo(app.NodeID, organizes, true), "a Node of another server")

	rec := recordChanges(t, f.srv)
	del := func(name string, ns uint16, uri string, server uint32) ua.StatusCode {
		return f.deleteRef(t, &ua.DeleteReferencesItem{SourceNodeID: f.obj.ID(), ReferenceTypeID: organizes, IsForward: true, DeleteBidirectional: true,
			TargetNodeID: &ua.ExpandedNodeID{NodeID: ua.NewStringNodeID(ns, name), NamespaceURI: uri, ServerIndex: server}})
	}
	require.Equal(t, ua.StatusBadServerIndexInvalid, del("far", 0, "urn:far:ns", 2))
	require.Equal(t, ua.StatusBadNotFound, del("far", 0, "urn:other:ns", 1))
	require.Equal(t, ua.StatusBadNotFound, del("far", 0, "", 0))
	require.Equal(t, ua.StatusBadTargetNodeIDInvalid, del("far", 3, "", 1))
	require.Empty(t, rec.take(t))
	require.Equal(t, ua.StatusOK, del("far", 5, "urn:far:ns", 1))
	evs := rec.take(t)
	require.Len(t, evs, 1)
	require.Equal(t, map[string]ua.ModelChangeStructureVerbMask{f.obj.ID().String(): ua.ModelChangeStructureVerbMaskReferenceDeleted}, verbsOf(evs[0].changes))
	require.Equal(t, ua.StatusBadNotFound, del("far", 0, "urn:far:ns", 1))
	require.Equal(t, ua.StatusOK, del("app", 0, "urn:far:ns", 1))
	require.Equal(t, ua.StatusBadNotFound, del("app", 0, "urn:far:ns", 1))
	require.Len(t, f.obj.allRefs(), len(f.obj.refsSnapshot())+1, "the inverse one")

	// A reference from another server is one the server cannot delete.
	resp, err := f.svc.DeleteNodes(context.Background(), nil, &ua.DeleteNodesRequest{RequestHeader: reqHeader(),
		NodesToDelete: []*ua.DeleteNodesItem{{NodeID: f.obj.ID(), DeleteTargetReferences: true}}}, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertainReferenceNotDeleted, resp.(*ua.DeleteNodesResponse).Results[0])
	require.Nil(t, f.srv.Node(f.obj.ID()))

	// A Node of no server compares the NodeIds as they are.
	n := NewFolderNode(ua.NewStringNodeID(1, "n"), "n")
	require.True(t, n.addRemoteRef(&ua.ReferenceDescription{ReferenceTypeID: organizes, NodeID: app}))
	require.False(t, n.addRemoteRef(&ua.ReferenceDescription{ReferenceTypeID: organizes, NodeID: app}))
	require.True(t, n.RemoveRef(app, organizes, false))

	// DeleteNode leaves the Nodes here that have the NodeId of a remote one.
	other := ua.NewStringNodeID(f.ns.ID(), "rw_int32")
	dir := f.ns.AddNode(NewFolderNode(ua.NewStringNodeID(f.ns.ID(), "dir"), "dir"))
	target := f.srv.Node(other)
	target.appendRef(&ua.ReferenceDescription{ReferenceTypeID: organizes, NodeID: ua.NewExpandedNodeID(dir.ID(), "", 0)})
	dir.appendRef(&ua.ReferenceDescription{ReferenceTypeID: organizes, IsForward: true, NodeID: &ua.ExpandedNodeID{NodeID: other, ServerIndex: 1}})
	require.Equal(t, ua.StatusGood, f.ns.DeleteNode(dir.ID()))
	require.Equal(t, 1, countRefs(target, dir.ID(), id.Organizes, false))
}
