// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// viewFixture is a server with the View "view" (Part 3 §5.4):
//
//	view -Organizes-> a -HasComponent-> b -HasComponent-> a
//	view -Organizes-> Server Object
//	a -HasComponent-> out of no View: hidden (if by Roles), and a Node that is gone
//	out -HasComponent-> b; b -GeneratesEvent-> out
type viewFixture struct {
	srv             *Server
	ns              *NodeNameSpace
	svc             *ViewService
	view, a, b, out *Node
	version         *Node
}

func newViewFixture(t *testing.T) *viewFixture {
	t.Helper()
	f := &viewFixture{srv: newTestServer()}
	f.ns, _ = addTestNamespace(f.srv)
	f.svc = &ViewService{srv: f.srv, cps: newCPStore[browseContinuation]()}
	f.view = permObject(f.ns, "view", "view", false)
	f.view.SetNodeClass(ua.NodeClassView)
	f.a = permObject(f.ns, "a", "a", false)
	f.b = permObject(f.ns, "b", "b", false)
	f.out = permObject(f.ns, "out", "out", false)
	f.view.AddRef(f.a, id.Organizes, true)
	f.view.AddRef(f.srv.Node(ua.NewNumericNodeID(0, id.Server)), id.Organizes, true)
	f.a.AddRef(f.b, id.HasComponent, true)
	f.b.AddRef(f.a, id.HasComponent, true)
	f.out.AddRef(f.b, id.HasComponent, true)
	f.b.AddRef(f.out, id.GeneratesEvent, true)
	f.version = f.ns.AddNewVariableStringNode("view.version", uint32(7))
	f.version.setAttr(ua.AttributeIDBrowseName, DataValueFromValue(&ua.QualifiedName{Name: "ViewVersion"}))
	f.view.AddRef(f.version, id.HasProperty, true)
	// References no View follows.
	f.a.refs = append(f.a.refs, nil,
		&ua.ReferenceDescription{IsForward: true, NodeID: ua.NewExpandedNodeID(f.out.ID(), "", 0)},
		&ua.ReferenceDescription{IsForward: true, ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes)},
		&ua.ReferenceDescription{IsForward: true, ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes), NodeID: &ua.ExpandedNodeID{NodeID: ua.NewTwoByteNodeID(1), NamespaceURI: "urn:gone"}},
	)
	f.view.refs = append(References{nil}, f.view.refs...)
	return f
}

func (f *viewFixture) browse(t *testing.T, hdr *ua.RequestHeader, view *ua.ViewDescription, max uint32, n *ua.NodeID) (*ua.BrowseResult, error) {
	t.Helper()
	resp, err := f.svc.Browse(context.Background(), nil, &ua.BrowseRequest{
		RequestHeader: hdr, View: view, RequestedMaxReferencesPerNode: max,
		NodesToBrowse: []*ua.BrowseDescription{{NodeID: n, BrowseDirection: ua.BrowseDirectionBoth,
			ReferenceTypeID: ua.NewTwoByteNodeID(0), ResultMask: uint32(ua.BrowseResultMaskAll)}},
	}, 1)
	if err != nil {
		return nil, err
	}
	return resp.(*ua.BrowseResponse).Results[0], nil
}

func (f *viewFixture) next(t *testing.T, hdr *ua.RequestHeader, cp []byte) *ua.BrowseResult {
	t.Helper()
	resp, err := f.svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{RequestHeader: hdr, ContinuationPoints: [][]byte{cp}}, 1)
	require.NoError(t, err)
	return resp.(*ua.BrowseNextResponse).Results[0]
}

// Browse in a View returns "only the References of the nodesToBrowse that are
// defined for that View" (Part 4 §5.9.2.2).
func TestView_Browse(t *testing.T) {
	f := newViewFixture(t)
	view := &ua.ViewDescription{ViewID: f.view.ID()}
	get := func(v *ua.ViewDescription, n *Node) *ua.BrowseResult {
		res, err := f.browse(t, reqHeader(), v, 0, n.ID())
		require.NoError(t, err)
		return res
	}
	require.Equal(t, []string{"a", "view.version"}, refNames(get(view, f.view).References))
	require.Equal(t, []string{"view", "b", "b"}, refNames(get(view, f.a).References))
	require.Equal(t, []string{"a", "a"}, refNames(get(view, f.b).References))
	require.Equal(t, ua.StatusBadNodeNotInView, get(view, f.out).StatusCode)
	require.Empty(t, get(view, f.out).References)

	// "A null value indicates the entire AddressSpace" (Part 4 §7.44).
	for _, whole := range []*ua.ViewDescription{nil, {}, {ViewID: ua.NewTwoByteNodeID(0)}} {
		require.Equal(t, []string{"a", "a", "out", "out"}, refNames(get(whole, f.b).References))
		require.Equal(t, ua.StatusGood, get(whole, f.out).StatusCode)
	}

	// The pages of a View.
	_, hdr := activatedSession(t, f.srv)
	res, err := f.browse(t, hdr, view, 2, f.a.ID())
	require.NoError(t, err)
	require.Equal(t, []string{"view", "b"}, refNames(res.References))
	res = f.next(t, hdr, res.ContinuationPoint)
	require.Equal(t, []string{"b"}, refNames(res.References))
	require.Empty(t, res.ContinuationPoint)

	// The Node left the View in between.
	res, err = f.browse(t, hdr, view, 2, f.b.ID())
	require.NoError(t, err)
	require.Empty(t, res.ContinuationPoint)
	res, err = f.browse(t, hdr, view, 1, f.b.ID())
	require.NoError(t, err)
	require.True(t, f.view.removeRefEnd(ua.NewExpandedNodeID(f.a.ID(), "", 0), ua.NewNumericNodeID(0, id.Organizes), true))
	require.Equal(t, ua.StatusBadNodeNotInView, f.next(t, hdr, res.ContinuationPoint).StatusCode)
}

// The ViewDescription of a request (Part 4 §5.9.2.3, §7.44).
func TestView_Description(t *testing.T) {
	f := newViewFixture(t)
	now := time.Now()
	for _, tc := range []struct {
		view *ua.ViewDescription
		want ua.StatusCode
	}{
		{&ua.ViewDescription{ViewID: f.view.ID(), ViewVersion: 7}, ua.StatusOK},
		{&ua.ViewDescription{ViewID: f.view.ID(), ViewVersion: 6}, ua.StatusBadViewVersionInvalid},
		{&ua.ViewDescription{ViewID: f.view.ID(), Timestamp: now}, ua.StatusBadViewTimestampInvalid},
		{&ua.ViewDescription{ViewID: f.view.ID(), Timestamp: now, ViewVersion: 7}, ua.StatusBadViewParameterMismatch},
		{&ua.ViewDescription{ViewVersion: 7}, ua.StatusBadViewVersionInvalid},
		{&ua.ViewDescription{Timestamp: now}, ua.StatusOK},
		{&ua.ViewDescription{ViewID: f.a.ID()}, ua.StatusBadViewIDUnknown},
		{&ua.ViewDescription{ViewID: ua.NewStringNodeID(99, "x"), ViewVersion: 7}, ua.StatusBadViewIDUnknown},
	} {
		_, err := f.browse(t, reqHeader(), tc.view, 0, f.view.ID())
		if tc.want == ua.StatusOK {
			require.NoError(t, err)
		} else {
			require.Equal(t, tc.want, err, "%+v", tc.view)
		}
	}
	require.False(t, f.srv.isView(nil))

	// A View without a ViewVersion that can be read.
	f.version.setAttr(ua.AttributeIDBrowseName, DataValueFromValue(&ua.QualifiedName{Name: "Other"}))
	f.view.refs = nil
	_, err := f.browse(t, reqHeader(), &ua.ViewDescription{ViewID: f.view.ID(), ViewVersion: 7}, 0, f.view.ID())
	require.Equal(t, ua.StatusBadViewVersionInvalid, err)
	for _, v := range []any{nil, "7"} {
		f.view.refs = References{{IsForward: true, ReferenceTypeID: ua.NewNumericNodeID(0, id.HasProperty),
			NodeID: ua.NewExpandedNodeID(f.version.ID(), "", 0), BrowseName: &ua.QualifiedName{Name: "ViewVersion"}}}
		f.version.val = func() *ua.DataValue { return DataValueFromValue(v) }
		require.Zero(t, f.srv.viewVersion(context.Background(), f.view.ID()))
	}
}

// A View that the session may not browse is no View to it: its Roles and those
// of the Query apply.
func TestView_Permissions(t *testing.T) {
	f := newViewFixture(t)
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	f.srv.cfg.query = true
	f.view.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeBrowse}}
	sess, hdr := activatedSession(t, f.srv)
	sess.roles = []*ua.NodeID{ua.RoleAnonymous.NodeID()}
	view := &ua.ViewDescription{ViewID: f.view.ID()}

	_, err := f.browse(t, hdr, view, 0, f.a.ID())
	require.Equal(t, ua.StatusBadUserAccessDenied, err)

	// The rights are those of the BrowseNext.
	sess.roles = []*ua.NodeID{ua.RoleOperator.NodeID()}
	res, err := f.browse(t, hdr, view, 1, f.a.ID())
	require.NoError(t, err)
	require.NotEmpty(t, res.ContinuationPoint)
	sess.roles = []*ua.NodeID{ua.RoleAnonymous.NodeID()}
	require.Equal(t, ua.StatusBadNodeNotInView, f.next(t, hdr, res.ContinuationPoint).StatusCode)
}

// The Nodes of a View on another server and in a NameSpace without Nodes.
func TestView_OtherNodes(t *testing.T) {
	f := newViewFixture(t)
	m := NewMapNamespace(f.srv, "urn:test:map")
	m.Data["key"] = int32(1)
	mapObjects := ua.NewNumericExpandedNodeID(m.ID(), id.ObjectsFolder)
	f.a.refs = append(f.a.refs, &ua.ReferenceDescription{IsForward: true, ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
		NodeID: mapObjects, BrowseName: m.objectsName(), DisplayName: &ua.LocalizedText{}, NodeClass: ua.NodeClassObject})
	remote := &ua.ReferenceDescription{IsForward: true, ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
		NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(0, "far"), "urn:far", 1), BrowseName: &ua.QualifiedName{}, DisplayName: &ua.LocalizedText{}}
	require.True(t, f.a.addRemoteRef(remote))

	v := f.srv.viewContent(f.view.ID())
	require.True(t, v.has(mapObjects))
	require.True(t, v.has(ua.NewExpandedNodeID(ua.NewStringNodeID(m.ID(), "key"), "", 0)))
	require.True(t, v.hasNode(ua.NewStringNodeID(m.ID(), "key")))
	require.True(t, v.has(remote.NodeID))
	require.False(t, v.has(ua.NewExpandedNodeID(ua.NewStringNodeID(0, "far"), "urn:far", 2)))
	require.False(t, v.has(nil))
	require.False(t, v.has(&ua.ExpandedNodeID{NodeID: ua.NewTwoByteNodeID(1), NamespaceURI: "urn:gone"}))
	require.False(t, v.has(ua.NewNumericExpandedNodeID(0, id.Server)), `"shall never be part of any View"`)
	require.False(t, (&viewContent{}).has(mapObjects))

	res, err := f.browse(t, reqHeader(), &ua.ViewDescription{ViewID: f.view.ID()}, 0, ua.NewNumericNodeID(m.ID(), id.ObjectsFolder))
	require.NoError(t, err)
	require.Equal(t, []string{"key"}, refNames(res.References))

	// No Nodes: an unknown namespace, and a NameSpace that answers nothing.
	require.Nil(t, f.srv.references(ua.NewStringNodeID(99, "x")))
	f.srv.AddNamespace(&silentNameSpace{MapNamespace: m})
	silent := uint16(len(f.srv.Namespaces()) - 1)
	require.Nil(t, f.srv.references(ua.NewStringNodeID(silent, "x")))
}

// silentNameSpace is a NameSpace that answers no Browse and no Attribute.
type silentNameSpace struct{ *MapNamespace }

func (*silentNameSpace) Browse(*ua.BrowseDescription) *ua.BrowseResult      { return nil }
func (*silentNameSpace) Attribute(*ua.NodeID, ua.AttributeID) *ua.DataValue { return nil }

// Query runs against a View: "only data defined by the View is returned" (Part 4
// B.2.2), and InView tests for one (Part 4 §7.7.3).
func TestView_Query(t *testing.T) {
	f := newViewFixture(t)
	f.srv.cfg.query = true
	q := &QueryService{srv: f.srv, cps: newCPStore[queryContinuation]()}
	folder := f.srv.Node(ua.NewNumericNodeID(0, id.FolderType))
	for _, n := range []*Node{f.a, f.b, f.out} {
		n.AddRef(folder, id.HasTypeDefinition, true)
	}
	_, hdr := activatedSession(t, f.srv)
	inView := func(operand any) *ua.ContentFilter {
		return &ua.ContentFilter{Elements: []*ua.ContentFilterElement{{FilterOperator: ua.FilterOperatorInView,
			FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(operand)})}}}}
	}
	first := func(view *ua.ViewDescription, filter *ua.ContentFilter, max uint32) ([]string, []byte, error) {
		resp, err := q.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
			RequestHeader: hdr, View: view, Filter: filter, MaxDataSetsToReturn: max,
			NodeTypes: []*ua.NodeTypeDescription{{TypeDefinitionNode: ua.NewExpandedNodeID(folder.ID(), "", 0),
				DataToReturn: []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDBrowseName}}}},
		}, 1)
		if err != nil {
			return nil, nil, err
		}
		r := resp.(*ua.QueryFirstResponse)
		return setNames(f.ns, r.QueryDataSets), r.ContinuationPoint, nil
	}
	view := &ua.ViewDescription{ViewID: f.view.ID()}
	names, _, err := first(nil, nil, 0)
	require.NoError(t, err)
	require.Subset(t, names, []string{"a", "b", "out"})
	names, _, err = first(view, nil, 0)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"a", "b"}, names)
	names, cp, err := first(view, nil, 1)
	require.NoError(t, err)
	require.Len(t, names, 1)
	resp, err := q.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr, ContinuationPoint: cp}, 1)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"a", "b"}, append(names, setNames(f.ns, resp.(*ua.QueryNextResponse).QueryDataSets)...))

	_, _, err = first(&ua.ViewDescription{ViewID: f.view.ID(), ViewVersion: 1}, nil, 0)
	require.Equal(t, ua.StatusBadViewVersionInvalid, err)

	names, _, err = first(nil, inView(f.view.ID()), 0)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"a", "b"}, names)
	// "If operand[0] does not resolve to a NodeId that identifies a View Node,
	// this operation shall always be False".
	names, _, err = first(nil, inView(f.a.ID()), 0)
	require.NoError(t, err)
	require.Empty(t, names)
	require.Equal(t, tvlTrue, evalFilter(f.srv, f.a, inView(f.view.ID())))
	require.Equal(t, tvlFalse, evalFilter(f.srv, f.out, inView(f.view.ID())))
	require.Equal(t, tvlFalse, evalFilter(f.srv, f.a, inView(int32(1))))
}

// setNames are the string identifiers of the Nodes of ns in sets.
func setNames(ns *NodeNameSpace, sets []*ua.QueryDataSet) []string {
	var out []string
	for _, d := range sets {
		if n := d.NodeID.NodeID; n.Namespace() == ns.ID() {
			out = append(out, n.StringID())
		}
	}
	return out
}

// The parameters of a Browse operation that are of an enumeration or a Node
// (Part 4 §5.9.2.4).
func TestBrowse_InvalidDescription(t *testing.T) {
	f := newViewFixture(t)
	browse := func(d *ua.BrowseDescription) ua.StatusCode {
		d.NodeID = f.a.ID()
		resp, err := f.svc.Browse(context.Background(), nil, &ua.BrowseRequest{RequestHeader: reqHeader(), NodesToBrowse: []*ua.BrowseDescription{d}}, 1)
		require.NoError(t, err)
		return resp.(*ua.BrowseResponse).Results[0].StatusCode
	}
	for _, dir := range []ua.BrowseDirection{ua.BrowseDirectionInvalid, 4, 99} {
		require.Equal(t, ua.StatusBadBrowseDirectionInvalid, browse(&ua.BrowseDescription{BrowseDirection: dir, ReferenceTypeID: ua.NewTwoByteNodeID(0)}))
	}
	for _, typ := range []*ua.NodeID{f.a.ID(), ua.NewNumericNodeID(0, id.FolderType), ua.NewNumericNodeID(0, 999999), ua.NewStringNodeID(99, "x")} {
		require.Equal(t, ua.StatusBadReferenceTypeIDInvalid, browse(&ua.BrowseDescription{ReferenceTypeID: typ}), "%v", typ)
	}
	require.Equal(t, ua.StatusGood, browse(&ua.BrowseDescription{}))
	require.Equal(t, ua.StatusGood, browse(&ua.BrowseDescription{ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent)}))
	require.False(t, f.srv.isReferenceType(nil))
}

// "Symmetric References are always considered to be in forward direction", and
// "are not returned if browseDirection is set to INVERSE"
// (Part 4 §5.9.2.2).
func TestBrowse_SymmetricReferences(t *testing.T) {
	f := newViewFixture(t)
	sym := NewFolderNode(ua.NewStringNodeID(f.ns.ID(), "IsPeerOf"), "IsPeerOf")
	sym.SetNodeClass(ua.NodeClassReferenceType)
	sym.setAttr(ua.AttributeIDSymmetric, DataValueFromValue(true))
	f.ns.AddNode(sym)
	require.True(t, f.a.addRef(f.out, sym.ID(), true))
	require.True(t, f.out.addRef(f.a, sym.ID(), true))
	require.True(t, f.b.addRef(f.out, sym.ID(), true))
	browse := func(n *Node, dir ua.BrowseDirection) (names []string) {
		resp, err := f.svc.Browse(context.Background(), nil, &ua.BrowseRequest{RequestHeader: reqHeader(), NodesToBrowse: []*ua.BrowseDescription{
			{NodeID: n.ID(), BrowseDirection: dir, ReferenceTypeID: sym.ID(), ResultMask: uint32(ua.BrowseResultMaskAll)}}}, 1)
		require.NoError(t, err)
		refs := resp.(*ua.BrowseResponse).Results[0].References
		for _, r := range refs {
			require.True(t, r.IsForward)
		}
		return refNames(refs)
	}
	require.Equal(t, []string{"out"}, browse(f.a, ua.BrowseDirectionForward))
	require.Equal(t, []string{"out"}, browse(f.a, ua.BrowseDirectionBoth))
	require.ElementsMatch(t, []string{"a", "b"}, browse(f.out, ua.BrowseDirectionForward))
	require.Empty(t, browse(f.out, ua.BrowseDirectionInverse))
	require.Empty(t, browse(f.a, ua.BrowseDirectionInverse))
}

// TestTranslate_SymmetricReferences: as in Browse, "Symmetric References are
// always considered to be in forward direction" (Part 4 §5.9.2.2): a path
// follows one from both ends, and by neither as an inverse one.
func TestTranslate_SymmetricReferences(t *testing.T) {
	f := newViewFixture(t)
	sym := NewFolderNode(ua.NewStringNodeID(f.ns.ID(), "IsPeerOf"), "IsPeerOf")
	sym.SetNodeClass(ua.NodeClassReferenceType)
	sym.setAttr(ua.AttributeIDSymmetric, DataValueFromValue(true))
	f.ns.AddNode(sym)
	require.True(t, f.a.addRef(f.out, sym.ID(), true))
	require.True(t, f.b.addRef(f.out, sym.ID(), true))
	require.True(t, f.out.addRef(f.b, sym.ID(), true))
	path := func(from, to *Node, inverse bool) (targets []*ua.NodeID) {
		got, st := f.srv.relativePathTargets(from.ID(), &ua.RelativePath{Elements: []*ua.RelativePathElement{
			{ReferenceTypeID: sym.ID(), IsInverse: inverse, TargetName: to.BrowseName()}}}, nil)
		require.Equal(t, len(got) == 0, st != ua.StatusOK)
		for _, p := range got {
			targets = append(targets, p.TargetID.NodeID)
		}
		return targets
	}
	require.Equal(t, []*ua.NodeID{f.out.ID()}, path(f.a, f.out, false))
	require.Equal(t, []*ua.NodeID{f.a.ID()}, path(f.out, f.a, false))
	// Both directions of it are one relationship.
	require.Equal(t, []*ua.NodeID{f.b.ID()}, path(f.out, f.b, false))
	require.Empty(t, path(f.a, f.out, true))
	require.Empty(t, path(f.out, f.a, true))
}
