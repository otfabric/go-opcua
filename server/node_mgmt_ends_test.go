// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// endsFixture is a server with node management and two nodes, of which the first
// references the second.
type endsFixture struct {
	t            *testing.T
	srv          *Server
	svc          *NodeManagementService
	hdr          *ua.RequestHeader
	mine, theirs *Node
	typ          *ua.NodeID
	// typeDef is the TypeDefinition of addNode.
	typeDef *ua.NodeID
}

func newEndsFixture(t *testing.T) *endsFixture {
	srv := newTestServer()
	srv.cfg.nodeManagement = true
	ns, _ := addTestNamespace(srv)
	sess := srv.sb.NewSession()
	sess.roles = []*ua.NodeID{ua.RoleOperator.NodeID()}
	f := &endsFixture{t: t, srv: srv, svc: &NodeManagementService{srv: srv}, typ: ua.NewNumericNodeID(0, id.Organizes), typeDef: ua.NewNumericNodeID(0, id.BaseObjectType),
		hdr:  &ua.RequestHeader{RequestHandle: 1, AuthenticationToken: sess.AuthTokenID},
		mine: ns.AddNewVariableStringNode("mine", int32(1)), theirs: ns.AddNewVariableStringNode("theirs", int32(1))}
	return f
}

func (f *endsFixture) add(forward bool) ua.StatusCode {
	resp, err := f.svc.AddReferences(context.Background(), nil, &ua.AddReferencesRequest{RequestHeader: f.hdr, ReferencesToAdd: []*ua.AddReferencesItem{{
		SourceNodeID: f.mine.ID(), ReferenceTypeID: f.typ, IsForward: forward, TargetNodeID: ua.NewExpandedNodeID(f.theirs.ID(), "", 0)}}}, 1)
	require.NoError(f.t, err)
	return resp.(*ua.AddReferencesResponse).Results[0]
}

func (f *endsFixture) remove(forward, both bool) ua.StatusCode {
	resp, err := f.svc.DeleteReferences(context.Background(), nil, &ua.DeleteReferencesRequest{RequestHeader: f.hdr, ReferencesToDelete: []*ua.DeleteReferencesItem{{
		SourceNodeID: f.mine.ID(), ReferenceTypeID: f.typ, IsForward: forward, TargetNodeID: ua.NewExpandedNodeID(f.theirs.ID(), "", 0), DeleteBidirectional: both}}}, 1)
	require.NoError(f.t, err)
	return resp.(*ua.DeleteReferencesResponse).Results[0]
}

func (f *endsFixture) del(n *Node) ua.StatusCode {
	resp, err := f.svc.DeleteNodes(context.Background(), nil, &ua.DeleteNodesRequest{RequestHeader: f.hdr,
		NodesToDelete: []*ua.DeleteNodesItem{{NodeID: n.ID(), DeleteTargetReferences: true}}}, 1)
	require.NoError(f.t, err)
	return resp.(*ua.DeleteNodesResponse).Results[0]
}

func (f *endsFixture) addNode(parent *Node) ua.StatusCode {
	resp, err := f.svc.AddNodes(context.Background(), nil, &ua.AddNodesRequest{RequestHeader: f.hdr, NodesToAdd: []*ua.AddNodesItem{{
		ParentNodeID: ua.NewExpandedNodeID(parent.ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
		RequestedNewNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(parent.ID().Namespace(), "added"), "", 0),
		BrowseName:         &ua.QualifiedName{NamespaceIndex: parent.ID().Namespace(), Name: "added"},
		NodeClass:          ua.NodeClassObject, TypeDefinition: ua.NewExpandedNodeID(f.typeDef, "", 0),
	}}}, 1)
	require.NoError(f.t, err)
	return resp.(*ua.AddNodesResponse).Results[0].StatusCode
}

func (f *endsFixture) restrict(n *Node, ar ua.AccessRestrictionType) {
	require.NoError(f.t, n.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ar))))
}

// has reports whether n has a Reference to other.
func (f *endsFixture) has(n, other *Node) bool {
	for _, r := range n.refsSnapshot() {
		if r.NodeID.NodeID.Equal(other.ID()) {
			return true
		}
	}
	return false
}

// TestNodeManagement_OtherEnd: the node at the other end of a Reference has to
// grant AddReference and RemoveReference, too, where that end changes: "The
// Client is allowed to add references to a Node" (Part 3 §8.55).
func TestNodeManagement_OtherEnd(t *testing.T) {
	for name, set := range map[string]func(*endsFixture){
		"RBAC": func(f *endsFixture) { f.srv.cfg.accessController = NewRBACAccessController(f.srv) },
		"embedded": func(f *endsFixture) {
			f.srv.cfg.accessController = struct{ *RBACAccessController }{NewRBACAccessController(f.srv)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndsFixture(t)
			set(f)
			refs := ua.PermissionTypeAddReference | ua.PermissionTypeRemoveReference
			grantOnly(t, f.mine, ua.RoleOperator, refs|ua.PermissionTypeDeleteNode)
			grantOnly(t, f.theirs, ua.RoleSecurityAdmin, refs)
			require.Equal(t, ua.StatusBadUserAccessDenied, f.add(true))
			require.Equal(t, ua.StatusBadUserAccessDenied, f.add(false))
			require.False(t, f.has(f.theirs, f.mine))

			f.theirs.AddRef(f.mine, id.Organizes, true)
			require.Equal(t, ua.StatusBadUserAccessDenied, f.remove(false, true))
			require.True(t, f.has(f.mine, f.theirs), "neither end is removed")
			// The source end alone.
			require.Equal(t, ua.StatusOK, f.remove(false, false))
			require.True(t, f.has(f.theirs, f.mine))

			grantOnly(t, f.theirs, ua.RoleOperator, refs)
			require.Equal(t, ua.StatusOK, f.add(true))
			require.Equal(t, ua.StatusOK, f.remove(true, true))
			grantOnly(t, f.theirs, ua.RoleOperator, ua.PermissionTypeAddReference)
			f.theirs.AddRef(f.mine, id.HasComponent, true)
			require.Equal(t, ua.StatusUncertainReferenceNotDeleted, f.del(f.mine))
			require.Nil(t, f.srv.Node(f.mine.ID()))
			require.True(t, f.has(f.theirs, f.mine), "its source node keeps the Reference")
		})
	}

	// A plain AccessController is asked CheckWrite.
	f := newEndsFixture(t)
	f.srv.cfg.accessController = deleteOnly{f.mine.ID()}
	require.Equal(t, ua.StatusBadUserAccessDenied, f.add(true))
	f.theirs.AddRef(f.mine, id.Organizes, true)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.remove(false, true))
	require.Equal(t, ua.StatusUncertainReferenceNotDeleted, f.del(f.mine))
	// A NodeManagementAccessController has seen the whole item.
	f = newEndsFixture(t)
	f.srv.cfg.accessController = &nmController{allow: true}
	require.Equal(t, ua.StatusOK, f.add(true))
	require.Equal(t, ua.StatusOK, f.remove(true, true))
}

// TestNodeManagement_AccessRestrictions: "The Client can only access the Node when
// using a SecureChannel" that the AccessRestrictions demand (Part 3 §8.56).
func TestNodeManagement_AccessRestrictions(t *testing.T) {
	f := newEndsFixture(t)
	low := ua.StatusBadSecurityModeInsufficient
	f.restrict(f.mine, ua.AccessRestrictionTypeSigningRequired)
	require.Equal(t, low, f.add(true))
	require.Equal(t, low, f.remove(true, false))
	require.Equal(t, low, f.del(f.mine))
	require.Equal(t, low, f.addNode(f.mine))
	require.NotNil(t, f.srv.Node(f.mine.ID()))

	f.restrict(f.mine, 0)
	f.theirs.AddRef(f.mine, id.Organizes, true)
	f.restrict(f.theirs, ua.AccessRestrictionTypeEncryptionRequired)
	require.Equal(t, low, f.add(true))
	require.Equal(t, low, f.remove(false, true))
	require.Equal(t, ua.StatusUncertainReferenceNotDeleted, f.del(f.mine))
	require.True(t, f.has(f.theirs, f.mine))
}

// TestNodeManagement_TypeDefinition: a Node is of a type that the user may browse, and
// needs no AddReference of the type or of the Methods it shares with it (Part 3
// §8.55, Part 4 §5.8.2, §5.8.3.2).
func TestNodeManagement_TypeDefinition(t *testing.T) {
	newType := func(f *endsFixture) (typ, method *Node) {
		ns := f.mine.ns.(*NodeNameSpace)
		typ, method = NewFolderNode(ua.NewStringNodeID(ns.ID(), "type"), "type"), NewFolderNode(ua.NewStringNodeID(ns.ID(), "method"), "method")
		typ.SetNodeClass(ua.NodeClassObjectType)
		method.SetNodeClass(ua.NodeClassMethod)
		ns.AddNode(typ)
		ns.AddNode(method)
		typ.AddRef(method, id.HasComponent, true)
		method.AddRef(f.srv.Node(ua.NewNumericNodeID(0, id.ModellingRuleMandatory)), id.HasModellingRule, true)
		return typ, method
	}
	for name, set := range map[string]func(*endsFixture){
		"default": func(*endsFixture) {},
		"RBAC":    func(f *endsFixture) { f.srv.cfg.accessController = NewRBACAccessController(f.srv) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndsFixture(t)
			set(f)
			require.NoError(t, f.srv.SetNamespaceDefaults(f.mine.ns.Name(), NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{{
				RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeAddNode | ua.PermissionTypeAddReference}}}))
			typ, method := newType(f)
			f.typeDef = typ.ID()
			grantOnly(t, typ, ua.RoleSecurityAdmin, ua.PermissionTypeBrowse|ua.PermissionTypeAddReference)
			grantOnly(t, method, ua.RoleSecurityAdmin, ua.PermissionTypeBrowse|ua.PermissionTypeAddReference)
			require.Equal(t, ua.StatusBadTypeDefinitionInvalid, f.addNode(f.mine))
			require.Nil(t, f.srv.Node(ua.NewStringNodeID(f.mine.ID().Namespace(), "added")))
			// The channel of the test is not signed.
			grantOnly(t, typ, ua.RoleOperator, ua.PermissionTypeBrowse)
			f.restrict(typ, ua.AccessRestrictionTypeSigningRequired|ua.AccessRestrictionTypeApplyRestrictionsToBrowse)
			require.Equal(t, ua.StatusBadTypeDefinitionInvalid, f.addNode(f.mine))
			f.restrict(typ, ua.AccessRestrictionTypeSigningRequired)
			require.Equal(t, ua.StatusOK, f.addNode(f.mine))
			added := f.srv.Node(ua.NewStringNodeID(f.mine.ID().Namespace(), "added"))
			require.True(t, f.has(added, method))
		})
	}
	// The AccessController hides it, and the Guards hear of the end.
	f := newEndsFixture(t)
	typ, _ := newType(f)
	f.typeDef = typ.ID()
	g := &lockedNode{}
	f.srv.AddGuard(g)
	f.srv.cfg.accessController = hiddenNode{n: typ.ID()}
	require.Equal(t, ua.StatusBadTypeDefinitionInvalid, f.addNode(f.mine))
	require.Len(t, g.end, 1)
}

// hiddenNode hides a node.
type hiddenNode struct {
	DefaultAccessController
	n *ua.NodeID
}

func (c hiddenNode) CheckBrowse(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if n.Equal(c.n) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// lockedNode is a Guard of a locked node.
type lockedNode struct {
	n         *ua.NodeID
	seen, end []string
}

func (g *lockedNode) CheckWrite(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	g.seen = append(g.seen, n.String())
	if n.Equal(g.n) {
		return ua.StatusBadLocked
	}
	return ua.StatusOK
}

func (g *lockedNode) CheckCall(context.Context, *Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (g *lockedNode) WriteDone(_ context.Context, _ *Session, n *ua.NodeID) {
	g.end = append(g.end, n.String())
}

func (g *lockedNode) CallDone(context.Context, *Session, *ua.NodeID, *ua.NodeID) {}

// TestNodeManagement_Guards: "requests from other Applications to modify the locked
// element [...] should be rejected with Bad_Locked" (Part 100 §7.5).
func TestNodeManagement_Guards(t *testing.T) {
	f := newEndsFixture(t)
	g := &lockedNode{n: f.mine.ID()}
	f.srv.AddGuard(g)
	require.Equal(t, ua.StatusBadLocked, f.add(true))
	require.Equal(t, ua.StatusBadLocked, f.remove(true, false))
	require.Equal(t, ua.StatusBadLocked, f.del(f.mine))
	require.Equal(t, ua.StatusBadLocked, f.addNode(f.mine))
	require.Empty(t, g.end)

	g.n, g.seen = f.theirs.ID(), nil
	require.Equal(t, ua.StatusBadLocked, f.add(true))
	require.Equal(t, []string{f.mine.ID().String()}, g.end, "the node that was not locked")
	f.theirs.AddRef(f.mine, id.Organizes, true)
	require.Equal(t, ua.StatusBadLocked, f.remove(false, true))
	require.Equal(t, ua.StatusUncertainReferenceNotDeleted, f.del(f.mine))
	require.True(t, f.has(f.theirs, f.mine))

	f = newEndsFixture(t)
	g = &lockedNode{}
	f.srv.AddGuard(g)
	require.Equal(t, ua.StatusOK, f.addNode(f.mine))
	require.Equal(t, ua.StatusOK, f.add(true))
	require.Equal(t, ua.StatusOK, f.remove(true, true))
	require.Equal(t, ua.StatusOK, f.del(f.theirs))
	require.Len(t, g.seen, 6)
	require.Equal(t, g.seen, g.end)
}

// TestNodeManagement_OtherEndDiagnostics: the server's own nodes are no ends for
// the References of clients.
func TestNodeManagement_OtherEndDiagnostics(t *testing.T) {
	f := newEndsFixture(t)
	flag := ua.NewNumericNodeID(0, id.ServerServerDiagnosticsEnabledFlag)
	want := f.srv.diag.checkWrite(nil, flag)
	require.NotEqual(t, ua.StatusOK, want)
	st, done := f.svc.checkEnd(context.Background(), nil, nil, f.srv.Node(flag))
	done()
	require.Equal(t, want, st)
	resp, err := f.svc.AddReferences(context.Background(), nil, &ua.AddReferencesRequest{RequestHeader: f.hdr, ReferencesToAdd: []*ua.AddReferencesItem{{
		SourceNodeID: f.mine.ID(), ReferenceTypeID: f.typ, IsForward: true, TargetNodeID: ua.NewExpandedNodeID(flag, "", 0)}}}, 1)
	require.NoError(t, err)
	require.Equal(t, want, resp.(*ua.AddReferencesResponse).Results[0])
}

// TestNodeManagement_SessionDiagnostics: the diagnostics nodes of a session are
// the server's.
func TestNodeManagement_SessionDiagnostics(t *testing.T) {
	f := newEndsFixture(t)
	dns := NewNodeNameSpace(f.srv, "urn:test:diagnostics")
	f.srv.diag.nsIndex.Store(int32(dns.ID()))
	nid := ua.NewStringNodeID(dns.ID(), "Session_1")
	n := dns.AddNode(NewNode(nid, Attributes{ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassObject))}, nil, nil))
	denied := ua.StatusBadUserAccessDenied
	require.Equal(t, denied, f.del(n))
	require.Equal(t, denied, f.addNode(n))
	require.NotNil(t, f.srv.Node(nid))
	st, done := f.svc.checkEnd(context.Background(), nil, nil, n)
	done()
	require.Equal(t, denied, st)
	resp, err := f.svc.AddReferences(context.Background(), nil, &ua.AddReferencesRequest{RequestHeader: f.hdr, ReferencesToAdd: []*ua.AddReferencesItem{{
		SourceNodeID: f.mine.ID(), ReferenceTypeID: f.typ, IsForward: true, TargetNodeID: ua.NewExpandedNodeID(nid, "", 0)}}}, 1)
	require.NoError(t, err)
	require.Equal(t, denied, resp.(*ua.AddReferencesResponse).Results[0])
}

// TestDeleteReference_Invalid: an item without what it has to name (Part 4
// §5.8.5.4).
func TestDeleteReference_Invalid(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	svc := &NodeManagementService{srv: srv}
	typ, target := ua.NewNumericNodeID(0, id.Organizes), ua.NewExpandedNodeID(obj.ID(), "", 0)
	for want, item := range map[ua.StatusCode]*ua.DeleteReferencesItem{
		ua.StatusBadReferenceTypeIDInvalid: {SourceNodeID: obj.ID(), TargetNodeID: target},
		ua.StatusBadTargetNodeIDInvalid:    {SourceNodeID: obj.ID(), ReferenceTypeID: typ},
		ua.StatusBadSourceNodeIDInvalid:    {SourceNodeID: ua.NewStringNodeID(ns.ID(), "absent"), ReferenceTypeID: typ, TargetNodeID: target},
	} {
		require.Equal(t, want, svc.deleteReference(context.Background(), item, nil, nil))
	}
}

// TestDeleteNodes_NodeVersion: the NodeVersion Property is deleted with its node
// where the user may delete it (DeleteNode, Part 3 §8.55), and the node is not
// deleted without it.
func TestDeleteNodes_NodeVersion(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(f *endsFixture, p *Node)
		want ua.StatusCode
	}{
		"granted": {func(f *endsFixture, p *Node) { grantOnly(f.t, p, ua.RoleOperator, ua.PermissionTypeDeleteNode) }, ua.StatusOK},
		"open":    {func(*endsFixture, *Node) {}, ua.StatusOK},
		"role permissions": {func(f *endsFixture, p *Node) {
			grantOnly(f.t, p, ua.RoleSecurityAdmin, ua.PermissionTypeDeleteNode)
		}, ua.StatusBadUserAccessDenied},
		"restrictions": {func(f *endsFixture, p *Node) {
			f.restrict(p, ua.AccessRestrictionTypeSigningRequired)
		}, ua.StatusBadSecurityModeInsufficient},
		"access controller": {func(f *endsFixture, _ *Node) {
			f.srv.cfg.accessController = deleteOnly{f.mine.ID()}
		}, ua.StatusBadUserAccessDenied},
		"RBAC": {func(f *endsFixture, p *Node) {
			f.srv.cfg.accessController = NewRBACAccessController(f.srv)
			grantOnly(f.t, p, ua.RoleOperator, ua.PermissionTypeRead)
		}, ua.StatusBadUserAccessDenied},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndsFixture(t)
			grantOnly(t, f.mine, ua.RoleOperator, ua.PermissionTypeDeleteNode)
			p := f.mine.ns.(*NodeNameSpace).AddNodeVersion(f.mine)
			tc.set(f, p)
			require.Equal(t, tc.want, f.del(f.mine))
			if tc.want == ua.StatusOK {
				require.Nil(t, f.srv.Node(f.mine.ID()))
				require.Nil(t, f.srv.Node(p.ID()))
				return
			}
			require.Same(t, f.mine, f.srv.Node(f.mine.ID()))
			require.Same(t, p, f.srv.Node(p.ID()))
			require.True(t, f.has(f.mine, p))
		})
	}

	// A NodeVersion that is not in the address space.
	f := newEndsFixture(t)
	p := NewVariableNode(ua.NewStringNodeID(f.theirs.ID().Namespace(), "version"), "", "0")
	require.NoError(t, p.SetAttribute(ua.AttributeIDBrowseName, DataValueFromValue(&ua.QualifiedName{Name: "NodeVersion"})))
	f.theirs.AddRef(p, id.HasProperty, true)
	require.True(t, f.theirs.nodeVersionID().Equal(p.ID()))
	require.Equal(t, ua.StatusOK, f.del(f.theirs))
}
