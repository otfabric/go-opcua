// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// permObject adds an Object to ns. RolePermissions without Browse for the
// Anonymous Role hide it.
func permObject(ns *NodeNameSpace, nodeID, browseName string, hidden bool) *Node {
	n := NewNode(ua.NewStringNodeID(ns.ID(), nodeID), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:   DataValueFromValue(uint32(ua.NodeClassObject)),
		ua.AttributeIDBrowseName:  DataValueFromValue(attrs.BrowseName(browseName)),
		ua.AttributeIDDisplayName: DataValueFromValue(attrs.DisplayName(browseName, browseName)),
	}, nil, nil)
	if hidden {
		n.rolePermissions = []*ua.RolePermissionType{
			{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeRead},
			{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeRead | ua.PermissionTypeBrowse},
		}
	}
	ns.AddNode(n)
	return n
}

// refNames are the NodeIds of the targets of refs.
func refNames(refs []*ua.ReferenceDescription) []string {
	var out []string
	for _, r := range refs {
		out = append(out, r.NodeID.NodeID.StringID())
	}
	return out
}

// TestBrowsePermission_References: "Browse: The Client is allowed to see the
// references to and from the Node" (Part 3 §8.55): Browse and BrowseNext leave
// out the References to the Nodes the user or the channel may not browse.
//
// Regression: the Browse permission was checked for the Node that is browsed
// only, not for the targets of its References.
func TestBrowsePermission_References(t *testing.T) {
	srv := newTestServer()
	srv.cfg.accessController = NewRBACAccessController(srv)
	ns, _ := addTestNamespace(srv)
	svc := &ViewService{srv: srv, cps: newCPStore[browseContinuation]()}
	operator, opHdr := activatedSession(t, srv)
	operator.roles = []*ua.NodeID{ua.RoleOperator.NodeID()}
	anon, anonHdr := activatedSession(t, srv)
	anon.roles = []*ua.NodeID{ua.RoleAnonymous.NodeID()}

	top := permObject(ns, "top", "top", false)
	for _, c := range []struct {
		name   string
		hidden bool
	}{{"h1", true}, {"a", false}, {"h2", true}, {"b", false}, {"h3", true}, {"c", false}, {"h4", true}} {
		top.AddRef(permObject(ns, c.name, c.name, c.hidden), id.HasComponent, true)
	}
	parent := permObject(ns, "parent", "parent", true)
	parent.AddRef(top, id.HasComponent, true)
	top.AddRef(parent, id.HasComponent, false)

	browse := func(hdr *ua.RequestHeader, dir ua.BrowseDirection, max uint32) *ua.BrowseResult {
		t.Helper()
		resp, err := svc.Browse(context.Background(), nil, &ua.BrowseRequest{
			RequestHeader:                 hdr,
			RequestedMaxReferencesPerNode: max,
			NodesToBrowse: []*ua.BrowseDescription{{
				NodeID: top.ID(), BrowseDirection: dir, ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
				IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
			}},
		}, 1)
		require.NoError(t, err)
		res := resp.(*ua.BrowseResponse).Results[0]
		require.Equal(t, ua.StatusGood, res.StatusCode)
		return res
	}
	next := func(hdr *ua.RequestHeader, cp []byte) *ua.BrowseResult {
		t.Helper()
		resp, err := svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{
			RequestHeader: hdr, ContinuationPoints: [][]byte{cp}}, 1)
		require.NoError(t, err)
		return resp.(*ua.BrowseNextResponse).Results[0]
	}

	require.Equal(t, []string{"a", "b", "c"}, refNames(browse(anonHdr, ua.BrowseDirectionForward, 0).References))
	require.Equal(t, []string{"h1", "a", "h2", "b", "h3", "c", "h4"}, refNames(browse(opHdr, ua.BrowseDirectionForward, 0).References))
	require.Empty(t, browse(anonHdr, ua.BrowseDirectionInverse, 0).References)
	require.Equal(t, []string{"parent"}, refNames(browse(opHdr, ua.BrowseDirectionInverse, 0).References))

	// The pages count what the user sees, and there is no continuation point
	// for References nobody is told of.
	res := browse(anonHdr, ua.BrowseDirectionForward, 2)
	require.Equal(t, []string{"a", "b"}, refNames(res.References))
	require.NotEmpty(t, res.ContinuationPoint)
	// The rights are those of the BrowseNext.
	anon.roles = []*ua.NodeID{ua.RoleOperator.NodeID()}
	res = next(anonHdr, res.ContinuationPoint)
	require.Equal(t, []string{"c", "h4"}, refNames(res.References))
	require.Empty(t, res.ContinuationPoint)
	res = browse(opHdr, ua.BrowseDirectionForward, 3)
	require.Equal(t, []string{"h1", "a", "h2"}, refNames(res.References))
	operator.roles = []*ua.NodeID{ua.RoleAnonymous.NodeID()}
	res = next(opHdr, res.ContinuationPoint)
	require.Equal(t, []string{"b", "c"}, refNames(res.References))
	require.Empty(t, res.ContinuationPoint)
	res = browse(opHdr, ua.BrowseDirectionForward, 3)
	require.Equal(t, []string{"a", "b", "c"}, refNames(res.References))
	require.Empty(t, res.ContinuationPoint)

	// ApplyRestrictionsToBrowse (Part 3 §8.56).
	c := srv.Node(ua.NewStringNodeID(ns.ID(), "c"))
	require.NoError(t, c.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(
		ua.AccessRestrictionTypeEncryptionRequired|ua.AccessRestrictionTypeApplyRestrictionsToBrowse))))
	require.Equal(t, []string{"a", "b"}, refNames(browse(opHdr, ua.BrowseDirectionForward, 0).References))
	enc := uasc.NewCryptoChannel(&uasc.Config{SecurityMode: ua.MessageSecurityModeSignAndEncrypt, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
	require.Equal(t, ua.StatusOK, srv.browseAccess(context.Background(), enc, operator, c.ID()))

	// A Node of another server has no permissions here.
	remote := ua.NewExpandedNodeID(ua.NewStringNodeID(ns.ID(), "h1"), "", 1)
	require.True(t, srv.seesReference(context.Background(), nil, anon, remote))
	require.True(t, srv.seesReference(context.Background(), nil, anon, nil))
}

// TestBrowsePermission_TransactionDiagnostics: "The TransactionDiagnostics
// Object is only visible to Clients with access to the SecurityAdmin Role"
// (Part 12 §7.10.3).
func TestBrowsePermission_TransactionDiagnostics(t *testing.T) {
	srv := newPushServer(t, PushManagement{})
	user, admin := &session{}, &session{roles: []*ua.NodeID{ua.RoleSecurityAdmin.NodeID()}}
	node := ua.NewNumericNodeID(0, id.ServerConfigurationTransactionDiagnostics)
	ref := ua.NewExpandedNodeID(node, "", 0)
	require.False(t, srv.seesReference(context.Background(), nil, user, ref))
	require.True(t, srv.seesReference(context.Background(), nil, admin, ref))
	require.Equal(t, ua.StatusBadUserAccessDenied, srv.browseAccess(context.Background(), nil, user, node))
}

// TestBrowsePermission_Translate: TranslateBrowsePathsToNodeIds follows the
// References the user may see (Part 4 §5.9.4, Part 3 §8.55).
//
// Regression: it followed every Reference, so that the NodeIds of Nodes that
// Browse denies were found out.
func TestBrowsePermission_Translate(t *testing.T) {
	srv := newTestServer()
	srv.cfg.accessController = NewRBACAccessController(srv)
	ns, _ := addTestNamespace(srv)
	svc := &ViewService{srv: srv, cps: newCPStore[browseContinuation]()}

	top := permObject(ns, "top", "top", false)
	hidden := permObject(ns, "hidden", "x", true)
	seen := permObject(ns, "seen", "x", false)
	secret := permObject(ns, "secret", "s", true)
	below := permObject(ns, "below", "below", false)
	top.AddRef(hidden, id.HasComponent, true)
	top.AddRef(seen, id.HasComponent, true)
	top.AddRef(secret, id.HasComponent, true)
	secret.AddRef(below, id.HasComponent, true)

	translate := func(hdr *ua.RequestHeader, start *ua.NodeID, names ...string) *ua.BrowsePathResult {
		t.Helper()
		rp := &ua.RelativePath{}
		for _, n := range names {
			rp.Elements = append(rp.Elements, &ua.RelativePathElement{
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IncludeSubtypes: true,
				TargetName: &ua.QualifiedName{Name: n},
			})
		}
		resp, err := svc.TranslateBrowsePathsToNodeIDs(context.Background(), nil, &ua.TranslateBrowsePathsToNodeIDsRequest{
			RequestHeader: hdr, BrowsePaths: []*ua.BrowsePath{{StartingNode: start, RelativePath: rp}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.TranslateBrowsePathsToNodeIDsResponse).Results[0]
	}
	operator, opHdr := activatedSession(t, srv)
	operator.roles = []*ua.NodeID{ua.RoleOperator.NodeID()}

	res := translate(reqHeader(), top.ID(), "x")
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Equal(t, "seen", res.Targets[0].TargetID.NodeID.StringID())
	res = translate(opHdr, top.ID(), "x")
	require.Equal(t, "hidden", res.Targets[0].TargetID.NodeID.StringID())

	require.Equal(t, ua.StatusBadNoMatch, translate(reqHeader(), top.ID(), "s").StatusCode)
	require.Equal(t, ua.StatusBadNoMatch, translate(reqHeader(), top.ID(), "s", "below").StatusCode)
	require.Equal(t, ua.StatusGood, translate(opHdr, top.ID(), "s", "below").StatusCode)

	// The starting Node is one to browse.
	require.Equal(t, ua.StatusBadUserAccessDenied, translate(reqHeader(), secret.ID(), "below").StatusCode)
	require.Equal(t, ua.StatusGood, translate(opHdr, secret.ID(), "below").StatusCode)
	require.Equal(t, ua.StatusBadNodeIDUnknown, translate(reqHeader(), ua.NewStringNodeID(ns.ID(), "none"), "x").StatusCode)
	require.Equal(t, ua.StatusBadBrowseNameInvalid, translate(reqHeader(), nil, "x").StatusCode)
	require.NoError(t, top.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(
		ua.AccessRestrictionTypeSigningRequired|ua.AccessRestrictionTypeApplyRestrictionsToBrowse))))
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, translate(reqHeader(), top.ID(), "x").StatusCode)
	require.Equal(t, ua.StatusBadBrowseNameInvalid, svc.translatePath(context.Background(), nil, nil, nil).StatusCode)
}

// TestBrowsePermission_Query: the filter and the DataToReturn of a Query do
// not go through Nodes the user may not browse (Part 3 §8.55).
//
// Regression: they followed every Reference, so that a filter told of the
// Nodes that Browse denies.
func TestBrowsePermission_Query(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	ac := &viewSwitch{browse: map[string]bool{}}
	srv.cfg.accessController = ac
	ns, _ := addTestNamespace(srv)
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}

	typ := ua.NewNumericNodeID(0, id.FolderType)
	objectType, varType := ua.NewNumericNodeID(0, id.BaseObjectType), ua.NewNumericNodeID(0, id.BaseDataVariableType)
	top := permObject(ns, "top", "top", false)
	top.AddRef(srv.Node(typ), id.HasTypeDefinition, true)
	mid := permObject(ns, "mid", "mid", false)
	mid.AddRef(srv.Node(objectType), id.HasTypeDefinition, true)
	leaf := ns.AddNewVariableStringNode("leaf", int32(7))
	leaf.AddRef(srv.Node(varType), id.HasTypeDefinition, true)
	top.AddRef(mid, id.HasComponent, true)
	mid.AddRef(leaf, id.HasComponent, true)

	path := &ua.RelativePath{}
	for _, n := range []*ua.QualifiedName{mid.BrowseName(), leaf.BrowseName()} {
		path.Elements = append(path.Elements, &ua.RelativePathElement{
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IncludeSubtypes: true,
			TargetName: n,
		})
	}
	query := func(filter *ua.ContentFilter) []*ua.QueryDataSet {
		t.Helper()
		resp, err := svc.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
			RequestHeader: reqHeader(),
			NodeTypes: []*ua.NodeTypeDescription{{
				TypeDefinitionNode: ua.NewExpandedNodeID(typ, "", 0),
				DataToReturn:       []*ua.QueryDataDescription{{RelativePath: path, AttributeID: ua.AttributeIDValue}},
			}},
			Filter: filter,
		}, 1)
		require.NoError(t, err)
		var sets []*ua.QueryDataSet
		for _, s := range resp.(*ua.QueryFirstResponse).QueryDataSets {
			if s.NodeID.NodeID.Equal(top.ID()) {
				sets = append(sets, s)
			}
		}
		return sets
	}
	filter := func(op ua.FilterOperator, ops ...*ua.ExtensionObject) *ua.ContentFilter {
		return &ua.ContentFilter{Elements: []*ua.ContentFilterElement{cfe(op, ops...)}}
	}
	attribute := func(start *ua.NodeID) *ua.ContentFilter {
		return filter(ua.FilterOperatorEquals,
			ua.NewExtensionObject(&ua.AttributeOperand{NodeID: start, BrowsePath: path, AttributeID: ua.AttributeIDValue}),
			lit(ua.MustVariant(int32(7))))
	}
	simple := filter(ua.FilterOperatorEquals,
		ua.NewExtensionObject(&ua.SimpleAttributeOperand{
			BrowsePath:  []*ua.QualifiedName{mid.BrowseName(), leaf.BrowseName()},
			AttributeID: ua.AttributeIDValue,
		}), lit(ua.MustVariant(int32(7))))
	related := filter(ua.FilterOperatorRelatedTo, lit(ua.MustVariant(typ)), lit(ua.MustVariant(varType)),
		lit(ua.MustVariant(ua.NewNumericNodeID(0, id.HasComponent))), lit(ua.MustVariant(uint32(2))), lit(ua.MustVariant(true)), lit(ua.MustVariant(true)))
	// Another starting Node than the candidate.
	other := permObject(ns, "other", "other", false)
	other.AddRef(mid, id.HasComponent, true)

	for _, f := range []*ua.ContentFilter{nil, attribute(nil), attribute(other.ID()), simple, related} {
		sets := query(f)
		require.Len(t, sets, 1)
		require.Equal(t, int32(7), sets[0].Values[0].Value())
	}
	ac.browse[other.ID().String()] = true
	require.Empty(t, query(attribute(other.ID())))
	for _, n := range []*Node{mid, leaf} {
		ac.browse = map[string]bool{n.ID().String(): true}
		sets := query(nil)
		require.Len(t, sets, 1)
		require.Nil(t, sets[0].Values[0].Value())
		for _, f := range []*ua.ContentFilter{attribute(nil), attribute(other.ID()), simple, related} {
			require.Empty(t, query(f), n.ID())
		}
	}
}
