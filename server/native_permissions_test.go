// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// interfaceController is a controller that wraps another as an interface and
// so has none of its optional methods.
type interfaceController struct{ AccessController }

// nativeControllers are the controllers that the RolePermissions are enforced
// under. "wrapped" narrows more: its CheckRead needs Read for every Attribute.
func nativeControllers(srv *Server) map[string]AccessController {
	return map[string]AccessController{
		"default":   DefaultAccessController{},
		"rbac":      NewRBACAccessController(srv),
		"plain":     interfaceController{DefaultAccessController{}},
		"wrapped":   interfaceController{NewRBACAccessController(srv)},
		"attribute": &attributeController{},
	}
}

// TestNativePermissions_NamespaceZero: the RolePermissions of namespace 0 limit
// what each well-known Role reads, browses, calls and receives (Part 3 §5.2.9,
// §8.55), whatever the AccessController: what DefaultNodePermissions, generated
// from the NodeSet, grants and nothing else.
func TestNativePermissions_NamespaceZero(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	sc := scMode(ua.MessageSecurityModeSignAndEncrypt)
	ctx := context.Background()
	roles := []ua.WellKnownRole{
		ua.RoleAnonymous, ua.RoleAuthenticatedUser, ua.RoleTrustedApplication, ua.RoleObserver, ua.RoleOperator,
		ua.RoleEngineer, ua.RoleSupervisor, ua.RoleConfigureAdmin, ua.RoleSecurityAdmin,
		ua.RoleSecurityKeyServerAdmin, ua.RoleSecurityKeyServerAccess, ua.RoleSecurityKeyServerPush,
	}
	for name, ac := range nativeControllers(srv) {
		srv.cfg.accessController = ac
		reads, calls, events, browses := 0, 0, 0, 0
		for _, role := range roles {
			sess := srv.sb.NewSession()
			sess.roles = []*ua.NodeID{ua.RoleAnonymous.NodeID(), role.NodeID()}
			for nodeID, def := range DefaultNodePermissions {
				nid := ua.NewNumericNodeID(0, nodeID)
				n := srv.Node(nid)
				require.NotNil(t, n, "%v", nid)
				var granted ua.PermissionType
				for _, p := range def.RolePermissions {
					if slices.ContainsFunc(sess.roles, p.RoleID.Equal) {
						granted |= p.Permissions
					}
				}
				want := func(p ua.PermissionType, count *int) ua.StatusCode {
					if granted&p != 0 || len(def.RolePermissions) == 0 {
						return ua.StatusOK
					}
					*count++
					return ua.StatusBadUserAccessDenied
				}
				read := func(attr ua.AttributeID) ua.StatusCode {
					resp, err := (&AttributeService{srv: srv}).Read(ctx, sc, &ua.ReadRequest{
						RequestHeader: &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
						NodesToRead:   []*ua.ReadValueID{{NodeID: nid, AttributeID: attr}}}, 1)
					require.NoError(t, err)
					return resp.(*ua.ReadResponse).Results[0].Status
				}
				denied := func(st ua.StatusCode) ua.StatusCode {
					if st != ua.StatusBadUserAccessDenied {
						return ua.StatusOK
					}
					return st
				}
				attribute := want(ua.PermissionTypeBrowse, &browses)
				if st := read(ua.AttributeIDDisplayName); name != "wrapped" || attribute != ua.StatusOK {
					require.Equal(t, attribute, st, "%s: attribute of %v as %v", name, nid, role)
				}
				require.Equal(t, want(ua.PermissionTypeBrowse, &browses), srv.checkBrowse(ctx, sess, nid, nil), "%s: browse %v as %v", name, nid, role)
				switch n.NodeClass() {
				case ua.NodeClassVariable:
					require.Equal(t, want(ua.PermissionTypeRead, &reads), denied(read(ua.AttributeIDValue)), "%s: read %v as %v", name, nid, role)
				case ua.NodeClassMethod:
					require.Equal(t, want(ua.PermissionTypeCall, &calls), srv.checkCall(ctx, sess, nil, nid), "%s: call %v as %v", name, nid, role)
				case ua.NodeClassObjectType:
					require.Equal(t, want(ua.PermissionTypeReceiveEvents, &events) == ua.StatusOK,
						srv.mayReceiveEvent(ctx, sess, channelsec.Message(ua.MessageSecurityModeSignAndEncrypt), nid, nil, false), "%s: events of %v as %v", name, nid, role)
				default:
				}
			}
		}
		require.Positive(t, reads, name)
		require.Positive(t, browses, name)
		require.Positive(t, calls, name)
		require.Positive(t, events, name)
	}
}

// TestNativePermissions_Unconfigured: a node without RolePermissions, in a
// namespace without default ones, is up to the AccessController (Part 3
// §5.2.9), as is one that the defaults do not apply to.
func TestNativePermissions_Unconfigured(t *testing.T) {
	f := newMethodObjects(t)
	v := f.ns.AddNewVariableStringNode("v", int32(1))
	require.NoError(t, v.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(^uint32(0))))
	all := func(want ua.StatusCode) {
		t.Helper()
		for name, ac := range nativeControllers(f.srv) {
			f.srv.cfg.accessController = ac
			require.Equal(t, want, attributeReadStatus(t, f.srv, v.ID(), ua.AttributeIDValue), name)
			require.Equal(t, want, attributeReadStatus(t, f.srv, v.ID(), ua.AttributeIDDisplayName), name)
			require.Equal(t, want, attributeWriteStatus(t, f.srv, v.ID(), ua.AttributeIDValue, int32(2)), name)
			require.Equal(t, want, attributeWriteStatus(t, f.srv, v.ID(), ua.AttributeIDDisplayName, ua.NewLocalizedText("w")), name)
			require.Equal(t, want, f.srv.checkBrowse(context.Background(), nil, v.ID(), nil), name)
			require.Equal(t, want, f.call(t, ua.MessageSecurityModeNone, f.session(ua.RoleAnonymous), f.a, f.m), name)
			require.Equal(t, want == ua.StatusOK, f.srv.mayReceiveEvent(context.Background(), f.session(ua.RoleAnonymous),
				channelsec.Message(ua.MessageSecurityModeNone), ua.NewNumericNodeID(0, id.BaseEventType), v.ID(), false), name)
		}
	}
	all(ua.StatusOK)
	// Default RolePermissions of the namespace, under every controller.
	require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:calls", NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		{RoleID: ua.RoleOperator.NodeID(), Permissions: ^ua.PermissionType(0)}}}))
	all(ua.StatusBadUserAccessDenied)
	// The node exempt from the defaults (HasNoPermissions, Part 6 §F.3), and the
	// node with RolePermissions of its own, which replace them.
	for _, n := range []*Node{f.a, f.m} {
		grantOnly(t, n, ua.RoleAnonymous, ^ua.PermissionType(0))
	}
	v.mu.Lock()
	v.noDefaultPermissions = true
	v.mu.Unlock()
	all(ua.StatusOK)
	// A node that is not of the address space of the server, as one of a MapNamespace.
	require.False(t, f.srv.hasRolePermissions(ua.NewStringNodeID(f.ns.ID(), "absent")))
	require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:calls", NamespaceDefaults{}))
	all(ua.StatusOK)
}

// TestNativePermissions_RolePermissionsAttribute: the RolePermissions and the
// DefaultRolePermissions are for administrators (Part 3 §5.2.9), under every
// AccessController.
func TestNativePermissions_RolePermissionsAttribute(t *testing.T) {
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "urn:test:rp")
	n := ns.AddNewVariableStringNode("v", int32(1))
	require.NoError(t, srv.SetNamespaceDefaults("urn:test:rp", NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ^ua.PermissionType(0)}}}))
	srv.startNamespaceMetadata()
	property := ua.NewStringNodeID(ns.ID(), "NamespaceMetadata.DefaultRolePermissions")
	require.NotNil(t, srv.Node(property))
	grantOnly(t, n, ua.RoleAnonymous, ^ua.PermissionTypeReadRolePermissions)
	for name, ac := range nativeControllers(srv) {
		srv.cfg.accessController = ac
		require.Equal(t, ua.StatusBadUserAccessDenied, attributeReadStatus(t, srv, n.ID(), ua.AttributeIDRolePermissions), name)
		require.Equal(t, ua.StatusOK, attributeReadStatus(t, srv, n.ID(), ua.AttributeIDValue), name)
		require.Equal(t, ua.StatusBadUserAccessDenied, attributeReadStatus(t, srv, property, ua.AttributeIDValue), name)
		if name != "wrapped" {
			require.Equal(t, ua.StatusOK, attributeReadStatus(t, srv, property, ua.AttributeIDBrowseName), name)
		}
	}
}

// TestNativePermissions_NodeManagement: AddNode, AddReference, RemoveReference
// and DeleteNode of the RolePermissions decide under every AccessController
// (Part 3 §8.55).
func TestNativePermissions_NodeManagement(t *testing.T) {
	for _, tt := range []struct {
		name     string
		defaults bool
		grant    ua.PermissionType
		// denied are AddNodes, AddReferences, DeleteReferences and DeleteNodes.
		denied [4]bool
	}{
		{"unconfigured", false, 0, [4]bool{}},
		{"none", true, 0, [4]bool{true, true, true, true}},
		{"AddNode", true, ua.PermissionTypeAddNode, [4]bool{true, true, true, true}},
		{"AddReference", true, ua.PermissionTypeAddReference, [4]bool{true, false, true, true}},
		{"AddNode and AddReference", true, ua.PermissionTypeAddNode | ua.PermissionTypeAddReference, [4]bool{false, false, true, true}},
		{"RemoveReference", true, ua.PermissionTypeRemoveReference, [4]bool{true, true, false, true}},
		{"DeleteNode", true, ua.PermissionTypeDeleteNode, [4]bool{true, true, true, false}},
	} {
		for _, ac := range []AccessController{DefaultAccessController{}, interfaceController{DefaultAccessController{}}, &nmController{allow: true}} {
			srv := newTestServer()
			srv.cfg.nodeManagement = true
			srv.cfg.accessController = ac
			ns, obj := addTestNamespace(srv)
			victim := ns.AddNewVariableStringNode("victim", int32(1))
			if tt.defaults {
				require.NoError(t, srv.SetNamespaceDefaults(ns.Name(), NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
					{RoleID: ua.RoleAnonymous.NodeID(), Permissions: tt.grant}}}))
			}
			add, addRef, delRef, del := nodeMgmtCalls(t, &NodeManagementService{srv: srv}, reqHeader(), ns.ID(), obj.ID(), victim.ID())
			var denied [4]bool
			for i, st := range []ua.StatusCode{add, addRef, delRef, del} {
				denied[i] = st == ua.StatusBadUserAccessDenied
			}
			require.Equal(t, tt.denied, denied, "%s %T", tt.name, ac)
			require.Equal(t, denied[3], srv.Node(victim.ID()) != nil)
		}
	}
}

// TestSetCallPrivilege: a privilege stands in for the Call permission of the
// Method, and for nothing else.
func TestSetCallPrivilege(t *testing.T) {
	f := newMethodObjects(t)
	none := ua.MessageSecurityModeNone
	anonymous := f.session(ua.RoleAnonymous)
	grantOnly(t, f.m, ua.RoleOperator, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.a, f.m))

	var asked []*MethodCaller
	privileged := true
	f.srv.SetCallPrivilege(f.a.ID(), f.m.ID(), func(_ context.Context, mc *MethodCaller) bool {
		asked = append(asked, mc)
		return privileged
	})
	require.Equal(t, ua.StatusOK, f.call(t, none, anonymous, f.a, f.m))
	require.Len(t, asked, 1)
	require.Equal(t, anonymous.ID, asked[0].SessionID)
	// Not for another Object, nor for a check without a Call or an Object.
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.b, f.m))
	require.Equal(t, ua.StatusBadUserAccessDenied, f.srv.checkCall(context.Background(), anonymous, f.a.ID(), f.m.ID()))
	require.Equal(t, ua.StatusBadUserAccessDenied, f.srv.checkCall(context.Background(), anonymous, nil, f.m.ID()))
	// It does not show in UserExecutable.
	require.Equal(t, false, f.srv.forSession(context.Background(), anonymous, f.ns, f.m.ID(), ua.AttributeIDUserExecutable, DataValueFromValue(true)).Value.Value())
	// Who may call the Method is not asked about.
	require.Equal(t, ua.StatusOK, f.call(t, none, f.session(ua.RoleAnonymous, ua.RoleOperator), f.a, f.m))
	require.Len(t, asked, 1)

	privileged = false
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.a, f.m))
	privileged = true
	// The controllers, the Object and the AccessRestrictions decide as before.
	f.srv.cfg.accessController = denyAllController{}
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.a, f.m))
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.a, f.m))
	f.srv.cfg.accessController = DefaultAccessController{}
	grantOnly(t, f.a, ua.RoleOperator, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.a, f.m))
	grantOnly(t, f.a, ua.RoleAnonymous, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusOK, f.call(t, none, anonymous, f.a, f.m))
	require.NoError(t, f.m.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired))))
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, f.call(t, none, anonymous, f.a, f.m))
	require.Equal(t, ua.StatusOK, f.call(t, ua.MessageSecurityModeSign, anonymous, f.a, f.m))
	require.NoError(t, f.m.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(0))))

	// Another handler of the Method ends it, as nil does.
	handler := func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	}
	f.srv.RegisterMethod(f.a.ID(), f.m.ID(), handler)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.a, f.m))
	allow := func(context.Context, *MethodCaller) bool { return true }
	f.srv.SetCallPrivilege(f.a.ID(), f.m.ID(), allow)
	require.Equal(t, ua.StatusOK, f.call(t, none, anonymous, f.a, f.m))
	f.srv.SetCallPrivilege(f.a.ID(), f.m.ID(), nil)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.a, f.m))
	f.srv.SetCallPrivilege(f.a.ID(), f.m.ID(), allow)
	f.srv.unregisterMethod(f.a.ID(), f.m.ID())
	require.Empty(t, f.srv.callPrivileges)
}
