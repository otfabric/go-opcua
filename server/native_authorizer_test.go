// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/otfabric/go-opcua/uasc"
)

// setPermissions gives the nodes the RolePermissions perms.
func setPermissions(t *testing.T, s *Server, perms []*ua.RolePermissionType, nodes ...uint32) {
	t.Helper()
	eos := make([]*ua.ExtensionObject, 0, len(perms))
	for _, rp := range perms {
		eos = append(eos, ua.NewExtensionObject(rp))
	}
	for _, n := range nodes {
		require.NoError(t, s.Node(ns0(n)).SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant(eos)}), n)
	}
}

// callEncrypted calls the Method over an encrypted channel in a session with the
// roles, through the Call Service.
func callEncrypted(t *testing.T, s *Server, object, method uint32, args []*ua.Variant, roles ...*ua.NodeID) ua.StatusCode {
	t.Helper()
	sess := s.sb.NewSession()
	sess.roles = roles
	hdr := reqHeader()
	hdr.AuthenticationToken = sess.AuthTokenID
	sc := uasc.NewCryptoChannel(&uasc.Config{SecurityMode: ua.MessageSecurityModeSignAndEncrypt, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
	resp, err := (&MethodService{srv: s}).Call(context.Background(), sc, &ua.CallRequest{
		RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{{ObjectID: ns0(object), MethodID: ns0(method), InputArguments: args}},
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.CallResponse).Results[0].StatusCode
}

// TestAuthorizersAndNativePermissions: what the Authorizer of an application
// allows does not stand in for the RolePermissions of the Object and the Method
// (Part 3 §4.9.3), these do not stand in for what the Authorizer refuses, and
// a Role that both know works as the well-known one (Part 6 §F.3).
func TestAuthorizersAndNativePermissions(t *testing.T) {
	t.Parallel()
	anonymous, custom := ua.RoleAnonymous.NodeID(), ua.NewStringNodeID(7, "Maintainer")
	str := ua.MustVariant
	for _, c := range []struct {
		name           string
		object, method uint32
		args           []*ua.Variant
		role           ua.WellKnownRole
		ok             ua.StatusCode
		server         func(t *testing.T, ask func() ua.StatusCode) *Server
	}{
		{"push management", id.ServerConfiguration, id.ServerConfigurationGetRejectedList, nil, ua.RoleSecurityAdmin, ua.StatusOK,
			func(t *testing.T, ask func() ua.StatusCode) *Server {
				return newPushServer(t, PushManagement{Authorizer: func(context.Context, *MethodCaller, string) ua.StatusCode { return ask() }})
			}},
		{"role management", id.ServerServerCapabilitiesRoleSet, id.ServerServerCapabilitiesRoleSetAddRole, []*ua.Variant{str("Custom"), str("")},
			ua.RoleSecurityAdmin, ua.StatusOK, func(t *testing.T, ask func() ua.StatusCode) *Server {
				return newRoleSetTestServer(t, RoleManagement{Authorizer: func(context.Context, *MethodCaller, string) ua.StatusCode { return ask() }})
			}},
		{"PubSub configuration", id.PublishSubscribe, id.PublishSubscribeRemoveConnection, []*ua.Variant{str(ns0(1))}, ua.RoleConfigureAdmin, ua.StatusBadNodeIDUnknown,
			func(t *testing.T, ask func() ua.StatusCode) *Server {
				s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0), WithPubSub(pubsub.NewConfiguration(nil)),
					WithPubSubAuthorizer(func(context.Context, *MethodCaller, string) ua.StatusCode { return ask() }))
				require.NoError(t, err)
				require.NoError(t, s.startPubSub(context.Background()))
				cleanup.Register(t, func() { _ = s.Close() })
				return s
			}},
		{"SKS administration", id.PublishSubscribeSecurityGroups, id.PublishSubscribeSecurityGroupsRemoveSecurityGroup,
			[]*ua.Variant{str(ns0(1))}, ua.RoleSecurityKeyServerAdmin, ua.StatusBadNodeIDInvalid, newAuthorizedSKS},
		{"SKS access", id.PublishSubscribe, id.PublishSubscribeGetSecurityKeys, []*ua.Variant{str("sg"), str(uint32(0)), str(uint32(1))},
			ua.RoleSecurityKeyServerAccess, ua.StatusOK, newAuthorizedSKS},
	} {
		t.Run(c.name, func(t *testing.T) {
			asked, verdict := 0, ua.StatusOK
			s := c.server(t, func() ua.StatusCode { asked++; return verdict })
			native := func(roles ...*ua.NodeID) {
				var perms []*ua.RolePermissionType
				for _, r := range roles {
					perms = append(perms, &ua.RolePermissionType{RoleID: r, Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall})
				}
				setPermissions(t, s, perms, c.object, c.method)
			}
			if c.role == ua.RoleSecurityKeyServerAccess {
				native(c.role.NodeID()) // the NodeSet leaves the keys to the SecurityGroups
			}
			call := func(role *ua.NodeID) ua.StatusCode {
				return callEncrypted(t, s, c.object, c.method, c.args, anonymous, role)
			}
			require.Equal(t, ua.StatusBadUserAccessDenied, call(custom), "the Authorizer allows, the RolePermissions do not")
			require.Equal(t, ua.StatusBadUserAccessDenied, call(ua.RoleOperator.NodeID()))
			verdict = ua.StatusBadUserAccessDenied
			require.Equal(t, ua.StatusBadUserAccessDenied, call(c.role.NodeID()), "the RolePermissions allow, the Authorizer does not")
			require.Positive(t, asked)
			native(c.role.NodeID(), custom)
			require.Equal(t, ua.StatusBadUserAccessDenied, call(custom))
			verdict = ua.StatusOK
			require.Equal(t, c.ok, call(custom), "both allow the Role of the application")
			// Without the permission of the Object the one of the Method is not enough.
			setPermissions(t, s, []*ua.RolePermissionType{{RoleID: c.role.NodeID(), Permissions: ua.PermissionTypeCall}}, c.object)
			require.Equal(t, ua.StatusBadUserAccessDenied, call(custom))
		})
	}
}

func newAuthorizedSKS(t *testing.T, ask func() ua.StatusCode) *Server {
	t.Helper()
	ks := pubsubsec.NewKeyService(pubsubsec.WithAuthorizer(func(context.Context, *pubsubsec.Caller, pubsubsec.Operation, string) error {
		if sc := ask(); sc != ua.StatusOK {
			return sc
		}
		return nil
	}))
	addSKSGroup(t, ks, "sg", nil)
	return newSKSServer(t, ks)
}

func newSKSServer(t *testing.T, ks *pubsubsec.KeyService) *Server {
	t.Helper()
	s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0), WithPubSub(nil))
	require.NoError(t, err)
	_, err = s.EnableSecurityKeyService(ks)
	require.NoError(t, err)
	return s
}

func addSKSGroup(t *testing.T, ks *pubsubsec.KeyService, name string, perms []*ua.RolePermissionType) {
	t.Helper()
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{
		SecurityGroupID: name, SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR, KeyLifetime: 1 << 40, RolePermissions: perms,
	}))
}

// TestGetSecurityKeys_SecurityGroupPermissions: access to the SKS, and the
// administration of it, give the keys of no SecurityGroup whose RolePermissions
// grant Call to other Roles: those of its configuration and those of its Object
// (Part 14 §8.3.2, §8.8).
func TestGetSecurityKeys_SecurityGroupPermissions(t *testing.T) {
	ks := pubsubsec.NewKeyService(pubsubsec.WithAuthorizer(pubsubsec.AllowAll))
	line1, line2 := ua.NewStringNodeID(7, "Line1"), ua.NewStringNodeID(7, "Line2")
	callOf := func(r *ua.NodeID) []*ua.RolePermissionType {
		return []*ua.RolePermissionType{{RoleID: r, Permissions: ua.PermissionTypeCall}}
	}
	addSKSGroup(t, ks, "1", callOf(line1))
	addSKSGroup(t, ks, "2", callOf(line2))
	addSKSGroup(t, ks, "browse", []*ua.RolePermissionType{{RoleID: line1, Permissions: ua.PermissionTypeBrowse}})
	s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0), WithPubSub(nil))
	require.NoError(t, err)
	h, err := s.EnableSecurityKeyService(ks)
	require.NoError(t, err)
	keys := func(group string, roles ...*ua.NodeID) ua.StatusCode {
		return callEncrypted(t, s, id.PublishSubscribe, id.PublishSubscribeGetSecurityKeys,
			[]*ua.Variant{ua.MustVariant(group), ua.MustVariant(uint32(0)), ua.MustVariant(uint32(1))}, append(roles, ua.RoleAnonymous.NodeID())...)
	}
	denied := ua.StatusBadUserAccessDenied
	access, admin := ua.RoleSecurityKeyServerAccess.NodeID(), ua.RoleSecurityKeyServerAdmin.NodeID()
	for _, group := range []string{"1", "2", "browse"} {
		require.Equal(t, denied, keys(group, access), group)
		require.Equal(t, denied, keys(group, admin, access, ua.RoleSecurityAdmin.NodeID()), group)
	}
	require.Equal(t, ua.StatusOK, keys("1", line1))
	require.Equal(t, denied, keys("2", line1))
	require.Equal(t, denied, keys("browse", line1))
	require.Equal(t, ua.StatusOK, keys("2", line2))

	// The RolePermissions of the Object narrow it further.
	nid, ok := h.SecurityGroupNodeID("1")
	require.True(t, ok)
	require.NoError(t, s.Node(nid).SetAttribute(ua.AttributeIDRolePermissions,
		&ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{ua.NewExtensionObject(callOf(line2)[0])})}))
	require.Equal(t, denied, keys("1", line1))
	require.Equal(t, denied, keys("1", line2), "the configuration does not grant it")
	require.Equal(t, ua.StatusOK, keys("1", line1, line2))
}

// TestConfiguredRole: a Role that was given the permission of a well-known one
// passes the checks of the server for that one; what the NodeSet gives another
// Role does not, nor do the Roles of every user and application (Part 6 §F.3).
func TestConfiguredRole(t *testing.T) {
	s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0),
		WithServerStateChange(func(context.Context, ServerStateChange) ua.StatusCode { return ua.StatusOK }),
		WithPushManagement(PushManagement{}))
	require.NoError(t, err)
	custom := ua.NewStringNodeID(7, "Maintainer")
	grant := func(perm ua.PermissionType, node uint32, roles ...*ua.NodeID) {
		perms := slices.Clone(s.Node(ns0(node)).minPermissions)
		for _, r := range roles {
			perms = append(perms, &ua.RolePermissionType{RoleID: r, Permissions: perm})
		}
		setPermissions(t, s, perms, node)
	}
	other := ua.NewStringNodeID(uint16(s.diag.diagnosticsNamespace()), "11111111-2222-3333-4444-555555555555.SessionSecurityDiagnostics")
	everybody := []*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleAuthenticatedUser.NodeID(), ua.RoleTrustedApplication.NodeID()}
	sess := func(roles ...*ua.NodeID) *session { return &session{roles: roles} }

	const flag = id.ServerServerDiagnosticsEnabledFlag
	const security = id.ServerServerDiagnosticsSessionsDiagnosticsSummarySessionSecurityDiagnosticsArray
	require.Equal(t, ua.StatusBadUserAccessDenied, s.diag.checkWrite(sess(custom), ns0(flag)))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.diag.checkRead(sess(custom), ns0(security)))
	grant(ua.PermissionTypeWrite, flag, append(everybody, custom)...)
	grant(ua.PermissionTypeRead, security, append(everybody, custom)...)
	require.Equal(t, ua.StatusOK, s.diag.checkWrite(sess(custom), ns0(flag)))
	require.Equal(t, ua.StatusOK, s.diag.checkRead(sess(custom), ns0(security)))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.diag.checkWrite(sess(everybody...), ns0(flag)))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.diag.checkRead(sess(everybody...), ns0(security)))
	require.Equal(t, ua.StatusOK, s.diag.checkSessionNode(sess(custom), other))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.diag.checkSessionNode(sess(everybody...), other))

	const transaction = id.ServerConfigurationTransactionDiagnosticsResult
	require.Equal(t, ua.StatusBadUserAccessDenied, s.push.checkRead(sess(custom), ns0(transaction)))
	grant(ua.PermissionTypeRead, transaction, append(everybody, custom)...)
	require.Equal(t, ua.StatusOK, s.push.checkRead(sess(custom), ns0(transaction)))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.push.checkRead(sess(everybody...), ns0(transaction)))

	const change = id.ServerRequestServerStateChange
	in := uamethod.ServerTypeRequestServerStateChangeInput{Reason: ua.NewLocalizedText("")}
	call := func(roles ...*ua.NodeID) ua.StatusCode {
		return callEncrypted(t, s, id.Server, change, in.Pack(), roles...)
	}
	require.Equal(t, ua.StatusBadUserAccessDenied, call(append(everybody, custom)...))
	grant(ua.PermissionTypeCall, change, append(everybody, custom)...)
	require.Equal(t, ua.StatusBadUserAccessDenied, call(everybody...))
	require.Equal(t, ua.StatusOK, call(append(everybody, custom)...))

	const create = id.KeyCredentialConfigurationCreateCredential
	caller := func(roles ...*ua.NodeID) context.Context {
		return context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{
			SessionID: ns0(1), SecurityMode: ua.MessageSecurityModeSignAndEncrypt, Roles: roles})
	}
	require.Equal(t, ua.StatusBadUserAccessDenied, s.credentialCaller(caller(custom), ns0(create)))
	grant(ua.PermissionTypeCall, create, append(everybody, custom)...)
	require.Equal(t, ua.StatusBadUserAccessDenied, s.credentialCaller(caller(everybody...), ns0(create)))
	require.Equal(t, ua.StatusOK, s.credentialCaller(caller(custom), ns0(create)))

	// What the NodeSet grants is no choice of the administrator.
	n := s.Node(ns0(flag))
	for _, rp := range n.minPermissions {
		require.False(t, s.configuredRole([]*ua.NodeID{rp.RoleID, nil}, n.ID(), rp.Permissions))
	}
	require.False(t, s.configuredRole([]*ua.NodeID{custom}, ua.NewStringNodeID(0, "none"), ua.PermissionTypeRead))
}
