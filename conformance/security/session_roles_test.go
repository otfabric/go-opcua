// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// The roles that follow from the authentication of a session, over the wire
// and with the services they authorize (OPC 10000-3 §4.9.1, OPC 10000-18
// §4.3): Anonymous for every session, AuthenticatedUser for one with a user,
// TrustedApplication for one with a trusted application certificate on a
// channel that is at least signed.

var sessionRoleNames = []string{"Anonymous", "AuthenticatedUser", "TrustedApplication", "Operator"}

// sessionRolesNodeSet has a Variable, a Method and an Object for each of
// sessionRoleNames, which only that role may use, and a Variable that tells
// the roles of the session: each has a permission for it.
func sessionRolesNodeSet() string {
	perm := func(p ua.PermissionType, role string) string {
		return fmt.Sprintf(`<RolePermission Permissions="%d">%s</RolePermission>`, uint32(p), role)
	}
	all, own := "", func(role string) string {
		return "<RolePermissions>" + perm(ua.PermissionTypeBrowse|ua.PermissionTypeRead|ua.PermissionTypeWrite|ua.PermissionTypeCall, role) + "</RolePermissions>"
	}
	var nodes strings.Builder
	for i, role := range sessionRoleNames {
		all += perm(ua.PermissionTypeBrowse, role)
		fmt.Fprintf(&nodes, `
  <UAObject NodeId="ns=1;i=%[1]d" BrowseName="1:O%[2]s"><DisplayName>O</DisplayName>%[3]s
    <References><Reference ReferenceType="Organizes" IsForward="false">i=85</Reference></References></UAObject>
  <UAVariable NodeId="ns=1;i=%[4]d" BrowseName="1:V%[2]s" DataType="Int32" AccessLevel="3" UserAccessLevel="3"><DisplayName>V</DisplayName>%[3]s
    <References><Reference ReferenceType="Organizes" IsForward="false">i=85</Reference></References></UAVariable>
  <UAMethod NodeId="ns=1;i=%[5]d" BrowseName="1:M%[2]s"><DisplayName>M</DisplayName>%[3]s
    <References><Reference ReferenceType="HasComponent" IsForward="false">ns=1;i=%[1]d</Reference></References></UAMethod>`,
			100+i, role, own(role), 200+i, 300+i)
	}
	return `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:conformance:session-roles</Uri></NamespaceUris>
  <Aliases><Alias Alias="HasComponent">i=47</Alias><Alias Alias="Organizes">i=35</Alias></Aliases>` + nodes.String() + `
  <UAVariable NodeId="ns=1;i=1" BrowseName="1:Roles" DataType="Int32"><DisplayName>Roles</DisplayName><RolePermissions>` + all + `</RolePermissions>
    <References><Reference ReferenceType="Organizes" IsForward="false">i=85</Reference></References></UAVariable>
</UANodeSet>`
}

// sessionRolesServer is a secure server with the RBACAccessController and the
// nodes of sessionRolesNodeSet, which takes every kind of user. It has no trust
// decision of its own: opts give it one.
func sessionRolesServer(t *testing.T, opts ...server.Option) (*server.Server, string) {
	t.Helper()
	return conformkit.NewServerPrepared(t, func(srv *server.Server) {
		require.NoError(t, srv.ImportNodeSetXML([]byte(sessionRolesNodeSet())))
		for i := range sessionRoleNames {
			n := uint32(i)
			require.NoError(t, srv.Node(ua.NewNumericNodeID(1, 200+n)).SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(int32(0))))
			srv.RegisterMethod(ua.NewNumericNodeID(1, 100+n), ua.NewNumericNodeID(1, 300+n),
				func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
					return nil, ua.StatusOK
				})
		}
	}, conformkit.SecureServerOptsWithoutTrust(t, append([]server.Option{
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.EnableAuthMode(ua.UserTokenTypeCertificate),
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(userValidator),
		server.WithX509UserValidator(func([]byte) error { return nil }),
		server.WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil }),
		server.WithAccessController(server.NewRBACAccessController(nil)),
	}, opts...)...)...)
}

// requireSessionRoles checks that the session of c has the roles want, of
// sessionRoleNames: the UserRolePermissions it reads, and what Read, Write,
// Browse and Call allow it.
func requireSessionRoles(t *testing.T, c *opcua.Client, want ...string) {
	t.Helper()
	ctx := context.Background()
	attr, err := c.Node(ua.NewNumericNodeID(1, 1)).Attribute(ctx, ua.AttributeIDUserRolePermissions)
	require.NoError(t, err)
	eos, ok := attr.Value().([]*ua.ExtensionObject)
	require.True(t, ok)
	var got []string
	for _, eo := range eos {
		rp, ok := eo.Value.(*ua.RolePermissionType)
		require.True(t, ok)
		got = append(got, ua.WellKnownRole(rp.RoleID.IntID()).String())
	}
	require.ElementsMatch(t, want, got)

	resp, err := c.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
		NodeID: ua.NewNumericNodeID(0, id.ObjectsFolder), BrowseDirection: ua.BrowseDirectionForward,
		ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
	}}})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, resp.Results[0].StatusCode)
	for i, role := range sessionRoleNames {
		n, st := uint32(i), ua.StatusBadUserAccessDenied
		if slices.Contains(want, role) {
			st = ua.StatusOK
		}
		v := ua.NewNumericNodeID(1, 200+n)
		require.Equal(t, st, readStatus(ctx, t, c, v), "read, %s", role)
		wst, err := c.WriteNodeValue(ctx, v, int32(1))
		require.NoError(t, err)
		require.Equal(t, st, wst, "write, %s", role)
		require.Equal(t, st == ua.StatusOK, slices.ContainsFunc(resp.Results[0].References, func(r *ua.ReferenceDescription) bool {
			return v.Equal(r.NodeID.NodeID)
		}), "browse, %s", role)
		call, err := c.CallMethod(ctx, ua.NewNumericNodeID(1, 100+n), ua.NewNumericNodeID(1, 300+n))
		require.NoError(t, err)
		require.Equal(t, st, call.StatusCode, "call, %s", role)
	}
}

// TestSessionRoles: the mandatory roles do not depend on what grants the
// others, the RoleMapper and the managed RoleSet, which can neither withhold
// nor assert them, and the roles these grant stay.
func TestSessionRoles(t *testing.T) {
	parallel(t)
	p := pki(t)
	operator := ua.RoleOperator.NodeID()
	mappers := map[string]struct {
		rm    server.RoleMapper
		roles []string
	}{
		"DefaultMapper": {},
		"NilMapper":     {func(ua.IdentityToken) []*ua.NodeID { return nil }, nil},
		"OneRole":       {func(ua.IdentityToken) []*ua.NodeID { return []*ua.NodeID{nil, operator, operator} }, []string{"Operator"}},
		"Asserting": {func(ua.IdentityToken) []*ua.NodeID {
			return []*ua.NodeID{ua.RoleTrustedApplication.NodeID(), operator, ua.RoleAuthenticatedUser.NodeID(), ua.RoleAnonymous.NodeID()}
		}, []string{"Operator"}},
	}
	trust := map[string]struct {
		opts    []server.Option
		trusted bool
	}{
		// A certificate accepted without validation is not that of a
		// trusted application (OPC 10000-3 §4.9.2).
		"Untrusted": {[]server.Option{server.WithInsecureAcceptUntrustedClientCertificates()}, false},
		"TrustList": {[]server.Option{server.WithClientCertificateTrustList(p.ClientCert)}, true},
	}
	sessions := map[string]struct {
		mode ua.MessageSecurityMode
		auth ua.UserTokenType
		opts []opcua.Option
	}{
		"AnonymousNone":   {ua.MessageSecurityModeNone, ua.UserTokenTypeAnonymous, nil},
		"AnonymousSign":   {ua.MessageSecurityModeSign, ua.UserTokenTypeAnonymous, nil},
		"UserNone":        {ua.MessageSecurityModeNone, ua.UserTokenTypeUserName, []opcua.Option{opcua.AuthUsername("alice", "wonderland")}},
		"UserEncrypt":     {ua.MessageSecurityModeSignAndEncrypt, ua.UserTokenTypeUserName, []opcua.Option{opcua.AuthUsername("alice", "wonderland")}},
		"CertificateSign": {ua.MessageSecurityModeSign, ua.UserTokenTypeCertificate, []opcua.Option{opcua.AuthCertificate(p.UserCert), opcua.AuthPrivateKey(p.UserKey)}},
		"IssuedEncrypt":   {ua.MessageSecurityModeSignAndEncrypt, ua.UserTokenTypeIssuedToken, []opcua.Option{opcua.AuthIssuedToken([]byte("token"))}},
	}
	for mname, m := range mappers {
		for tname, tr := range trust {
			for _, managed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/RoleSet=%v", mname, tname, managed), func(t *testing.T) {
					parallel(t)
					opts := slices.Clone(tr.opts)
					if m.rm != nil {
						opts = append(opts, server.WithRoleMapper(m.rm))
					}
					if managed {
						opts = append(opts, server.WithRoleManagement(server.RoleManagement{}))
					}
					_, url := sessionRolesServer(t, opts...)
					for sname, s := range sessions {
						t.Run(sname, func(t *testing.T) {
							want := append([]string{"Anonymous"}, m.roles...)
							if s.auth != ua.UserTokenTypeAnonymous {
								want = append(want, "AuthenticatedUser")
							}
							if tr.trusted && s.mode != ua.MessageSecurityModeNone {
								want = append(want, "TrustedApplication")
							}
							var copts []opcua.Option
							if s.mode == ua.MessageSecurityModeNone {
								copts = []opcua.Option{opcua.SecurityFromEndpoint(endpointFor(t, url, ua.SecurityPolicyURINone, s.mode), s.auth)}
							} else {
								copts = secureClientOpts(t, endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, s.mode), s.auth)
							}
							requireSessionRoles(t, newClient(t, url, append(copts, s.opts...)...), want...)
						})
					}
				})
			}
		}
	}
}

// TestSessionRoles_SuppressedError: an error of the validation that the
// administrator suppressed does not take the trust from a certificate: the
// trust list check passed (OPC 10000-4 §6.1.3 Table 100).
func TestSessionRoles_SuppressedError(t *testing.T) {
	p := pki(t)
	_, url := sessionRolesServer(t,
		server.WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{p.CACert}}),
		server.WithTrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown))
	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
	c := newClient(t, url, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(p.IssuedCert), opcua.PrivateKey(p.IssuedKey), opcua.TrustedCertificates(p.ServerCertX509))
	requireSessionRoles(t, c, "Anonymous", "TrustedApplication")
}

// TestSessionRoles_RoleSetChange: a change of the managed RoleSet gives the
// sessions their roles again, the mandatory ones too.
func TestSessionRoles_RoleSetChange(t *testing.T) {
	srv, url := sessionRolesServer(t, server.WithRoleManagement(server.RoleManagement{}),
		server.WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID { return nil }),
		server.WithClientCertificateValidator(func([]byte) error { return nil }))
	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
	c := newClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", "wonderland"))...)
	requireSessionRoles(t, c, "Anonymous", "AuthenticatedUser", "TrustedApplication")
	rule := &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "alice"}
	require.NoError(t, srv.RoleSet().AddIdentity(ua.RoleOperator.NodeID(), rule))
	requireSessionRoles(t, c, "Anonymous", "AuthenticatedUser", "TrustedApplication", "Operator")
	require.NoError(t, srv.RoleSet().RemoveIdentity(ua.RoleOperator.NodeID(), rule))
	requireSessionRoles(t, c, "Anonymous", "AuthenticatedUser", "TrustedApplication")
}

// TestSessionRoles_Reconnect: a session that moves to another SecureChannel
// (ActivateSession, OPC 10000-4 §5.7.3.1) has the roles of its user and its
// application there too.
func TestSessionRoles_Reconnect(t *testing.T) {
	_, url := sessionRolesServer(t, server.WithClientCertificateTrustList(pki(t).ClientCert))
	var port int
	_, err := fmt.Sscanf(url, "opc.tcp://localhost:%d", &port)
	require.NoError(t, err)
	proxy := testutil.NewChaosProxy(t, fmt.Sprintf("localhost:%d", port), 1)
	states := &stateRecorder{}
	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	c := newClient(t, proxy.EndpointURL(), append(secureClientOpts(t, ep, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", "wonderland"),
		opcua.AutoReconnect(true), opcua.ReconnectInterval(50*time.Millisecond), opcua.WithConnStateHandler(states.Record))...)
	session := c.Session().SessionID().String()
	requireSessionRoles(t, c, "Anonymous", "AuthenticatedUser", "TrustedApplication")

	proxy.SetRefuse(true)
	proxy.DropAll()
	eventually(t, func() bool { return states.Seen(opcua.Disconnected) || states.Seen(opcua.Reconnecting) }, "connection lost")
	proxy.Heal()
	eventually(t, func() bool { return states.SeenAfter(opcua.Reconnecting, opcua.Connected) }, "connected again")
	require.Equal(t, session, c.Session().SessionID().String(), "the session is kept")
	requireSessionRoles(t, c, "Anonymous", "AuthenticatedUser", "TrustedApplication")
}
