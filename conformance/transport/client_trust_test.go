// SPDX-License-Identifier: MIT

package transport

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// The trust of client application certificates on every transport: "Each
// application shall have an associated trust list ... applications shall
// never communicate with another application that they do not trust" (OPC
// 10000-4 §6.1.3). A server trusts only what its trust list or validator
// accepts, an empty list nothing; the certificate of opc.tcp and opc.wss is
// validated at OpenSecureChannel, that of opc.https at CreateSession (OPC
// 10000-6 §7.4.1). If the check fails on the server, "the error
// Bad_SecurityChecksFailed shall be reported back to the Client" (Part 4
// §6.1.3 Table 100).

// trustTransports are the transports of transportServer with the security
// mode the client uses on each (opc.https has only Sign, Part 6 §7.4.1).
var trustTransports = []struct {
	profile string
	mode    ua.MessageSecurityMode
}{
	{ua.TransportProfileUATCP, ua.MessageSecurityModeSignAndEncrypt},
	{ua.TransportProfileWSS, ua.MessageSecurityModeSignAndEncrypt},
	{ua.TransportProfileHTTPS, ua.MessageSecurityModeSign},
}

// trustServer starts a server with all transports and secure endpoints and the
// options opts, whose Int32 Variable may be browsed by TrustedApplication.
func trustServer(t *testing.T, opts ...server.Option) (*testutil.Fixture, *server.Server, map[string]string) {
	t.Helper()
	p := pki(t)
	f, srv, urls := transportServer(t, append([]server.Option{
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
	}, opts...)...)
	require.NoError(t, srv.Node(f.Int32).SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse}),
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleTrustedApplication.NodeID(), Permissions: ua.PermissionTypeBrowse}),
	})))
	return f, srv, urls
}

// dialApp connects with the application certificate of the test PKI over the
// transport profile.
func dialApp(t *testing.T, urls map[string]string, profile string, mode ua.MessageSecurityMode) (*opcua.Client, error) {
	t.Helper()
	addr := urls[profile]
	var ep *ua.EndpointDescription
	opts := []opcua.Option{}
	if profile == ua.TransportProfileUATCP {
		ep = endpointFor(t, addr, ua.SecurityPolicyURIBasic256Sha256, mode)
	} else {
		ep = endpointForTLS(t, addr, ua.SecurityPolicyURIBasic256Sha256, mode)
		opts = append(opts, tlsClient(t))
	}
	return dialClient(t, addr, append(secureClientOpts(t, ep, ua.UserTokenTypeAnonymous), opts...)...)
}

// sessionRoles are the roles of the session of c that the RolePermissions of
// the Int32 Variable name.
func sessionRoles(t *testing.T, c *opcua.Client, f *testutil.Fixture) []string {
	t.Helper()
	v, err := c.Node(f.Int32).Attribute(context.Background(), ua.AttributeIDUserRolePermissions)
	require.NoError(t, err)
	eos, ok := v.Value().([]*ua.ExtensionObject)
	require.True(t, ok)
	var out []string
	for _, eo := range eos {
		rp, ok := eo.Value.(*ua.RolePermissionType)
		require.True(t, ok)
		out = append(out, ua.WellKnownRole(rp.RoleID.IntID()).String())
	}
	return out
}

// TestTransport_ClientApplicationTrust: what each configuration of the trust
// of client application certificates accepts, and whether the sessions it
// accepts have the Role TrustedApplication (OPC 10000-3 §4.9.2), on opc.tcp,
// opc.wss and opc.https.
func TestTransport_ClientApplicationTrust(t *testing.T) {
	accept := func([]byte) error { return nil }
	refuse := func([]byte) error { return ua.StatusBadCertificateUntrusted }
	// claimsTrust is a RoleMapper that grants TrustedApplication itself.
	claimsTrust := server.WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID {
		return []*ua.NodeID{ua.RoleTrustedApplication.NodeID()}
	})
	for name, tc := range map[string]struct {
		opts    []server.Option
		refused bool
		trusted bool
	}{
		"default":                {opts: []server.Option{claimsTrust}, refused: true},
		"empty trust list":       {opts: []server.Option{server.WithClientCertificateTrustList()}, refused: true},
		"trust list":             {opts: []server.Option{server.WithClientCertificateTrustList(pki(t).ClientCert)}, trusted: true},
		"validator accepts":      {opts: []server.Option{server.WithClientCertificateValidator(accept)}, trusted: true},
		"validator refuses":      {opts: []server.Option{server.WithClientCertificateValidator(refuse)}, refused: true},
		"insecure accept":        {opts: []server.Option{server.WithInsecureAcceptUntrustedClientCertificates()}},
		"insecure accept, roles": {opts: []server.Option{server.WithInsecureAcceptUntrustedClientCertificates(), claimsTrust}},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, urls := trustServer(t, tc.opts...)
			for _, tr := range trustTransports {
				c, err := dialApp(t, urls, tr.profile, tr.mode)
				if tc.refused {
					require.Error(t, err, tr.profile)
					require.True(t, errors.Is(err, ua.StatusBadSecurityChecksFailed), "%s: %v", tr.profile, err)
					continue
				}
				require.NoError(t, err, tr.profile)
				want := []string{"Anonymous"}
				if tc.trusted {
					want = append(want, "TrustedApplication")
				}
				require.Equal(t, want, sessionRoles(t, c, f), tr.profile)
			}
		})
	}
}

// TestTransport_ClientApplicationTrustNone: SecurityPolicy None is not
// affected; its certificate is ignored (Part 4 §5.7.2.2).
func TestTransport_ClientApplicationTrustNone(t *testing.T) {
	f, _, urls := trustServer(t)
	for _, profile := range []string{ua.TransportProfileUATCP, ua.TransportProfileWSS, ua.TransportProfileHTTPS} {
		var opts []opcua.Option
		if profile != ua.TransportProfileUATCP {
			opts = append(opts, tlsClient(t))
		}
		c := newClient(t, urls[profile], opts...)
		require.Equal(t, []string{"Anonymous"}, sessionRoles(t, c, f), profile)
	}
}

// TestTransport_ClientApplicationTrustProvisioned: a server that starts with
// the empty trust list accepts the client once SetClientTrustList gives it a
// list, as a GDS or an administrator provisions it later (OPC 10000-12
// §7.8.2.8).
func TestTransport_ClientApplicationTrustProvisioned(t *testing.T) {
	f, srv, urls := trustServer(t)
	for _, tr := range trustTransports {
		_, err := dialApp(t, urls, tr.profile, tr.mode)
		require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed, tr.profile)
	}
	require.NoError(t, srv.SetClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{pki(t).ClientCert}}))
	for _, tr := range trustTransports {
		c, err := dialApp(t, urls, tr.profile, tr.mode)
		require.NoError(t, err, tr.profile)
		require.Equal(t, []string{"Anonymous", "TrustedApplication"}, sessionRoles(t, c, f), tr.profile)
	}
}
