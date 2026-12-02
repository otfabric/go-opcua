// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// noAppAuthUnit is the conformance unit of a server that skips the trust check
// of client application certificates: "Certificates are just used for message
// security", "Users level is used for authentication".
const noAppAuthUnit = "Security – No Application Authentication"

// conformanceUnits reads the ConformanceUnits Property of the server's
// ServerCapabilities (OPC 10000-5 §6.3.2).
func conformanceUnits(t *testing.T, c *opcua.Client) []string {
	t.Helper()
	dv, err := c.ReadValue(context.Background(), ua.NewNumericNodeID(0, id.ServerServerCapabilitiesConformanceUnits))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, dv.Status)
	var names []string
	if dv.Value.ArrayLength() > 0 {
		for _, u := range dv.Value.Value().([]*ua.QualifiedName) {
			names = append(names, u.Name)
		}
	}
	return names
}

// usersOnlyServer starts a server with the fixture, all secure endpoints and
// the options opts, without Anonymous and without SecurityPolicy None:
// conformkit.NewServer always enables both.
func usersOnlyServer(t *testing.T, opts ...server.Option) (*testutil.Fixture, string) {
	t.Helper()
	parallel(t)
	srv, err := server.New(append([]server.Option{server.EndPoint("localhost", 0)}, opts...)...)
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return testutil.AddFixture(t, srv), fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
}

// strangerClientOpts are the options of a client whose application
// certificate no trust list of the test PKI contains.
func strangerClientOpts(t *testing.T, ep *ua.EndpointDescription) []opcua.Option {
	t.Helper()
	p := pki(t)
	opts := []opcua.Option{
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName),
		opcua.Certificate(p.StrangerCert),
		opcua.PrivateKey(p.StrangerKey),
		opcua.TrustedCertificates(p.ServerCertX509),
	}
	if ua.IsObsoleteSecurityPolicy(ep.SecurityPolicyURI) {
		opts = append(opts, opcua.AllowObsoleteSecurityPolicies(ep.SecurityPolicyURI))
	}
	return opts
}

// TestSecurity_NoApplicationAuthentication: a server with users and without
// Anonymous that accepts every client application certificate provides
// "Security – No Application Authentication": a client whose certificate it
// does not trust signs and encrypts with it on every secure endpoint, and the
// user token decides. A server with a trust list refuses that client with
// Bad_SecurityChecksFailed (OPC 10000-4 §6.1.3 Table 100) and does not provide
// the unit.
func TestSecurity_NoApplicationAuthentication(t *testing.T) {
	ctx := context.Background()
	users := []server.Option{
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(userValidator),
	}

	// The unit is the acceptance of untrusted client certificates: the
	// insecure option is what this test is about.
	f, url := usersOnlyServer(t, conformkit.SecureServerOptsWithoutTrust(t,
		append(users, server.WithInsecureAcceptUntrustedClientCertificates())...)...)

	for _, pol := range securePolicies {
		for _, mode := range secureModes {
			t.Run(shortPolicy(pol)+"/"+mode.String(), func(t *testing.T) {
				ep := endpointFor(t, url, pol, mode)
				c := newClient(t, url, append(strangerClientOpts(t, ep), opcua.AuthUsername("alice", "wonderland"))...)
				dv, err := c.ReadValue(ctx, f.Int32)
				require.NoError(t, err)
				require.Equal(t, int32(42), dv.Value.Value())
				require.Contains(t, conformanceUnits(t, c), noAppAuthUnit)

				_, err = dialClient(t, url, append(strangerClientOpts(t, ep), opcua.AuthUsername("alice", "wrong"))...)
				require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "the user still authenticates")
			})
		}
	}

	t.Run("trust list", func(t *testing.T) {
		_, url := usersOnlyServer(t, secureServerOpts(t, users...)...)
		ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
		_, err := dialClient(t, url, append(strangerClientOpts(t, ep), opcua.AuthUsername("alice", "wonderland"))...)
		require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)

		c := newClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", "wonderland"))...)
		require.NotContains(t, conformanceUnits(t, c), noAppAuthUnit)
	})
}
