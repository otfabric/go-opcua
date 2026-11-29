// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestSecurity_ObsoletePolicies: "Obsolete Security Policies shall not be
// enabled / usable without administrative intervention" (ConformanceUnit
// Security Policy Required). A client uses Basic128Rsa15 or Basic256 only
// when that policy is allowed; allowing it keeps the validation of the
// server certificate, and does not change which endpoint is selected.
func TestSecurity_ObsoletePolicies(t *testing.T) {
	f, url := secureServer(t, server.EnableAuthMode(ua.UserTokenTypeUserName), server.WithUsernameValidator(userValidator))
	ctx := context.Background()
	p := conformkit.PKI(t)
	opts := func(ep *ua.EndpointDescription, auth ua.UserTokenType, extra ...opcua.Option) []opcua.Option {
		return append([]opcua.Option{opcua.SecurityFromEndpoint(ep, auth), opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
			opcua.TrustedCertificates(p.ServerCertX509)}, extra...)
	}
	for _, pol := range []string{ua.SecurityPolicyURIBasic128Rsa15, ua.SecurityPolicyURIBasic256} {
		for _, mode := range secureModes {
			ep := endpointFor(t, url, pol, mode)
			for _, auth := range []ua.UserTokenType{ua.UserTokenTypeAnonymous, ua.UserTokenTypeUserName} {
				var extra []opcua.Option
				if auth == ua.UserTokenTypeUserName {
					extra = append(extra, opcua.AuthUsername("alice", "wonderland"))
				}
				_, err := opcua.NewClient(url, opts(ep, auth, extra...)...)
				require.ErrorIs(t, err, errors.ErrObsoleteSecurityPolicy)

				c := newClient(t, url, opts(ep, auth, append(extra, opcua.AllowObsoleteSecurityPolicies(pol))...)...)
				require.Equal(t, pol, c.SecurityPolicy())
				dv, err := c.ReadValue(ctx, f.Int32)
				require.NoError(t, err)
				require.Equal(t, int32(42), dv.Value.Value())
			}

			// The certificate is validated all the same.
			_, err := dialClient(t, url, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), opcua.Certificate(p.ClientCert),
				opcua.PrivateKey(p.ClientKey), opcua.AllowObsoleteSecurityPolicies(pol))
			require.ErrorIs(t, err, errors.ErrInvalidCertificate)
		}
	}

	eps, err := opcua.GetEndpoints(ctx, url)
	require.NoError(t, err)
	for _, mode := range append([]ua.MessageSecurityMode{ua.MessageSecurityModeInvalid}, secureModes...) {
		ep, err := opcua.SelectEndpoint(eps, "", mode, p.ClientCert)
		require.NoError(t, err)
		require.False(t, ua.IsObsoleteSecurityPolicy(ep.SecurityPolicyURI), ep.SecurityPolicyURI)
	}
}
