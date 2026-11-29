// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestSecurity_ApplicationURI: CreateSession compares the ApplicationUri of
// each application with its certificate (Part 4 §5.7.2.1): the server that of
// the clientDescription, the client that of the EndpointDescription of the
// response, also when it was configured without an endpoint.
func TestSecurity_ApplicationURI(t *testing.T) {
	p := conformkit.PKI(t)
	ctx := context.Background()
	const pol = ua.SecurityPolicyURIBasic256Sha256
	opts := func(extra ...opcua.Option) []opcua.Option {
		return append([]opcua.Option{
			opcua.SecurityPolicy(pol), opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
			opcua.RemoteCertificate(p.ServerCert), opcua.TrustedCertificates(p.ServerCertX509),
			opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
		}, extra...)
	}

	sessions := func(c *opcua.Client) uint32 {
		dv, err := c.ReadValue(ctx, ua.NewNumericNodeID(0, id.ServerServerDiagnosticsServerDiagnosticsSummaryCurrentSessionCount))
		require.NoError(t, err)
		return dv.Value.Value().(uint32)
	}

	f, url := secureServer(t)
	c := newClient(t, url, opts()...)
	dv, err := c.ReadValue(ctx, f.Int32)
	require.NoError(t, err)
	require.Equal(t, int32(42), dv.Value.Value())

	_, err = dialClient(t, url, opts(opcua.ApplicationURI("urn:other"))...)
	require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid)
	require.Equal(t, uint32(1), sessions(c), "the refused client has no session")

	// A server that describes itself with another ApplicationUri than its
	// certificate.
	_, url = secureServer(t, server.ApplicationURI("urn:other"))
	_, err = dialClient(t, url, opts()...)
	require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid)
	c = newClient(t, url, opts(opcua.InsecureSkipVerify())...)
	require.Equal(t, uint32(1), sessions(c), "the refusing client closed its session")
}
