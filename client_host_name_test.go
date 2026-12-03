// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestVerifyServerHostName: with the option the client refuses a certificate
// that does not name the host of the endpoint URL (OPC 10000-4 §6.1.3 Table
// 100), trusted or not for another reason; without it, and where the client
// verifies no certificate, the name does not matter.
func TestVerifyServerHostName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := testpki.Get()
	require.NoError(t, err)
	tmpl := testpki.CertTemplate("by name", testpki.ServerAppURI)
	tmpl.IPAddresses = nil                 // localhost alone
	tmpl.KeyUsage |= x509.KeyUsageCertSign // self-signed (OPC 10000-6 §6.2.2 Table 50)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, p.ServerKey.Public(), p.ServerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	srv, err := server.New(
		server.EndPoint("localhost", 0), server.ListenOn("0.0.0.0:0"), server.ApplicationURI(testpki.ServerAppURI),
		server.Certificate(der), server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		testutil.TrustTestClients(),
	)
	require.NoError(t, err)
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })

	connect := func(host string, policy string, mode ua.MessageSecurityMode, more ...opcua.Option) error {
		url := fmt.Sprintf("opc.tcp://%s:%d", host, srv.Port())
		eps, err := opcua.GetEndpoints(ctx, url)
		require.NoError(t, err)
		ep, err := opcua.SelectEndpoint(eps, policy, mode, p.ClientCert)
		require.NoError(t, err)
		c, err := opcua.NewClient(url, append([]opcua.Option{
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), opcua.AutoReconnect(false),
			opcua.ApplicationURI(testpki.ClientAppURI), opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
		}, more...)...)
		require.NoError(t, err)
		defer func() { _ = c.Close(ctx) }()
		return c.Connect(ctx)
	}
	const policy, sign = ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign
	trusted, verify := opcua.TrustedCertificates(cert), opcua.VerifyServerHostName()

	require.NoError(t, connect("localhost", policy, sign, trusted, verify))
	require.NoError(t, connect("127.0.0.1", policy, sign, trusted))
	require.ErrorIs(t, connect("127.0.0.1", policy, sign, trusted, verify), ua.StatusBadCertificateHostNameInvalid)
	require.NoError(t, connect("127.0.0.1", policy, sign, opcua.InsecureSkipVerify(), verify))
	require.NoError(t, connect("127.0.0.1", ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, opcua.InsecureNoSecurity(), verify))
}
