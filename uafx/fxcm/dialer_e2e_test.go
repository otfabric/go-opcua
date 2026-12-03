// SPDX-License-Identifier: MIT

package fxcm_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxcm"
)

// activated gives the EndpointURL of every session a client activates.
type activated struct {
	server.BaseSessionObserver
	urls chan string
}

func (a *activated) OnSessionActivated(i server.SessionInfo) { a.urls <- i.EndpointURL }

// TestClientDialerHost: without a ServerUri the client connects to the host of
// the Address, not to the one GetEndpoints names, and the certificate of the
// server has to be for it; with one, which verifies the server, the EndpointUrl
// is used over a secured channel (§9.2).
func TestClientDialerHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const uri = "urn:go-opcua:fxcm:dialer-host"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := testpki.CertTemplate("dialer-host", uri)
	tmpl.IPAddresses = nil                 // localhost alone
	tmpl.KeyUsage |= x509.KeyUsageCertSign // self-signed (OPC 10000-6 §6.2.2 Table 50)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	cmDER, cmKey, err := testpki.SelfSigned("cm", cmURI)
	require.NoError(t, err)
	obs := &activated{urls: make(chan string, 16)}
	srv, err := server.New(
		server.EndPoint("localhost", 0), server.ListenOn("0.0.0.0:0"), server.ApplicationURI(uri),
		server.Certificate(der), server.PrivateKey(key),
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.WithClientCertificateTrustList(cmDER),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithSessionObserver(obs),
	)
	require.NoError(t, err)
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })
	// Its EndpointUrls name localhost.
	byIP, byName := fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.Port()), fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())

	d := &fxcm.ClientDialer{Certificate: cmDER, Options: []opcua.Option{
		opcua.ApplicationURI(cmURI), opcua.AutoReconnect(false), opcua.InsecureNoSecurity(),
		opcua.Certificate(cmDER), opcua.PrivateKey(cmKey), opcua.TrustedCertificates(cert),
	}}
	dial := func(address, serverURI string, mode ua.MessageSecurityMode) (string, error) {
		policy := ua.SecurityPolicyURIBasic256Sha256
		if mode == ua.MessageSecurityModeNone {
			policy = ua.SecurityPolicyURINone
		}
		s, err := d.Dial(ctx, fxcm.ServerAddress{Address: address, SecurityMode: mode, SecurityPolicyURI: policy, ServerURI: serverURI})
		if err != nil {
			return "", err
		}
		require.NoError(t, s.Close(ctx))
		return <-obs.urls, nil
	}
	const encrypted, none = ua.MessageSecurityModeSignAndEncrypt, ua.MessageSecurityModeNone

	_, err = dial(byIP, "", encrypted)
	require.ErrorIs(t, err, ua.StatusBadCertificateHostNameInvalid)
	require.Empty(t, obs.urls, "no session is activated")
	got, err := dial(byName, "", encrypted)
	require.NoError(t, err)
	require.Equal(t, byName, got)
	got, err = dial(byIP, uri, encrypted)
	require.NoError(t, err)
	require.Equal(t, byName, got, "the ServerUri verifies the server")

	for _, serverURI := range []string{"", uri} {
		got, err = dial(byIP, serverURI, none)
		require.NoError(t, err)
		require.Equal(t, byIP, got, "nothing verifies the server")
	}
}
