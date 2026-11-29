// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// TestCreateSessionServerCertificate: "For SecureChannels that use the
// ApplicationInstanceCertificate the Client shall verify that this Certificate
// is the same as the one it used to create the SecureChannel" (OPC 10000-4
// §5.7.2.2). The server has the keys of two certificates, both trusted, and
// proves the one of the certificate it names.
func TestCreateSessionServerCertificate(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	issued, err := x509.ParseCertificate(p.IssuedCert)
	require.NoError(t, err)
	trusted := opcua.TrustedCertificates(p.ServerCertX509, issued)

	// named is what the CreateSession response carries, signed with key.
	type named struct {
		cert []byte
		key  *rsa.PrivateKey
	}
	own := named{p.ServerCert, p.ServerKey}
	chain := named{slices.Concat(p.ServerCert, p.CACert), p.ServerKey}
	other := named{p.IssuedCert, p.IssuedKey}
	const httpsMode = ua.MessageSecurityModeSignAndEncrypt
	tls := opcua.TLSConfig(testutil.TLS(t).ClientConfig())
	skip := opcua.InsecureSkipVerify()

	for _, tt := range []struct {
		name    string
		profile string
		mode    ua.MessageSecurityMode
		named   named
		opts    []opcua.Option
		refused bool
	}{
		{"opc.tcp/Sign", ua.TransportProfileUATCP, ua.MessageSecurityModeSign, own, nil, false},
		{"opc.tcp/Sign/Issuers", ua.TransportProfileUATCP, ua.MessageSecurityModeSign, chain, nil, false},
		{"opc.tcp/Sign/Other", ua.TransportProfileUATCP, ua.MessageSecurityModeSign, other, nil, true},
		{"opc.tcp/SignAndEncrypt/Other", ua.TransportProfileUATCP, ua.MessageSecurityModeSignAndEncrypt, other, nil, true},
		{"opc.tcp/SignAndEncrypt/Other/InsecureSkipVerify", ua.TransportProfileUATCP, ua.MessageSecurityModeSignAndEncrypt, other, []opcua.Option{skip}, true},
		{"opc.tcp/None/Other", ua.TransportProfileUATCP, ua.MessageSecurityModeNone, other, []opcua.Option{opcua.InsecureNoSecurity()}, false},
		{"opc.wss/Sign", ua.TransportProfileWSS, ua.MessageSecurityModeSign, own, []opcua.Option{tls}, false},
		{"opc.wss/Sign/Other", ua.TransportProfileWSS, ua.MessageSecurityModeSign, other, []opcua.Option{tls}, true},
		{"opc.wss/SignAndEncrypt/Other", ua.TransportProfileWSS, ua.MessageSecurityModeSignAndEncrypt, other, []opcua.Option{tls}, true},
		{"opc.wss/None/Other", ua.TransportProfileWSS, ua.MessageSecurityModeNone, other, []opcua.Option{tls, opcua.InsecureNoSecurity()}, false},
		// "The Client and Server SecureChannel Certificates may be different"
		// (§6.1.8): neither the TLS certificate nor that of the endpoint.
		{"opc.https/Other", ua.TransportProfileHTTPS, httpsMode, other, []opcua.Option{tls, skip}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			token := ua.NewStringNodeID(0, "token")
			var closed atomic.Int32
			url := sessionCertificateServer(t, p, tt.profile, map[uint16]server.Handler{
				id.CreateSessionRequestEncodingDefaultBinary: func(_ context.Context, sc *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
					req := r.(*ua.CreateSessionRequest)
					nonce := make([]byte, 32)
					_, _ = rand.Read(nonce)
					signer := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: sc.SecurityPolicyURI(), SecurityMode: sc.SecurityMode(),
						Certificate: tt.named.cert, LocalKey: tt.named.key, RemoteCertificate: req.ClientCertificate})
					sig := &ua.SignatureData{}
					if sc.SecurityMode() != ua.MessageSecurityModeNone {
						var err error
						if sig.Signature, sig.Algorithm, err = signer.NewCreateSessionSignature(req.ClientCertificate, req.ClientNonce, nonce); err != nil {
							return nil, err
						}
					}
					return &ua.CreateSessionResponse{
						ResponseHeader:        &ua.ResponseHeader{RequestHandle: req.RequestHeader.RequestHandle, ServiceDiagnostics: &ua.DiagnosticInfo{}, AdditionalHeader: ua.NewExtensionObject(nil)},
						SessionID:             ua.NewStringNodeID(0, "session"),
						AuthenticationToken:   token,
						RevisedSessionTimeout: 60000,
						ServerNonce:           nonce,
						ServerCertificate:     tt.named.cert,
						ServerSignature:       sig,
					}, nil
				},
				id.CloseSessionRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
					req := r.(*ua.CloseSessionRequest)
					if req.RequestHeader.AuthenticationToken.Equal(token) {
						closed.Add(1)
					}
					return &ua.CloseSessionResponse{
						ResponseHeader: &ua.ResponseHeader{RequestHandle: req.RequestHeader.RequestHandle, ServiceDiagnostics: &ua.DiagnosticInfo{}, AdditionalHeader: ua.NewExtensionObject(nil)},
					}, nil
				},
			})
			policy := ua.SecurityPolicyURIBasic256Sha256
			opts := tt.opts
			if tt.mode == ua.MessageSecurityModeNone {
				policy = ua.SecurityPolicyURINone
			} else {
				opts = slices.Concat(opts, []opcua.Option{opcua.RemoteCertificate(p.ServerCert), opcua.Certificate(p.ClientCert),
					opcua.PrivateKey(p.ClientKey), trusted})
			}
			opts = slices.Concat(opts, []opcua.Option{opcua.SecurityPolicy(policy), opcua.SecurityMode(tt.mode), opcua.AuthAnonymous()})
			c := newCovClient(t, url, opts...)
			require.NoError(t, c.Dial(context.Background()))
			s, err := c.CreateSession(context.Background(), &uasc.SessionConfig{SessionTimeout: 60000})
			if tt.refused {
				require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
				require.ErrorContains(t, err, "not the one of the secure channel")
				require.Nil(t, s)
				require.Equal(t, int32(1), closed.Load())
				return
			}
			require.NoError(t, err)
			require.NotNil(t, s)
			require.Zero(t, closed.Load())
		})
	}
}

// sessionCertificateServer starts a server with the security policies
// Basic256Sha256 and None, and handlers, and returns its URL for profile.
func sessionCertificateServer(t *testing.T, p *testpki.PKI, profile string, handlers map[uint16]server.Handler) string {
	t.Helper()
	srv, _ := newScriptedServer(t, handlers,
		server.HTTPSEndPoint("localhost", 0), server.WebSocketEndPoint("localhost", 0),
		server.TLSConfig(testutil.TLS(t).ServerConfig()),
		server.ApplicationIdentity(p.ServerCert, p.ServerKey),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt))
	for _, u := range srv.URLs() {
		if ua.TransportProfileForURL(u) == profile {
			return u
		}
	}
	t.Fatalf("no URL for %s", profile)
	return ""
}
