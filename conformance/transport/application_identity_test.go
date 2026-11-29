// SPDX-License-Identifier: MIT

package transport

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The identity of the client application on each transport: the certificate
// of CreateSession, how it relates to that of the SecureChannel (Part 4
// §5.7.2.2), and the proof of its key in ActivateSession (§5.7.3, §6.1.8).

const identityPolicy = ua.SecurityPolicyURIBasic256Sha256

// httpsMode is the mode of the sessions of identityPolicy over opc.https.
const httpsMode = ua.MessageSecurityModeSignAndEncrypt

// app is an application with its certificate and key.
type app struct {
	cert []byte
	key  *rsa.PrivateKey
}

func clientApp(t *testing.T) app { return app{pki(t).ClientCert, pki(t).ClientKey} }
func issuedApp(t *testing.T) app { return app{pki(t).IssuedCert, pki(t).IssuedKey} }

// tlsCertificate is the TLS client configuration that presents the
// certificate of a.
func tlsCertificate(t *testing.T, a app) opcua.Option {
	t.Helper()
	cfg := testutil.TLS(t).ClientConfig()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{a.cert}, PrivateKey: crypto.Signer(a.key)}}
	return opcua.TLSConfig(cfg)
}

// tlsClientAuth makes the listeners of opc.https and opc.wss validate TLS
// client certificates of the CA of the PKI.
func tlsClientAuth(t *testing.T) server.Option {
	t.Helper()
	cfg := testutil.TLS(t).ServerConfig()
	cfg.ClientAuth = tls.VerifyClientCertIfGiven
	ca := testutil.TLS(t).ClientConfig().RootCAs.Clone()
	cert, err := x509.ParseCertificate(pki(t).CACert)
	require.NoError(t, err)
	ca.AddCert(cert)
	cfg.ClientCAs = ca
	return server.TLSConfig(cfg)
}

// rawSession is a session a test creates and activates itself on the channel
// of a client.
type rawSession struct {
	t      *testing.T
	a      app // whose certificate is presented, and whose key signs
	token  *ua.NodeID
	server []byte // certificate
	nonce  []byte
	client []byte // nonce
}

// create sends CreateSession with the certificate cert on sc.
func (s *rawSession) create(sc *uasc.SecureChannel, url string, cert []byte) error {
	s.client = make([]byte, 32)
	_, _ = rand.Read(s.client)
	return sc.SendRequest(context.Background(), &ua.CreateSessionRequest{
		ClientDescription:       &ua.ApplicationDescription{ApplicationURI: testpki.ClientAppURI},
		EndpointURL:             url,
		ClientNonce:             s.client,
		ClientCertificate:       cert,
		RequestedSessionTimeout: 60000,
	}, nil, func(r ua.Response) error {
		if res, ok := r.(*ua.CreateSessionResponse); ok {
			s.token, s.server, s.nonce = res.AuthenticationToken, res.ServerCertificate, res.ServerNonce
		}
		return nil
	})
}

// activate sends ActivateSession on sc, signed with the key of the
// application.
func (s *rawSession) activate(sc *uasc.SecureChannel, user ua.IdentityToken) error {
	signer := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: sc.SecurityPolicyURI(), SecurityMode: sc.SecurityMode(),
		Certificate: s.a.cert, LocalKey: s.a.key, RemoteCertificate: s.server})
	sig, alg, err := signer.NewActivateSessionSignature(s.server, s.nonce, s.client)
	require.NoError(s.t, err)
	return sc.SendRequest(context.Background(), &ua.ActivateSessionRequest{
		ClientSignature:    &ua.SignatureData{Algorithm: alg, Signature: sig},
		UserIdentityToken:  ua.NewExtensionObject(user),
		UserTokenSignature: &ua.SignatureData{},
	}, s.token, func(r ua.Response) error {
		if res, ok := r.(*ua.ActivateSessionResponse); ok {
			s.nonce = res.ServerNonce
		}
		return nil
	})
}

// read reads the Value of node in the session.
func (s *rawSession) read(sc *uasc.SecureChannel, node *ua.NodeID) (status ua.StatusCode, err error) {
	err = sc.SendRequest(context.Background(), &ua.ReadRequest{
		NodesToRead: []*ua.ReadValueID{{NodeID: node, AttributeID: ua.AttributeIDValue}},
	}, s.token, func(r ua.Response) error {
		if res, ok := r.(*ua.ReadResponse); ok {
			status = res.Results[0].Status
		}
		return nil
	})
	return status, err
}

func anonymous() ua.IdentityToken {
	return &ua.AnonymousIdentityToken{PolicyID: "anonymous_none"}
}

// identityClient connects a client of application a to url, with the endpoint
// of identityPolicy and mode, or of the policy None.
func identityClient(t *testing.T, url string, mode ua.MessageSecurityMode, a app, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	policy := ua.SecurityPolicyURINone
	if mode != ua.MessageSecurityModeNone {
		policy = identityPolicy
	}
	ep := endpointForTLS(t, url, policy, mode)
	opts = append([]opcua.Option{tlsClient(t), opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous)}, opts...)
	if mode != ua.MessageSecurityModeNone {
		opts = append(opts, opcua.Certificate(a.cert), opcua.PrivateKey(a.key), opcua.TrustedCertificates(pki(t).ServerCertX509))
	}
	return newClient(t, url, opts...)
}

// TestApplicationIdentity_CreateSession: "If the SecurityMode is not None, the
// Server shall verify that this ApplicationInstanceCertificate is the same as
// the one it used to create the SecureChannel" (Part 4 §5.7.2.2), on opc.tcp
// and, inside TLS, on opc.wss. "If the securityPolicyUri is None, the Server
// shall ignore the ApplicationInstanceCertificate." The SecureChannel of
// opc.https has no application certificate, and its TLS certificate "may be
// different" (§6.1.8).
func TestApplicationIdentity_CreateSession(t *testing.T) {
	_, _, urls := transportServer(t, secureServerOpts(t, tlsClientAuth(t))...)
	a, b := clientApp(t), issuedApp(t)
	for _, profile := range []string{ua.TransportProfileUATCP, ua.TransportProfileWSS} {
		for _, mode := range secureModes {
			c := identityClient(t, urls[profile], mode, a, tlsCertificate(t, b))
			sc := c.SecureChannel()
			s := &rawSession{t: t, a: a}
			require.NoError(t, s.create(sc, urls[profile], a.cert), profile)
			require.NoError(t, s.create(sc, urls[profile], slices.Concat(a.cert, pki(t).CACert)), profile)
			require.ErrorIs(t, s.create(sc, urls[profile], b.cert), ua.StatusBadSecurityChecksFailed, profile)
		}
	}
	for _, url := range urls {
		sc := identityClient(t, url, ua.MessageSecurityModeNone, a).SecureChannel()
		s := &rawSession{t: t, a: a}
		require.NoError(t, s.create(sc, url, []byte("ignored")), url)
	}
	// The TLS certificate is that of b, or none.
	url := urls[ua.TransportProfileHTTPS]
	for _, opt := range []opcua.Option{tlsCertificate(t, b), tlsClient(t)} {
		sc := identityClient(t, url, httpsMode, a, opt).SecureChannel()
		for _, x := range []app{a, b} {
			s := &rawSession{t: t, a: x}
			require.NoError(t, s.create(sc, url, x.cert))
			require.NoError(t, s.activate(sc, anonymous()))
		}
	}
}

// TestApplicationIdentity_Reactivation: ActivateSession over a new channel
// needs "the same Certificate" the original one was created with (Part 4
// §5.7.3.1).
func TestApplicationIdentity_Reactivation(t *testing.T) {
	f, _, urls := transportServer(t, secureServerOpts(t)...)
	mode := ua.MessageSecurityModeSignAndEncrypt
	for _, profile := range []string{ua.TransportProfileUATCP, ua.TransportProfileWSS} {
		url := urls[profile]
		a, b := clientApp(t), issuedApp(t)
		first := identityClient(t, url, mode, a).SecureChannel()
		s := &rawSession{t: t, a: a}
		require.NoError(t, s.create(first, url, a.cert))
		require.NoError(t, s.activate(first, anonymous()))

		other := identityClient(t, url, mode, b).SecureChannel()
		require.ErrorIs(t, s.activate(other, anonymous()), ua.StatusBadSecureChannelIDInvalid, "another application")
		_, err := s.read(other, f.Int32)
		require.ErrorIs(t, err, ua.StatusBadSecureChannelIDInvalid)
		sign := identityClient(t, url, ua.MessageSecurityModeSign, a).SecureChannel()
		require.ErrorIs(t, s.activate(sign, anonymous()), ua.StatusBadSecureChannelIDInvalid, "another mode")

		next := identityClient(t, url, mode, a).SecureChannel()
		require.NoError(t, s.activate(next, anonymous()))
		status, err := s.read(next, f.Int32)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, status)
	}
}
