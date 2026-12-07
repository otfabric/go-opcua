// SPDX-License-Identifier: MIT

package transport

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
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
const httpsMode = ua.MessageSecurityModeSign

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

// onlyFor makes the Value of node readable for sessions with role alone.
func onlyFor(t *testing.T, srv *server.Server, node *ua.NodeID, role ua.WellKnownRole) {
	t.Helper()
	require.NoError(t, srv.Node(node).SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: role.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeRead}),
	})))
}

// TestApplicationIdentity_TrustedApplication: TrustedApplication on opc.https
// needs an application that was authenticated in the CreateSession /
// ActivateSession handshake (Part 3 §4.9.1, Part 6 §7.4.1): a certificate the
// server trusts, and the proof of its key. A TLS client certificate that the
// listener validated proves nothing of it.
func TestApplicationIdentity_TrustedApplication(t *testing.T) {
	p := pki(t)
	f, srv, urls := transportServer(t, secureServerOpts(t, tlsClientAuth(t),
		server.WithAccessController(server.NewRBACAccessController(nil)),
		server.WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{p.CACert}, TrustedCrls: [][]byte{p.CACRL}}))...)
	onlyFor(t, srv, f.Int32, ua.RoleTrustedApplication)
	url := urls[ua.TransportProfileHTTPS]
	trusted, stranger := issuedApp(t), clientApp(t)
	withTLS := tlsCertificate(t, trusted)

	// No application, with and without a TLS certificate.
	for _, opt := range []opcua.Option{tlsClient(t), withTLS} {
		dv, err := identityClient(t, url, ua.MessageSecurityModeNone, stranger, opt).ReadValue(context.Background(), f.Int32)
		require.NoError(t, err)
		require.Equal(t, ua.StatusBadUserAccessDenied, dv.Status)
	}

	// The trusted application, with and without one.
	for _, opt := range []opcua.Option{tlsClient(t), withTLS} {
		dv, err := identityClient(t, url, httpsMode, trusted, opt).ReadValue(context.Background(), f.Int32)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, dv.Status)
	}

	// Another application that has the TLS certificate of the trusted one.
	ep := endpointForTLS(t, url, identityPolicy, httpsMode)
	_, err := dialClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeAnonymous), withTLS)...)
	require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)

	// Another application that presents the certificate of the trusted one,
	// which is public, also on the connection of the trusted one.
	sc := identityClient(t, url, httpsMode, trusted, withTLS).SecureChannel()
	s := &rawSession{t: t, a: app{trusted.cert, stranger.key}}
	require.NoError(t, s.create(sc, url, trusted.cert))
	require.ErrorIs(t, s.activate(sc, anonymous()), ua.StatusBadSecurityChecksFailed)
	_, err = s.read(sc, f.Int32)
	require.ErrorIs(t, err, ua.StatusBadSessionNotActivated)

	// The key proves it.
	s.a.key = trusted.key
	require.NoError(t, s.activate(sc, anonymous()))
	status, err := s.read(sc, f.Int32)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, status)
}

// TestApplicationIdentity_AuthorizationChanges: a change of what authorizes a
// session of opc.https applies to it: the permissions of a Node at the next
// request, the user with the next ActivateSession, which calculates the roles
// anew, and the trust list at once.
func TestApplicationIdentity_AuthorizationChanges(t *testing.T) {
	p := pki(t)
	list := &ua.TrustListDataType{TrustedCertificates: [][]byte{p.CACert}, TrustedCrls: [][]byte{p.CACRL}}
	f, srv, urls := transportServer(t, secureServerOpts(t,
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.WithUsernameValidator(userValidator),
		server.WithAccessController(server.NewRBACAccessController(nil)),
		server.WithClientTrustList(list))...)
	onlyFor(t, srv, f.Int32, ua.RoleTrustedApplication)
	url := urls[ua.TransportProfileHTTPS]
	a := issuedApp(t)
	sc := identityClient(t, url, httpsMode, a).SecureChannel()
	s := &rawSession{t: t, a: a}
	require.NoError(t, s.create(sc, url, a.cert))
	require.NoError(t, s.activate(sc, anonymous()))
	requireRead := func(want ua.StatusCode) {
		t.Helper()
		status, err := s.read(sc, f.Int32)
		require.NoError(t, err)
		require.Equal(t, want, status)
	}
	requireRead(ua.StatusOK)

	onlyFor(t, srv, f.Int32, ua.RoleAuthenticatedUser)
	requireRead(ua.StatusBadUserAccessDenied)

	password, alg, err := sc.EncryptUserPassword(identityPolicy, "wonderland", s.server, s.nonce)
	require.NoError(t, err)
	require.NoError(t, s.activate(sc, &ua.UserNameIdentityToken{PolicyID: "username_basic256sha256", UserName: "alice", Password: password, EncryptionAlgorithm: alg}))
	requireRead(ua.StatusOK)
	require.NoError(t, s.activate(sc, anonymous()))
	requireRead(ua.StatusBadUserAccessDenied)

	onlyFor(t, srv, f.Int32, ua.RoleTrustedApplication)
	requireRead(ua.StatusOK)
	list.TrustedCertificates = [][]byte{p.ClientCert}
	require.NoError(t, srv.SetClientTrustList(list))
	eventually(t, func() bool {
		_, err := s.read(sc, f.Int32)
		return errors.Is(err, ua.StatusBadSessionIDInvalid)
	}, "the session is closed")
	require.ErrorIs(t, s.activate(sc, anonymous()), ua.StatusBadSessionIDInvalid)
}

// TestApplicationIdentity_RoleEndpoints: the Endpoints of a role, with
// EndpointsExclude FALSE and TRUE (Part 18 §4.4.1), are compared with the
// Endpoint of a session on opc.https, whose mode is Sign (Part 6 §7.4.1), when it
// is activated and when it is activated again for another user, and on opc.tcp
// with the Endpoint of its channel.
func TestApplicationIdentity_RoleEndpoints(t *testing.T) {
	sign, encrypt, invalid := ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt, ua.MessageSecurityModeInvalid
	f, srv, urls := transportServer(t, secureServerOpts(t,
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.WithUsernameValidator(userValidator),
		server.WithRoleManagement(server.RoleManagement{}),
		server.WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID { return nil }),
		server.WithAccessController(server.NewRBACAccessController(nil)))...)
	role := ua.RoleOperator.NodeID()
	onlyFor(t, srv, f.Int32, ua.RoleOperator)
	require.NoError(t, srv.RoleSet().AddIdentity(role, &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "alice"}))

	a := clientApp(t)
	https, tcp := urls[ua.TransportProfileHTTPS], urls[ua.TransportProfileUATCP]
	for _, tc := range []struct {
		name    string
		entry   *ua.EndpointType
		include [3]bool // opc.https, opc.tcp Sign, opc.tcp SignAndEncrypt are granted
		exclude [3]bool
	}{
		{"opc.https Sign", &ua.EndpointType{EndpointURL: https, SecurityMode: sign, SecurityPolicyURI: identityPolicy},
			[3]bool{true, false, false}, [3]bool{false, true, true}},
		{"opc.https SignAndEncrypt", &ua.EndpointType{EndpointURL: https, SecurityMode: encrypt, SecurityPolicyURI: identityPolicy},
			[3]bool{false, false, false}, [3]bool{false, true, true}},
		{"opc.https", &ua.EndpointType{EndpointURL: https, SecurityMode: invalid},
			[3]bool{true, false, false}, [3]bool{false, true, true}},
		{"opc.tcp Sign", &ua.EndpointType{EndpointURL: tcp, SecurityMode: sign},
			[3]bool{false, true, false}, [3]bool{true, false, true}},
		{"opc.tcp SignAndEncrypt", &ua.EndpointType{EndpointURL: tcp, SecurityMode: encrypt},
			[3]bool{false, false, true}, [3]bool{true, true, false}},
	} {
		for _, exclude := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/exclude=%v", tc.name, exclude), func(t *testing.T) {
				require.NoError(t, srv.RoleSet().SetEndpointsExclude(role, exclude))
				require.NoError(t, srv.RoleSet().AddEndpoint(role, tc.entry))
				defer func() { require.NoError(t, srv.RoleSet().RemoveEndpoint(role, tc.entry)) }()
				want := tc.include
				if exclude {
					want = tc.exclude
				}
				for i, x := range []struct {
					url  string
					mode ua.MessageSecurityMode
				}{{https, httpsMode}, {tcp, sign}, {tcp, encrypt}} {
					sc := identityClient(t, x.url, x.mode, a).SecureChannel()
					s := &rawSession{t: t, a: a}
					require.NoError(t, s.create(sc, x.url, a.cert))
					read := func(want bool, msg string) {
						t.Helper()
						status, err := s.read(sc, f.Int32)
						require.NoError(t, err)
						st := ua.StatusBadUserAccessDenied
						if want {
							st = ua.StatusOK
						}
						require.Equal(t, st, status, "%s %s: %s", x.url, x.mode, msg)
					}
					alice := func() {
						t.Helper()
						password, alg, err := sc.EncryptUserPassword(identityPolicy, "wonderland", s.server, s.nonce)
						require.NoError(t, err)
						require.NoError(t, s.activate(sc, &ua.UserNameIdentityToken{PolicyID: "username_basic256sha256", UserName: "alice", Password: password, EncryptionAlgorithm: alg}))
					}
					alice()
					read(want[i], "activated for alice")
					require.NoError(t, s.activate(sc, anonymous()))
					read(false, "another user")
					alice()
					read(want[i], "alice again")
				}
			})
		}
	}
}

// TestUserNameTokenPolicy: "The Server shall specify a SecurityPolicy for the
// UserTokenPolicy if the SecureChannel has a SecurityPolicy other than None and
// the MessageSecurityMode is not SIGNANDENCRYPT" (Part 4 §7.40.4): opc.tcp,
// opc.wss and opc.https endpoints with the mode Sign name their own policy. A
// PolicyId stands for one token type and one policy, "unique across the
// UserTokenPolicies assigned by the Server" (§7.41), in all that the server lists
// and accepts.
func TestUserNameTokenPolicy(t *testing.T) {
	const ecc = ua.SecurityPolicyURIECCNistP256
	p := pki(t)
	none, sign, encrypt := ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	own := p.ECC.Server[testpki.CurveP256]
	f, _, urls := transportServer(t, secureServerOpts(t,
		server.ApplicationIdentity(own.Cert, own.Key),
		server.EnableSecurity(ecc, sign), server.EnableSecurity(ecc, encrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.WithUsernameValidator(userValidator), server.AllowUsernameOnNone(),
		server.EnableAuthMode(ua.UserTokenTypeCertificate), server.WithX509UserValidator(func([]byte) error { return nil }),
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken), server.WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil }))...)
	ctx := context.Background()

	type meaning struct {
		typ    ua.UserTokenType
		policy string
	}
	ids := map[string]meaning{}
	for profile, url := range urls {
		eps, err := opcua.GetEndpoints(ctx, url, tlsClient(t))
		require.NoError(t, err)
		created := &ua.CreateSessionResponse{}
		sc := identityClient(t, url, none, clientApp(t)).SecureChannel()
		require.NoError(t, sc.SendRequest(ctx, &ua.CreateSessionRequest{EndpointURL: url, ClientNonce: make([]byte, 32), RequestedSessionTimeout: 60000,
			ClientDescription: &ua.ApplicationDescription{ApplicationURI: testpki.ClientAppURI}}, nil, func(r ua.Response) error {
			created, _ = r.(*ua.CreateSessionResponse)
			return nil
		}))
		for i, ep := range eps {
			name := fmt.Sprintf("%s %s %s", ep.EndpointURL, shortPolicy(ep.SecurityPolicyURI), ep.SecurityMode)
			require.Equal(t, ep.UserIdentityTokens, created.ServerEndpoints[i].UserIdentityTokens, name)
			inEndpoint := map[string]bool{}
			for _, tok := range ep.UserIdentityTokens {
				require.False(t, inEndpoint[tok.PolicyID], "%s: %s", name, tok.PolicyID)
				inEndpoint[tok.PolicyID] = true
				m := meaning{tok.TokenType, tok.SecurityPolicyURI}
				if m.policy == "" && tok.TokenType != ua.UserTokenTypeAnonymous {
					m.policy = ep.SecurityPolicyURI // "is used if this value is null" (§7.41)
				}
				if old, ok := ids[tok.PolicyID]; ok {
					require.Equal(t, old, m, "%s: %s", name, tok.PolicyID)
				}
				ids[tok.PolicyID] = m
				if ep.SecurityPolicyURI == ua.SecurityPolicyURINone || ep.TransportProfileURI != profile {
					continue
				}
				switch {
				case tok.TokenType == ua.UserTokenTypeUserName && ep.SecurityMode == sign,
					tok.TokenType == ua.UserTokenTypeIssuedToken && profile == ua.TransportProfileHTTPS:
					require.Equal(t, ep.SecurityPolicyURI, tok.SecurityPolicyURI, name)
				default:
					require.Empty(t, tok.SecurityPolicyURI, "%s: %s", name, tok.PolicyID)
				}
			}
		}
	}

	for _, profile := range []string{ua.TransportProfileUATCP, ua.TransportProfileWSS} {
		for _, policy := range []string{ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes256Sha256RsaPss, ecc} {
			for _, mode := range secureModes {
				t.Run(fmt.Sprintf("%s/%s/%s", ua.TransportProfileScheme(profile), shortPolicy(policy), mode), func(t *testing.T) {
					ep := endpointForTLS(t, urls[profile], policy, mode)
					dial := func(opts ...opcua.Option) error {
						base := []opcua.Option{tlsClient(t), opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName)}
						if policy == ecc {
							app := p.ECC.Client[testpki.CurveP256]
							cert, err := x509.ParseCertificate(own.Cert)
							require.NoError(t, err)
							base = append(base, opcua.Certificate(app.Cert), opcua.PrivateKeySigner(app.Key), opcua.TrustedCertificates(cert))
						} else {
							base = append(base, opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509))
						}
						c, err := dialClient(t, urls[profile], append(base, opts...)...)
						if err != nil {
							return err
						}
						_, err = c.ReadValue(ctx, f.Int32)
						return err
					}
					require.NoError(t, dial(opcua.AuthUsername("alice", "wonderland")))
					require.ErrorIs(t, dial(opcua.AuthUsername("alice", "wrong")), ua.StatusBadUserAccessDenied)
				})
			}
		}
	}
}

// TestUserNameTokenPolicy_PolicyID: a UserName token that names no UserTokenPolicy
// has the policy of the channel (Part 4 §7.41), and one with the PolicyId of
// another opc.tcp endpoint is taken as one that names none.
func TestUserNameTokenPolicy_PolicyID(t *testing.T) {
	p := pki(t)
	none, sign, encrypt := ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	own := p.ECC.Server[testpki.CurveP256]
	_, url := newServer(t, secureServerOpts(t,
		server.ApplicationIdentity(own.Cert, own.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, sign), server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, encrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.WithUsernameValidator(userValidator), server.AllowUsernameOnNone(),
		server.WithMaxSessionsPerSource(99))...) // all clients are of one source
	ids := []string{"", "username_none", "username_basic256sha256", "username_aes256_sha256_rsapss", "username_ecc_nistp256"}
	for _, mode := range secureModes {
		for _, policyID := range ids {
			a := clientApp(t)
			sc := identityClient(t, url, mode, a).SecureChannel()
			s := &rawSession{t: t, a: a}
			require.NoError(t, s.create(sc, url, a.cert))
			for _, policy := range []string{"", identityPolicy} {
				password, alg, err := sc.EncryptUserPassword(policy, "wonderland", s.server, s.nonce)
				require.NoError(t, err)
				require.NotEmpty(t, alg)
				require.NoError(t, s.activate(sc, &ua.UserNameIdentityToken{PolicyID: policyID, UserName: "alice", Password: password, EncryptionAlgorithm: alg}),
					"%s %q", mode, policyID)
			}
			require.ErrorIs(t, s.activate(sc, &ua.UserNameIdentityToken{PolicyID: policyID, UserName: "alice", Password: []byte("wonderland")}),
				ua.StatusBadIdentityTokenInvalid, "clear text, %s %q", mode, policyID)
		}
	}
	// AllowUsernameOnNone: clear text, as the endpoint says.
	ep := endpointFor(t, url, ua.SecurityPolicyURINone, none)
	requireUserTokenPolicy(t, ep, "")
	newClient(t, url, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", "wonderland"))
	sc := identityClient(t, url, none, clientApp(t)).SecureChannel()
	for _, policyID := range ids {
		s := &rawSession{t: t}
		require.NoError(t, s.create(sc, url, nil))
		require.NoError(t, s.activate(sc, &ua.UserNameIdentityToken{PolicyID: policyID, UserName: "alice", Password: []byte("wonderland")}), "%q", policyID)
	}
}
