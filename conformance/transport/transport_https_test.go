// SPDX-License-Identifier: MIT

package transport

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	opcuaerrors "github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

func certPool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

// TestTransportHTTPS_EndpointsAdvertised checks the opc.https endpoints:
// the HTTPS transport profile, and each enabled policy once: "The SecurityMode
// is set to Sign unless the SecurityPolicy is None; in this case the
// SecurityMode shall be set to None" (Part 6 §7.4.1).
func TestTransportHTTPS_EndpointsAdvertised(t *testing.T) {
	_, _, urls := transportServer(t, secureServerOpts(t)...)
	eps, err := opcua.GetEndpoints(context.Background(), urls[ua.TransportProfileHTTPS], tlsClient(t))
	require.NoError(t, err)
	require.Len(t, eps, 1+len(securePolicies))
	seen := map[string]bool{}
	for _, ep := range eps {
		require.Equal(t, ua.TransportProfileHTTPS, ep.TransportProfileURI)
		require.Equal(t, urls[ua.TransportProfileHTTPS], ep.EndpointURL)
		require.True(t, strings.HasPrefix(ep.EndpointURL, "opc.https://"))
		if ep.SecurityPolicyURI == ua.SecurityPolicyURINone {
			require.Equal(t, ua.MessageSecurityModeNone, ep.SecurityMode)
		} else {
			require.Equal(t, ua.MessageSecurityModeSign, ep.SecurityMode)
			require.NotEmpty(t, ep.ServerCertificate)
		}
		require.False(t, seen[ep.SecurityPolicyURI], "policy %s offered twice", ep.SecurityPolicyURI)
		seen[ep.SecurityPolicyURI] = true
	}
}

// TestTransportHTTPS_PolicyMatrix runs a session over opc.https with every
// policy: the nonces of CreateSession and ActivateSession are signed with
// the policy; TLS protects the messages.
func TestTransportHTTPS_PolicyMatrix(t *testing.T) {
	f, _, urls := transportServer(t, secureServerOpts(t)...)
	addr := urls[ua.TransportProfileHTTPS]

	c := newClient(t, addr, tlsClient(t))
	require.True(t, c.SecureChannel().IsHTTPS())
	exerciseSession(t, c, f, "https-None")
	for _, pol := range securePolicies {
		t.Run(shortPolicy(pol), func(t *testing.T) {
			ep := endpointForTLS(t, addr, pol, ua.MessageSecurityModeSign)
			c := newClient(t, addr, append(secureClientOpts(t, ep, ua.UserTokenTypeAnonymous), tlsClient(t))...)
			require.Equal(t, pol, c.SecurityPolicy())
			exerciseSession(t, c, f, "https-"+shortPolicy(pol))
		})
	}

	// The https scheme is accepted for the same endpoint.
	plain := "https" + strings.TrimPrefix(addr, "opc.https")
	exerciseSession(t, newClient(t, plain, tlsClient(t)), f, "https-plain")
}

// TestTransportHTTPS_Username checks user name tokens over HTTPS: encrypted
// with the server certificate on the None endpoint as on a secured one.
// Over HTTPS a token that is to be encrypted "shall be explicitly specified
// in the UserTokenPolicy" (Part 6 §7.4.1), so each UserName policy names its
// SecurityPolicy; on the None endpoint an RSA policy, which Part 4 §7.41
// allows with SecurityMode None. UA-.NETStandard refuses to send a password
// whose policy resolves to None on an endpoint that is not SignAndEncrypt.
func TestTransportHTTPS_Username(t *testing.T) {
	f, _, urls := transportServer(t, secureServerOpts(t,
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(userValidator))...)
	addr := urls[ua.TransportProfileHTTPS]
	ctx := context.Background()

	eps, err := opcua.GetEndpoints(ctx, addr, tlsClient(t))
	require.NoError(t, err)
	for _, ep := range eps {
		want := ep.SecurityPolicyURI
		if want == ua.SecurityPolicyURINone {
			want = ua.SecurityPolicyURIAes256Sha256RsaPss // the strongest RSA policy enabled
		}
		requireUserTokenPolicy(t, ep, want)
	}

	none := endpointForTLS(t, addr, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone)

	c := newClient(t, addr, tlsClient(t), opcua.SecurityFromEndpoint(none, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", "wonderland"))
	_, err = c.ReadValue(ctx, f.Int32)
	require.NoError(t, err)
	_, err = dialClient(t, addr, tlsClient(t), opcua.SecurityFromEndpoint(none, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", "wrong"))
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "the password is decrypted, then checked")

	ep := endpointForTLS(t, addr, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
	c = newClient(t, addr, append(secureClientOpts(t, ep, ua.UserTokenTypeUserName), tlsClient(t), opcua.AuthUsername("alice", "wonderland"))...)
	_, err = c.ReadValue(ctx, f.Int32)
	require.NoError(t, err)

	_, err = dialClient(t, addr, append(secureClientOpts(t, ep, ua.UserTokenTypeUserName), tlsClient(t), opcua.AuthUsername("alice", "wrong"))...)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
}

// TestTransportHTTPS_IssuedToken checks issued tokens over HTTPS: a secured
// endpoint names its SecurityPolicy in the token policy ("If a
// UserIdentityToken is to be encrypted, it shall be explicitly specified in the
// UserTokenPolicy", Part 6 §7.4.1) and the token is encrypted with it; on the
// None endpoint it is in clear text inside TLS.
func TestTransportHTTPS_IssuedToken(t *testing.T) {
	var mu sync.Mutex
	var got []string
	f, _, urls := transportServer(t, secureServerOpts(t,
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.WithIssuedTokenValidator(func(tok *ua.IssuedIdentityToken) error {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, string(tok.TokenData))
			return nil
		}))...)
	addr := urls[ua.TransportProfileHTTPS]
	ctx := context.Background()
	for _, tc := range []struct {
		policy string
		mode   ua.MessageSecurityMode
		want   string
	}{
		{ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ""},
		{ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, ua.SecurityPolicyURIBasic256Sha256},
	} {
		ep := endpointForTLS(t, addr, tc.policy, tc.mode)
		for _, p := range ep.UserIdentityTokens {
			if p.TokenType == ua.UserTokenTypeIssuedToken {
				require.Equal(t, tc.want, p.SecurityPolicyURI)
			}
		}
		opts := append(secureClientOpts(t, ep, ua.UserTokenTypeIssuedToken), tlsClient(t), opcua.AuthIssuedToken([]byte("token")))
		_, err := newClient(t, addr, opts...).ReadValue(ctx, f.Int32)
		require.NoError(t, err)
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"token", "token"}, got)
}

// TestTransportHTTPS_UserTokens: user tokens over HTTPS with RSA and ECC
// policies. The channel has no application certificate: the secret of an ECC
// policy is signed with the one of CreateSession, whose key the ClientSignature
// proves (Part 6 §7.4.1, Part 4 §7.40.2.5).
//
// Regression: no UserName or issued token of an ECC endpoint was accepted.
func TestTransportHTTPS_UserTokens(t *testing.T) {
	p := pki(t)
	sign := ua.MessageSecurityModeSign
	own := p.ECC.Server[testpki.CurveP256]
	f, _, urls := transportServer(t, secureServerOpts(t,
		server.ApplicationIdentity(own.Cert, own.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, sign),
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.WithUsernameValidator(userValidator),
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken), server.WithIssuedTokenValidator(func(tok *ua.IssuedIdentityToken) error {
			if string(tok.TokenData) != "token" {
				return ua.StatusBadIdentityTokenRejected
			}
			return nil
		}),
		server.EnableAuthMode(ua.UserTokenTypeCertificate), server.WithX509UserValidator(func([]byte) error { return nil }))...)
	addr := urls[ua.TransportProfileHTTPS]
	ctx := context.Background()
	for _, policy := range []string{ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes256Sha256RsaPss, ua.SecurityPolicyURIECCNistP256} {
		t.Run(shortPolicy(policy), func(t *testing.T) {
			ep := endpointForTLS(t, addr, policy, sign)
			types := map[ua.UserTokenType]string{}
			for _, tok := range ep.UserIdentityTokens {
				types[tok.TokenType] = tok.SecurityPolicyURI
			}
			// "If a UserIdentityToken is to be encrypted, it shall be
			// explicitly specified in the UserTokenPolicy" (Part 6 §7.4.1).
			require.Equal(t, policy, types[ua.UserTokenTypeUserName])
			require.Equal(t, policy, types[ua.UserTokenTypeIssuedToken])
			require.Contains(t, types, ua.UserTokenTypeCertificate)

			dial := func(auth ua.UserTokenType, opts ...opcua.Option) error {
				base := []opcua.Option{tlsClient(t), opcua.SecurityFromEndpoint(ep, auth)}
				if policy == ua.SecurityPolicyURIECCNistP256 {
					app := p.ECC.Client[testpki.CurveP256]
					server, err := x509.ParseCertificate(own.Cert)
					require.NoError(t, err)
					base = append(base, opcua.Certificate(app.Cert), opcua.PrivateKeySigner(app.Key), opcua.TrustedCertificates(server))
				} else {
					base = append(base, opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509))
				}
				c, err := dialClient(t, addr, append(base, opts...)...)
				if err != nil {
					return err
				}
				_, err = c.ReadValue(ctx, f.Int32)
				return err
			}
			require.NoError(t, dial(ua.UserTokenTypeUserName, opcua.AuthUsername("alice", "wonderland")))
			require.ErrorIs(t, dial(ua.UserTokenTypeUserName, opcua.AuthUsername("alice", "wrong")), ua.StatusBadUserAccessDenied)
			require.NoError(t, dial(ua.UserTokenTypeIssuedToken, opcua.AuthIssuedToken([]byte("token"))))
			require.Error(t, dial(ua.UserTokenTypeIssuedToken, opcua.AuthIssuedToken([]byte("other"))))
			user, wrong := p.ECC.User, p.ECC.Stranger
			if policy != ua.SecurityPolicyURIECCNistP256 {
				require.NoError(t, dial(ua.UserTokenTypeCertificate, opcua.AuthCertificate(p.UserCert), opcua.AuthPrivateKey(p.UserKey)))
				return
			}
			require.NoError(t, dial(ua.UserTokenTypeCertificate, opcua.AuthCertificate(user.Cert), opcua.AuthPrivateKeySigner(user.Key)))
			require.Error(t, dial(ua.UserTokenTypeCertificate, opcua.AuthCertificate(user.Cert), opcua.AuthPrivateKeySigner(wrong.Key)), "the key of another certificate")
		})
	}
}

// TestTransportHTTPS_ClearSecret: with the mode Sign, the server takes no secret
// in clear text, and the client sends none for a token policy None: "Invalid
// configuration shall be rejected" (Part 4 §7.40.4, Table 189).
func TestTransportHTTPS_ClearSecret(t *testing.T) {
	_, _, urls := transportServer(t, secureServerOpts(t,
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.WithUsernameValidator(userValidator))...)
	url := urls[ua.TransportProfileHTTPS]
	a := clientApp(t)
	sc := identityClient(t, url, httpsMode, a).SecureChannel()
	s := &rawSession{t: t, a: a}
	require.NoError(t, s.create(sc, url, a.cert))
	require.ErrorIs(t, s.activate(sc, &ua.UserNameIdentityToken{PolicyID: "username_basic256sha256", UserName: "alice", Password: []byte("wonderland")}),
		ua.StatusBadIdentityTokenInvalid)

	_, _, err := sc.EncryptUserPassword(ua.SecurityPolicyURINone, "wonderland", s.server, s.nonce)
	require.ErrorIs(t, err, opcuaerrors.ErrInvalidSecurityConfig)
	// The token policy null is that of the endpoint.
	password, alg, err := sc.EncryptUserPassword("", "wonderland", s.server, s.nonce)
	require.NoError(t, err)
	require.NotEmpty(t, alg)
	require.NotContains(t, string(password), "wonderland")
}

// TestTransportHTTPS_Subscription checks Publish over HTTPS: the server
// holds the POST of a Publish request until a notification is due.
func TestTransportHTTPS_Subscription(t *testing.T) {
	f, _, urls := transportServer(t)
	ctx := context.Background()
	c := newClient(t, urls[ua.TransportProfileHTTPS], tlsClient(t))

	sub, ch, err := c.NewSubscription().Interval(fastInterval).Monitor(f.Int32).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	awaitValue(t, ch, 0, int32(42))
	writeInt32(t, c, f.Int32, 4711)
	awaitValue(t, ch, 0, int32(4711))
}

// post sends body to an HTTPS endpoint the way a client does and returns the
// HTTP response with its body.
func post(t *testing.T, endpoint, method, contentType, policy string, body []byte) (*http.Response, []byte) {
	t.Helper()
	target, err := uasc.HTTPSURL(endpoint)
	require.NoError(t, err)
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	require.NoError(t, err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if policy != "" {
		req.Header.Set(uasc.HTTPSSecurityPolicyHeader, policy)
	}
	resp, err := uasc.NewHTTPSClient(testutil.TLS(t).ClientConfig()).Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, b
}

// decodeResponse decodes the body of an HTTPS response.
func decodeResponse(t *testing.T, b []byte) ua.Response {
	t.Helper()
	_, v, err := ua.DecodeService(b)
	require.NoError(t, err)
	r, ok := v.(ua.Response)
	require.True(t, ok, "%T", v)
	return r
}

func encodeRequest(t *testing.T, req ua.Request) []byte {
	t.Helper()
	if req.Header() == nil {
		req.SetHeader(&ua.RequestHeader{AuthenticationToken: ua.NewTwoByteNodeID(0), RequestHandle: 7, Timestamp: time.Now()})
	}
	b, err := uasc.EncodeServiceMessage(req)
	require.NoError(t, err)
	return b
}

// TestTransportHTTPS_Protocol checks the HTTP mapping of Part 6 §7.4.4:
// POST only, the UA Binary content type, the OPCUA-SecurityPolicy header,
// size limits and the faults for requests that cannot be served.
func TestTransportHTTPS_Protocol(t *testing.T) {
	_, _, urls := transportServer(t)
	addr := urls[ua.TransportProfileHTTPS]
	getEndpoints := encodeRequest(t, &ua.GetEndpointsRequest{EndpointURL: addr})

	t.Run("binary", func(t *testing.T) {
		for _, ct := range []string{uasc.HTTPSContentType, uasc.HTTPSContentTypeLegacy, uasc.HTTPSContentType + "; charset=binary"} {
			resp, b := post(t, addr, http.MethodPost, ct, "", getEndpoints)
			require.Equal(t, http.StatusOK, resp.StatusCode, ct)
			require.Equal(t, uasc.HTTPSContentType, resp.Header.Get("Content-Type"))
			r := decodeResponse(t, b).(*ua.GetEndpointsResponse)
			require.Equal(t, uint32(7), r.ResponseHeader.RequestHandle)
			require.NotEmpty(t, r.Endpoints)
		}
	})
	t.Run("explicit None", func(t *testing.T) {
		resp, b := post(t, addr, http.MethodPost, uasc.HTTPSContentType, ua.SecurityPolicyURINone, getEndpoints)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.IsType(t, &ua.GetEndpointsResponse{}, decodeResponse(t, b))
	})
	t.Run("method", func(t *testing.T) {
		resp, _ := post(t, addr, http.MethodGet, "", "", nil)
		require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		require.Equal(t, http.MethodPost, resp.Header.Get("Allow"))
	})
	t.Run("content type", func(t *testing.T) {
		for _, ct := range []string{"", "application/json", "text/plain", ";;"} {
			resp, _ := post(t, addr, http.MethodPost, ct, "", getEndpoints)
			require.Equal(t, http.StatusUnsupportedMediaType, resp.StatusCode, ct)
		}
	})
	t.Run("too large", func(t *testing.T) {
		resp, _ := post(t, addr, http.MethodPost, uasc.HTTPSContentType, "", make([]byte, 3<<20))
		require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	})
	fault := func(t *testing.T, policy string, body []byte, want ua.StatusCode) {
		t.Helper()
		resp, b := post(t, addr, http.MethodPost, uasc.HTTPSContentType, policy, body)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		r := decodeResponse(t, b)
		require.Equal(t, want, r.Header().ServiceResult, "%T", r)
	}
	t.Run("garbage", func(t *testing.T) {
		fault(t, "", []byte{1, 2, 3}, ua.StatusBadDecodingError)
		fault(t, "", nil, ua.StatusBadDecodingError)
		fault(t, "", append(getEndpoints[:6:6], 0xff), ua.StatusBadDecodingError)
	})
	t.Run("unknown service", func(t *testing.T) {
		fault(t, "", []byte{0x01, 0x00, 0x39, 0x30}, ua.StatusBadServiceUnsupported)
	})
	t.Run("not a request", func(t *testing.T) {
		b, err := uasc.EncodeServiceMessage(&ua.GetEndpointsResponse{ResponseHeader: &ua.ResponseHeader{}})
		require.NoError(t, err)
		fault(t, "", b, ua.StatusBadServiceUnsupported)
	})
	t.Run("policy not offered", func(t *testing.T) {
		fault(t, ua.SecurityPolicyURIBasic256Sha256, getEndpoints, ua.StatusBadSecurityPolicyRejected)
		fault(t, "urn:nonsense", getEndpoints, ua.StatusBadSecurityPolicyRejected)
	})
	t.Run("no secure conversation", func(t *testing.T) {
		fault(t, "", encodeRequest(t, &ua.OpenSecureChannelRequest{}), ua.StatusBadServiceUnsupported)
	})
	t.Run("no session", func(t *testing.T) {
		fault(t, "", encodeRequest(t, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewNumericNodeID(0, 2258), AttributeID: ua.AttributeIDValue}}}), ua.StatusBadSessionIDInvalid)
	})
}

// TestTransportHTTPS_TLSTrust checks the verification of the server's TLS
// certificate and the HTTPClient option.
func TestTransportHTTPS_TLSTrust(t *testing.T) {
	_, _, urls := transportServer(t)
	addr := urls[ua.TransportProfileHTTPS]

	_, err := dialClient(t, addr)
	require.ErrorContains(t, err, "certificate")

	c := newClient(t, addr, opcua.HTTPClient(uasc.NewHTTPSClient(testutil.TLS(t).ClientConfig())))
	_, err = c.ReadValue(context.Background(), ua.NewNumericNodeID(0, 2258))
	require.NoError(t, err)
}

// TestTransportHTTPS_Reconnect cuts the connections under a running
// subscription, a Publish request among them: the client reactivates its
// session and the subscription delivers again.
func TestTransportHTTPS_Reconnect(t *testing.T) {
	f, _, urls := transportServer(t)
	ctx := context.Background()
	addr := urls[ua.TransportProfileHTTPS]
	proxy := testutil.NewChaosProxy(t, hostPort(t, addr), 2)
	via := strings.Replace(addr, hostPort(t, addr), proxy.Addr(), 1)
	via = strings.Replace(via, "127.0.0.1", "localhost", 1)

	states := make(chan opcua.ConnState, 32)
	c := newClient(t, via, tlsClient(t), opcua.AutoReconnect(true), opcua.ReconnectInterval(50*time.Millisecond),
		opcua.WithConnStateChan(states))
	sub, ch, err := c.NewSubscription().Interval(fastInterval).Monitor(f.Int32).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	awaitValue(t, ch, 0, int32(42))

	writer := newClient(t, urls[ua.TransportProfileUATCP])

	// Cut connections: HTTPS has no connection the session depends on. The
	// requests under way fail and the client recovers, with new connections.
	// The responses are held up until a request is under way, the Read or a
	// Publish, so that there is a recovery. It is over before the next cut: a
	// client that cannot recover a subscription, because the connection is
	// lost again, tells the consumer.
	proxy.SetStall(testutil.ServerToClient, true)
	sent := make(chan struct{})
	var once sync.Once
	proxy.SetMangle(testutil.ClientToServer, func(b []byte) []byte {
		once.Do(func() { close(sent) })
		return b
	})
	read := make(chan struct{})
	go func() {
		defer close(read)
		_, _ = c.ReadValue(ctx, f.Int32) // fails if it is the one
	}()
	<-sent
	writeInt32(t, writer, f.Int32, 98)
	proxy.DropAll()
	proxy.SetStall(testutil.ServerToClient, false)
	awaitState(t, states, opcua.Reconnecting)
	awaitState(t, states, opcua.Connected)
	awaitValue(t, ch, 0, int32(98))
	<-read

	// The server cannot be reached: the requests fail, the client reports
	// the connection lost and recovers once the server is back.
	proxy.SetRefuse(true)
	proxy.DropAll()
	awaitState(t, states, opcua.Reconnecting)
	proxy.SetRefuse(false)
	awaitState(t, states, opcua.Connected)

	writeInt32(t, writer, f.Int32, 99)
	awaitValue(t, ch, 0, int32(99))
}

// requireUserTokenPolicy checks that the UserName token policy of ep names
// the security policy want.
func requireUserTokenPolicy(t *testing.T, ep *ua.EndpointDescription, want string) {
	t.Helper()
	for _, tok := range ep.UserIdentityTokens {
		if tok.TokenType == ua.UserTokenTypeUserName {
			require.Equal(t, want, tok.SecurityPolicyURI, "%s %s %s", ep.EndpointURL, shortPolicy(ep.SecurityPolicyURI), ep.SecurityMode)
			return
		}
	}
	t.Fatalf("%s %s %s offers no UserName token", ep.EndpointURL, shortPolicy(ep.SecurityPolicyURI), ep.SecurityMode)
}

// TestTransportHTTPS_TrustedApplication: "Applications which use the HTTPS
// transport and require application authentication shall check application
// Certificates during the CreateSession / ActivateSession handshake" (Part 6
// §7.4.1). A session whose certificate the server validated there has the
// TrustedApplication role (Part 3 §4.9.1), one with the policy None or accepted
// without validation has not.
func TestTransportHTTPS_TrustedApplication(t *testing.T) {
	for name, opts := range map[string][]server.Option{
		"TrustList": {server.WithClientCertificateTrustList(pki(t).ClientCert)},
		"Untrusted": {server.WithInsecureAcceptUntrustedClientCertificates()},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv, urls := transportServer(t, secureServerOptsWithoutTrust(t, opts...)...)
			addr := urls[ua.TransportProfileHTTPS]
			require.NoError(t, srv.Node(f.Int32).SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue([]*ua.ExtensionObject{
				ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse}),
				ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleTrustedApplication.NodeID(), Permissions: ua.PermissionTypeBrowse}),
			})))
			roles := func(c *opcua.Client) []string {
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
			ep := endpointForTLS(t, addr, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
			want := []string{"Anonymous"}
			require.Equal(t, want, roles(newClient(t, addr, tlsClient(t))))
			if name == "TrustList" {
				want = append(want, "TrustedApplication")
			}
			require.Equal(t, want, roles(newClient(t, addr, append(secureClientOpts(t, ep, ua.UserTokenTypeAnonymous), tlsClient(t))...)))
		})
	}
}

// TestTransportHTTPS_SecurityMode: a policy has the mode Sign over HTTPS (Part 6
// §7.4.1) if Sign is enabled for it, and is not offered there otherwise. The
// AccessRestrictions are judged by the mode, and EncryptionRequired, "a
// SecureChannel which encrypts all messages" (Part 3 §8.56), by the TLS of the
// listener for a policy with SignAndEncrypt enabled too.
func TestTransportHTTPS_SecurityMode(t *testing.T) {
	const policy = ua.SecurityPolicyURIBasic256Sha256
	sign, encrypt := ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	for name, tc := range map[string]struct {
		modes      []ua.MessageSecurityMode
		offered    bool
		encryption ua.StatusCode
	}{
		"Sign":                    {[]ua.MessageSecurityMode{sign}, true, ua.StatusBadSecurityModeInsufficient},
		"SignAndEncrypt":          {[]ua.MessageSecurityMode{encrypt}, false, ua.StatusOK},
		"Sign and SignAndEncrypt": {[]ua.MessageSecurityMode{sign, encrypt}, true, ua.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			opts := []server.Option{server.Certificate(pki(t).ServerCert), server.PrivateKey(pki(t).ServerKey), testutil.TrustTestClients()}
			for _, mode := range tc.modes {
				opts = append(opts, server.EnableSecurity(policy, mode))
			}
			f, srv, urls := transportServer(t, opts...)
			ctx := context.Background()
			addr := urls[ua.TransportProfileHTTPS]

			// The other transports have the modes that are enabled.
			eps, err := opcua.GetEndpoints(ctx, urls[ua.TransportProfileUATCP], tlsClient(t))
			require.NoError(t, err)
			var got []ua.MessageSecurityMode
			for _, ep := range eps {
				if ep.SecurityPolicyURI == policy && ep.TransportProfileURI == ua.TransportProfileUATCP {
					got = append(got, ep.SecurityMode)
				}
			}
			require.ElementsMatch(t, tc.modes, got)

			if !tc.offered {
				eps, err := opcua.GetEndpoints(ctx, addr, tlsClient(t))
				require.NoError(t, err)
				for _, ep := range eps {
					if ep.TransportProfileURI == ua.TransportProfileHTTPS {
						require.Equal(t, ua.SecurityPolicyURINone, ep.SecurityPolicyURI)
					}
				}
				// Nor is a request that names the policy taken.
				tcp := endpointFor(t, urls[ua.TransportProfileUATCP], policy, encrypt)
				_, err = dialClient(t, addr, append(secureClientOpts(t, tcp, ua.UserTokenTypeAnonymous), tlsClient(t))...)
				require.Error(t, err)
				return
			}
			ep := endpointForTLS(t, addr, policy, sign)
			c := newClient(t, addr, append(secureClientOpts(t, ep, ua.UserTokenTypeAnonymous), tlsClient(t))...)
			require.Equal(t, sign, c.SecureChannel().SecurityMode())
			restrict := func(r ua.AccessRestrictionType) ua.StatusCode {
				require.NoError(t, srv.Node(f.Int32).SetAttribute(ua.AttributeIDAccessRestrictions, server.DataValueFromValue(uint16(r))))
				dv, err := c.ReadValue(ctx, f.Int32)
				require.NoError(t, err)
				return dv.Status
			}
			require.Equal(t, ua.StatusOK, restrict(ua.AccessRestrictionTypeSigningRequired))
			require.Equal(t, tc.encryption, restrict(ua.AccessRestrictionTypeEncryptionRequired))
		})
	}
}

// closedSessions is told why sessions are closed.
type closedSessions struct {
	server.BaseSessionObserver
	reasons chan server.SessionCloseReason
}

func (c closedSessions) OnSessionClosed(_ server.SessionInfo, reason server.SessionCloseReason) {
	c.reasons <- reason
}

// TestTransportHTTPS_CertificateChecks: the application certificate of a
// session is validated when the client connects again, as with the SecureChannel
// another transport opens (Part 4 §6.1.7, Part 6 §7.4.1), also by a validator
// of the application.
func TestTransportHTTPS_CertificateChecks(t *testing.T) {
	var refuse atomic.Bool
	var checks atomic.Int32
	closed := make(chan server.SessionCloseReason, 4)
	f, _, urls := transportServer(t, secureServerOpts(t, server.WithSessionObserver(closedSessions{reasons: closed}), server.WithClientCertificateValidator(func([]byte) error {
		checks.Add(1)
		if refuse.Load() {
			return ua.StatusBadCertificateUntrusted
		}
		return nil
	}))...)
	ctx := context.Background()
	addr := urls[ua.TransportProfileHTTPS]
	proxy := testutil.NewChaosProxy(t, hostPort(t, addr), 2)
	via := strings.Replace(addr, hostPort(t, addr), proxy.Addr(), 1)
	via = strings.Replace(via, "127.0.0.1", "localhost", 1)
	eps, err := opcua.GetEndpoints(ctx, via, tlsClient(t))
	require.NoError(t, err)
	ep, err := opcua.SelectEndpointForTransport(eps, ua.TransportProfileHTTPS, ua.SecurityPolicyURIBasic256Sha256, httpsMode, pki(t).ClientCert)
	require.NoError(t, err)
	states := make(chan opcua.ConnState, 32)
	c := newClient(t, via, append(secureClientOpts(t, ep, ua.UserTokenTypeAnonymous), tlsClient(t),
		opcua.AutoReconnect(true), opcua.ReconnectInterval(20*time.Millisecond), opcua.WithConnStateChan(states))...)
	sub, ch, err := c.NewSubscription().Interval(fastInterval).Monitor(f.Int32).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	awaitValue(t, ch, 0, int32(42))
	require.Equal(t, int32(1), checks.Load())

	reconnect := func() {
		proxy.SetRefuse(true)
		proxy.DropAll()
		awaitState(t, states, opcua.Reconnecting)
		proxy.SetRefuse(false)
	}
	reconnect()
	awaitState(t, states, opcua.Connected)
	require.Equal(t, int32(2), checks.Load(), "ActivateSession validates it")
	require.Empty(t, closed)

	refuse.Store(true)
	reconnect()
	select {
	case reason := <-closed:
		require.Equal(t, server.SessionClosedByServer, reason)
	case <-time.After(10 * time.Second):
		t.Fatal("the session is not closed")
	}
	refuse.Store(false)
	awaitState(t, states, opcua.Connected)
	_, err = c.ReadValue(ctx, f.Int32)
	require.NoError(t, err, "a new session")
}
