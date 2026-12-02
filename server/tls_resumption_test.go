// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// resumingTLS is the TLS of clients that share their TLS sessions. It counts the
// connections and those that resumed a session.
type resumingTLS struct {
	cfg            *tls.Config
	conns, resumed atomic.Int32
}

func newResumingTLS(t *testing.T, version uint16, cache tls.ClientSessionCache) *resumingTLS {
	x := &resumingTLS{cfg: testutil.TLS(t).ClientConfig()}
	x.cfg.MaxVersion = version
	x.cfg.ClientSessionCache = cache
	x.cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		x.conns.Add(1)
		if cs.DidResume {
			x.resumed.Add(1)
		}
		return nil
	}
	return x
}

// opts are the options of a client for url: each request of opc.https has a TLS
// connection of its own.
func (x *resumingTLS) opts(url string) []opcua.Option {
	if ua.TransportProfileForURL(url) != ua.TransportProfileHTTPS {
		return []opcua.Option{opcua.TLSConfig(x.cfg)}
	}
	hc := uasc.NewHTTPSClient(x.cfg)
	hc.Transport.(*http.Transport).DisableKeepAlives = true
	return []opcua.Option{opcua.HTTPClient(hc)}
}

// all requires that f made TLS connections, and that each resumed a session.
func (x *resumingTLS) all(t *testing.T, f func()) {
	t.Helper()
	conns, resumed := x.conns.Load(), x.resumed.Load()
	f()
	require.Greater(t, x.conns.Load(), conns, "no TLS connection")
	require.Equal(t, x.conns.Load()-conns, x.resumed.Load()-resumed, "a TLS session that was not resumed")
}

// connect connects the application app, anonymous or as the X.509 user.
func (x *resumingTLS) connect(t *testing.T, url string, app, user *testpki.Identity, trust opcua.Option) (*opcua.Client, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, url, x.opts(url)...)
	if err != nil {
		return nil, err
	}
	ep, err := opcua.SelectEndpointForTransport(eps, ua.TransportProfileForURL(url), ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSign, app.Cert)
	require.NoError(t, err)
	if trust == nil {
		cert, err := uapolicy.ParseCertificate(ep.ServerCertificate)
		require.NoError(t, err)
		trust = opcua.TrustedCertificates(cert)
	}
	auth := []opcua.Option{opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous)}
	if user != nil {
		auth = []opcua.Option{opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeCertificate), opcua.AuthCertificate(user.Cert), opcua.AuthPrivateKeySigner(user.Key)}
	}
	c, err := opcua.NewClient(url, append(append(auth, x.opts(url)...), trust,
		opcua.Certificate(app.Cert), opcua.PrivateKeySigner(app.Key), opcua.AutoReconnect(false))...)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c, c.Connect(ctx)
}

// resumptionURLs are the URLs of srv with TLS, by scheme.
func resumptionURLs(srv *server.Server) map[string]string {
	out := map[string]string{}
	for _, u := range srv.URLs() {
		switch ua.TransportProfileForURL(u) {
		case ua.TransportProfileHTTPS:
			out["opc.https"] = u
		case ua.TransportProfileWSS:
			out["opc.wss"] = u
		}
	}
	return out
}

// eachTLS runs f for opc.https and opc.wss with TLS 1.2 and 1.3.
func eachTLS(t *testing.T, f func(t *testing.T, scheme string, version uint16)) {
	for _, scheme := range []string{"opc.https", "opc.wss"} {
		for name, version := range map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13} {
			t.Run(scheme+"/"+name, func(t *testing.T) {
				t.Parallel()
				f(t, scheme, version)
			})
		}
	}
}

// TestTLSResumptionServer: the server validates the certificates of the
// application, the user and the TLS client against its trust lists on a TLS
// connection that resumed a session too (OPC 10000-4 §6.1.3, §6.1.7, OPC 10000-12
// §7.10.9).
func TestTLSResumptionServer(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"Application", "User", "TLS client"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			eachTLS(t, func(t *testing.T, scheme string, version uint16) {
				p, err := testpki.Get()
				require.NoError(t, err)
				own := p.ECC.Server[testpki.CurveP256]
				ca, other := renewalCA(t, 24*time.Hour), renewalCA(t, 24*time.Hour)
				app, user, tlsClient := renewalClient(t, 24*time.Hour, ca), renewalClient(t, 24*time.Hour, ca), renewalClient(t, 24*time.Hour, ca)
				list := func(revoked ...*testpki.Identity) *ua.TrustListDataType {
					return &ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRL(t, ca, revoked...)}}
				}
				srv, err := server.New(
					server.EndPoint("localhost", 0), server.HTTPSEndPoint("localhost", 0), server.WebSocketEndPoint("localhost", 0),
					server.TLSConfig(testutil.TLS(t).ServerConfig()), server.InsecureNoSecurity(),
					server.ApplicationIdentity(own.Cert, own.Key),
					server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSign),
					server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EnableAuthMode(ua.UserTokenTypeCertificate),
					server.WithPushManagement(server.PushManagement{TrustList: list(), UserTokenTrustList: list(), HTTPSTrustList: list(),
						HTTPSClientCertificates: server.HTTPSClientCertificatesRequire}))
				require.NoError(t, err)
				require.NoError(t, srv.Start(context.Background()))
				cleanup.Register(t, func() { _ = srv.Close() })
				url := resumptionURLs(srv)[scheme]

				x := newResumingTLS(t, version, tls.NewLRUClientSessionCache(4))
				x.cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{tlsClient.Cert}, PrivateKey: tlsClient.Key}}
				group, revoked := uint32(id.ServerConfigurationCertificateGroupsDefaultApplicationGroup), app
				var as *testpki.Identity
				switch what {
				case "User":
					group, revoked, as = id.ServerConfigurationCertificateGroupsDefaultUserTokenGroup, user, user
				case "TLS client":
					group, revoked = id.ServerConfigurationCertificateGroupsDefaultHTTPSGroup, tlsClient
				}
				set := func(d *ua.TrustListDataType) {
					t.Helper()
					require.NoError(t, srv.SetGroupTrustList(context.Background(), ua.NewNumericNodeID(0, group), d))
				}
				_, err = x.connect(t, url, app, as, nil)
				require.NoError(t, err)
				require.Positive(t, x.conns.Load())

				for name, d := range map[string]*ua.TrustListDataType{
					"revoked": list(revoked),
					"removed": {TrustedCertificates: [][]byte{other.Cert}, TrustedCrls: [][]byte{renewalCRL(t, other)}},
				} {
					var c *opcua.Client
					x.all(t, func() {
						c, err = x.connect(t, url, app, as, nil)
						require.NoError(t, err, name)
						require.NoError(t, renewalRead(c), name)
					})
					set(d)
					// The session, or on opc.wss the channel, ends.
					require.Eventually(t, func() bool { return renewalRead(c) != nil }, 30*time.Second, 10*time.Millisecond, name)
					attempt := func() { c, err = x.connect(t, url, app, as, nil) }
					switch what {
					case "Application":
						x.all(t, attempt)
						require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed, name)
					case "User":
						x.all(t, attempt)
						require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected, name)
					default:
						if version == tls.VersionTLS13 {
							x.all(t, attempt)
						} else {
							// The server refuses it before the client
							// knows that it resumed.
							attempt()
						}
						// GetEndpoints, the first request, has no response.
						require.Error(t, err, name)
						require.Nil(t, c, name)
					}
					set(list())
					_, err = x.connect(t, url, app, as, nil)
					require.NoError(t, err, name)
				}
			})
		})
	}
}

// TestTLSResumptionClient: the client validates the server certificate against
// its trust list on a TLS connection that resumed a session too.
func TestTLSResumptionClient(t *testing.T) {
	t.Parallel()
	eachTLS(t, func(t *testing.T, scheme string, version uint16) {
		ca, other := renewalCA(t, 24*time.Hour), renewalCA(t, 24*time.Hour)
		own := renewalIssue(t, testpki.CertTemplate("resumption server", testpki.ServerAppURI), 24*time.Hour, ca)
		app := renewalClient(t, 24*time.Hour, ca)
		srv, err := server.New(
			server.EndPoint("localhost", 0), server.HTTPSEndPoint("localhost", 0), server.WebSocketEndPoint("localhost", 0),
			server.TLSConfig(testutil.TLS(t).ServerConfig()), server.InsecureNoSecurity(),
			server.ApplicationIdentity(own.Cert, own.Key),
			server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSign),
			server.WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRL(t, ca)}}),
			server.EnableAuthMode(ua.UserTokenTypeAnonymous))
		require.NoError(t, err)
		require.NoError(t, srv.Start(context.Background()))
		cleanup.Register(t, func() { _ = srv.Close() })
		url := resumptionURLs(srv)[scheme]

		x := newResumingTLS(t, version, tls.NewLRUClientSessionCache(4))
		good := &ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRL(t, ca)}}
		_, err = x.connect(t, url, app, nil, opcua.TrustList(good))
		require.NoError(t, err)
		for want, d := range map[ua.StatusCode]*ua.TrustListDataType{
			ua.StatusBadCertificateRevoked: {TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRL(t, ca, own)}},
			ua.StatusBadCertificateUntrusted: {TrustedCertificates: [][]byte{other.Cert}, TrustedCrls: [][]byte{renewalCRL(t, other)},
				IssuerCertificates: [][]byte{ca.Cert}, IssuerCrls: [][]byte{renewalCRL(t, ca)}},
			ua.StatusBadCertificateChainIncomplete: {TrustedCertificates: [][]byte{other.Cert}, TrustedCrls: [][]byte{renewalCRL(t, other)}},
		} {
			var c *opcua.Client
			x.all(t, func() {
				c, err = x.connect(t, url, app, nil, opcua.TrustList(good))
				require.NoError(t, err)
				require.NoError(t, renewalRead(c))
			})
			require.NoError(t, c.SetTrustList(d))
			requireChannelEnds(t, c)
			x.all(t, func() { _, err = x.connect(t, url, app, nil, opcua.TrustList(d)) })
			require.ErrorIs(t, err, want)
		}

		// The TLS certificate of the server is not accepted by other roots.
		y := newResumingTLS(t, version, x.cfg.ClientSessionCache)
		y.cfg.RootCAs = x509.NewCertPool()
		_, err = y.connect(t, url, app, nil, opcua.TrustList(good))
		require.Error(t, err)
		require.Zero(t, y.resumed.Load())
	})
}

// TestTLSResumptionDefault: the clients of the library resume no TLS session
// unless the TLSConfig of the application has a ClientSessionCache.
func TestTLSResumptionDefault(t *testing.T) {
	t.Parallel()
	require.Nil(t, uasc.NewHTTPSClient(nil).Transport.(*http.Transport).TLSClientConfig.ClientSessionCache)
	eachTLS(t, func(t *testing.T, scheme string, version uint16) {
		_, urls := testutil.NewTransportTestServer(t)
		url := urls.HTTPS
		if scheme == "opc.wss" {
			url = urls.WSS
		}
		x := newResumingTLS(t, version, nil)
		for range 3 {
			c, err := opcua.NewClient(url, append(x.opts(url), opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))...)
			require.NoError(t, err)
			require.NoError(t, c.Connect(context.Background()))
			require.NoError(t, renewalRead(c))
			require.NoError(t, c.Close(context.Background()))
		}
		require.GreaterOrEqual(t, x.conns.Load(), int32(3))
		require.Zero(t, x.resumed.Load())
	})
}
