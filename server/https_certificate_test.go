// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// httpsObserver is told of the sessions that the server closes.
type httpsObserver struct {
	server.BaseSessionObserver
	closed atomic.Int32
}

func (o *httpsObserver) OnSessionClosed(_ server.SessionInfo, reason server.SessionCloseReason) {
	if reason == server.SessionClosedByServer {
		o.closed.Add(1)
	}
}

// httpsTLS is the TLS configuration of a server that counts the connections
// and those that resumed a TLS session.
type httpsTLS struct{ connections, resumed atomic.Int32 }

func (x *httpsTLS) config(t *testing.T) *tls.Config {
	cfg := testutil.TLS(t).ServerConfig()
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		x.connections.Add(1)
		if cs.DidResume {
			x.resumed.Add(1)
		}
		return nil
	}
	return cfg
}

// httpsClient connects the application id to the opc.https endpoint of srv.
func httpsClient(t *testing.T, srv *server.Server, id *testpki.Identity, hc *http.Client) *opcua.Client {
	t.Helper()
	var url string
	for _, u := range srv.URLs() {
		if ua.TransportProfileForURL(u) == ua.TransportProfileHTTPS {
			url = u
		}
	}
	ctx := context.Background()
	eps, err := opcua.GetEndpoints(ctx, url, opcua.HTTPClient(hc))
	require.NoError(t, err)
	ep, err := opcua.SelectEndpointForTransport(eps, ua.TransportProfileHTTPS, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeInvalid, id.Cert)
	require.NoError(t, err)
	cert, err := uapolicy.ParseCertificate(ep.ServerCertificate)
	require.NoError(t, err)
	c, err := opcua.NewClient(url, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(id.Cert), opcua.PrivateKeySigner(id.Key), opcua.TrustedCertificates(cert),
		opcua.HTTPClient(hc), opcua.AutoReconnect(false))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c
}

// TestHTTPSCertificates: the application certificate of a session of opc.https
// is validated at the rate of channel renewals (Part 4 §6.1.7) and when the
// trust list changes. A TLS connection that is kept, or a TLS session that is
// resumed, does not stand for it.
func TestHTTPSCertificates(t *testing.T) {
	t.Parallel()
	const long, short = 24 * time.Hour, 4 * time.Second
	for name, tc := range map[string]struct {
		client, crl time.Duration
		revoke      bool
		resume      bool
	}{
		"Expires":                  {client: short, crl: long},
		"Expires, TLS resumption":  {client: short, crl: long, resume: true},
		"The revocation list ends": {client: long, crl: short},
		"Revoked":                  {client: long, crl: long, revoke: true},
		"Revoked, TLS resumption":  {client: long, crl: long, revoke: true, resume: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, err := testpki.Get()
			require.NoError(t, err)
			own := p.ECC.Server[testpki.CurveP256]
			ca := renewalCA(t, long)
			id := renewalClient(t, tc.client, ca)
			list := &ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRLUntil(t, ca, time.Now().Add(tc.crl))}}
			var obs httpsObserver
			var tlsState httpsTLS
			srv, err := server.New(
				server.EndPoint("localhost", 0), server.HTTPSEndPoint("localhost", 0),
				server.TLSConfig(tlsState.config(t)), server.InsecureNoSecurity(),
				server.ApplicationIdentity(own.Cert, own.Key),
				server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
				server.EnableAuthMode(ua.UserTokenTypeAnonymous),
				server.WithClientTrustList(list), server.WithSessionObserver(&obs))
			require.NoError(t, err)
			require.NoError(t, srv.Start(context.Background()))
			cleanup.Register(t, func() { _ = srv.Close() })

			cfg := testutil.TLS(t).ClientConfig()
			cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
			hc := uasc.NewHTTPSClient(cfg)
			hc.Transport.(*http.Transport).DisableKeepAlives = tc.resume
			c := httpsClient(t, srv, id, hc)
			require.NoError(t, renewalRead(c))

			if tc.revoke {
				server.RecheckApplications(srv, time.Now().Add(2*time.Hour))
				require.NoError(t, renewalRead(c))
				require.Zero(t, obs.closed.Load())
				list.TrustedCrls = [][]byte{renewalCRL(t, ca, id)}
				require.NoError(t, srv.SetClientTrustList(list))
			}
			// The time is moved from check to check; the certificate, or the
			// revocation list, ends in real time.
			due := time.Now()
			require.Eventually(t, func() bool {
				due = due.Add(2 * time.Hour)
				_ = renewalRead(c)
				server.RecheckApplications(srv, due)
				return obs.closed.Load() == 1
			}, 30*time.Second, 50*time.Millisecond, "the session stays")
			require.Error(t, renewalRead(c))
			if tc.resume {
				require.Positive(t, tlsState.resumed.Load())
			}
		})
	}
}
