// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

// waitArmedOver returns once a timer of at least d has been armed.
func (c *armedClock) waitArmedOver(t *testing.T, d time.Duration) {
	t.Helper()
	for got := range c.armed {
		if got >= d {
			return
		}
	}
}

// pacedServer starts a server with a Basic256Sha256 endpoint whose bucket of
// WithHandshakeRate runs on a fake clock.
func pacedServer(t *testing.T, opts ...Option) (*Server, *armedClock, *limitRecorder) {
	t.Helper()
	pki, err := testpki.Get()
	require.NoError(t, err)
	srv, err := New(append([]Option{
		EndPoint("127.0.0.1", 0), Certificate(pki.ServerCert), PrivateKey(pki.ServerKey),
		EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		EnableAuthMode(ua.UserTokenTypeAnonymous), WithClientCertificateTrustList(pki.ClientCert),
	}, opts...)...)
	require.NoError(t, err)
	clk := newArmedClock()
	srv.handshakes = newHandshakeLimiter(srv.cfg, clk)
	r := recordLimits(srv)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv, clk, r
}

// pacedConnect connects a client to srv with Basic256Sha256 and returns the
// error of Connect.
func pacedConnect(t *testing.T, srv *Server) error {
	t.Helper()
	pki, err := testpki.Get()
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	for _, e := range srv.Endpoints() {
		if e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 {
			ep = e
		}
	}
	require.NotNil(t, ep)
	c, err := opcua.NewClient(ep.EndpointURL, opcua.AutoReconnect(false), opcua.AuthAnonymous(),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(pki.ClientCert), opcua.PrivateKey(pki.ClientKey), opcua.TrustedCertificates(pki.ServerCertX509))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c.Connect(context.Background())
}

// TestHandshakeRate_OpenSecureChannel: a client whose OpenSecureChannel
// finds no token waits for one and connects; one that finds none in time is
// refused with Bad_TcpServerTooBusy. ActivateSession waits ahead of others.
func TestHandshakeRate_OpenSecureChannel(t *testing.T) {
	srv, clk, r := pacedServer(t, WithHandshakeRate(10, 2)) // no reserve

	// OpenSecureChannel and CreateSession take the two tokens;
	// ActivateSession waits for the next.
	done := make(chan error, 1)
	go func() { done <- pacedConnect(t, srv) }()
	clk.waitArmedOver(t, time.Second)
	clk.Advance(100 * time.Millisecond)
	require.NoError(t, <-done)
	requireLimit(t, srv, r, LimitHandshakeDelayed, "", 1)

	// Far in debt: the next OpenSecureChannel waits in vain.
	for range 200 {
		srv.handshakes.take()
	}
	go func() { done <- pacedConnect(t, srv) }()
	clk.waitArmedOver(t, time.Second)
	clk.Advance(handshakeWait)
	require.ErrorIs(t, <-done, ua.StatusBadTCPServerTooBusy)
	requireLimit(t, srv, r, LimitHandshakeRefused, transportTCP, 1)
}

// TestHandshakeRate_SessionRefused: without parallel sessions CreateSession
// and ActivateSession that find no token fail at once with
// Bad_ResourceUnavailable.
func TestHandshakeRate_SessionRefused(t *testing.T) {
	for _, c := range []struct {
		name  string
		burst int
	}{
		{"CreateSession", 1},   // for OpenSecureChannel
		{"ActivateSession", 2}, // and CreateSession
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, _, r := pacedServer(t, WithHandshakeRate(10, c.burst), WithParallelSessions(false))
			require.ErrorIs(t, pacedConnect(t, srv), ua.StatusBadResourceUnavailable)
			requireLimit(t, srv, r, LimitHandshakeRefused, "", 1)
		})
	}
}

// TestHandshakeRate_OpenAdmission: a new channel waits for its token until
// the open deadline, a renewal 10 s; a refusal is Bad_TcpServerTooBusy.
func TestHandshakeRate_OpenAdmission(t *testing.T) {
	type call struct {
		renewal   bool
		wait      time.Duration
		transport string
	}
	calls := make(chan call, 3)
	ok := true
	cb := &channelBroker{admit: func(_ context.Context, renewal bool, _ net.Addr, transport string, wait time.Duration) bool {
		calls <- call{renewal, wait, transport}
		return ok
	}}
	admit := cb.openAdmission(withTransport(context.Background(), transportWSS), nil, time.Now().Add(-3*time.Second))
	require.NoError(t, admit(false))
	got := <-calls
	require.False(t, got.renewal)
	require.LessOrEqual(t, got.wait, handshakeWait-3*time.Second)
	require.Equal(t, transportWSS, got.transport)
	require.NoError(t, admit(true))
	require.Equal(t, call{true, handshakeWait, transportWSS}, <-calls)
	ok = false
	require.ErrorIs(t, admit(false), ua.StatusBadTCPServerTooBusy)
}

// TestHandshakeRate_TLS: a TLS handshake of opc.https and opc.wss takes a
// token after the ClientHello; one that finds none in time fails. The
// GetConfigForClient of the application still runs.
func TestHandshakeRate_TLS(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	srv := newTestServer()
	r := recordLimits(srv)
	clk := newArmedClock()
	srv.cfg.handshakeRate, srv.cfg.handshakeBurst = 10, 1
	srv.handshakes = newHandshakeLimiter(srv.cfg, clk)

	var asked int
	base := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{pki.ServerCert}, PrivateKey: pki.ServerKey}},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			asked++
			return nil, nil
		},
	}
	roots := x509.NewCertPool()
	roots.AddCert(pki.ServerCertX509)
	handshake := func(cfg *tls.Config) error {
		cc, sc := net.Pipe()
		defer func() { _ = cc.Close(); _ = sc.Close() }()
		go func() { _ = tls.Client(cc, &tls.Config{RootCAs: roots, ServerName: "localhost"}).Handshake() }()
		return tls.Server(sc, cfg).Handshake()
	}

	require.NoError(t, handshake(srv.paceTLS(base, transportHTTPS)))
	require.Equal(t, 1, asked)

	base.GetConfigForClient = nil
	done := make(chan error, 1)
	go func() { done <- handshake(srv.paceTLS(base, transportWSS)) }()
	clk.waitArmed(t, handshakeWait)
	clk.Advance(handshakeWait / 2)
	require.NoError(t, <-done, "a token came")
	requireLimit(t, srv, r, LimitHandshakeDelayed, transportWSS, 1)

	for range 200 {
		srv.handshakes.take()
	}
	go func() { done <- handshake(srv.paceTLS(base, transportHTTPS)) }()
	clk.waitArmed(t, handshakeWait)
	clk.Advance(handshakeWait)
	require.ErrorIs(t, <-done, errHandshakeRate)
	requireLimit(t, srv, r, LimitHandshakeRefused, transportHTTPS, 1)
}
