// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

var (
	tlsGroup      = ua.NewNumericNodeID(0, id.ServerConfigurationCertificateGroupsDefaultHTTPSGroup)
	getEndpoints  = []byte(`{"UaTypeId":"i=426","RequestHeader":{"RequestHandle":9}}`)
	findServers   = []byte(`{"UaTypeId":"i=420","RequestHeader":{"RequestHandle":9}}`)
	closedAtOnce  = 30 * time.Second
	otherTLSTrust = func(p *testpki.PKI) *ua.TrustListDataType {
		return &ua.TrustListDataType{TrustedCertificates: [][]byte{p.StrangerCert}}
	}
)

// tlsServer is a server that trusts the TLS client certificate of the test PKI.
// FindServers takes until release is closed and tells busy that it began.
type tlsServer struct {
	*Server
	tls           *tls.Config
	https         string
	wss           string
	busy, release chan struct{}
	requests      atomic.Int32
}

func newTLSServer(t *testing.T, mode HTTPSClientAuth, verify func(*Server)) *tlsServer {
	t.Helper()
	p, pki := pushPKI(t), testTLSPKI(t)
	x := &tlsServer{busy: make(chan struct{}, 8), release: make(chan struct{})}
	cfg := pki.ServerConfig()
	cfg.VerifyConnection = func(tls.ConnectionState) error {
		if verify != nil {
			verify(x.Server)
		}
		return nil
	}
	s, err := New(EndPoint("localhost", 0), ListenOn("127.0.0.1:0"), HTTPSEndPoint("localhost", 0), ListenHTTPSOn("127.0.0.1:0"),
		WebSocketEndPoint("localhost", 0), TLSConfig(cfg), EnableUAJSON(), InsecureNoSecurity(), EnableAuthMode(ua.UserTokenTypeAnonymous),
		Certificate(p.ServerCert), PrivateKey(p.ServerKey),
		WithPushManagement(PushManagement{
			TrustList:               &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}},
			HTTPSTrustList:          &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}},
			HTTPSClientCertificates: mode,
		}))
	require.NoError(t, err)
	x.Server = s
	s.RegisterHandler(id.FindServersRequestEncodingDefaultBinary, func(ctx context.Context, _ *uasc.SecureChannel, req ua.Request, _ uint32) (ua.Response, error) {
		x.requests.Add(1)
		x.busy <- struct{}{}
		select {
		case <-x.release:
		case <-ctx.Done():
		}
		return &ua.FindServersResponse{ResponseHeader: &ua.ResponseHeader{Timestamp: time.Now(), RequestHandle: req.Header().RequestHandle}}, nil
	})
	require.NoError(t, s.Start(context.Background()))
	cleanup.Register(t, func() { _ = s.Close() })
	x.tls = pki.ClientConfig()
	x.tls.Certificates = []tls.Certificate{{Certificate: [][]byte{p.ClientCert}, PrivateKey: p.ClientKey}}
	x.https, x.wss = s.hs.ln.Addr().String(), "opc.wss://"+s.wl.Addr().String()
	return x
}

func testTLSPKI(t *testing.T) *testpki.TLSPKI {
	t.Helper()
	pki, err := testpki.TLS()
	require.NoError(t, err)
	return pki
}

// distrust removes the TLS client certificate and waits for what follows.
func (x *tlsServer) distrust(t *testing.T) {
	t.Helper()
	require.NoError(t, x.SetGroupTrustList(context.Background(), tlsGroup, otherTLSTrust(pushPKI(t))))
	x.recheckTLS() // the one that runs already, or this one
}

// httpsConn is an HTTPS connection that is kept.
type httpsConn struct {
	*tls.Conn
	r *bufio.Reader
}

func (x *tlsServer) dialHTTPS(t *testing.T) *httpsConn {
	t.Helper()
	d := &tls.Dialer{Config: x.tls}
	c, err := d.DialContext(t.Context(), "tcp", x.https)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(closedAtOnce)))
	return &httpsConn{Conn: c.(*tls.Conn), r: bufio.NewReader(c)}
}

func (c *httpsConn) send(t *testing.T, body []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://localhost/", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", uasc.HTTPSJSONContentType)
	require.NoError(t, req.Write(c))
}

func (c *httpsConn) status(t *testing.T) int {
	t.Helper()
	resp, err := http.ReadResponse(c.r, nil)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	return resp.StatusCode
}

// requireClosed requires that the peer closes the connection.
func requireClosed(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var ne net.Error
	if errors.As(err, &ne) {
		require.False(t, ne.Timeout(), "not closed")
	}
}

// OPC 10000-12 §7.10.9: connections that a changed trust list of the
// DefaultHttpsGroup does not accept end, once their requests are answered.
func TestRecheckTLS_https(t *testing.T) {
	t.Parallel()
	x := newTLSServer(t, HTTPSClientCertificatesRequire, nil)
	idle, busy, silent := x.dialHTTPS(t), x.dialHTTPS(t), x.dialHTTPS(t)
	idle.send(t, getEndpoints)
	require.Equal(t, http.StatusOK, idle.status(t))
	busy.send(t, findServers)
	<-x.busy
	x.distrust(t)
	_, err := idle.r.ReadByte()
	requireClosed(t, err)
	close(x.release)
	require.Equal(t, http.StatusOK, busy.status(t))
	_, err = busy.r.ReadByte()
	requireClosed(t, err)

	// One that had not sent a request yet.
	silent.send(t, getEndpoints)
	if resp, err := http.ReadResponse(silent.r, nil); err == nil { // else the handshake was refused
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		_ = resp.Body.Close()
	}
	_, err = io.Copy(io.Discard, silent)
	if err != nil {
		requireClosed(t, err)
	}
	require.Empty(t, len(x.busy))
}

// A trust list that still accepts the certificate closes nothing.
func TestRecheckTLS_accepted(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	x := newTLSServer(t, HTTPSClientCertificatesRequire, nil)
	c, ws := x.dialHTTPS(t), x.dialJSON(t)
	use := func() {
		c.send(t, getEndpoints)
		require.Equal(t, http.StatusOK, c.status(t))
		roundTrip(t, ws, string(getEndpoints))
	}
	use()
	require.NoError(t, x.SetGroupTrustList(t.Context(), tlsGroup, &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert, p.StrangerCert}}))
	x.recheckTLS()
	use()
}

// The certificates are of no account with HTTPSClientCertificatesIgnore.
func TestRecheckTLS_ignore(t *testing.T) {
	t.Parallel()
	x := newTLSServer(t, HTTPSClientCertificatesIgnore, nil)
	c, ws := x.dialHTTPS(t), x.dialJSON(t)
	use := func() {
		c.send(t, getEndpoints)
		require.Equal(t, http.StatusOK, c.status(t))
		roundTrip(t, ws, string(getEndpoints))
	}
	use()
	x.distrust(t)
	use()

	// Neither without push management.
	cert, err := x509.ParseCertificate(pushPKI(t).StrangerCert)
	require.NoError(t, err)
	require.NoError(t, (*pushManager)(nil).checkTLSPeer([]*x509.Certificate{cert}))
	require.NoError(t, x.push.checkTLSPeer([]*x509.Certificate{cert}))
}

func (x *tlsServer) dialJSON(t *testing.T) uacp.MessageConn {
	t.Helper()
	c, err := (&uacp.Dialer{TLSConfig: x.tls}).DialWebSocketJSON(t.Context(), x.wss)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close() })
	require.NoError(t, c.SetReadDeadline(time.Now().Add(closedAtOnce)))
	return c
}

func TestRecheckTLS_uajson(t *testing.T) {
	t.Parallel()
	x := newTLSServer(t, HTTPSClientCertificatesRequire, nil)
	idle, busy := x.dialJSON(t), x.dialJSON(t)
	roundTrip(t, idle, string(getEndpoints))
	require.NoError(t, busy.WriteMessage(findServers))
	<-x.busy
	x.distrust(t)
	_, err := idle.ReadMessage(1 << 20)
	requireClosed(t, err)
	close(x.release)
	b, err := busy.ReadMessage(1 << 20)
	require.NoError(t, err)
	require.IsType(t, &ua.FindServersResponse{}, decodeJSONResponse(t, b))
	_, err = busy.ReadMessage(1 << 20)
	requireClosed(t, err)
}

// The list changes after the handshake validated the certificate and before the
// server knows the connection.
func TestRecheckTLS_handshake(t *testing.T) {
	t.Parallel()
	for name, try := range map[string]func(*testing.T, *tlsServer) bool{
		"opc.https": func(t *testing.T, x *tlsServer) bool {
			c := x.dialHTTPS(t)
			c.send(t, findServers)
			resp, err := http.ReadResponse(c.r, nil)
			if err == nil {
				require.Equal(t, http.StatusForbidden, resp.StatusCode)
				_ = resp.Body.Close()
			}
			_, _ = io.Copy(io.Discard, c)
			return err == nil
		},
		"opcua+uajson": func(t *testing.T, x *tlsServer) bool {
			c := x.dialJSON(t)
			_ = c.WriteMessage(findServers)
			_, err := c.ReadMessage(1 << 20)
			requireClosed(t, err)
			return true
		},
		"opc.wss": func(t *testing.T, x *tlsServer) bool {
			c, err := (&uacp.Dialer{TLSConfig: x.tls}).Dial(t.Context(), x.cfg.wss.endpoints[0])
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = c.Close() })
			require.NoError(t, c.SetReadDeadline(time.Now().Add(closedAtOnce)))
			_, err = c.Receive()
			requireClosed(t, err)
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var once sync.Once
			x := newTLSServer(t, HTTPSClientCertificatesRequire, func(s *Server) {
				once.Do(func() {
					require.NoError(t, s.SetGroupTrustList(context.Background(), tlsGroup, otherTLSTrust(pushPKI(t))))
				})
			})
			require.True(t, try(t, x))
			require.Zero(t, x.requests.Load())
		})
	}
}

// A request whose connection has a certificate that is not trusted any longer.
func TestHTTPS_untrustedRequest(t *testing.T) {
	t.Parallel()
	x := newTLSServer(t, HTTPSClientCertificatesVerifyIfGiven, nil)
	cert, err := x509.ParseCertificate(pushPKI(t).StrangerCert)
	require.NoError(t, err)
	for status, certs := range map[int][]*x509.Certificate{http.StatusForbidden: {cert}, http.StatusOK: nil} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewReader(getEndpoints))
		r.Header.Set("Content-Type", uasc.HTTPSJSONContentType)
		r.TLS = &tls.ConnectionState{PeerCertificates: certs}
		w := httptest.NewRecorder()
		x.hs.ServeHTTP(w, r)
		require.Equal(t, status, w.Code)
	}
}

// TestHTTPConns_refuse: a connection with a request is closed after it, or when it
// takes too long.
func TestHTTPConns_refuse(t *testing.T) {
	t.Parallel()
	h := newHTTPConns(8, 0, nil)
	clk := fakeclock.New(time.Unix(1_700_000_000, 0))
	h.clock = clk
	answered, stuck, idle, gone := newStateConn(), newStateConn(), newStateConn(), newStateConn()
	for _, c := range []*stateConn{answered, stuck} {
		h.state(c, http.StateNew)
		h.state(c, http.StateActive)
	}
	h.state(idle, http.StateNew)
	for _, c := range []*stateConn{answered, stuck, idle, gone} {
		h.refuse(c)
	}
	require.True(t, idle.isClosed())
	require.False(t, gone.isClosed(), "not of this server")
	require.False(t, answered.isClosed())
	h.state(answered, http.StateIdle)
	require.True(t, answered.isClosed())
	// The one whose request is not answered goes after refusedDrainTimeout.
	clk.Advance(refusedDrainTimeout - time.Nanosecond)
	require.False(t, stuck.isClosed())
	clk.Advance(time.Nanosecond)
	require.True(t, stuck.isClosed())
	h.recheck()
	require.Empty(t, h.conns)
}

// refusingConn is a MessageConn whose first response waits, and whose second
// request comes when the connection is refused.
type refusingConn struct {
	closedConn
	reads          int
	refused, write chan struct{}
	writing        chan struct{}
	end            chan struct{}
	once           sync.Once
	writes         atomic.Int32
}

func (c *refusingConn) ReadMessage(int64) ([]byte, error) {
	c.reads++
	switch c.reads {
	case 1:
		return getEndpoints, nil
	case 2:
		<-c.refused
		return getEndpoints, nil
	}
	close(c.write) // the second request was read before
	<-c.end
	return nil, io.EOF
}

func (c *refusingConn) WriteMessage([]byte) error {
	c.writes.Add(1)
	close(c.writing)
	<-c.write
	return nil
}

func (c *refusingConn) SetReadDeadline(d time.Time) error {
	if !d.IsZero() && !d.After(time.Now()) {
		c.once.Do(func() { close(c.end) })
	}
	return nil
}
func (c *refusingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *refusingConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }

// A refused opcua+uajson connection takes no more requests.
func TestWSSJSON_refused(t *testing.T) {
	t.Parallel()
	x := newTLSServer(t, HTTPSClientCertificatesVerifyIfGiven, nil)
	c := &refusingConn{refused: make(chan struct{}), write: make(chan struct{}), writing: make(chan struct{}), end: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		x.wj.serve(c)
	}()
	<-c.writing
	x.wj.mu.Lock()
	cc := x.wj.conns[c]
	x.wj.mu.Unlock()
	cc.refuse()
	close(c.refused)
	<-done
	require.Equal(t, int32(1), c.writes.Load())
}
