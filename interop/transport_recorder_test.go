// SPDX-License-Identifier: MIT

package interop

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// transportExchange is an HTTP request and its response (Part 6 §7.4.2), or
// the handshake of a WebSocket (§7.5.2).
type transportExchange struct {
	status int
	// request and response are the media types of a POST.
	request, response string
	// policy is the OPCUA-SecurityPolicy header.
	policy string
	// service is the DataTypeEncoding id of the request in a binary body.
	service uint16
	// protocol is the sub-protocol the server chose for a WebSocket.
	protocol string
}

// transportRecorder is a TLS proxy in front of the opc.https or opc.wss
// listener of a server that records what it forwards: which mapping a client
// really used, as the server answered it.
type transportRecorder struct {
	ln net.Listener

	mu        sync.Mutex
	exchanges []transportExchange
}

func newTransportRecorder(t *testing.T) *transportRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", ":0") // a container reaches it as host.docker.internal
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cleanup.Register(t, func() { _ = ln.Close() })
	return &transportRecorder{ln: ln}
}

func (r *transportRecorder) port() int { return r.ln.Addr().(*net.TCPAddr).Port }

// take returns what was recorded since the last take.
func (r *transportRecorder) take() []transportExchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.exchanges
	r.exchanges = nil
	return e
}

type transportExchangeKey struct{}

// serve forwards to the listener at backend, whose certificate is the one of
// the recorder: cert, with the DNS name name and issued by one of roots.
func (r *transportRecorder) serve(t *testing.T, backend net.Addr, cert tls.Certificate, roots *x509.CertPool, name string) {
	t.Helper()
	target := &url.URL{Scheme: "https", Host: fmt.Sprintf("127.0.0.1:%d", backend.(*net.TCPAddr).Port)}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12}}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
		},
		Transport: tr,
		ErrorLog:  log.New(io.Discard, "", 0),
		ModifyResponse: func(resp *http.Response) error {
			e := *resp.Request.Context().Value(transportExchangeKey{}).(*transportExchange)
			e.status = resp.StatusCode
			e.response, _, _ = mime.ParseMediaType(resp.Header.Get("Content-Type"))
			e.protocol = resp.Header.Get("Sec-WebSocket-Protocol")
			r.mu.Lock()
			defer r.mu.Unlock()
			r.exchanges = append(r.exchanges, e)
			return nil
		},
	}
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		// HTTP/1.1, as the listeners of the server: a WebSocket is upgraded from it.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			e := &transportExchange{policy: req.Header.Get(uasc.HTTPSSecurityPolicyHeader)}
			if req.Method == http.MethodPost {
				body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<24))
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
				e.request, _, _ = mime.ParseMediaType(req.Header.Get("Content-Type"))
				// The NodeId of the encoding, of two-four bytes (Part 6 §5.2.2.9).
				if len(body) >= 4 && body[0] == 1 && body[1] == 0 {
					e.service = binary.LittleEndian.Uint16(body[2:])
				}
			}
			proxy.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), transportExchangeKey{}, e)))
		}),
	}
	go func() { _ = srv.ServeTLS(r.ln, "", "") }()
	cleanup.Register(t, func() {
		_ = srv.Close()
		tr.CloseIdleConnections()
	})
}

// checkHTTPSJSON: since the last take one session was activated, with the
// policy and mode, and its requests were JSON messages of the media type
// (Part 6 §7.4.5), answered alike. A binary request is a GetEndpoints.
func (r *transportRecorder) checkHTTPSJSON(t *testing.T, sessions *activations, mediaType, policy string, mode ua.MessageSecurityMode) {
	t.Helper()
	checkJSONSession(t, sessions, policy, mode)
	posts := 0
	for _, e := range r.take() {
		switch {
		case e.status != http.StatusOK || e.response != e.request:
			t.Errorf("a request of %s was answered %d with %s", e.request, e.status, e.response)
		case e.request == mediaType:
			posts++
			// Without the header the policy is None (Part 6 §7.4.1).
			if e.policy != policy && (e.policy != "" || policy != ua.SecurityPolicyURINone) {
				t.Errorf("a JSON request with the security policy %q, want %q", e.policy, policy)
			}
		case e.service != id.GetEndpointsRequestEncodingDefaultBinary:
			t.Errorf("a request of %s, encoding i=%d, want JSON", e.request, e.service)
		}
	}
	// CreateSession, ActivateSession, at least one service, CloseSession.
	if posts < 4 {
		t.Errorf("%d JSON requests, want at least 4", posts)
	}
}

// checkHTTPSJSONCreateSession: since the last take one session was activated,
// with the policy and mode, whose CreateSession alone was a JSON message. The
// requests after it are binary ones, to the same URL.
func (r *transportRecorder) checkHTTPSJSONCreateSession(t *testing.T, sessions *activations, mediaType, policy string, mode ua.MessageSecurityMode) {
	t.Helper()
	checkJSONSession(t, sessions, policy, mode)
	var requests []string
	var services []uint16
	for _, e := range r.take() {
		if e.status != http.StatusOK || e.response != e.request {
			t.Errorf("a request of %s was answered %d with %s", e.request, e.status, e.response)
		}
		if e.service == id.GetEndpointsRequestEncodingDefaultBinary {
			continue
		}
		// Without the header the policy is None (Part 6 §7.4.1).
		if e.policy != policy && (e.policy != "" || policy != ua.SecurityPolicyURINone) {
			t.Errorf("a request with the security policy %q, want %q", e.policy, policy)
		}
		requests, services = append(requests, e.request), append(services, e.service)
	}
	if len(requests) < 4 || requests[0] != mediaType ||
		slices.ContainsFunc(requests[1:], func(m string) bool { return m != uasc.HTTPSContentType }) ||
		services[1] != id.ActivateSessionRequestEncodingDefaultBinary ||
		!slices.Contains(services, uint16(id.CloseSessionRequestEncodingDefaultBinary)) {
		t.Errorf("requests %v with the encodings %v, want the CreateSession alone in %s", requests, services, mediaType)
	}
}

// checkWSSJSON: since the last take one session was activated, over the
// sub-protocol opcua+uajson.
func (r *transportRecorder) checkWSSJSON(t *testing.T, sessions *activations) {
	t.Helper()
	// With opcua+uacp the session has the secure channel of a connection.
	checkJSONSession(t, sessions, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone)
	upgrades := 0
	for _, e := range r.take() {
		switch {
		case e.status != http.StatusSwitchingProtocols:
			t.Errorf("a WebSocket handshake was answered %d", e.status)
		case e.protocol == uacp.WebSocketJSONSubprotocol:
			upgrades++
		case e.protocol != uacp.WebSocketSubprotocol:
			t.Errorf("a WebSocket with the sub-protocol %q", e.protocol)
		}
	}
	if upgrades == 0 {
		t.Errorf("no WebSocket with the sub-protocol %s", uacp.WebSocketJSONSubprotocol)
	}
}

// checkJSONSession: since the last take one session was activated, without
// a secure conversation.
func checkJSONSession(t *testing.T, sessions *activations, policy string, mode ua.MessageSecurityMode) {
	t.Helper()
	got := sessions.take()
	if len(got) != 1 {
		t.Fatalf("%d sessions were activated, want 1", len(got))
	}
	if s := got[0]; s.RemoteAddr != nil || s.SecurityPolicyURI != policy || s.SecurityMode != mode {
		t.Errorf("a session of %v with %s %v, want none with a connection, %s %v", s.RemoteAddr, s.SecurityPolicyURI, s.SecurityMode, policy, mode)
	}
}

// TestTransportRecorder: the recorder with a go-opcua client in process. The
// peer client is in transport_uajson_peer_test.go.
func TestTransportRecorder(t *testing.T) {
	p, err := testpki.Get()
	require.NoError(t, err)
	tp, err := testpki.TLS()
	require.NoError(t, err)
	var sessions activations
	https, wss := newTransportRecorder(t), newTransportRecorder(t)
	s, err := server.New(
		server.ListenOn("127.0.0.1:0"),
		server.EndPoint("localhost", 0),
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign),
		server.WithClientCertificateTrustList(p.ClientCert), // the client of session
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.TLSConfig(tp.ServerConfig()),
		server.EnableUAJSON(),
		server.HTTPSEndPoint("localhost", https.port()),
		server.ListenHTTPSOn("127.0.0.1:0"),
		server.WebSocketEndPoint("localhost", wss.port()),
		server.ListenWebSocketOn("0.0.0.0:0"), // any host in the EndpointUrl of the Hello
		server.WithSessionObserver(&sessions),
	)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	cleanup.Register(t, cancel)
	require.NoError(t, s.Start(ctx))
	cleanup.Register(t, func() { _ = s.Close() })
	https.serve(t, s.HTTPSAddr(), tp.Server, tp.Roots, "localhost")
	wss.serve(t, s.WebSocketAddr(), tp.Server, tp.Roots, "localhost")
	httpsURL, wssURL := fmt.Sprintf("opc.https://localhost:%d", https.port()), fmt.Sprintf("opc.wss://localhost:%d", wss.port())

	// session runs a session over the profile at endpoint.
	session := func(t *testing.T, endpoint, profile, policy string, opts ...opcua.Option) {
		t.Helper()
		tlsConfig := opcua.TLSConfig(tp.ClientConfig())
		eps, err := opcua.GetEndpoints(ctx, endpoint, tlsConfig)
		require.NoError(t, err)
		i := slices.IndexFunc(eps, func(e *ua.EndpointDescription) bool {
			return e.TransportProfileURI == profile && e.SecurityPolicyURI == policy
		})
		require.GreaterOrEqual(t, i, 0)
		require.Equal(t, endpoint, eps[i].EndpointURL)
		c, err := opcua.NewClient(endpoint, append([]opcua.Option{opcua.InsecureNoSecurity(), tlsConfig,
			opcua.SecurityFromEndpoint(eps[i], ua.UserTokenTypeAnonymous)}, opts...)...)
		require.NoError(t, err)
		require.NoError(t, c.Connect(ctx))
		_, err = c.ReadValue(ctx, ua.NewNumericNodeID(0, id.ServerServerStatusState))
		require.NoError(t, err)
		require.NoError(t, c.Close(ctx))
	}
	legacy := opcua.HTTPSJSONContentType(uasc.HTTPSJSONContentTypeLegacy)

	t.Run("https", func(t *testing.T) {
		session(t, httpsURL, ua.TransportProfileHTTPSJSON, ua.SecurityPolicyURINone, legacy)
		https.checkHTTPSJSON(t, &sessions, uasc.HTTPSJSONContentTypeLegacy, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone)
		session(t, httpsURL, ua.TransportProfileHTTPSJSON, ua.SecurityPolicyURIBasic256Sha256, legacy,
			opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509))
		https.checkHTTPSJSON(t, &sessions, uasc.HTTPSJSONContentTypeLegacy, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
	})
	t.Run("wss", func(t *testing.T) {
		session(t, wssURL, ua.TransportProfileWSSJSON, ua.SecurityPolicyURINone)
		wss.checkWSSJSON(t, &sessions)
	})
	t.Run("binary", func(t *testing.T) {
		// The session of a binary mapping is not one of a JSON mapping.
		session(t, httpsURL, ua.TransportProfileHTTPS, ua.SecurityPolicyURINone)
		require.Len(t, sessions.take(), 1)
		binaries := slices.DeleteFunc(https.take(), func(e transportExchange) bool {
			return e.service == id.GetEndpointsRequestEncodingDefaultBinary
		})
		require.GreaterOrEqual(t, len(binaries), 4)
		for _, e := range binaries {
			require.Equal(t, uasc.HTTPSContentType, e.request)
			require.NotZero(t, e.service)
		}
		session(t, wssURL, ua.TransportProfileWSS, ua.SecurityPolicyURINone)
		got := sessions.take()
		require.Len(t, got, 1)
		require.NotNil(t, got[0].RemoteAddr)
		for _, e := range wss.take() {
			require.Equal(t, uacp.WebSocketSubprotocol, e.protocol)
		}
	})
}
