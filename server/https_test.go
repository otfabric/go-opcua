// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

func TestTransportConfig(t *testing.T) {
	var tc transportConfig
	addr, err := tc.bindAddr()
	require.NoError(t, err)
	require.Empty(t, addr, "no endpoints, no listener")

	tc.endpoints = []string{"opc.https://host"}
	addr, err = tc.bindAddr()
	require.NoError(t, err)
	require.Equal(t, "host:443", addr)

	tc.listen = "0.0.0.0:1"
	addr, err = tc.bindAddr()
	require.NoError(t, err)
	require.Equal(t, "0.0.0.0:1", addr)

	bad := transportConfig{endpoints: []string{"%zz://h"}}
	_, err = bad.bindAddr()
	require.ErrorIs(t, err, errors.ErrInvalidEndpoint)

	tc = transportConfig{endpoints: []string{"opc.wss://h:0", "opc.wss://h:7"}}
	tc.applyPort(&net.UnixAddr{Name: "x"})
	require.Equal(t, "opc.wss://h:0", tc.endpoints[0], "only a TCP address has a port")
	tc.applyPort(&net.TCPAddr{Port: 4843})
	require.Equal(t, []string{"opc.wss://h:4843", "opc.wss://h:7"}, tc.endpoints)
}

func TestTransportTLS(t *testing.T) {
	var cfg serverConfig
	_, err := cfg.transportTLS()
	require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig)

	cfg.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS10}
	tc, err := cfg.transportTLS()
	require.NoError(t, err)
	require.Equal(t, uint16(tls.VersionTLS12), tc.MinVersion)
	require.Equal(t, uint16(tls.VersionTLS10), cfg.tlsConfig.MinVersion, "the caller's config is not changed")

	_, err = New(InsecureNoSecurity(), EndPoint("localhost", 0), HTTPSEndPoint("localhost", 0))
	require.NoError(t, err)
	s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0), ListenOn("127.0.0.1:0"), HTTPSEndPoint("localhost", 0))
	require.NoError(t, err)
	require.ErrorIs(t, s.Start(context.Background()), errors.ErrInvalidSecurityConfig, "no certificate for TLS")
	require.NoError(t, s.Close())
	for _, opt := range []Option{HTTPSEndPoint("%zz", 0), WebSocketEndPoint("%zz", 0)} {
		s, err = New(InsecureNoSecurity(), EndPoint("localhost", 0), ListenOn("127.0.0.1:0"), opt, TLSConfig(&tls.Config{}))
		require.NoError(t, err)
		require.ErrorIs(t, s.Start(context.Background()), errors.ErrInvalidEndpoint)
		require.NoError(t, s.Close())
	}
}

func TestRequestHandleOf(t *testing.T) {
	require.Equal(t, uint32(0), requestHandleOf(&ua.ReadResponse{}))
	require.Equal(t, uint32(5), requestHandleOf(&ua.ReadResponse{ResponseHeader: &ua.ResponseHeader{RequestHandle: 5}}))
}

// startHTTPSServer starts a server with an HTTPS endpoint and returns it with
// the base URL to post to.
func startHTTPSServer(tb testing.TB) (*Server, string, *http.Client) {
	tb.Helper()
	pki, err := testpki.TLS()
	require.NoError(tb, err)
	s, err := New(
		EndPoint("localhost", 0),
		ListenOn("127.0.0.1:0"),
		HTTPSEndPoint("localhost", 0),
		ListenHTTPSOn("127.0.0.1:0"),
		TLSConfig(pki.ServerConfig()),
		InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	require.NoError(tb, err)
	require.NoError(tb, s.Start(context.Background()))
	cleanup.Register(tb, func() { _ = s.Close() })
	c := uasc.NewHTTPSClient(pki.ClientConfig())
	cleanup.Register(tb, c.CloseIdleConnections)
	return s, "https://" + s.hs.ln.Addr().String() + "/", c
}

// postBody posts body and returns the HTTP status.
func postBody(tb testing.TB, c *http.Client, url string, body []byte) int {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	require.NoError(tb, err)
	req.Header.Set("Content-Type", uasc.HTTPSContentType)
	resp, err := c.Do(req)
	require.NoError(tb, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestHTTPSResponseNoSniff(t *testing.T) {
	_, url, c := startHTTPSServer(t)
	body, err := uasc.EncodeServiceMessage(&ua.ReadRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", uasc.HTTPSContentType)
	resp, err := c.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, uasc.HTTPSContentType, resp.Header.Get("Content-Type"))
}

func TestHTTPSServerClosing(t *testing.T) {
	s, url, c := startHTTPSServer(t)

	// A request without a session is answered at once with a fault.
	body, err := uasc.EncodeServiceMessage(&ua.ReadRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, postBody(t, c, url, body))

	ch := s.hs.vc.channels[ua.SecurityPolicyURINone]
	require.NotNil(t, ch)

	// A request whose client went away gives no response.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Nil(t, s.hs.handle(ctx, "", body, false))

	require.NoError(t, s.Close())
	require.Nil(t, s.hs.handle(context.Background(), "", body, false), "the server has closed")

	rec := &recorder{header: http.Header{}}
	s.hs.ServeHTTP(rec, &http.Request{Method: http.MethodPost})
	require.Equal(t, http.StatusServiceUnavailable, rec.status)
}

// recorder is a minimal http.ResponseWriter.
type recorder struct {
	header http.Header
	status int
	body   strings.Builder
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *recorder) WriteHeader(code int)        { r.status = code }

// FuzzHTTPSBody posts arbitrary request bodies. The server must answer each
// with an HTTP response and stay healthy.
func FuzzHTTPSBody(f *testing.F) {
	_, url, c := startHTTPSServer(f)
	for _, req := range []any{
		&ua.ReadRequest{RequestHeader: &ua.RequestHeader{}},
		&ua.GetEndpointsRequest{RequestHeader: &ua.RequestHeader{}},
		&ua.CreateSessionRequest{RequestHeader: &ua.RequestHeader{}},
		&ua.PublishRequest{RequestHeader: &ua.RequestHeader{}},
		&ua.ReadResponse{ResponseHeader: &ua.ResponseHeader{}},
	} {
		b, err := uasc.EncodeServiceMessage(req)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0x77, 0x02})
	f.Fuzz(func(t *testing.T, body []byte) {
		status := postBody(t, c, url, body)
		require.Contains(t, []int{http.StatusOK, http.StatusRequestEntityTooLarge}, status)
	})
}

// TestHTTPSModes: "The SecurityMode is set to Sign unless the SecurityPolicy is
// None; in this case the SecurityMode shall be set to None" (Part 6 §7.4.1). A
// policy is offered if it is enabled with that mode: one with SignAndEncrypt
// alone does not become one with Sign.
func TestHTTPSModes(t *testing.T) {
	const a, b, e = ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.SecurityPolicyURIECCNistP256AesGcm
	none, sign, encrypt := ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	for name, tc := range map[string]struct {
		enabled []security
		want    map[string]ua.MessageSecurityMode
	}{
		"not configured":   {nil, map[string]ua.MessageSecurityMode{ua.SecurityPolicyURINone: none}},
		"None":             {[]security{{ua.SecurityPolicyURINone, none}}, map[string]ua.MessageSecurityMode{ua.SecurityPolicyURINone: none}},
		"None, other mode": {[]security{{ua.SecurityPolicyURINone, sign}}, map[string]ua.MessageSecurityMode{}},
		"Sign":             {[]security{{a, sign}}, map[string]ua.MessageSecurityMode{a: sign}},
		"SignAndEncrypt":   {[]security{{a, encrypt}}, map[string]ua.MessageSecurityMode{}},
		"all": {[]security{{a, encrypt}, {ua.SecurityPolicyURINone, none}, {a, sign}, {b, encrypt}, {e, encrypt}},
			map[string]ua.MessageSecurityMode{ua.SecurityPolicyURINone: none, a: sign}},
		"Sign and SignAndEncrypt": {[]security{{a, encrypt}, {a, sign}}, map[string]ua.MessageSecurityMode{a: sign}},
		"None and SignAndEncrypt": {[]security{{ua.SecurityPolicyURINone, none}, {a, encrypt}}, map[string]ua.MessageSecurityMode{ua.SecurityPolicyURINone: none}},
	} {
		s := newTestServer()
		s.cfg.enabledSec = tc.enabled
		require.Equal(t, tc.want, s.httpsModes(), name)
	}
}

// TestHTTPSModesConfig: a server whose policies cannot be offered over opc.https
// does not start, and says what to configure. One policy that cannot be is left
// out with a warning, wherever the listener comes from.
func TestHTTPSModesConfig(t *testing.T) {
	const b256, p256, gcm = ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIECCNistP256, ua.SecurityPolicyURIECCNistP256AesGcm
	none, sign, encrypt := ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	pki, err := testpki.TLS()
	require.NoError(t, err)
	app, err := testpki.Get()
	require.NoError(t, err)
	https := []Option{HTTPSEndPoint("localhost", 0), ListenHTTPSOn("127.0.0.1:0")}
	// A server with opc.wss alone and an address to listen on for opc.https.
	listenOnly := []Option{WebSocketEndPoint("localhost", 0), ListenWebSocketOn("127.0.0.1:0"), ListenHTTPSOn("127.0.0.1:0")}
	for _, tc := range []struct {
		name   string
		listen []Option
		sec    []security
		where  string   // in the error, "" for none
		warn   []string // the policies left out
		offers map[string]ua.MessageSecurityMode
	}{
		{"SignAndEncrypt alone", https, []security{{b256, encrypt}}, "opc.https://localhost:0", nil, nil},
		{"two SignAndEncrypt alone", https, []security{{b256, encrypt}, {p256, encrypt}}, "opc.https://localhost:0", nil, nil},
		{"secure conversation alone", https, []security{{gcm, sign}, {gcm, encrypt}}, "opc.https://localhost:0", nil, nil},
		{"SignAndEncrypt alone, listener alone", listenOnly, []security{{b256, encrypt}}, "127.0.0.1:0", nil, nil},
		{"UA JSON", append([]Option{EnableUAJSON()}, https...), []security{{b256, encrypt}}, "opc.https://localhost:0", nil, nil},
		{"mixed", https, []security{{b256, encrypt}, {p256, sign}}, "", []string{b256}, map[string]ua.MessageSecurityMode{p256: sign}},
		{"None and SignAndEncrypt", https, []security{{ua.SecurityPolicyURINone, none}, {b256, encrypt}}, "", []string{b256}, map[string]ua.MessageSecurityMode{ua.SecurityPolicyURINone: none}},
		{"Sign and SignAndEncrypt", https, []security{{b256, encrypt}, {b256, sign}}, "", nil, map[string]ua.MessageSecurityMode{b256: sign}},
		{"Sign", https, []security{{b256, sign}}, "", nil, map[string]ua.MessageSecurityMode{b256: sign}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			opts := append([]Option{
				EndPoint("localhost", 0), ListenOn("127.0.0.1:0"),
				TLSConfig(pki.ServerConfig()), ApplicationIdentity(app.ServerCert, app.ServerKey),
				ApplicationIdentity(app.ECC.Server[testpki.CurveP256].Cert, app.ECC.Server[testpki.CurveP256].Key),
				EnableAuthMode(ua.UserTokenTypeAnonymous),
				SetLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))),
			}, tc.listen...)
			for _, sec := range tc.sec {
				if sec.secPolicy == ua.SecurityPolicyURINone {
					opts = append(opts, InsecureNoSecurity())
					continue
				}
				opts = append(opts, EnableSecurity(sec.secPolicy, sec.secMode))
			}
			s, err := New(opts...)
			require.NoError(t, err)
			err = s.Start(context.Background())
			require.NoError(t, s.Close())
			if tc.where != "" {
				require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig)
				for _, want := range []string{tc.where, "EnableSecurity(policy, ua.MessageSecurityModeSign)", "opc.tcp", "opc.wss"} {
					require.ErrorContains(t, err, want)
				}
				return
			}
			require.NoError(t, err)
			var warned []string
			for line := range strings.Lines(logs.String()) {
				if strings.Contains(line, "SignAndEncrypt alone") {
					require.Contains(t, line, "opc.https://localhost:")
					for _, p := range []string{b256, p256, gcm} {
						if strings.Contains(line, "policy="+p+" ") {
							warned = append(warned, p)
						}
					}
				}
			}
			require.Equal(t, tc.warn, warned, logs.String())
			offers := map[string]ua.MessageSecurityMode{}
			for _, ep := range s.Endpoints() {
				if ep.TransportProfileURI == ua.TransportProfileHTTPS {
					offers[ep.SecurityPolicyURI] = ep.SecurityMode
				}
			}
			require.Equal(t, tc.offers, offers)
		})
	}
}

// TestSecurityOf: TLS is a property of the virtual channels of the server alone,
// as long as they are open, and it is not one of the mode.
func TestSecurityOf(t *testing.T) {
	const a, b = ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes128Sha256RsaOaep
	none, sign, encrypt := ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	s := newTestServer()
	s.cfg.enabledSec = []security{{ua.SecurityPolicyURINone, none}, {a, sign}, {a, encrypt}, {b, sign}}
	v := newVirtualChannels(s, s.httpsModes())
	want := map[string]channelsec.Security{
		ua.SecurityPolicyURINone: {Mode: none, TransportConfidentiality: true, TransportIntegrity: true},
		a:                        {Mode: sign, TransportConfidentiality: true, TransportIntegrity: true, ApplicationAuthenticated: true, EncryptionEnabled: true},
		b:                        {Mode: sign, TransportConfidentiality: true, TransportIntegrity: true, ApplicationAuthenticated: true},
	}
	require.Len(t, v.channels, len(want))
	for policy, sec := range want {
		require.Equal(t, sec, s.securityOf(v.channels[policy].sc), policy)
		require.Equal(t, policy == a, sec.Encrypted(), policy)
	}
	v.close()
	for policy, sec := range want {
		require.Equal(t, channelsec.Message(sec.Mode), s.securityOf(v.channels[policy].sc), policy)
	}
	require.Equal(t, channelsec.Message(none), s.securityOf(nil))
}
