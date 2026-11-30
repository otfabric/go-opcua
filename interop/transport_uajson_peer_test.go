//go:build interop

// SPDX-License-Identifier: MIT

// Tests in this file cover the UA JSON mappings of the opc.https (Part 6
// §7.4.5, https-uajson) and opc.wss (Part 6 §7.5.2, wss-uajson) transports
// against the UA-.NETStandard adapter, in both directions:
//
//	go-client-to-dotnet-server   go-opcua dials the JSON twins that UA-.NETStandard
//	                             advertises next to its binary endpoints with the
//	                             security mode None (HttpsServiceHost)
//	dotnet-client-to-go-server   the adapter client with --transport-encoding json
//	                             (CONTAINER_CONTRACT.md §9) dials a go-opcua server
//	                             with EnableUAJSON through a transportRecorder, which
//	                             shows that its sessions were those of the JSON mapping
//
// UA-.NETStandard dispatches an HTTPS POST to its JSON decoder only for the
// Content-Type application/opcua+uajson, not for the application/json of
// Part 6 §7.4.2 Table 80 that go-opcua sends; the HTTPS test makes the
// client send the former through an HTTP client of its own. Its client sends
// application/opcua+uajson, which the go-opcua server takes too.

package interop

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// dialJSONTransportClient connects a go-opcua client to the endpoint of the
// UA JSON profile at url, with security None and the test CA trusted for
// TLS. Over HTTPS it authenticates with a user name, as dialTransportClient
// does.
func dialJSONTransportClient(t *testing.T, url, profile string, user bool, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	tlsCfg := &tls.Config{RootCAs: testCAPool(t), MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, url, opcua.TLSConfig(tlsCfg))
	if err != nil {
		t.Fatalf("GetEndpoints(%s): %v", url, err)
	}
	ep, err := opcua.SelectEndpointForTransport(eps, profile, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, nil)
	if err != nil {
		t.Fatalf("%s: no None endpoint of transport %s in %d endpoints: %v", url, profile, len(eps), err)
	}
	ep.EndpointURL = url
	opts = append(opts, opcua.TLSConfig(tlsCfg), opcua.DialTimeout(dialTimeout), opcua.RequestTimeout(10*time.Second))
	if user {
		opts = append(opts, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), opcua.AuthUsername("test-user", "test-password"))
	} else {
		opts = append(opts, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), opcua.AuthAnonymous())
	}
	c, err := opcua.NewClient(url, append([]opcua.Option{opcua.InsecureNoSecurity()}, opts...)...)
	if err != nil {
		t.Fatalf("NewClient(%s, opcua.InsecureNoSecurity()): %v", url, err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel2()
	if err := c.Connect(ctx2); err != nil {
		t.Fatalf("Connect(%s, %s): %v", url, profile, err)
	}
	cleanup.Register(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})
	return c
}

// TestDotnetServer_Transport_WSSJSON: go-opcua client → dotnet server over
// opc.wss with the sub-protocol opcua+uajson.
func TestDotnetServer_Transport_WSSJSON(t *testing.T) {
	h := startDotnetTransportServer(t)
	exerciseTransport(t, dialJSONTransportClient(t, h.wss, ua.TransportProfileWSSJSON, false))
}

// TestDotnetServer_Transport_HTTPSJSON: go-opcua client → dotnet server over
// opc.https with JSON bodies; Publish is a long-polled POST.
func TestDotnetServer_Transport_HTTPSJSON(t *testing.T) {
	h := startDotnetTransportServer(t)
	// UA-.NETStandard takes JSON over HTTPS only as application/opcua+uajson.
	exerciseTransport(t, dialJSONTransportClient(t, h.https, ua.TransportProfileHTTPSJSON, true,
		opcua.HTTPSJSONContentType(uasc.HTTPSJSONContentTypeLegacy)))
}

// goJSONServer is a go-opcua server with the JSON mappings, whose opc.https
// and opc.wss listeners are behind a recorder each.
type goJSONServer struct {
	tcp        string
	https, wss *transportRecorder
	sessions   activations
}

func (s *goJSONServer) url(scheme string, r *transportRecorder) string {
	return fmt.Sprintf("%s://localhost:%d%s", scheme, r.port(), endpointPath)
}

// startGoJSONServer starts the interop go-opcua server with opc.https and
// opc.wss endpoints that serve UA JSON too. Its application and TLS
// certificate is the go-server identity of the test PKI, and it offers None and
// Basic256Sha256 with Sign.
func startGoJSONServer(t *testing.T) *goJSONServer {
	t.Helper()
	pki := pkiDir(t)
	cert, err := tls.LoadX509KeyPair(filepath.Join(pki, "go-server", "cert.crt"), filepath.Join(pki, "go-server", "cert.key"))
	if err != nil {
		capabilityUnavailable(t, "go-server TLS identity: %v", err)
	}
	h := &goJSONServer{https: newTransportRecorder(t), wss: newTransportRecorder(t)}
	_, s := startGoServerWithOptions(t,
		server.Certificate(loadGoServerCert(t)),
		server.PrivateKey(loadGoServerKey(t)),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign),
		server.WithClientTrustList(testCATrustList(t)),
		server.EnableUAJSON(),
		server.HTTPSEndPoint("host.docker.internal", h.https.port()),
		server.ListenHTTPSOn("0.0.0.0:0"),
		server.WebSocketEndPoint("host.docker.internal", h.wss.port()),
		server.ListenWebSocketOn("0.0.0.0:0"),
		server.TLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}),
		server.WithSessionObserver(&h.sessions),
	)
	h.tcp = fmt.Sprintf("opc.tcp://localhost:%d%s", s.Port(), endpointPath)
	h.https.serve(t, s.HTTPSAddr(), cert, testCAPool(t), "host.docker.internal")
	h.wss.serve(t, s.WebSocketAddr(), cert, testCAPool(t), "host.docker.internal")
	return h
}

// readInt32 is the value of a node of the server, read over opc.tcp.
func (s *goJSONServer) readInt32(t *testing.T, name string) int32 {
	t.Helper()
	c := dialClient(t, s.tcp)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ns, err := c.FindNamespace(ctx, interopNamespaceURI)
	if err != nil {
		t.Fatalf("FindNamespace: %v", err)
	}
	dv, err := c.ReadValue(ctx, ua.NewStringNodeID(ns, name))
	if err != nil {
		t.Fatalf("Read %s: %v", name, err)
	}
	v, ok := dv.Value.Value().(int32)
	if !ok {
		t.Fatalf("Read %s: %v, want an Int32", name, dv.Value.Value())
	}
	s.sessions.take()
	return v
}

// dotnetClientOverJSON reads, writes, calls a Method and subscribes with the
// dotnet client, run by run over a JSON mapping; check follows each run. The
// value written is value.
func dotnetClientOverJSON(t *testing.T, s *goJSONServer, value int32, run func(subcmd string, args ...string) adapterResult, check func()) {
	t.Helper()
	node := func(name string) string { return "nsu=" + interopNamespaceURI + ";s=" + name }

	for _, tc := range []struct {
		name string
		want any
	}{
		{"Scalar.Int32", -123456789.0},
		{"Scalar.Int64", "-1234567890123456789"}, // CONTAINER_CONTRACT.md §7
		{"Scalar.Boolean", true},
		{"Scalar.String", "OPC UA \u2013 \u517c\u5bb9\u6027 \u2013 \u0394"},
	} {
		r := run("read", "--node", node(tc.name))
		check()
		var items []struct {
			StatusCode statusCodeObj `json:"statusCode"`
			Value      any           `json:"value"`
		}
		if err := json.Unmarshal(r.Results, &items); err != nil || len(items) != 1 {
			t.Fatalf("read %s: %v: %s", tc.name, err, r.Results)
		}
		if items[0].StatusCode.Code != 0 || items[0].Value != tc.want {
			t.Errorf("read %s = %v (%s), want %v", tc.name, items[0].Value, items[0].StatusCode, tc.want)
		}
	}

	run("write", "--node", node("Access.ReadWrite"), "--type", "Int32", "--value", fmt.Sprint(value))
	check()
	if got := s.readInt32(t, "Access.ReadWrite"); got != value {
		t.Errorf("Access.ReadWrite = %d after the write of %d", got, value)
	}

	r := run("call", "--object", node("Methods"), "--method", node("Methods.Add"), "--input", "Int32:10", "--input", "Int32:20")
	check()
	var calls []struct {
		StatusCode      statusCodeObj `json:"statusCode"`
		OutputArguments []any         `json:"outputArguments"`
	}
	if err := json.Unmarshal(r.Results, &calls); err != nil || len(calls) != 1 {
		t.Fatalf("call results: %v: %s", err, r.Results)
	}
	if c := calls[0]; c.StatusCode.Code != 0 || len(c.OutputArguments) != 1 || c.OutputArguments[0] != 30.0 {
		t.Errorf("Methods.Add(10, 20): %s, want 30", r.Results)
	}

	r = run("subscribe", "--node", node("Dynamic.Counter"),
		"--notifications", "3",
		"--publishing-interval-ms", "200",
		"--sampling-interval-ms", "100",
		"--timeout-ms", "15000")
	check()
	var subs []struct {
		Notifications json.RawMessage `json:"notifications"`
	}
	if err := json.Unmarshal(r.Results, &subs); err != nil || len(subs) != 1 {
		t.Fatalf("subscribe results: %v: %s", err, r.Results)
	}
	vals := dotnetParseNotificationValues(t, subs[0].Notifications)
	if len(vals) < 3 {
		t.Fatalf("subscribe: notifications %v, want 3", vals)
	}
	for i := 1; i < len(vals); i++ {
		if vals[i] <= vals[i-1] {
			t.Errorf("subscribe: notifications %v of a counter", vals)
		}
	}
}

// TestGoServer_DotnetClient_Transport_WSSJSON: dotnet client → go-opcua
// server over opc.wss with the sub-protocol opcua+uajson. It has no secure
// channel (Part 6 §7.5.2): TLS, with the security policy None.
func TestGoServer_DotnetClient_Transport_WSSJSON(t *testing.T) {
	requireDotnetImage(t)
	requireAdapterClientFeature(t, dotnetEnv, defaultDotnetImage, "transport-wss-json")
	t.Run("coverage/transport.wss-uajson/dotnet-client-to-go-server", func(t *testing.T) {
		s := startGoJSONServer(t)
		dotnetClientOverJSON(t, s, 6601,
			func(subcmd string, args ...string) adapterResult {
				return runDotnetTransportClient(t, s.url("opc.wss", s.wss), subcmd, append(args, "--transport-encoding", "json")...)
			},
			func() { s.wss.checkWSSJSON(t, &s.sessions) })
	})
}

// TestGoServer_DotnetClient_Transport_HTTPSJSON: dotnet client → go-opcua
// server over opc.https with JSON bodies: with the security policy None, and
// with Basic256Sha256, whose mode is Sign there (Part 6 §7.4.1): TLS, and the
// applications authenticated with CreateSession and ActivateSession.
//
// Peer deviation: after CreateSession, Session.FindMatchingDescription of
// UA-.NETStandard 2.0.2 looks for the endpoint of the channel among the
// ServerEndpoints without its TransportProfileUri, and UpdateDescription takes
// over the one of the first match, https-uabinary: "A Client shall compare
// only the EndpointDescriptions that match the transportProfileUri of the
// current SecureChannel" (Part 4 §5.7.2.2). The rest of the session is binary.
// The test asserts that, so it fails with a release that keeps to JSON: use
// checkHTTPSJSON then.
func TestGoServer_DotnetClient_Transport_HTTPSJSON(t *testing.T) {
	requireDotnetImage(t)
	requireAdapterClientFeature(t, dotnetEnv, defaultDotnetImage, "transport-https-json")
	t.Run("coverage/transport.https-uajson/dotnet-client-to-go-server", func(t *testing.T) {
		s := startGoJSONServer(t)
		endpoint := s.url("opc.https", s.https)
		t.Run("None", func(t *testing.T) {
			dotnetClientOverJSON(t, s, 6602,
				func(subcmd string, args ...string) adapterResult {
					return runDotnetTransportClient(t, endpoint, subcmd, append(args, "--transport-encoding", "json")...)
				},
				func() {
					s.https.checkHTTPSJSONCreateSession(t, &s.sessions, uasc.HTTPSJSONContentTypeLegacy, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone)
				})
		})
		t.Run("Basic256Sha256", func(t *testing.T) {
			dotnetClientOverJSON(t, s, 6603,
				func(subcmd string, args ...string) adapterResult {
					r := runSecureAdapterClient(t, dotnetEnv, defaultDotnetImage, "dotnet-client", endpoint, subcmd,
						"Basic256Sha256", "Sign", append(args, "--transport-encoding", "json")...)
					if !r.Success {
						t.Fatalf("dotnet client %s %s: %s %s", subcmd, endpoint, r.ServiceResult, r.Error)
					}
					return r
				},
				func() {
					s.https.checkHTTPSJSONCreateSession(t, &s.sessions, uasc.HTTPSJSONContentTypeLegacy, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
				})
		})
		if !t.Failed() {
			t.Skip("UA-.NETStandard 2.0.2 deviation: only the CreateSession is JSON, the rest of the session is https-uabinary")
		}
	})
}
