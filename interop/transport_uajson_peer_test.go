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
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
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
//
// The UA-.NETStandard 2.0.3 server gives every opcua+uajson WebSocket a
// SecureChannel of its own and rejects a request of a session that arrives
// on another WebSocket than the one the session was activated on
// (OPCFoundation/UA-.NETStandard#5293). Part 4 §5.7.3.1 ties a session to a
// SecureChannel until an ActivateSession moves it; Part 6 §7.5 does not say
// whether an opcua+uajson WebSocket is a SecureChannel (for HTTPS, Part 6
// §7.4.1 makes all communication via a URL one).
// dotnetWSSJSONBindsSession asserts the binding, so that docs/interop-gaps.md
// is updated when a pinned release changes it. The go-opcua client keeps a
// session on one WebSocket, with the requests of the session multiplexed on
// it (go-opcua#189), so the whole scenario runs: Read, Write, Browse and a
// subscription.
//
// The server reads the next message of a WebSocket only once it has
// answered the current one, so a request sent while a Publish waits there
// is answered after that Publish: measureReadBehindPublish measures the
// delay and logs it.
func TestDotnetServer_Transport_WSSJSON(t *testing.T) {
	h := startDotnetTransportServer(t)
	if !dotnetWSSJSONBindsSession(t, h.wss) {
		t.Fatal("UA-.NETStandard no longer binds a session to one opcua+uajson WebSocket: update the .NET section of " +
			"docs/interop-gaps.md and the reason of transport.wss-uajson go-client-to-dotnet-server in ledger-dotnet.json")
	}
	c := dialJSONTransportClient(t, h.wss, ua.TransportProfileWSSJSON, false)
	exerciseTransportSubscription(t, c, exerciseTransportServices(t, c))
	measureReadBehindPublish(t, c)
}

// measureReadBehindPublish logs how long Reads take while the Publish
// requests of a subscription without monitored items wait at the server for
// its keep-alive (publishing interval 200 ms, keep-alive count 5). It
// asserts only that the Reads succeed: the delay depends on the server and
// the host, and is measured, not bounded.
func measureReadBehindPublish(t *testing.T, c *opcua.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond, MaxKeepAliveCount: 5}, make(chan *opcua.PublishNotificationData, 16))
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer func() { _ = sub.Cancel(context.Background()) }()
	const reads = 10
	var lo, hi, sum time.Duration
	for i := range reads {
		start := time.Now()
		if _, err := c.Node(ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime)).Value(ctx); err != nil {
			t.Fatalf("Read %d behind a waiting Publish: %v", i, err)
		}
		d := time.Since(start)
		sum += d
		if i == 0 || d < lo {
			lo = d
		}
		hi = max(hi, d)
	}
	t.Logf("wss-uajson Read behind a waiting Publish (revised publishing interval %v, keep-alive count %d): "+
		"min %v, mean %v, max %v over %d Reads",
		sub.RevisedPublishingInterval, sub.RevisedMaxKeepAliveCount, lo, sum/reads, hi, reads)
}

// dotnetWSSJSONBindsSession reports whether the server at url, an opc.wss
// endpoint of the transport profile wss-uajson, answers a Read of an
// activated session with Bad_SecureChannelIdInvalid when it arrives on a
// second WebSocket. Any other answer than Good or that status fails t.
func dotnetWSSJSONBindsSession(t *testing.T, url string) bool {
	t.Helper()
	tlsCfg := &tls.Config{RootCAs: testCAPool(t), MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, url, opcua.TLSConfig(tlsCfg))
	if err != nil {
		t.Fatalf("GetEndpoints(%s): %v", url, err)
	}
	ep, err := opcua.SelectEndpointForTransport(eps, ua.TransportProfileWSSJSON, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, nil)
	if err != nil {
		t.Fatalf("%s: no None endpoint of wss-uajson: %v", url, err)
	}
	var policyID string
	for _, p := range ep.UserIdentityTokens {
		if p.TokenType == ua.UserTokenTypeAnonymous {
			policyID = p.PolicyID
		}
	}
	if policyID == "" {
		t.Fatalf("%s: the wss-uajson endpoint has no anonymous user token policy", url)
	}

	d := &uacp.Dialer{TLSConfig: tlsCfg}
	dial := func() uacp.MessageConn {
		c, err := d.DialWebSocketJSON(ctx, url)
		if err != nil {
			t.Fatalf("DialWebSocketJSON(%s): %v", url, err)
		}
		cleanup.Register(t, func() { _ = c.Close() })
		return c
	}
	first, second := dial(), dial()

	var handle uint32
	var token *ua.NodeID
	call := func(c uacp.MessageConn, req ua.Request) ua.Response {
		t.Helper()
		handle++
		req.SetHeader(&ua.RequestHeader{AuthenticationToken: token, Timestamp: time.Now(), RequestHandle: handle, TimeoutHint: 10000})
		body, err := uasc.EncodeServiceMessageJSON(req, nil)
		if err != nil {
			t.Fatalf("encode %T: %v", req, err)
		}
		if err := c.WriteMessage(body); err != nil {
			t.Fatalf("send %T: %v", req, err)
		}
		if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		b, err := c.ReadMessage(uasc.MaxWebSocketJSONMessageSize)
		if err != nil {
			t.Fatalf("response to %T: %v", req, err)
		}
		v, err := uasc.DecodeServiceMessageJSON(b, nil)
		if err != nil {
			t.Fatalf("decode the response to %T: %v", req, err)
		}
		resp, ok := v.(ua.Response)
		if !ok {
			t.Fatalf("response to %T is a %T", req, v)
		}
		return resp
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	created, ok := call(first, &ua.CreateSessionRequest{
		ClientDescription: &ua.ApplicationDescription{
			ApplicationURI:  "urn:otfabric:go-opcua:interop:wss-uajson-probe",
			ApplicationName: &ua.LocalizedText{Text: "wss-uajson probe"},
			ApplicationType: ua.ApplicationTypeClient,
		},
		EndpointURL:             url,
		SessionName:             "wss-uajson probe",
		ClientNonce:             nonce,
		RequestedSessionTimeout: 60000,
	}).(*ua.CreateSessionResponse)
	if !ok || created.ResponseHeader.ServiceResult != ua.StatusOK {
		t.Fatalf("CreateSession: %+v", created)
	}
	token = created.AuthenticationToken
	activated, ok := call(first, &ua.ActivateSessionRequest{
		ClientSignature:   &ua.SignatureData{},
		UserIdentityToken: ua.NewExtensionObject(&ua.AnonymousIdentityToken{PolicyID: policyID}),
	}).(*ua.ActivateSessionResponse)
	if !ok || activated.ResponseHeader.ServiceResult != ua.StatusOK {
		t.Fatalf("ActivateSession: %+v", activated)
	}
	cleanup.Register(t, func() { call(first, &ua.CloseSessionRequest{DeleteSubscriptions: true}) })

	readState := func() *ua.ReadRequest {
		return &ua.ReadRequest{
			TimestampsToReturn: ua.TimestampsToReturnNeither,
			NodesToRead:        []*ua.ReadValueID{{NodeID: ua.NewNumericNodeID(0, id.ServerServerStatusState), AttributeID: ua.AttributeIDValue}},
		}
	}
	// The same Read on the WebSocket of the session must succeed, so that a
	// refusal on the second one is the binding and nothing else.
	if sc := call(first, readState()).Header().ServiceResult; sc != ua.StatusOK {
		t.Fatalf("Read of the session on its own WebSocket: %v, want Good", sc)
	}
	read := call(second, readState())
	switch sc := read.Header().ServiceResult; sc {
	case ua.StatusOK:
		return false
	case ua.StatusBadSecureChannelIDInvalid:
		return true
	default:
		t.Fatalf("Read of the session on a second WebSocket: %v (%T), want Good or Bad_SecureChannelIdInvalid", sc, read)
		return false
	}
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
// Every request of the session is JSON. UA-.NETStandard 2.0.2 took over the
// TransportProfileUri of the first of the ServerEndpoints with the URL scheme
// after CreateSession (https-uabinary here), so only the CreateSession was
// JSON; "A Client shall compare only the EndpointDescriptions that match the
// transportProfileUri of the current SecureChannel" (Part 4 §5.7.2.2).
// 2.0.3 keeps the transport profile of the channel
// (OPCFoundation/UA-.NETStandard#5220).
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
					s.https.checkHTTPSJSON(t, &s.sessions, uasc.HTTPSJSONContentTypeLegacy, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone)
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
					s.https.checkHTTPSJSON(t, &s.sessions, uasc.HTTPSJSONContentTypeLegacy, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
				})
		})
	})
}
