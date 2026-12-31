//go:build interop

// SPDX-License-Identifier: MIT

// Reverse connect (OPC 10000-6 §7.1.2.6) with awcullen/opcua in both roles.

package interop

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// awcullenReverseListener listens for reverse connections and records the
// ReverseHello messages.
func awcullenReverseListener(t *testing.T) (l *uacp.ReverseListener, port int, hellos func() []uacp.ReverseHello) {
	t.Helper()
	var mu sync.Mutex
	var got []uacp.ReverseHello
	l, err := uacp.ListenReverse(context.Background(), "0.0.0.0:0", &uacp.ReverseListenerConfig{
		Filter: func(rhe *uacp.ReverseHello) error {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, *rhe)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ListenReverse: %v", err)
	}
	cleanup.Register(t, func() { _ = l.Close() })
	return l, l.Addr().(*net.TCPAddr).Port, func() []uacp.ReverseHello {
		mu.Lock()
		defer mu.Unlock()
		return append([]uacp.ReverseHello(nil), got...)
	}
}

// connectAwcullenReverse connects a client over a connection that l accepts.
func connectAwcullenReverse(t *testing.T, ctx context.Context, l *uacp.ReverseListener, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	c, err := opcua.NewClient("", append(opts,
		opcua.AuthAnonymous(),
		opcua.DialTimeout(reverseDialTimeout),
		opcua.AutoReconnect(false),
		opcua.ReverseConnectListener(l),
	)...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect over a reverse connection: %v", err)
	}
	cleanup.Register(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})
	return c
}

// TestAwcullenServer_ReverseConnect: the awcullen server, of which no port is
// published, dials the listening go-opcua client, which reads and subscribes
// over that connection.
func TestAwcullenServer_ReverseConnect(t *testing.T) {
	requireAdapterFeature(t, awcullenEnv, defaultAwcullenImage, "serverFeatures", "reverse-connect")
	l, port, hellos := awcullenReverseListener(t)
	startAdapterReverseServer(t, awcullenEnv, defaultAwcullenImage, port)
	ctx, cancel := context.WithTimeout(context.Background(), 2*reverseDialTimeout)
	defer cancel()
	c := connectAwcullenReverse(t, ctx, l, opcua.InsecureNoSecurity(), opcua.SecurityModeString("None"))

	t.Run("coverage/transport.reverse-connect/go-client-to-awcullen-server", func(t *testing.T) {
		got := hellos()
		eps := c.Session().ServerEndpoints()
		if len(got) == 0 || len(eps) == 0 {
			t.Fatalf("%d ReverseHello, %d endpoints in the session", len(got), len(eps))
		}
		if rhe, want := got[len(got)-1], eps[0].Server.ApplicationURI; rhe.ServerURI != want || rhe.EndpointURL == "" {
			t.Errorf("ReverseHello: ServerUri %q EndpointUrl %q, want the ApplicationUri %q and a URL", rhe.ServerURI, rhe.EndpointURL, want)
		}
		requireAwcullenInt32(t, c)
	})
	t.Run("coverage/transport.reverse-connect.subscription/go-client-to-awcullen-server", func(t *testing.T) {
		_, nsIdx := findNS(t, c)
		sub, notifyCh, err := c.NewSubscription().Interval(200 * time.Millisecond).Monitor(ua.NewStringNodeID(nsIdx, "Dynamic.Counter")).Start(ctx)
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		defer func() { _ = sub.Cancel(ctx) }()
		last := awaitCounterAdvance(t, notifyCh, -1, 30*time.Second, "first value")
		for range 3 {
			last = awaitCounterAdvance(t, notifyCh, last, 30*time.Second, "next value")
		}
	})
}

// TestAwcullenServer_ReverseConnect_Secure: the go-opcua client reads the
// endpoints over one reverse connection of the awcullen server and opens a
// Basic256Sha256 SignAndEncrypt channel on the next.
func TestAwcullenServer_ReverseConnect_Secure(t *testing.T) {
	requireAdapterFeature(t, awcullenEnv, defaultAwcullenImage, "serverFeatures", "reverse-connect")
	t.Run("coverage/transport.reverse-connect.secure/go-client-to-awcullen-server/Basic256Sha256", func(t *testing.T) {
		l, port, _ := awcullenReverseListener(t)
		startSecureAdapterReverseServer(t, awcullenEnv, defaultAwcullenImage, awcullenServerPKI, port)
		ctx, cancel := context.WithTimeout(context.Background(), 2*reverseDialTimeout)
		defer cancel()
		eps, err := opcua.GetEndpoints(ctx, "", opcua.SecurityModeString("None"), opcua.AuthAnonymous(),
			opcua.DialTimeout(reverseDialTimeout), opcua.AutoReconnect(false), opcua.ReverseConnectListener(l))
		if err != nil {
			t.Fatalf("GetEndpoints over a reverse connection: %v", err)
		}
		pki := pkiDir(t)
		certFile := filepath.Join(pki, "consumer", "cert.crt")
		ep, err := opcua.SelectEndpoint(eps, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt, pemCertDER(t, mustReadFile(t, certFile)))
		if err != nil {
			t.Fatalf("SelectEndpoint: %v", err)
		}
		c := connectAwcullenReverse(t, ctx, l,
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
			opcua.CertificateFile(certFile),
			opcua.PrivateKeyFile(filepath.Join(pki, "consumer", "cert.key")),
			opcua.TrustedCertificates(loadCACert(t, filepath.Join(pki, "ca", "ca.crt"))),
		)
		if got := c.SecurityPolicy(); got != ua.SecurityPolicyURIBasic256Sha256 {
			t.Fatalf("connected with %s, want Basic256Sha256", got)
		}
		requireAwcullenInt32(t, c)
	})
}

// requireAwcullenCounter parses the notifications of a subscribe command and
// fails unless there are at least n.
func requireAwcullenCounter(t *testing.T, r adapterResult, n int) {
	t.Helper()
	items := awcullenItems[struct {
		Notifications json.RawMessage `json:"notifications"`
	}](t, r, 1)
	if got := parseNotificationValues(t, items[0].Notifications); !r.Success || len(got) < n {
		t.Fatalf("subscribe: success %v, %s %s: %v, want %d values", r.Success, r.ServiceResult, r.Error, got, n)
	}
}

// TestGoServer_AwcullenClient_ReverseConnect: the go-opcua server dials the
// listening awcullen client, which reads and subscribes over the connections the
// server opened.
func TestGoServer_AwcullenClient_ReverseConnect(t *testing.T) {
	requireAdapterFeature(t, awcullenEnv, defaultAwcullenImage, "clientFeatures", "reverse-listen")
	t.Run("coverage/transport.reverse-connect/awcullen-client-to-go-server", func(t *testing.T) {
		endpoint, port, _, counter := reverseGoServer(t)
		r := runAdapterReverseClient(t, awcullenEnv, defaultAwcullenImage, endpoint, port, "read", "--node", awcullenNode("Scalar.Int32"))
		requireAdapterReadInt32(t, r, "-123456789")
		requireOnlyReverseConnections(t, counter)
	})
	t.Run("coverage/transport.reverse-connect.subscription/awcullen-client-to-go-server", func(t *testing.T) {
		endpoint, port, _, counter := reverseGoServer(t)
		r := runAdapterReverseClient(t, awcullenEnv, defaultAwcullenImage, endpoint, port, "subscribe",
			"--node", awcullenNode("Dynamic.Counter"), "--notifications", "3", "--publishing-interval-ms", "300", "--timeout-ms", "30000")
		requireAwcullenCounter(t, r, 3)
		requireOnlyReverseConnections(t, counter)
	})
}

// TestGoServer_AwcullenClient_ReverseConnect_Secure: as above over
// Basic256Sha256 SignAndEncrypt. The command has no --trust-list: the client of
// awcullen/opcua does not return the endpoints it reads on a reverse connection,
// so the adapter cannot check the server certificate and refuses the
// combination. The go-opcua server validates the certificate of the client.
func TestGoServer_AwcullenClient_ReverseConnect_Secure(t *testing.T) {
	requireAdapterFeature(t, awcullenEnv, defaultAwcullenImage, "clientFeatures", "reverse-listen")
	t.Run("coverage/transport.reverse-connect.secure/awcullen-client-to-go-server/Basic256Sha256", func(t *testing.T) {
		endpoint, port, _, counter := reverseGoServer(t,
			server.Certificate(loadGoServerCert(t)),
			server.PrivateKey(loadGoServerKey(t)),
			server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
			trustPeerClients(t),
		)
		pki := pkiDir(t)
		mounts := []string{
			"-v", filepath.Join(pki, awcullenClientPKI, "cert.crt") + ":/certs/cert.crt:ro",
			"-v", filepath.Join(pki, awcullenClientPKI, "cert.key") + ":/certs/cert.key:ro",
		}
		r := runAdapterReverseClientWith(t, awcullenEnv, defaultAwcullenImage, endpoint, port, mounts, "subscribe",
			"--security-policy", "Basic256Sha256", "--security-mode", "SignAndEncrypt",
			"--certificate", "/certs/cert.crt", "--private-key", "/certs/cert.key",
			"--node", awcullenNode("Dynamic.Counter"), "--notifications", "3", "--publishing-interval-ms", "300", "--timeout-ms", "30000")
		requireAwcullenCounter(t, r, 3)
		requireOnlyReverseConnections(t, counter)
	})
}
