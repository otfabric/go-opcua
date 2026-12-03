//go:build interop

// SPDX-License-Identifier: MIT

// Reverse connect (Part 6 §7.1.3, reverse_connect_peer_test.go) with the
// o6-python adapter: its server dials the Go client's reverse listener
// (--reverse-connect) and its client listens for the Go server
// (--reverse-listen). o6 exposes no reconnect interval, so open62541's
// default applies; reverseDialTimeout covers several.

package interop

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// TestO6PythonServer_ReverseConnect: the o6-python server dials the Go
// client's reverse listener (ReverseHello), the client reads and subscribes
// over that connection.
func TestO6PythonServer_ReverseConnect(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/transport.reverse-connect/go-client-to-o6-python-server", func(t *testing.T) {
		requireAdapterFeature(t, o6PythonEnv, defaultO6PythonImage, "serverFeatures", "reverse-connect")

		var mu sync.Mutex
		var hellos []uacp.ReverseHello
		l, err := uacp.ListenReverse(context.Background(), "0.0.0.0:0", &uacp.ReverseListenerConfig{
			Filter: func(rhe *uacp.ReverseHello) error {
				mu.Lock()
				hellos = append(hellos, *rhe)
				mu.Unlock()
				return nil
			},
		})
		if err != nil {
			t.Fatalf("ListenReverse: %v", err)
		}
		cleanup.Register(t, func() { _ = l.Close() })

		startAdapterReverseServer(t, o6PythonEnv, defaultO6PythonImage, l.Addr().(*net.TCPAddr).Port)

		ctx, cancel := context.WithTimeout(context.Background(), 2*reverseDialTimeout)
		defer cancel()
		c, err := opcua.NewClient("", opcua.InsecureNoSecurity(),
			opcua.SecurityModeString("None"),
			opcua.AuthAnonymous(),
			opcua.DialTimeout(reverseDialTimeout),
			opcua.AutoReconnect(false),
			opcua.ReverseConnectListener(l),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if err := c.Connect(ctx); err != nil {
			t.Fatalf("Connect over reverse connection: %v", err)
		}
		cleanup.Register(t, func() {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel2()
			_ = c.Close(ctx2)
		})

		mu.Lock()
		if len(hellos) == 0 {
			mu.Unlock()
			t.Fatal("no ReverseHello recorded")
		}
		rhe := hellos[len(hellos)-1]
		mu.Unlock()
		t.Logf("ReverseHello: ServerUri=%q EndpointUrl=%q", rhe.ServerURI, rhe.EndpointURL)
		eps := c.Session().ServerEndpoints()
		if len(eps) == 0 {
			t.Fatal("no server endpoints in the session")
		}
		if appURI := eps[0].Server.ApplicationURI; rhe.ServerURI != appURI {
			t.Errorf("ReverseHello ServerUri = %q, want the server's ApplicationUri %q", rhe.ServerURI, appURI)
		}

		_, nsIdx := findNS(t, c)
		dv, err := c.ReadValue(ctx, ua.NewStringNodeID(nsIdx, "Scalar.Int32"))
		if err != nil {
			t.Fatalf("Read Scalar.Int32: %v", err)
		}
		if got, ok := dv.Value.Value().(int32); !ok || got != -123456789 {
			t.Errorf("Scalar.Int32 = %v, want -123456789", dv.Value.Value())
		}
		sub, notifyCh, err := c.NewSubscription().
			Interval(200 * time.Millisecond).
			Monitor(ua.NewStringNodeID(nsIdx, "Dynamic.Counter")).
			Start(ctx)
		if err != nil {
			t.Fatalf("Subscribe Dynamic.Counter: %v", err)
		}
		last := awaitCounterAdvance(t, notifyCh, -1, 30*time.Second, "first sample")
		for i := range 3 {
			last = awaitCounterAdvance(t, notifyCh, last, 30*time.Second, fmt.Sprintf("advance %d", i+1))
		}
		_ = sub.Cancel(ctx)
	})
}

func TestGoServer_O6PythonClient_ReverseConnect_Read(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/transport.reverse-connect/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterFeature(t, o6PythonEnv, defaultO6PythonImage, "clientFeatures", "reverse-listen")
		endpoint, hostPort, rc, counter := reverseGoServer(t)
		result := runAdapterReverseClient(t, o6PythonEnv, defaultO6PythonImage, endpoint, hostPort, "read",
			"--node", "nsu="+interopNamespaceURI+";s=Scalar.Int32",
		)
		if !result.Success {
			t.Fatalf("read over reverse connection failed: serviceResult=%s error=%s (target: %s, %v)",
				result.ServiceResult, result.Error, rc.State(), rc.Err())
		}
		var items []struct {
			Value json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(result.Results, &items); err != nil || len(items) == 0 {
			t.Fatalf("parse read results: %v; raw: %s", err, result.Results)
		}
		if !strings.Contains(string(items[0].Value), "-123456789") {
			t.Errorf("Scalar.Int32 = %s, want -123456789", items[0].Value)
		}
		requireOnlyReverseConnections(t, counter)
	})
}

func TestGoServer_O6PythonClient_ReverseConnect_Subscribe(t *testing.T) {
	requireO6PythonImage(t)
	requireAdapterFeature(t, o6PythonEnv, defaultO6PythonImage, "clientFeatures", "reverse-listen")
	endpoint, hostPort, rc, counter := reverseGoServer(t)
	result := runAdapterReverseClient(t, o6PythonEnv, defaultO6PythonImage, endpoint, hostPort, "subscribe",
		"--node", "nsu="+interopNamespaceURI+";s=Dynamic.Counter",
		"--notifications", "3",
		"--publishing-interval-ms", "300",
		"--sampling-interval-ms", "100",
		"--timeout-ms", "30000",
	)
	if !result.Success {
		t.Fatalf("subscribe over reverse connection failed: serviceResult=%s error=%s (target: %s, %v)",
			result.ServiceResult, result.Error, rc.State(), rc.Err())
	}
	var items []struct {
		Notifications json.RawMessage `json:"notifications"`
	}
	if err := json.Unmarshal(result.Results, &items); err != nil || len(items) == 0 {
		t.Fatalf("parse subscribe results: %v; raw: %s", err, result.Results)
	}
	vals := parseNotificationValues(t, items[0].Notifications)
	if len(vals) < 3 {
		t.Errorf("expected at least 3 notifications, got %d: %v", len(vals), vals)
	}
	requireOnlyReverseConnections(t, counter)
}

// TestO6PythonServer_ReverseConnect_Secure: the o6-python server dials
// the listening Go client, which reads the endpoints over one reverse
// connection and opens a Basic256Sha256/SignAndEncrypt channel on the next
// (the o6-python adapter configures the RSA policies only, so only the
// RSA case applies).
func TestO6PythonServer_ReverseConnect_Secure(t *testing.T) {
	requireO6PythonImage(t)
	requireAdapterFeature(t, o6PythonEnv, defaultO6PythonImage, "serverFeatures", "reverse-connect")
	t.Run("coverage/transport.reverse-connect.secure/go-client-to-o6-python-server/Basic256Sha256", func(t *testing.T) {
		l, err := uacp.ListenReverse(context.Background(), "0.0.0.0:0", nil)
		if err != nil {
			t.Fatalf("ListenReverse: %v", err)
		}
		cleanup.Register(t, func() { _ = l.Close() })
		startSecureAdapterServerIn(t, o6PythonEnv, defaultO6PythonImage, o6PythonServerPKI, absFixtureDir(t),
			"--reverse-connect", fmt.Sprintf("opc.tcp://host.docker.internal:%d", l.Addr().(*net.TCPAddr).Port))

		ctx, cancel := context.WithTimeout(context.Background(), 2*reverseDialTimeout)
		defer cancel()
		base := []opcua.Option{
			opcua.DialTimeout(reverseDialTimeout),
			opcua.AutoReconnect(false),
			opcua.ReverseConnectListener(l),
		}
		eps, err := opcua.GetEndpoints(ctx, "", append([]opcua.Option{opcua.SecurityModeString("None"), opcua.AuthAnonymous()}, base...)...)
		if err != nil {
			t.Fatalf("GetEndpoints over a reverse connection: %v", err)
		}
		var ep *ua.EndpointDescription
		for _, e := range eps {
			if e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 && e.SecurityMode == ua.MessageSecurityModeSignAndEncrypt {
				ep = e
			}
		}
		if ep == nil {
			t.Fatalf("the server does not offer Basic256Sha256/SignAndEncrypt over the reverse connection (%d endpoints)", len(eps))
		}
		pki := pkiDir(t)
		c, err := opcua.NewClient("", append([]opcua.Option{opcua.InsecureNoSecurity()}, append([]opcua.Option{
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
			opcua.CertificateFile(filepath.Join(pki, "consumer", "cert.crt")),
			opcua.PrivateKeyFile(filepath.Join(pki, "consumer", "cert.key")),
			opcua.TrustedCertificates(loadCACert(t, filepath.Join(pki, "ca", "ca.crt"))),
			opcua.AuthAnonymous(),
		}, base...)...)...)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if err := c.Connect(ctx); err != nil {
			t.Fatalf("Connect Basic256Sha256/SignAndEncrypt over a reverse connection: %v", err)
		}
		defer func() {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel2()
			_ = c.Close(ctx2)
		}()
		if got := c.SecurityPolicy(); got != ua.SecurityPolicyURIBasic256Sha256 {
			t.Fatalf("connected with %s, want Basic256Sha256", got)
		}
		_, nsIdx := findNS(t, c)
		dv, err := c.ReadValue(ctx, ua.NewStringNodeID(nsIdx, "Scalar.Int32"))
		if err != nil {
			t.Fatalf("Read Scalar.Int32: %v", err)
		}
		if got, ok := dv.Value.Value().(int32); !ok || got != -123456789 {
			t.Errorf("Scalar.Int32 = %v, want -123456789", dv.Value.Value())
		}
	})
}

// TestGoServer_O6PythonClient_ReverseConnect_Secure: the Go server dials
// the listening o6-python client, which subscribes over a
// Basic256Sha256/SignAndEncrypt channel on the connections the server opened.
func TestGoServer_O6PythonClient_ReverseConnect_Secure(t *testing.T) {
	requireO6PythonImage(t)
	requireAdapterFeature(t, o6PythonEnv, defaultO6PythonImage, "clientFeatures", "reverse-listen")
	t.Run("coverage/transport.reverse-connect.secure/o6-python-client-to-go-server/Basic256Sha256", func(t *testing.T) {
		endpoint, hostPort, target, counter := reverseGoServer(t,
			server.Certificate(loadGoServerCert(t)),
			server.PrivateKey(loadGoServerKey(t)),
			server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
			trustPeerClients(t),
		)
		pki := pkiDir(t)
		mounts := []string{
			"-v", filepath.Join(pki, "o6-python-client", "cert.crt") + ":/certs/cert.crt:ro",
			"-v", filepath.Join(pki, "o6-python-client", "cert.key") + ":/certs/cert.key:ro",
			"-v", filepath.Join(pki, "ca", "ca.crt") + ":/certs/ca.crt:ro",
		}
		result := runAdapterReverseClientWith(t, o6PythonEnv, defaultO6PythonImage, endpoint, hostPort, mounts, "subscribe",
			"--security-policy", "Basic256Sha256", "--security-mode", "SignAndEncrypt",
			"--certificate", "/certs/cert.crt", "--private-key", "/certs/cert.key", "--trust-list", "/certs/ca.crt",
			"--node", "nsu="+interopNamespaceURI+";s=Dynamic.Counter",
			"--notifications", "3",
			"--publishing-interval-ms", "300",
			"--sampling-interval-ms", "100",
			"--timeout-ms", "30000",
		)
		if !result.Success {
			t.Fatalf("subscribe over a secured reverse connection failed: serviceResult=%s error=%s (target: %s, %v)",
				result.ServiceResult, result.Error, target.State(), target.Err())
		}
		var items []struct {
			Notifications json.RawMessage `json:"notifications"`
		}
		if err := json.Unmarshal(result.Results, &items); err != nil || len(items) == 0 {
			t.Fatalf("parse subscribe results: %v; raw: %s", err, result.Results)
		}
		if vals := parseNotificationValues(t, items[0].Notifications); len(vals) < 3 {
			t.Errorf("expected at least 3 notifications, got %d: %v", len(vals), vals)
		}
		// The o6 client reads the endpoints over the first reverse
		// connection, then resets the next one the server opens and opens
		// the secured channel to the EndpointUrl of the ReverseHello itself.
		if n := counter.accepted.Load(); n != 0 && counter.reverse.Load() > 0 {
			t.Skipf("o6-python 3.1.1 known difference: GetEndpoints went over the reverse connection, the secured "+
				"session over %d connection(s) the client opened to the server itself; the secured session is not "+
				"shown over reverse connect", n)
		}
		requireOnlyReverseConnections(t, counter)
	})
}
