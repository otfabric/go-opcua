//go:build interop

// SPDX-License-Identifier: MIT

// Reverse connect (Part 6 §7.1.3, reverse_connect_peer_test.go) with the
// asyncua adapter: its server dials the Go client's reverse listener
// (--reverse-connect, asyncua 2.2.0's ReverseConnectManager, opcua-interop
// v0.25.0). The adapter redials every second by default. The asyncua client
// does not listen for reverse connections (no reverse-listen feature), so
// there is no test of the Go server dialling it.

package interop

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// TestAsyncuaServer_ReverseConnect: the asyncua server dials the Go client's
// reverse listener (ReverseHello), the client reads and subscribes over that
// connection.
func TestAsyncuaServer_ReverseConnect(t *testing.T) {
	requireAsyncuaImage(t)
	t.Run("coverage/transport.reverse-connect/go-client-to-asyncua-server", func(t *testing.T) {
		requireAdapterFeature(t, asyncuaEnv, defaultAsyncuaImage, "serverFeatures", "reverse-connect")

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

		startAdapterReverseServer(t, asyncuaEnv, defaultAsyncuaImage, l.Addr().(*net.TCPAddr).Port)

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

		// The server announces itself under the ApplicationUri of its
		// endpoint descriptions, with the URL of its endpoint (ReverseHello, Part 6 §7.1.2.6).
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
		if appURI := eps[0].Server.ApplicationURI; rhe.ServerURI == "" || rhe.ServerURI != appURI {
			t.Errorf("ReverseHello ServerUri = %q, want the server's ApplicationUri %q", rhe.ServerURI, appURI)
		}
		if !strings.HasPrefix(rhe.EndpointURL, "opc.tcp://") {
			t.Errorf("ReverseHello EndpointUrl = %q, want an opc.tcp URL", rhe.EndpointURL)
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

// TestAsyncuaServer_ReverseConnect_Secure: the asyncua server dials the
// listening Go client, which reads the endpoints over one reverse connection
// and opens a Basic256Sha256/SignAndEncrypt channel on the next (asyncua has
// the RSA policies only).
func TestAsyncuaServer_ReverseConnect_Secure(t *testing.T) {
	requireAsyncuaImage(t)
	requireAdapterFeature(t, asyncuaEnv, defaultAsyncuaImage, "serverFeatures", "reverse-connect")
	t.Run("coverage/transport.reverse-connect.secure/go-client-to-asyncua-server/Basic256Sha256", func(t *testing.T) {
		l, err := uacp.ListenReverse(context.Background(), "0.0.0.0:0", nil)
		if err != nil {
			t.Fatalf("ListenReverse: %v", err)
		}
		cleanup.Register(t, func() { _ = l.Close() })
		startSecureAdapterReverseServer(t, asyncuaEnv, defaultAsyncuaImage, asyncuaServerPKI, l.Addr().(*net.TCPAddr).Port)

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
