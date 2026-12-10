//go:build interop

// SPDX-License-Identifier: MIT

// The endpoint check of CreateSession against UA-.NETStandard 2.0.3, both ways.
// "The Client shall verify this list with the list from a DiscoveryEndpoint if
// it used a DiscoveryEndpoint to fetch the EndpointDescriptions" (OPC 10000-4
// §5.7.2.2, serverEndpoints of CreateSession): the client compares the
// endpoints GetEndpoints returned with the serverEndpoints of the
// CreateSession response, the endpoints of the transport profile of its
// channel, and refuses the Session on a difference.
//
//	dotnet-client-to-go-server   the dotnet adapter client with
//	                             --verify-server-endpoints (opcua-interop
//	                             v0.26.0, clientFeatures verify-server-endpoints):
//	                             the stack compares the lists (UA-.NETStandard
//	                             #5061, #5093); a difference is exit 3,
//	                             Bad_SecurityChecksFailed. The scenarios of
//	                             opcua-interop scripts/features.sh
//	                             run_verify_endpoints.
//	go-client-to-dotnet-server   go-opcua's client with DiscoveredEndpoints:
//	                             the same comparison (verifyEndpointList).
//
// A read through the Session shows that the lists agree.

package interop

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// verifyEndpointsNode is the node every endpoint check reads.
const verifyEndpointsNode = "nsu=" + interopNamespaceURI + ";s=Scalar.Int32"

// requireAdapterReadInt32 fails unless the adapter result r is a successful
// read of one value that is want.
func requireAdapterReadInt32(t *testing.T, r adapterResult, want string) {
	t.Helper()
	if !r.Success {
		t.Fatalf("read failed: %s error=%s", r.ServiceResult, r.Error)
	}
	var items []struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(r.Results, &items); err != nil || len(items) != 1 {
		t.Fatalf("read results: %v: %s", err, r.Results)
	}
	if !strings.Contains(string(items[0].Value), want) {
		t.Errorf("read Scalar.Int32 = %s, want %s", items[0].Value, want)
	}
}

// startGoVerifyEndpointsServer starts the interop go-opcua server with the
// endpoints the opcua-interop scenarios check: opc.tcp with None and
// Basic256Sha256 SignAndEncrypt, opc.https and opc.wss with None, Anonymous
// and UserName, as the opcua-interop own server (own/go-opcua) offers them.
// opc.wss (wss-uasc-uabinary) has a SecureChannel, so a UserName token policy
// on its None endpoint needs AllowUsernameOnNone; over opc.https and opc.wss
// the policy names Basic256Sha256, which encrypts the password for the server
// certificate (Part 4 §7.40.4), as the UA-.NETStandard client requires.
func startGoVerifyEndpointsServer(t *testing.T) *transportServerHandle {
	t.Helper()
	return startGoTransportServer(t,
		server.Certificate(loadGoServerCert(t)),
		server.PrivateKey(loadGoServerKey(t)),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		trustPeerClients(t),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(username, password string) error {
			if pw, ok := goServerUsers[username]; ok && pw == password {
				return nil
			}
			return ua.StatusBadUserAccessDenied
		}),
	)
}

// TestGoServer_DotnetClient_VerifyServerEndpoints: the dotnet client compares
// the GetEndpoints list of the go-opcua server with the serverEndpoints of its
// CreateSession response (OPC 10000-4 §5.7.2.2) over opc.tcp None, opc.tcp
// Basic256Sha256 SignAndEncrypt, opc.https and opc.wss, and reads.
func TestGoServer_DotnetClient_VerifyServerEndpoints(t *testing.T) {
	requireDotnetImage(t)
	requireAdapterClientFeature(t, dotnetEnv, defaultDotnetImage, "verify-server-endpoints")
	h := startGoVerifyEndpointsServer(t)

	t.Run("tcp-none-read", func(t *testing.T) {
		r := runDotnetClientResult(t, h.tcp, "read", "--node", verifyEndpointsNode, "--verify-server-endpoints")
		requireAdapterReadInt32(t, r, "-123456789")
	})
	t.Run("tcp-basic256sha256-signandencrypt-read", func(t *testing.T) {
		r := runSecureAdapterClientResult(t, dotnetEnv, defaultDotnetImage, "dotnet-client", h.tcp, "read",
			"Basic256Sha256", "SignAndEncrypt", "--node", verifyEndpointsNode, "--verify-server-endpoints")
		requireAdapterReadInt32(t, r, "-123456789")
	})
	t.Run("https-read-username", func(t *testing.T) {
		r := runDotnetTransportClient(t, h.https, "read", "--node", verifyEndpointsNode, "--verify-server-endpoints",
			"--username", "test-user", "--password", "test-password")
		requireAdapterReadInt32(t, r, "-123456789")
	})
	t.Run("wss-read-username", func(t *testing.T) {
		r := runDotnetTransportClient(t, h.wss, "read", "--node", verifyEndpointsNode, "--verify-server-endpoints",
			"--username", "test-user", "--password", "test-password")
		requireAdapterReadInt32(t, r, "-123456789")
	})
	// endpoints opens no Session, so there is nothing to compare: the adapter
	// refuses the flag as an input error (exit 2, CONTAINER_CONTRACT §9)
	// rather than ignoring it, which shows that the reads above ran with it.
	t.Run("endpoints-is-refused", func(t *testing.T) {
		r := runDotnetClientResult(t, h.tcp, "endpoints", "--verify-server-endpoints")
		if r.Success {
			t.Fatal("endpoints with --verify-server-endpoints succeeded")
		}
		var e struct {
			Category string `json:"category"`
		}
		if err := json.Unmarshal(r.Error, &e); err != nil || e.Category != "input" {
			t.Errorf("error = %s, want the category input", r.Error)
		}
	})
}

// connectVerifiedClient connects a go-opcua client to url with the endpoint
// of its transport, policy and mode, and gives it the whole GetEndpoints list
// (DiscoveredEndpoints) to compare with the serverEndpoints of CreateSession.
// TLS trusts the test CA; a secure channel uses the consumer identity. With
// user the client authenticates as test-user.
func connectVerifiedClient(t *testing.T, url, policy string, mode ua.MessageSecurityMode, user bool) *opcua.Client {
	t.Helper()
	tlsCfg := &tls.Config{RootCAs: testCAPool(t), MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, url, opcua.TLSConfig(tlsCfg))
	if err != nil {
		t.Fatalf("GetEndpoints(%s): %v", url, err)
	}
	opts := []opcua.Option{
		opcua.InsecureNoSecurity(),
		opcua.TLSConfig(tlsCfg), opcua.DialTimeout(dialTimeout), opcua.RequestTimeout(10 * time.Second),
		opcua.DiscoveredEndpoints(eps),
	}
	var clientCert []byte // a secured endpoint is selected for the certificate of the client
	if mode != ua.MessageSecurityModeNone {
		pki := pkiDir(t)
		certFile := filepath.Join(pki, "consumer", "cert.crt")
		clientCert = pemCertDER(t, mustReadFile(t, certFile))
		opts = append(opts,
			opcua.CertificateFile(certFile),
			opcua.PrivateKeyFile(filepath.Join(pki, "consumer", "cert.key")),
			opcua.TrustedCertificates(loadCACert(t, filepath.Join(pki, "ca", "ca.crt"))))
	}
	transport := ua.TransportProfileForURL(url)
	ep, err := opcua.SelectEndpointForTransport(eps, transport, ua.FormatSecurityPolicyURI(policy), mode, clientCert)
	if err != nil {
		t.Fatalf("%s: no %s/%s endpoint of transport %s in %d endpoints: %v", url, policy, mode, transport, len(eps), err)
	}
	ep.EndpointURL = url
	if user {
		opts = append(opts, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), opcua.AuthUsername("test-user", "test-password"))
	} else {
		opts = append(opts, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), opcua.AuthAnonymous())
	}
	c, err := opcua.NewClient(url, opts...)
	if err != nil {
		t.Fatalf("NewClient(%s): %v", url, err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel2()
	if err := c.Connect(ctx2); err != nil {
		t.Fatalf("Connect(%s, %s/%s) with the discovered endpoints: %v", url, policy, mode, err)
	}
	cleanup.Register(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})
	return c
}

// TestDotnetServer_VerifyServerEndpoints: go-opcua's client compares the
// GetEndpoints list of the UA-.NETStandard server with the serverEndpoints of
// its CreateSession response (OPC 10000-4 §5.7.2.2) over the transports and
// security of the dotnet scenarios, and reads. Over opc.https the client
// authenticates with a user name: UA-.NETStandard offers no Anonymous token on
// HTTPS endpoints without mutual TLS (see dialTransportClient).
func TestDotnetServer_VerifyServerEndpoints(t *testing.T) {
	h := startDotnetTransportServer(t)
	for _, tc := range []struct {
		name, url, policy string
		mode              ua.MessageSecurityMode
		user              bool
	}{
		{"tcp-none-read", h.tcp, "None", ua.MessageSecurityModeNone, false},
		{"tcp-basic256sha256-signandencrypt-read", h.tcp, "Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt, false},
		{"https-read-username", h.https, "None", ua.MessageSecurityModeNone, true},
		{"wss-read", h.wss, "None", ua.MessageSecurityModeNone, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := connectVerifiedClient(t, tc.url, tc.policy, tc.mode, tc.user)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ns, err := c.FindNamespace(ctx, interopNamespaceURI)
			if err != nil {
				t.Fatalf("FindNamespace: %v", err)
			}
			v, err := c.ReadValue(ctx, ua.NewStringNodeID(ns, "Scalar.Int32"))
			if err != nil {
				t.Fatalf("Read Scalar.Int32: %v", err)
			}
			if got, ok := v.Value.Value().(int32); !ok || got != -123456789 {
				t.Errorf("Scalar.Int32 = %v (%T), want -123456789", v.Value.Value(), v.Value.Value())
			}
		})
	}
}
