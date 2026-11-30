// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// A server and a client with a certificate each, that trust each other's and
// nothing else. WithDefaultCertificate creates a self-signed certificate at the
// first start and reads it afterwards. Between two machines, each certificate file
// is copied to the other one: that is the trust decision.
func Example_secure() {
	ctx := context.Background()
	pki, err := os.MkdirTemp("", "pki") // a directory of the application
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(pki) }()
	file := func(name string) string { return filepath.Join(pki, name) }
	read := func(name string) *x509.Certificate {
		b, err := os.ReadFile(file(name))
		if err != nil {
			log.Fatal(err)
		}
		block, _ := pem.Decode(b)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			log.Fatal(err)
		}
		return cert
	}

	// The client creates its certificate; the server trusts it.
	identity := opcua.WithDefaultCertificate(file("client.pem"), file("client-key.pem"))
	if _, err := opcua.NewClient("opc.tcp://localhost:4840", identity,
		opcua.SecurityPolicy(ua.SecurityPolicyURIBasic256Sha256),
		opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt)); err != nil {
		log.Fatal(err)
	}
	srv, err := server.New(
		server.EndPoint("localhost", 0), // a free port; 4840 is the usual one
		server.WithDefaultCertificate(file("server.pem"), file("server-key.pem")),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.WithClientCertificateTrustList(read("client.pem").Raw),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	// The client asks for the endpoints and trusts the server's certificate. The
	// list comes over a channel without security: the client compares it with the
	// one it gets in the session.
	endpoints, err := opcua.GetEndpoints(ctx, srv.URLs()[0])
	if err != nil {
		log.Fatal(err)
	}
	ep, err := opcua.SelectEndpoint(endpoints, "", ua.MessageSecurityModeSignAndEncrypt, read("client.pem").Raw)
	if err != nil {
		log.Fatal(err)
	}
	c, err := opcua.NewClient(ep.EndpointURL,
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		identity,
		opcua.TrustedCertificates(read("server.pem")),
	)
	if err != nil {
		log.Fatal(err)
	}
	if err := c.Connect(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()

	state, err := c.ReadValue(ctx, ua.MustParseNodeID("i=2259")) // Server.ServerStatus.State
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ep.SecurityMode, ua.ServerState(state.Value.Value().(int32)))
	// Output: MessageSecurityModeSignAndEncrypt ServerStateRunning
}
