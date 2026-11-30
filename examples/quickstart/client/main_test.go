// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func TestRun(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := setup.CreatePKI("pki", "localhost"); err != nil {
		t.Fatal(err)
	}
	trusted, err := setup.ReadCertificate("pki/client.pem")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(
		server.EndPoint("localhost", 0),
		server.WithDefaultCertificate("pki/server.pem", "pki/server-key.pem"),
		server.WithClientCertificateTrustList(trusted.Raw),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	if err != nil {
		t.Fatal(err)
	}
	server.NewNodeNameSpace(srv, "urn:example:quickstart").AddNewVariableStringNode("Temperature", 21.5)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	cleanup.Register(t, func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := run(ctx, srv.URLs()[0]); err != nil {
		t.Fatal(err)
	}
}
