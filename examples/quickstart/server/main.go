// SPDX-License-Identifier: MIT

// Example quickstart/server is the server of the quick start in the README: one
// Variable on an endpoint that signs and encrypts.
package main

import (
	"context"
	"encoding/pem"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	srv, temperature, err := newServer("localhost", 4840)
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	log.Print("listening on ", srv.URLs())

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for value := 21.5; ; value += 0.5 {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			setValue(srv, temperature, value)
		}
	}
}

// setValue changes the value of a Variable and tells the subscriptions.
func setValue(srv *server.Server, n *server.Node, value any) {
	if err := n.SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(value)); err != nil {
		log.Print(err)
	}
	srv.ChangeNotification(n.ID())
}

func newServer(host string, port int) (*server.Server, *server.Node, error) {
	client, err := os.ReadFile("pki/client.pem") // the client this server trusts
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(client)

	srv, err := server.New(
		server.EndPoint(host, port),
		server.WithDefaultCertificate("pki/server.pem", "pki/server-key.pem"),
		server.WithClientCertificateTrustList(block.Bytes),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	if err != nil {
		return nil, nil, err
	}
	ns := server.NewNodeNameSpace(srv, "urn:example:quickstart")
	temperature := ns.AddNewVariableStringNode("Temperature", 21.5)
	objects := srv.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
	objects.AddRef(temperature, id.Organizes, true)
	return srv, temperature, nil
}
