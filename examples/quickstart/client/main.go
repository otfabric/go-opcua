// SPDX-License-Identifier: MIT

// Example quickstart/client is the client of the quick start in the README: it
// reads a value and prints its changes for ten seconds.
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := run(ctx, "opc.tcp://localhost:4840"); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, url string) error {
	own, err := readCertificate("pki/client.pem")
	if err != nil {
		return err
	}
	server, err := readCertificate("pki/server.pem") // the server this client trusts
	if err != nil {
		return err
	}

	// The strongest endpoint that both sides support.
	endpoints, err := opcua.GetEndpoints(ctx, url)
	if err != nil {
		return err
	}
	ep, err := opcua.SelectEndpoint(endpoints, "", ua.MessageSecurityModeSignAndEncrypt, own.Raw)
	if err != nil {
		return err
	}
	c, err := opcua.NewClient(ep.EndpointURL,
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.WithDefaultCertificate("pki/client.pem", "pki/client-key.pem"),
		opcua.TrustedCertificates(server),
	)
	if err != nil {
		return err
	}
	if err := c.Connect(ctx); err != nil {
		return err
	}
	defer func() { _ = c.Close(context.Background()) }()

	ns, err := c.FindNamespace(ctx, "urn:example:quickstart")
	if err != nil {
		return err
	}
	temperature := ua.NewStringNodeID(ns, "Temperature")
	v, err := c.ReadValue(ctx, temperature)
	if err != nil {
		return err
	}
	log.Print("read: ", v.Value.Value())

	// A subscription, until ctx is done.
	for change, err := range c.WatchValues(ctx, time.Second, temperature) {
		if err != nil && ctx.Err() != nil {
			break
		}
		if err != nil {
			return err
		}
		log.Print("changed: ", change.Value.Value.Value())
	}
	return nil
}

func readCertificate(file string) (*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	return x509.ParseCertificate(block.Bytes)
}
