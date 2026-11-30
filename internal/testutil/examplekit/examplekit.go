// SPDX-License-Identifier: MIT

// Package examplekit is the setting of the testable examples: a server with a
// Boiler object on a secured endpoint, and clients that it trusts and that
// trust it. The example Example_secure of the root package shows what is set up
// here.
package examplekit

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"sync"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// NamespaceURI is the namespace of the nodes of the examples.
const NamespaceURI = "urn:example:plant"

// Plant is the server of an example.
type Plant struct {
	// Server is started by Start.
	Server *server.Server
	// NS has the nodes: the Object Boiler with the Variables Temperature
	// (Double, 21.5), Setpoint (Double, 60, writable) and Running (Boolean).
	NS *server.NodeNameSpace
	// Boiler is the Object.
	Boiler *server.Node

	clients []*opcua.Client
}

// New creates the server with the options next to those of the endpoint and the
// certificates. It panics on an error, as the rest of the package does.
func New(opts ...server.Option) *Plant {
	return NewManaged(append([]server.Option{server.WithClientCertificateTrustList(pki().client)}, opts...)...)
}

// NewManaged is New without a trust list, for a server with WithPushManagement,
// which has one of its own.
func NewManaged(opts ...server.Option) *Plant {
	p := pki()
	srv, err := server.New(append([]server.Option{
		server.EndPoint("localhost", 0), // a free port; 4840 is the usual one
		server.ServerName("Plant"),
		server.ApplicationIdentity(p.server, p.serverKey),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	}, opts...)...)
	must(err)

	ns := server.NewNodeNameSpace(srv, NamespaceURI)
	boiler := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "Boiler"), "Boiler")
	ns.AddNode(boiler)
	srv.Node(ua.NewNumericNodeID(0, id.ObjectsFolder)).AddRef(boiler, id.Organizes, true)
	pl := &Plant{Server: srv, NS: ns, Boiler: boiler}
	pl.Variable("Temperature", 21.5)
	pl.Variable("Setpoint", 60.0)
	pl.Variable("Running", true)
	return pl
}

// Variable adds a Variable of the Boiler.
func (p *Plant) Variable(name string, value any) *server.Node {
	n := p.NS.AddNewVariableStringNode(name, value)
	p.Boiler.AddRef(n, id.HasComponent, true)
	return n
}

// ID is the NodeId of a node of the plant.
func (p *Plant) ID(name string) *ua.NodeID { return ua.NewStringNodeID(p.NS.ID(), name) }

// Set changes the value of a Variable, as the application of a server does: the
// value of the node, and a notification to the MonitoredItems.
func (p *Plant) Set(name string, value any) {
	if st := p.NS.SetAttribute(p.ID(name), ua.AttributeIDValue, server.DataValueFromValue(value)); st != ua.StatusOK {
		panic(st)
	}
	p.NS.ChangeNotification(p.ID(name))
}

// Start starts the server.
func (p *Plant) Start() *Plant {
	must(p.Server.Start(context.Background()))
	return p
}

// URL is the URL of the endpoint.
func (p *Plant) URL() string { return fmt.Sprintf("opc.tcp://localhost:%d", p.Server.Port()) }

// Options are the options of a client that the server trusts and that trusts it.
func (p *Plant) Options(opts ...opcua.Option) []opcua.Option {
	k := pki()
	return append([]opcua.Option{
		opcua.SecurityPolicy(ua.SecurityPolicyURIBasic256Sha256),
		opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
		opcua.Certificate(k.client),
		opcua.PrivateKey(k.clientKey),
		opcua.RemoteCertificate(k.server), // SecurityFromEndpoint takes it from GetEndpoints
		opcua.TrustedCertificates(k.serverCert),
	}, opts...)
}

// Connect returns a connected client, which Close closes.
func (p *Plant) Connect(opts ...opcua.Option) *opcua.Client {
	c, err := opcua.NewClient(p.URL(), p.Options(opts...)...)
	must(err)
	must(c.Connect(context.Background()))
	p.clients = append(p.clients, c)
	return c
}

// Close closes the clients and the server.
func (p *Plant) Close() {
	for _, c := range p.clients {
		_ = c.Close(context.Background())
	}
	_ = p.Server.Close()
}

// Certificates are the application certificates of the client and the server,
// DER encoded.
func Certificates() (client, server []byte) {
	k := pki()
	return k.client, k.server
}

type keys struct {
	server, client       []byte
	serverKey, clientKey *rsa.PrivateKey
	serverCert           *x509.Certificate
}

// pki creates the certificates once for a test binary: they take an RSA key each.
var pki = sync.OnceValue(func() *keys {
	k := &keys{}
	var err error
	k.server, k.serverKey, err = testpki.SelfSigned("Plant", "urn:example:plant:server")
	must(err)
	k.client, k.clientKey, err = testpki.SelfSigned("Client", "urn:example:plant:client")
	must(err)
	k.serverCert, err = x509.ParseCertificate(k.server)
	must(err)
	return k
})

func must(err error) {
	if err != nil {
		panic(err)
	}
}
