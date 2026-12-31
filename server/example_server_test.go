// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// Values that come from a device: a function reads them, and another one takes
// the writes of the clients.
func ExampleNode_SetValueFunc() {
	var speed atomic.Int64 // the device
	speed.Store(1500)

	plant := examplekit.New()
	n := plant.Variable("Speed", int64(0))
	n.SetValueFunc(func() *ua.DataValue { return server.DataValueFromValue(speed.Load()) })
	n.SetValueWriter(func(_ context.Context, w *server.ValueWrite) ua.StatusCode {
		v := w.Value.Value.Value().(int64) // the server has checked the type
		if v < 0 || v > 3000 {
			return ua.StatusBadOutOfRange
		}
		speed.Store(v)
		return ua.StatusOK
	})
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	for _, v := range []int64{9000, 1200} {
		st, err := c.WriteNodeValue(ctx, plant.ID("Speed"), v)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(st == ua.StatusOK)
	}
	v, err := c.ReadValue(ctx, plant.ID("Speed"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(v.Value.Value())
	// Output:
	// false
	// true
	// 1200
}

// Client certificates of a CA: the trust list has its current revocation list as
// well. SetClientTrustList replaces the list of a running server, before the
// nextUpdate of the revocation list, and closes the channels it does not accept.
func ExampleWithClientTrustList() {
	ca, err := testpki.NewCA(testpki.CurveP256, "Plant CA")
	if err != nil {
		log.Fatal(err)
	}
	identity := func(name string) *testpki.Identity {
		key, err := testpki.NewKey(testpki.CurveP256)
		if err != nil {
			log.Fatal(err)
		}
		cert, err := testpki.Issue(key, name, "urn:example:plant:"+name, false, ca)
		if err != nil {
			log.Fatal(err)
		}
		return cert
	}
	srvID, client := identity("server"), identity("client")
	list := func(revoked bool) *ua.TrustListDataType {
		crl, err := testpki.NewCRL(ca.X509, ca.Key, nil)
		if revoked {
			crl, err = testpki.NewCRL(ca.X509, ca.Key, nil, client.X509)
		}
		if err != nil {
			log.Fatal(err)
		}
		return &ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{crl}}
	}

	srv, err := server.New(
		server.EndPoint("localhost", 0),
		server.ApplicationIdentity(srvID.Cert, srvID.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
		server.WithClientTrustList(list(false)),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	connect := func() error {
		c, err := opcua.NewClient(srv.URLs()[0],
			opcua.SecurityPolicy(ua.SecurityPolicyURIECCNistP256),
			opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
			opcua.Certificate(client.Cert), opcua.PrivateKeySigner(client.Key),
			opcua.RemoteCertificate(srvID.Cert),
			opcua.TrustList(list(false)),
		)
		if err != nil {
			return err
		}
		if err := c.Connect(ctx); err != nil {
			return err
		}
		return c.Close(ctx)
	}
	fmt.Println(connect())
	if err := srv.SetClientTrustList(list(true)); err != nil {
		log.Fatal(err)
	}
	// The client is not told why; the server's log, audit events and
	// SessionObserver are.
	fmt.Println(errors.Is(connect(), ua.StatusBadSecurityChecksFailed))
	// Output:
	// <nil>
	// true
}

// What an operator of the server wants to see: who connected, and who was refused.
func ExampleWithSessionObserver() {
	refused := make(chan server.Rejection, 1)
	plant := examplekit.New(
		server.WithSessionObserver(&observer{refused: refused}),
		server.WithAuditing(true), // audit events for the clients that may receive them
	).Start()
	defer plant.Close()

	// A client with a certificate the server does not know.
	cert, key, err := testpki.SelfSigned("Stranger", "urn:example:stranger")
	if err != nil {
		log.Fatal(err)
	}
	c, err := opcua.NewClient(plant.URL(), plant.Options(opcua.Certificate(cert), opcua.PrivateKey(key))...)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Connect(context.Background()) == nil)
	r := <-refused
	fmt.Println(r.Service, r.Status == ua.StatusBadCertificateUntrusted)
	// Output:
	// false
	// OpenSecureChannel true
}

type observer struct {
	server.BaseSessionObserver
	refused chan<- server.Rejection
}

func (o *observer) OnRejected(r server.Rejection) { o.refused <- r }

// OPC UA over HTTPS, with UA Binary and UA JSON, and over WebSockets, next to
// opc.tcp. The TLS certificate is not the application certificate.
func ExampleEnableUAJSON() {
	tlsPKI, err := testpki.TLS()
	if err != nil {
		log.Fatal(err)
	}
	plant := examplekit.New(
		// opc.https has the mode Sign, inside TLS (OPC 10000-6 §7.4.1).
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign),
		server.HTTPSEndPoint("localhost", 0),
		server.WebSocketEndPoint("localhost", 0),
		server.TLSConfig(tlsPKI.ServerConfig()),
		server.EnableUAJSON(),
	).Start()
	defer plant.Close()
	ctx := context.Background()

	for _, u := range plant.Server.URLs() {
		profiles := []string{ua.TransportProfileForURL(u)}
		mode := ua.MessageSecurityModeSignAndEncrypt
		if profiles[0] == ua.TransportProfileHTTPS {
			mode = ua.MessageSecurityModeSign
			profiles = append(profiles, ua.TransportProfileHTTPSJSON)
		}
		for _, profile := range profiles {
			c, err := opcua.NewClient(u, plant.Options(
				opcua.SecurityMode(mode),
				opcua.TransportProfile(profile),
				opcua.TLSConfig(tlsPKI.ClientConfig()), // with the CA of the TLS certificate
			)...)
			if err != nil {
				log.Fatal(err)
			}
			if err := c.Connect(ctx); err != nil {
				log.Fatal(err)
			}
			v, err := c.ReadValue(ctx, plant.ID("Temperature"))
			if err != nil {
				log.Fatal(err)
			}
			fmt.Println(profile[len("http://opcfoundation.org/UA-Profile/Transport/"):], v.Value.Value())
			_ = c.Close(ctx)
		}
	}
	// Unordered output:
	// uatcp-uasc-uabinary 21.5
	// wss-uasc-uabinary 21.5
	// https-uabinary 21.5
	// https-uajson 21.5
}

// A Local Discovery Server, and a server that registers with it, over a secured
// channel with its own certificate.
func ExampleWithLocalDiscoveryServer() {
	registered := make(chan string, 8)
	lds := examplekit.New(
		server.ServerName("LDS"),
		server.WithLocalDiscoveryServer(
			server.LDSRegistrationCallback(func(s *ua.RegisteredServer) { registered <- s.ServerURI }),
		),
	).Start()
	defer lds.Close()

	cert, key, err := testpki.SelfSigned("Machine", "urn:example:machine")
	if err != nil {
		log.Fatal(err)
	}
	// The LDS trusts the certificate of the machine.
	if err := lds.Server.SetClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{cert}}); err != nil {
		log.Fatal(err)
	}
	_, ldsCert := examplekit.Certificates()
	machine, err := server.New(
		server.EndPoint("localhost", 0),
		server.ApplicationURI("urn:example:machine"),
		server.ApplicationIdentity(cert, key),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.WithDiscoveryRegistration(lds.URL(),
			server.RegisterBackoff(20*time.Millisecond, time.Second),
			server.RegisterCertificateValidator(func(der []byte) error {
				if string(der) != string(ldsCert) { // the certificate of the LDS is known
					return ua.StatusBadCertificateUntrusted
				}
				return nil
			})),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	if err := machine.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = machine.Close() }()
	fmt.Println(<-registered)

	servers, err := opcua.FindServers(ctx, lds.URL())
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range servers {
		fmt.Println(s.ApplicationURI)
	}
	// Output:
	// urn:example:machine
	// urn:example:plant:server
	// urn:example:machine
}

// What was refused, and why: a security observer is told about channels,
// sessions and the operations that the server did not allow. Its events have no
// values and no credentials.
func ExampleWithSecurityObserver() {
	refused := make(chan server.SecurityEvent, 16)
	plant := examplekit.New(server.WithSecurityObserver(server.SecurityObserverFunc(func(e server.SecurityEvent) {
		if e.Kind == server.SecurityDecision {
			refused <- e
		}
	}), server.SecurityObserverOptions{})) // Decisions: true reports the allowed operations too
	n := plant.Variable("SerialNumber", "A-1")
	if err := n.SetAttribute(ua.AttributeIDAccessLevel, server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead))); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()

	if _, err := plant.Connect().WriteNodeValue(context.Background(), plant.ID("SerialNumber"), "B-2"); err != nil {
		log.Fatal(err)
	}
	e := <-refused
	fmt.Println(e.Service, e.NodeID, e.Check, errors.Is(e.Status, ua.StatusBadNotWritable))
	// Output: Write ns=1;s=SerialNumber mandated true
}
