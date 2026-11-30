// SPDX-License-Identifier: MIT

package gds_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// Push management (OPC 10000-12 §7): an administrator gives a server a certificate
// of the plant CA. The private key does not leave the server.
func Example_push() {
	clientCert, _ := examplekit.Certificates()
	plant := examplekit.NewManaged(
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, password string) error {
			if user != "admin" || password != "correct horse" {
				return ua.StatusBadUserAccessDenied
			}
			return nil
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := server.DefaultRoleMapper(tok)
			if _, ok := tok.(*ua.UserNameIdentityToken); ok { // the validator knows the administrator only
				roles = append(roles, ua.RoleSecurityAdmin.NodeID())
			}
			return roles
		}),
		server.WithPushManagement(server.PushManagement{
			TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{clientCert}},
			// Store: pushstore.OpenDir keeps what is pushed across restarts.
		}),
	).Start()
	defer plant.Close()
	ctx := context.Background()
	admin := gds.New(plant.Connect(opcua.AuthUsername("admin", "correct horse")))

	// The CA and its revocation list are in the trust list first: the server
	// validates its own certificate, and those of its clients, with them.
	ca, err := testpki.NewCA(testpki.CurveP256, "Plant CA")
	if err != nil {
		log.Fatal(err)
	}
	crl, err := testpki.NewCRL(ca.X509, ca.Key, nil)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := admin.WriteTrustList(ctx, &ua.TrustListDataType{
		SpecifiedLists:      uint32(ua.TrustListMasksAll),
		TrustedCertificates: [][]byte{clientCert, ca.Cert},
		TrustedCrls:         [][]byte{crl},
	}); err != nil {
		log.Fatal(err)
	}
	if err := admin.ApplyChanges(ctx); err != nil {
		log.Fatal(err)
	}

	rsaType := ua.NewNumericNodeID(0, id.RsaSha256ApplicationCertificateType)
	csr, err := admin.CreateSigningRequest(ctx, &gds.SigningRequest{CertificateType: rsaType})
	if err != nil {
		log.Fatal(err)
	}
	cert, err := testpki.IssueFromCSR(csr, ca.X509, ca.Key) // the work of the CA
	if err != nil {
		log.Fatal(err)
	}
	if _, err := admin.UpdateCertificate(ctx, &gds.CertificateUpdate{
		CertificateType: rsaType, Certificate: cert, IssuerCertificates: [][]byte{ca.Cert},
	}); err != nil {
		log.Fatal(err)
	}
	if err := admin.ApplyChanges(ctx); err != nil {
		log.Fatal(err)
	}

	endpoints, err := opcua.GetEndpoints(ctx, plant.URL())
	if err != nil {
		log.Fatal(err)
	}
	now, err := x509.ParseCertificates(endpoints[0].ServerCertificate)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(now[0].Issuer.CommonName)
	// Output: Plant CA
}
