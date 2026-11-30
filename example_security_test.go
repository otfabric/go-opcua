// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// A server whose certificate was issued by a CA: the trust list has the CA and
// its current revocation list, without which the certificate is refused.
func ExampleTrustList() {
	ca, err := testpki.NewCA(testpki.CurveP256, "Plant CA")
	if err != nil {
		log.Fatal(err)
	}
	key, err := testpki.NewKey(testpki.CurveP256)
	if err != nil {
		log.Fatal(err)
	}
	identity, err := testpki.Issue(key, "Plant", "urn:example:plant:server", false, ca)
	if err != nil {
		log.Fatal(err)
	}
	crl, err := testpki.NewCRL(ca.X509, ca.Key, nil)
	if err != nil {
		log.Fatal(err)
	}
	revoked, err := testpki.NewCRL(ca.X509, ca.Key, nil, identity.X509)
	if err != nil {
		log.Fatal(err)
	}
	clientKey, err := testpki.NewKey(testpki.CurveP256)
	if err != nil {
		log.Fatal(err)
	}
	client, err := testpki.Issue(clientKey, "Client", "urn:example:plant:client", false, nil)
	if err != nil {
		log.Fatal(err)
	}

	plant := examplekit.New(
		server.ApplicationIdentity(identity.Cert, identity.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
		server.WithClientCertificateTrustList(client.Cert),
	).Start()
	defer plant.Close()
	ctx := context.Background()

	for _, crls := range [][][]byte{{crl}, nil, {revoked}} {
		c, err := opcua.NewClient(plant.URL(),
			opcua.SecurityPolicy(ua.SecurityPolicyURIECCNistP256),
			opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
			opcua.Certificate(client.Cert), opcua.PrivateKeySigner(client.Key),
			opcua.RemoteCertificate(identity.Cert),
			opcua.TrustList(&ua.TrustListDataType{
				TrustedCertificates: [][]byte{ca.Cert},
				TrustedCrls:         crls,
			}),
		)
		if err != nil {
			log.Fatal(err)
		}
		err = c.Connect(ctx)
		fmt.Println(err == nil,
			errors.Is(err, ua.StatusBadCertificateRevocationUnknown),
			errors.Is(err, ua.StatusBadCertificateRevoked))
		_ = c.Close(ctx)
	}
	// Output:
	// true false false
	// false true false
	// false false true
}

// A user name. The server has a validator, without which it refuses every user.
func ExampleAuthUsername() {
	plant := examplekit.New(
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, password string) error {
			// Compare with a password hash (bcrypt, argon2) here.
			if user != "anna" || password != "correct horse" {
				return ua.StatusBadUserAccessDenied
			}
			return nil
		}),
	).Start()
	defer plant.Close()
	ctx := context.Background()

	for _, password := range []string{"correct horse", "wrong"} {
		// The password is encrypted for the server, within the encrypted channel.
		c, err := opcua.NewClient(plant.URL(), plant.Options(opcua.AuthUsername("anna", password))...)
		if err != nil {
			log.Fatal(err)
		}
		err = c.Connect(ctx)
		fmt.Println(err == nil, errors.Is(err, ua.StatusBadUserAccessDenied))
		_ = c.Close(ctx)
	}
	// Output:
	// true false
	// false true
}

// An issued token, such as a JWT. The source is asked for a new one before the
// token expires. The server decides about a token with its validator: for a JWT,
// the signature, the issuer, the audience and the times.
func ExampleAuthIssuedTokenSource() {
	plant := examplekit.New(
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.WithIssuedTokenValidator(func(tok *ua.IssuedIdentityToken) error {
			if string(tok.TokenData) != "token of the authorization service" {
				return ua.StatusBadIdentityTokenRejected
			}
			return nil
		}),
	).Start()
	defer plant.Close()
	ctx := context.Background()

	c, err := opcua.NewClient(plant.URL(), plant.Options(
		opcua.AuthIssuedTokenSource(func(context.Context) ([]byte, time.Time, error) {
			return []byte("token of the authorization service"), time.Now().Add(time.Hour), nil
		}),
	)...)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Connect(ctx))
	fmt.Println(c.Close(ctx))
	// Output:
	// <nil>
	// <nil>
}

// The server connects to the client, which it can reach and the client cannot
// reach it. The connection is secured as any other one.
func ExampleReverseConnectListener() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	l, err := uacp.ListenReverse(ctx, "127.0.0.1:0", nil)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	const serverURI = "urn:example:plant:server"
	plant := examplekit.New(
		server.ApplicationURI(serverURI),
		server.WithReverseConnect("opc.tcp://"+l.Addr().String()),
	).Start()
	defer plant.Close()

	c, err := opcua.NewClient("", plant.Options(
		opcua.ReverseConnectListener(l, opcua.ReverseServerURI(serverURI)))...)
	if err != nil {
		log.Fatal(err)
	}
	if err := c.Connect(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()
	v, err := c.ReadValue(ctx, plant.ID("Temperature"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(v.Value.Value())
	// Output: 21.5
}

// A client adds a node. The server has to enable Node Management, and the
// RolePermissions say who may use it: without any, everyone who may write.
func ExampleClient_AddNodes() {
	plant := examplekit.New(
		server.EnableNodeManagement(),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, password string) error {
			if user != "engineer" || password != "correct horse" {
				return ua.StatusBadUserAccessDenied
			}
			return nil
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := server.DefaultRoleMapper(tok)
			if _, ok := tok.(*ua.UserNameIdentityToken); ok { // the validator knows the engineer only
				roles = append(roles, ua.RoleConfigureAdmin.NodeID())
			}
			return roles
		}),
	)
	view := ua.PermissionTypeBrowse | ua.PermissionTypeRead
	if err := plant.Server.SetNamespaceDefaults(examplekit.NamespaceURI, server.NamespaceDefaults{
		RolePermissions: []*ua.RolePermissionType{
			{RoleID: ua.RoleAnonymous.NodeID(), Permissions: view},
			{RoleID: ua.RoleConfigureAdmin.NodeID(), Permissions: view | ua.PermissionTypeAddNode | ua.PermissionTypeAddReference},
		},
	}); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	ctx := context.Background()

	req := &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
		ParentNodeID:       ua.NewExpandedNodeID(plant.ID("Boiler"), "", 0),
		ReferenceTypeID:    ua.NewNumericNodeID(0, id.HasComponent),
		RequestedNewNodeID: ua.NewExpandedNodeID(plant.ID("Pressure"), "", 0),
		BrowseName:         &ua.QualifiedName{NamespaceIndex: plant.NS.ID(), Name: "Pressure"},
		NodeClass:          ua.NodeClassVariable,
		TypeDefinition:     ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
		NodeAttributes: ua.NewExtensionObject(&ua.VariableAttributes{
			SpecifiedAttributes: uint32(ua.NodeAttributesMaskDisplayName | ua.NodeAttributesMaskValue |
				ua.NodeAttributesMaskDataType | ua.NodeAttributesMaskValueRank),
			DisplayName: ua.NewLocalizedText("Pressure"),
			Value:       ua.MustVariant(1.2),
			DataType:    ua.NewNumericNodeID(0, id.Double),
			ValueRank:   -1,
		}),
	}}}
	for _, c := range []*opcua.Client{
		plant.Connect(),
		plant.Connect(opcua.AuthUsername("engineer", "correct horse")),
	} {
		res, err := c.AddNodes(ctx, req)
		if err != nil {
			log.Fatal(err)
		}
		st := res.Results[0].StatusCode
		fmt.Println(st == ua.StatusOK, st == ua.StatusBadUserAccessDenied)
	}
	// Output:
	// false true
	// true false
}
