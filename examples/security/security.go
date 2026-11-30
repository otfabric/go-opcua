// SPDX-License-Identifier: MIT

// Example security lists the endpoints of a server and connects with the
// SecurityPolicy, the MessageSecurityMode and the user identity of the flags.
//
//	go run ./examples/security -list
//	go run ./examples/security
//	go run ./examples/security -policy Aes256_Sha256_RsaPss -mode SignAndEncrypt
//	OPCUA_PASSWORD=... go run ./examples/security -user operator
//	go run ./examples/security -user-cert user.pem -user-key user-key.pem
//
// The default files of -cert, -key and -trust are those of examples/pki. The key
// decides which policies the client can use: RSA for the RSA policies, a key on
// the curve of the policy for the ECC ones.
//
// With -trust a CA certificate, the server certificate is accepted when the chain
// ends there. A deployment with CAs also has their revocation lists: give the
// client a whole trust list with opcua.TrustList (docs/security.md).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

func main() {
	var (
		endpoint = flag.String("endpoint", "opc.tcp://localhost:4840", "URL of the server")
		list     = flag.Bool("list", false, "print the endpoints and exit")
		policy   = flag.String("policy", "", "SecurityPolicy (default: the best one both sides have)")
		mode     = flag.String("mode", "SignAndEncrypt", "MessageSecurityMode: SignAndEncrypt or Sign")
		cert     = flag.String("cert", "pki/client.pem", "certificate of the client")
		key      = flag.String("key", "pki/client-key.pem", "private key of the client")
		trust    = flag.String("trust", "pki/server.pem", "certificate of the server, or of its CA")
		user     = flag.String("user", "", "user name; the password is in OPCUA_PASSWORD")
		userCert = flag.String("user-cert", "", "certificate of the user")
		userKey  = flag.String("user-key", "", "private key of the user")
	)
	flag.Parse()
	log.SetFlags(0)
	ctx := context.Background()

	endpoints, err := opcua.GetEndpoints(ctx, *endpoint)
	if err != nil {
		log.Fatal(err)
	}
	if *list {
		printEndpoints(endpoints)
		return
	}

	// The application: who this client is and which servers it trusts.
	own, err := setup.ReadCertificate(*cert)
	if err != nil {
		log.Fatal(err)
	}
	trusted, err := setup.ReadCertificate(*trust)
	if err != nil {
		log.Fatal(err)
	}
	opts := []opcua.Option{
		opcua.CertificateFile(*cert),
		opcua.PrivateKeyFile(*key),
		opcua.TrustedCertificates(trusted),
	}

	// The user: anonymous, a name with a password, or a certificate.
	token := ua.UserTokenTypeAnonymous
	switch {
	case *user != "":
		token = ua.UserTokenTypeUserName
		opts = append(opts, opcua.AuthUsername(*user, os.Getenv("OPCUA_PASSWORD")))
	case *userCert != "":
		token = ua.UserTokenTypeCertificate
		c, err := setup.ReadCertificate(*userCert)
		if err != nil {
			log.Fatal(err)
		}
		b, err := os.ReadFile(*userKey)
		if err != nil {
			log.Fatal(err)
		}
		k, err := uapolicy.ParsePrivateKey(b)
		if err != nil {
			log.Fatal(err)
		}
		opts = append(opts, opcua.AuthCertificate(c.Raw), opcua.AuthPrivateKeySigner(k))
	}

	// The endpoint: one the certificate of the client can be used with. The
	// obsolete policies Basic128Rsa15 and Basic256 are not selected unless they
	// are named, and need opcua.AllowObsoleteSecurityPolicies then.
	ep, err := opcua.SelectEndpoint(endpoints, *policy, ua.MessageSecurityModeFromString(*mode), own.Raw)
	if err != nil {
		printEndpoints(endpoints)
		log.Fatal(err)
	}
	if ep.SecurityMode == ua.MessageSecurityModeNone {
		log.Fatal("the endpoint has no security: this example does not use it (opcua.InsecureNoSecurity)")
	}
	log.Printf("endpoint %s, %s, %s", ep.EndpointURL, ep.SecurityPolicyURI, ep.SecurityMode)

	c, err := opcua.NewClient(*endpoint, append(opts, opcua.SecurityFromEndpoint(ep, token))...)
	if err != nil {
		log.Fatal(err)
	}
	if err := c.Connect(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()

	dv, err := c.ReadValue(ctx, ua.NewNumericNodeID(0, 2258))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Server time: %v\n", dv.Value.Value())
}

func printEndpoints(endpoints []*ua.EndpointDescription) {
	for _, e := range endpoints {
		var users []string
		for _, t := range e.UserIdentityTokens {
			users = append(users, strings.TrimPrefix(t.TokenType.String(), "UserTokenType"))
		}
		fmt.Printf("%-40s %-24s %-15s %s\n", e.EndpointURL,
			strings.TrimPrefix(e.SecurityPolicyURI, ua.SecurityPolicyURIPrefix),
			strings.TrimPrefix(e.SecurityMode.String(), "MessageSecurityMode"),
			strings.Join(users, ", "))
	}
}
