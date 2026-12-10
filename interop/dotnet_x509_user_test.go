//go:build interop

// SPDX-License-Identifier: MIT

// X.509 user identity tokens (X509IdentityToken, OPC 10000-4 §7.40.5) against
// UA-.NETStandard 2.0.3, both ways (opcua-interop v0.26.0, serverFeatures and
// clientFeatures x509-user-token). The user certificate is the consumer
// identity of the test PKI, which the test CA issued; the untrusted identity
// is self-signed and trusted by no one. The client proves that it holds the
// key of the certificate with the UserTokenSignature of ActivateSession
// (Part 4 §5.7.3.2, §7.40.5).
//
//	go-client-to-dotnet-server   opcua.AuthCertificate / AuthPrivateKey against
//	                             the dotnet server with --certificate: its
//	                             X509Authenticator validates the user
//	                             certificate against the Users trust list
//	                             (trustedUser / issuerUser, filled from
//	                             <pki-dir>/trusted and /issuers), never
//	                             auto-accepted.
//	dotnet-client-to-go-server   the dotnet client with --user-certificate /
//	                             --user-private-key against a go-opcua server
//	                             whose DefaultUserTokenGroup trusts the test CA
//	                             (server.PushManagement.UserTokenTrustList).
//
// A user certificate the server does not trust is refused by ActivateSession
// with Bad_IdentityTokenRejected, "The user identity token is valid but the
// Server has rejected it" (Part 4 §5.7.3.3, Service results of ActivateSession):
// UA-.NETStandard 2.0.3 X509Authenticator answers it for every validation
// error but Bad_CertificateUseNotAllowed (Bad_IdentityTokenInvalid), go-opcua
// for every refusal of the user certificate by its trust list
// (SessionService.validateX509UserToken).

package interop

import (
	"crypto/rsa"
	"errors"
	"path/filepath"
	"testing"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// x509UserPolicies are the policies of the X.509 user token rows of
// opcua-interop tests/secure-cases.tsv (both SignAndEncrypt).
var x509UserPolicies = []string{"Basic256Sha256", "Aes256_Sha256_RsaPss"}

// untrustedUserIdentity is the untrusted identity of the PKI as a user
// certificate.
func untrustedUserIdentity(t *testing.T) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	certPEM := mustReadFile(t, filepath.Join(pkiDir(t), "untrusted", "cert.crt"))
	key, err := uapolicy.ParsePrivateKey(mustReadFile(t, filepath.Join(pkiDir(t), "untrusted", "cert.key")))
	if err != nil {
		t.Fatalf("untrusted key: %v", err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("untrusted key: %T, want an RSA key", key)
	}
	return pemCertDER(t, certPEM), rsaKey
}

// TestDotnetServer_X509UserToken: go-opcua client → dotnet server, a session
// with the consumer certificate as the X.509 user identity over Basic256Sha256
// and Aes256_Sha256_RsaPss SignAndEncrypt, and a read through it.
func TestDotnetServer_X509UserToken(t *testing.T) {
	requireServerFeature(t, dotnetEnv, defaultDotnetImage, "x509-user-token")
	h := startDotnetSecureServer(t)
	cert, key := consumerUserIdentity(t)
	for _, policy := range x509UserPolicies {
		t.Run(policy, func(t *testing.T) {
			c, err := connectSecureClient(t, h.endpoint, policy, "SignAndEncrypt", ua.UserTokenTypeCertificate,
				opcua.AuthCertificate(cert), opcua.AuthPrivateKey(key))
			if err != nil {
				t.Fatalf("Connect with an X.509 user token: %v", err)
			}
			ctx, nsIdx := findNS(t, c)
			v, err := c.Node(ua.NewStringNodeID(nsIdx, "Scalar.Int32")).Value(ctx)
			if err != nil {
				t.Fatalf("Value(Scalar.Int32): %v", err)
			}
			if got, ok := v.Value().(int32); !ok || got != -123456789 {
				t.Errorf("Scalar.Int32: got %v (%T), want -123456789", v.Value(), v.Value())
			}
		})
	}
}

// TestDotnetServer_X509UserToken_Untrusted: the dotnet server refuses an X.509
// user certificate that is not in its Users trust list with
// Bad_IdentityTokenRejected (Part 4 §5.7.3.3).
func TestDotnetServer_X509UserToken_Untrusted(t *testing.T) {
	requireServerFeature(t, dotnetEnv, defaultDotnetImage, "x509-user-token")
	h := startDotnetSecureServer(t)
	cert, key := untrustedUserIdentity(t)
	_, err := connectSecureClient(t, h.endpoint, "Basic256Sha256", "SignAndEncrypt", ua.UserTokenTypeCertificate,
		opcua.AuthCertificate(cert), opcua.AuthPrivateKey(key))
	if err == nil {
		t.Fatal("the server accepted an untrusted X.509 user certificate")
	}
	if !errors.Is(err, ua.StatusBadIdentityTokenRejected) {
		t.Errorf("Connect: %v, want Bad_IdentityTokenRejected", err)
	}
}

// startX509UserGoServer starts the interop go-opcua server with the go-server
// certificate, Basic256Sha256 and Aes256_Sha256_RsaPss SignAndEncrypt, and
// X.509 user tokens, which are validated against the DefaultUserTokenGroup
// (Part 12 §7.8.3): its trust list is the test CA with its revocation list,
// as is the application trust list. It returns the opc.tcp endpoint.
func startX509UserGoServer(t *testing.T) string {
	t.Helper()
	opts := []server.Option{
		server.Certificate(loadGoServerCert(t)),
		server.PrivateKey(loadGoServerKey(t)),
		server.WithPushManagement(server.PushManagement{
			TrustList:          testCATrustList(t),
			UserTokenTrustList: testCATrustList(t),
		}),
		server.EnableAuthMode(ua.UserTokenTypeCertificate),
	}
	for _, p := range x509UserPolicies {
		opts = append(opts, server.EnableSecurity(p, ua.MessageSecurityModeSignAndEncrypt))
	}
	endpoint, _ := startGoServerWithOptions(t, opts...)
	return endpoint
}

// runDotnetX509UserClient runs the dotnet client (dotnet-client identity) with
// the identity userPKIName of the test PKI as its X.509 user token and reads
// Scalar.Int32 over policy / SignAndEncrypt. It returns the result whatever
// the exit status.
func runDotnetX509UserClient(t *testing.T, endpoint, policy, userPKIName string) adapterResult {
	t.Helper()
	requireAdapterClientFeature(t, dotnetEnv, defaultDotnetImage, "x509-user-token")
	pki := pkiDir(t)
	return runSecureAdapterClientResultWith(t, dotnetEnv, defaultDotnetImage, "dotnet-client", []string{
		"-v", filepath.Join(pki, userPKIName, "cert.crt") + ":/certs/user.crt:ro",
		"-v", filepath.Join(pki, userPKIName, "cert.key") + ":/certs/user.key:ro",
	}, endpoint, "read", policy, "SignAndEncrypt",
		"--node", "nsu="+interopNamespaceURI+";s=Scalar.Int32",
		"--user-certificate", "/certs/user.crt", "--user-private-key", "/certs/user.key")
}

// TestGoServer_DotnetClient_X509UserToken: dotnet client → go-opcua server, an
// X.509 user token signed with the key of the consumer certificate, over
// Basic256Sha256 and Aes256_Sha256_RsaPss SignAndEncrypt.
func TestGoServer_DotnetClient_X509UserToken(t *testing.T) {
	requireDotnetImage(t)
	endpoint := startX509UserGoServer(t)
	for _, policy := range x509UserPolicies {
		t.Run(policy, func(t *testing.T) {
			requireAdapterReadInt32(t, runDotnetX509UserClient(t, endpoint, policy, "consumer"), "-123456789")
		})
	}
}

// TestGoServer_DotnetClient_X509UserToken_Untrusted: the go-opcua server
// refuses the untrusted certificate as the X.509 user identity of the dotnet
// client with Bad_IdentityTokenRejected (Part 4 §5.7.3.3): the
// DefaultUserTokenGroup does not trust it.
func TestGoServer_DotnetClient_X509UserToken_Untrusted(t *testing.T) {
	requireDotnetImage(t)
	endpoint := startX509UserGoServer(t)
	r := runDotnetX509UserClient(t, endpoint, "Basic256Sha256", "untrusted")
	if r.Success {
		t.Fatal("the server accepted an untrusted X.509 user certificate")
	}
	if !statusCodeIs(r.ServiceResult, ua.StatusBadIdentityTokenRejected) {
		t.Errorf("serviceResult = %s, want Bad_IdentityTokenRejected (error %s)", r.ServiceResult, r.Error)
	}
}
