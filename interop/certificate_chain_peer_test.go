//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// chainPeer is a peer of the tests of certificate chains and revocation lists.
type chainPeer struct {
	name       string // as in the directions of the ledgers and the test PKI
	env, image string
	// server is false for a peer whose server knows no CA: it trusts the
	// certificates of a directory, each by itself.
	server bool
}

func chainPeers() []chainPeer {
	return []chainPeer{
		{"open62541", open62541Env, defaultOpen62541Image, true},
		{"milo", "MILO_IMAGE", defaultMiloImage, true},
		{"async-opcua", asyncOpcuaEnv, defaultAsyncOpcuaImage, false},
		{"dotnet", dotnetEnv, defaultDotnetImage, true},
		{"node-opcua", nodeOpcuaEnv, defaultNodeOpcuaImage, true},
		{"asyncua", asyncuaEnv, defaultAsyncuaImage, true},
		{"o6-python", o6PythonEnv, defaultO6PythonImage, true},
		{"awcullen", awcullenEnv, defaultAwcullenImage, true},
	}
}

// chainPKI is a root CA with an intermediate CA, each with a revocation list,
// and a second root CA that nobody trusts.
type chainPKI struct {
	root, intermediate, stranger *testpki.Identity
	revoked                      []*x509.Certificate // by root
}

func newChainPKI(t *testing.T) *chainPKI {
	t.Helper()
	ca := func(cn string, issuer *testpki.Identity) *testpki.Identity {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		id, err := testpki.Issue(key, cn, "", true, issuer)
		if err != nil {
			t.Fatalf("issue %s: %v", cn, err)
		}
		return id
	}
	p := &chainPKI{root: ca("Interop Root CA", nil), stranger: ca("Interop Unknown CA", nil)}
	p.intermediate = ca("Interop Intermediate CA", p.root)
	return p
}

// issue returns an application instance certificate of issuer for key.
func (p *chainPKI) issue(t *testing.T, issuer *testpki.Identity, key crypto.Signer, cn, uri string) *x509.Certificate {
	t.Helper()
	id, err := testpki.Issue(key, cn, uri, false, issuer)
	if err != nil {
		t.Fatalf("issue %s: %v", cn, err)
	}
	return id.X509
}

func (p *chainPKI) crls(t *testing.T) (root, intermediate []byte) {
	t.Helper()
	root, err := testpki.NewCRL(p.root.X509, p.root.Key, nil, p.revoked...)
	if err == nil {
		intermediate, err = testpki.NewCRL(p.intermediate.X509, p.intermediate.Key, nil)
	}
	if err != nil {
		t.Fatalf("revocation lists: %v", err)
	}
	return root, intermediate
}

// install adds the root CA to the trusted and the intermediate CA to the issuer
// certificates of a --pki-dir, with their revocation lists.
func (p *chainPKI) install(t *testing.T, dir string) error {
	t.Helper()
	rootCRL, intermediateCRL := p.crls(t)
	for _, f := range []struct {
		path, kind string
		der        []byte
	}{
		{"trusted/certs/chain-root.crt", "CERTIFICATE", p.root.Cert},
		{"trusted/crl/chain-root.crl", "X509 CRL", rootCRL},
		{"issuers/certs/chain-intermediate.crt", "CERTIFICATE", p.intermediate.Cert},
		{"issuers/crl/chain-intermediate.crl", "X509 CRL", intermediateCRL},
	} {
		path := filepath.Join(dir, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: f.kind, Bytes: f.der}), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// trustList is what install writes, for go-opcua.
func (p *chainPKI) trustList(t *testing.T) *ua.TrustListDataType {
	t.Helper()
	rootCRL, intermediateCRL := p.crls(t)
	return &ua.TrustListDataType{
		TrustedCertificates: [][]byte{p.root.Cert}, TrustedCrls: [][]byte{rootCRL},
		IssuerCertificates: [][]byte{p.intermediate.Cert}, IssuerCrls: [][]byte{intermediateCRL},
	}
}

// chainCase is a certificate that a server with the lists of a chainPKI accepts
// or refuses.
type chainCase struct {
	name string
	cert *x509.Certificate
	want ua.StatusCode // what the validation of Part 4 §6.1.3 Table 100 finds
}

// chainCases are, for the key and ApplicationUri of a client, the certificates of
// security.cert.chains (the server completes the chain from its issuer
// certificates, Part 4 §6.1.3), or of security.cert.crl: the only difference
// between the accepted and the refused one is the entry in the revocation list.
func (p *chainPKI) chainCases(t *testing.T, key crypto.Signer, uri string, revocation bool) []chainCase {
	t.Helper()
	if !revocation {
		return []chainCase{
			{"issued-by-intermediate", p.issue(t, p.intermediate, key, "Chain client", uri), ua.StatusOK},
			{"issued-by-unknown-ca", p.issue(t, p.stranger, key, "Chain client", uri), ua.StatusBadCertificateUntrusted},
		}
	}
	revoked := p.issue(t, p.root, key, "Revoked client", uri)
	p.revoked = append(p.revoked, revoked)
	return []chainCase{
		{"not-revoked", p.issue(t, p.root, key, "Current client", uri), ua.StatusOK},
		{"revoked", revoked, ua.StatusBadCertificateRevoked},
	}
}

// TestCertificateChain_Peers: an application instance certificate that an
// intermediate CA issued is accepted by a server that trusts the root CA and has
// the intermediate CA among its issuer certificates (OPC 10000-4 §6.1.3).
func TestCertificateChain_Peers(t *testing.T) { runChainPeers(t, "security.cert.chains", false) }

// TestCertificateRevocation_Peers: a certificate on the revocation list of its CA
// is refused (OPC 10000-4 §6.1.3 Table 100, Find Revocation List and Revocation
// Check).
func TestCertificateRevocation_Peers(t *testing.T) { runChainPeers(t, "security.cert.crl", true) }

func runChainPeers(t *testing.T, capability string, revocation bool) {
	for _, p := range chainPeers() {
		if p.server {
			t.Run(p.name+"/coverage/"+capability+"/go-client-to-"+p.name+"-server", func(t *testing.T) {
				assertServerValidatesChain(t, p, revocation)
			})
		}
		t.Run(p.name+"/coverage/"+capability+"/"+p.name+"-client-to-go-server", func(t *testing.T) {
			assertGoServerValidatesChain(t, p, revocation)
		})
	}
}

// assertServerValidatesChain connects go-opcua to the server of the peer with each
// of the certificates.
func assertServerValidatesChain(t *testing.T, p chainPeer, revocation bool) {
	pki := newChainPKI(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const uri = "urn:otfabric:go-opcua:interop:chain-client"
	cases := pki.chainCases(t, key, uri, revocation)
	fixtures := absFixtureDir(t)
	h := startSecureAdapterServerPKI(t, p.env, p.image, p.name+"-server", fixtures, func(dir string) error { return pki.install(t, dir) })

	for _, c := range cases {
		cl, err := connectSecureClient(t, h.endpoint, "Basic256Sha256", "SignAndEncrypt", ua.UserTokenTypeAnonymous,
			opcua.AuthAnonymous(), opcua.Certificate(c.cert.Raw), opcua.PrivateKey(key), opcua.ApplicationURI(uri))
		if c.want == ua.StatusOK {
			if err != nil {
				t.Errorf("%s: refused: %v", c.name, err)
				continue
			}
			readChainNode(t, cl)
			continue
		}
		// Part 4 §6.1.3: the server may tell the client only
		// Bad_SecurityChecksFailed.
		switch {
		case err == nil:
			t.Errorf("%s: accepted, want a refusal (%v)", c.name, c.want)
		case !errors.Is(err, c.want) && !isCertRejectionError(err) && !errors.Is(err, ua.StatusBadCertificateChainIncomplete):
			t.Errorf("%s: %v, want %v or BadSecurityChecksFailed", c.name, err, c.want)
		default:
			t.Logf("%s: refused: %v", c.name, err)
		}
	}
}

func readChainNode(t *testing.T, c *opcua.Client) {
	t.Helper()
	ctx, nsIdx := findNS(t, c)
	resp, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewStringNodeID(nsIdx, "Scalar.Int32"), AttributeID: ua.AttributeIDValue}}})
	if err != nil {
		t.Errorf("Read: %v", err)
		return
	}
	if st := resp.Results[0].Status; st != ua.StatusOK {
		t.Errorf("Read: %v", st)
	}
}

// rejections collects what the server refused.
type rejections struct {
	server.BaseSessionObserver
	mu  sync.Mutex
	got []server.Rejection
	ch  chan struct{}
}

func (r *rejections) OnRejected(rej server.Rejection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, rej)
	select {
	case r.ch <- struct{}{}:
	default:
	}
}

// of returns why the server refused cert, or StatusOK when it does not within a
// few seconds: the observer is called after the client has its answer.
func (r *rejections) of(cert []byte) ua.StatusCode {
	timeout := time.After(5 * time.Second)
	for {
		r.mu.Lock()
		for _, rej := range r.got {
			if string(rej.ClientCertificate) == string(cert) {
				r.mu.Unlock()
				return rej.Status
			}
		}
		r.mu.Unlock()
		select {
		case <-r.ch:
		case <-timeout:
			return ua.StatusOK
		}
	}
}

// assertGoServerValidatesChain connects the client of the peer to go-opcua with
// certificates for its own key.
func assertGoServerValidatesChain(t *testing.T, p chainPeer, revocation bool) {
	requireOptionalPeer(t, p.env, p.image)
	keyFile := filepath.Join(pkiDir(t), p.name+"-client", "cert.key")
	key := loadRSAKey(t, keyFile)
	own := loadCACert(t, filepath.Join(pkiDir(t), p.name+"-client", "cert.crt"))
	if len(own.URIs) != 1 {
		t.Fatalf("certificate of %s-client: %d URIs, want its ApplicationUri", p.name, len(own.URIs))
	}
	pki := newChainPKI(t)
	cases := pki.chainCases(t, key, own.URIs[0].String(), revocation)
	seen := &rejections{ch: make(chan struct{}, 1)}
	endpoint := startChainGoServer(t, pki.trustList(t), seen)

	dir := containerScratchDir(t)
	for _, c := range cases {
		certFile := filepath.Join(dir, c.name+".crt")
		if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw}), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := shareWithContainers(dir); err != nil {
			t.Fatal(err)
		}
		res := runSecureAdapterClientFiles(t, p.env, p.image, certFile, keyFile, nil, endpoint, "read", "Basic256Sha256", "SignAndEncrypt",
			"--node", "nsu="+interopNamespaceURI+";s=Scalar.Int32")
		if c.want == ua.StatusOK {
			if !res.Success {
				t.Errorf("%s: refused: %s error=%s; the server says %v", c.name, res.ServiceResult, res.Error, seen.of(c.cert.Raw))
			}
			continue
		}
		if res.Success {
			t.Errorf("%s: accepted, want a refusal (%v)", c.name, c.want)
			continue
		}
		if got := seen.of(c.cert.Raw); got != c.want && (revocation || got != ua.StatusBadCertificateChainIncomplete) {
			t.Errorf("%s: the server refused with %v, want %v; the client says %s error=%s", c.name, got, c.want, res.ServiceResult, res.Error)
		} else {
			t.Logf("%s: refused with %v; the client says %s", c.name, got, res.ServiceResult)
		}
	}
}

func startChainGoServer(t *testing.T, trust *ua.TrustListDataType, o server.SessionObserver) string {
	t.Helper()
	s, err := server.New(
		server.ListenOn("0.0.0.0:0"),
		server.EndPoint("host.docker.internal", 0),
		server.Certificate(loadGoServerCert(t)),
		server.PrivateKey(loadGoServerKey(t)),
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithClientTrustList(trust),
		server.WithSessionObserver(o),
	)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ns := server.NewNodeNameSpace(s, interopNamespaceURI)
	s.AddNamespace(ns)
	ns.Objects().AddRef(ns.AddNewVariableStringNode("Scalar.Int32", int32(42)), server.RefTypeIDHasComponent, true)
	ctx, cancel := context.WithCancel(context.Background())
	cleanup.Register(t, func() { cancel(); _ = s.Close() })
	if err := s.Start(ctx); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	return fmt.Sprintf("opc.tcp://localhost:%d%s", s.Port(), endpointPath)
}
