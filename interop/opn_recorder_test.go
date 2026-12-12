// SPDX-License-Identifier: MIT

package interop

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// opnRecorder is a TCP forwarder in front of a server that records the
// security headers of the OpenSecureChannel requests it forwards. They are
// not encrypted (Part 6 §6.7.2.3): their ReceiverCertificateThumbprint is the
// thumbprint of the server certificate as the client sees it, which no adapter
// prints. Its address stays when the server behind it is replaced.
type opnRecorder struct {
	ln net.Listener

	mu      sync.Mutex
	backend string
	conns   []net.Conn
	headers []*uasc.AsymmetricSecurityHeader
}

func startOPNRecorder(t *testing.T) *opnRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", ":0") // a container reaches it as host.docker.internal
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	r := &opnRecorder{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.forward(c)
		}
	}()
	cleanup.Register(t, func() {
		_ = ln.Close()
		r.closeConns()
	})
	return r
}

func (r *opnRecorder) port() int { return r.ln.Addr().(*net.TCPAddr).Port }

// setBackend forwards new connections to addr.
func (r *opnRecorder) setBackend(addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backend = addr
}

// take returns the headers recorded since the last take.
func (r *opnRecorder) take() []*uasc.AsymmetricSecurityHeader {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.headers
	r.headers = nil
	return h
}

func (r *opnRecorder) closeConns() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		_ = c.Close()
	}
	r.conns = nil
}

func (r *opnRecorder) forward(client net.Conn) {
	defer func() { _ = client.Close() }()
	r.mu.Lock()
	addr := r.backend
	r.mu.Unlock()
	srv, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = srv.Close() }()
	r.mu.Lock()
	r.conns = append(r.conns, client, srv)
	r.mu.Unlock()
	go func() {
		_, _ = io.Copy(client, srv)
		_ = client.Close()
	}()
	for {
		msg, err := readUACPMessage(client)
		if err != nil {
			return
		}
		if string(msg[:3]) == "OPN" && len(msg) > 12 {
			h := &uasc.AsymmetricSecurityHeader{}
			if _, err := h.Decode(msg[12:]); err == nil { // after the SecureChannelId
				r.mu.Lock()
				r.headers = append(r.headers, h)
				r.mu.Unlock()
			}
		}
		if _, err := srv.Write(msg); err != nil {
			return
		}
	}
}

// readUACPMessage reads one message chunk: MessageType, IsFinal, MessageSize
// and the rest (Part 6 §6.7.2.2, §7.1.2.2).
func readUACPMessage(r io.Reader) ([]byte, error) {
	var head [8]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(head[4:])
	if size < 8 || size > 1<<24 {
		return nil, fmt.Errorf("message of %d bytes", size)
	}
	msg := make([]byte, size)
	copy(msg, head[:])
	_, err := io.ReadFull(r, msg[8:])
	return msg, err
}

// activations records the sessions that are activated.
type activations struct {
	server.BaseSessionObserver
	mu       sync.Mutex
	sessions []server.SessionInfo
}

func (a *activations) OnSessionActivated(info server.SessionInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions = append(a.sessions, info)
}

// take returns the sessions activated since the last take.
func (a *activations) take() []server.SessionInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions
	a.sessions = nil
	return s
}

// defaultCertServer is a go-opcua server that has no certificate but the one
// server.WithDefaultCertificate creates, behind an opnRecorder.
type defaultCertServer struct {
	host, namespace, uri string
	certFile, keyFile    string
	trust                *ua.TrustListDataType

	rec      *opnRecorder
	sessions activations
	srv      *server.Server
}

// newDefaultCertServer returns a server that is not started, with the files of
// its certificate in dir. Clients reach it at host; uri is its ApplicationUri
// and namespace that of its one Variable, Scalar.Int32; trust is the trust
// list of the client application certificates.
func newDefaultCertServer(t *testing.T, dir, host, uri, namespace string, trust *ua.TrustListDataType) *defaultCertServer {
	t.Helper()
	s := &defaultCertServer{host: host, namespace: namespace, uri: uri, trust: trust,
		certFile: filepath.Join(dir, "own", "certs", "cert.pem"), keyFile: filepath.Join(dir, "own", "private", "key.pem"),
		rec: startOPNRecorder(t)}
	cleanup.Register(t, func() {
		if s.srv != nil {
			_ = s.srv.Close()
		}
	})
	return s
}

// endpoint is the URL of the server for the machine the test runs on.
func (s *defaultCertServer) endpoint() string {
	return fmt.Sprintf("opc.tcp://localhost:%d", s.rec.port())
}

// newServer makes a server with the files; server.New creates them when they
// do not exist.
func (s *defaultCertServer) newServer() (*server.Server, error) {
	return server.New(
		server.ListenOn("0.0.0.0:0"), // any host in the EndpointUrl of the Hello
		server.EndPoint(s.host, s.rec.port()),
		server.ApplicationURI(s.uri),
		server.WithDefaultCertificate(s.certFile, s.keyFile),
		server.InsecureNoSecurity(), // discovery without security
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.WithClientTrustList(s.trust),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithSessionObserver(&s.sessions))
}

// start starts the server, or a new process' worth of it: a new server with
// the same files at the same address.
func (s *defaultCertServer) start(t *testing.T) {
	t.Helper()
	if s.srv != nil {
		if err := s.srv.Close(); err != nil {
			t.Fatalf("server.Close: %v", err)
		}
	}
	srv, err := s.newServer()
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ns := server.NewNodeNameSpace(srv, s.namespace)
	srv.AddNamespace(ns)
	ns.Objects().AddRef(ns.AddNewVariableStringNode("Scalar.Int32", int32(-123456789)), id.HasComponent, true)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	s.srv = srv
	s.rec.setBackend(fmt.Sprintf("127.0.0.1:%d", srv.Port()))
}

// files returns the content of the certificate file and the key file.
func (s *defaultCertServer) files(t *testing.T) [2][]byte {
	t.Helper()
	var out [2][]byte
	for i, path := range []string{s.certFile, s.keyFile} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("the files of the default certificate: %v", err)
		}
		out[i] = data
	}
	return out
}

// checkCertificate requires that the certificate file has a valid self-signed
// ApplicationInstanceCertificate (Part 6 §6.2.2 Table 50), which the endpoints
// present, and returns it.
func (s *defaultCertServer) checkCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(s.files(t)[0])
	if block == nil {
		t.Fatalf("%s is not PEM encoded", s.certFile)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("the default certificate: %v", err)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != s.uri || s.srv.ApplicationURI() != s.uri {
		t.Errorf("URIs %v, ApplicationUri %q, want %q only", cert.URIs, s.srv.ApplicationURI(), s.uri)
	}
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatalf("host name: %v", err)
	}
	for _, name := range []string{s.host, hostname} {
		if !slices.Contains(cert.DNSNames, name) {
			t.Errorf("dNSNames %v, without %q", cert.DNSNames, name)
		}
	}
	if cert.Version != 3 || cert.Subject.CommonName == "" || len(cert.Subject.Organization) == 0 {
		t.Errorf("version %d, subject %v", cert.Version, cert.Subject)
	}
	if want := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment |
		x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign; cert.KeyUsage != want {
		t.Errorf("keyUsage %b, want %b", cert.KeyUsage, want)
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		t.Errorf("extendedKeyUsage %v, want serverAuth and clientAuth", cert.ExtKeyUsage)
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		t.Errorf("basicConstraints present %v, cA %v", cert.BasicConstraintsValid, cert.IsCA)
	}
	if !uapolicy.IsSelfSigned(cert) {
		t.Errorf("not self-signed: subject %v, issuer %v", cert.Subject, cert.Issuer)
	}
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		t.Errorf("valid from %v to %v", cert.NotBefore, cert.NotAfter)
	}
	if err := uapolicy.CheckCertificate(ua.SecurityPolicyURIBasic256Sha256, cert.Raw); err != nil {
		t.Errorf("not usable with Basic256Sha256: %v", err)
	}
	key, err := uapolicy.ParsePrivateKey(s.files(t)[1])
	if err != nil || !cert.PublicKey.(*rsa.PublicKey).Equal(key.Public()) {
		t.Errorf("%s: %v, want the key of the certificate", s.keyFile, err)
	}
	for _, ep := range s.srv.Endpoints() {
		if ep.SecurityMode == ua.MessageSecurityModeSignAndEncrypt && !bytes.Equal(ep.ServerCertificate, cert.Raw) {
			t.Error("the secured endpoint presents another certificate")
		}
	}
	return cert
}

// checkSecured requires that the clients since the last call activated a
// session over Basic256Sha256 SignAndEncrypt and no other, and opened its
// SecureChannel to the certificate cert. It returns the thumbprint they sent.
func (s *defaultCertServer) checkSecured(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	// The SessionObserver is told after the activation.
	var sessions []server.SessionInfo
	deadline := time.Now().Add(10 * time.Second)
	for len(sessions) == 0 && time.Now().Before(deadline) {
		sessions = s.sessions.take()
		if len(sessions) == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	if len(sessions) == 0 {
		t.Error("no session was activated")
	}
	for _, info := range sessions {
		if info.SecurityPolicyURI != ua.SecurityPolicyURIBasic256Sha256 || info.SecurityMode != ua.MessageSecurityModeSignAndEncrypt {
			t.Errorf("session over %s %v, want Basic256Sha256 SignAndEncrypt", info.SecurityPolicyURI, info.SecurityMode)
		}
	}
	var thumbprint []byte
	for _, h := range s.rec.take() {
		if h.SecurityPolicyURI != ua.SecurityPolicyURIBasic256Sha256 {
			continue
		}
		thumbprint = h.ReceiverCertificateThumbprint
		if want := uapolicy.Thumbprint(cert.Raw); !bytes.Equal(thumbprint, want) {
			t.Errorf("SecureChannel to the certificate %x, want %x", thumbprint, want)
		}
	}
	if thumbprint == nil {
		t.Error("no SecureChannel with Basic256Sha256 was opened")
	}
	return thumbprint
}

// checkRefused requires that a client reached the server since the last call
// and no session was activated.
func (s *defaultCertServer) checkRefused(t *testing.T) {
	t.Helper()
	if len(s.rec.take()) == 0 {
		t.Error("the client did not reach the server")
	}
	if sessions := s.sessions.take(); len(sessions) > 0 {
		t.Errorf("sessions were activated: %+v", sessions)
	}
}

// TestOPNRecorder: the recorder and the server of the default certificate
// tests, with a go-opcua client in process. The peer clients are in
// default_certificate_peer_test.go.
func TestOPNRecorder(t *testing.T) {
	const uri, namespace = "urn:otfabric:go-opcua:interop:opn-recorder", "urn:otfabric:go-opcua:interop:opn-recorder:nodes"
	p, err := testpki.Get()
	require.NoError(t, err)
	s := newDefaultCertServer(t, t.TempDir(), "localhost", uri, namespace, &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}})
	s.start(t)
	cert := s.checkCertificate(t)
	files := s.files(t)

	read := func(trusted *x509.Certificate) error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		eps, err := opcua.GetEndpoints(ctx, s.endpoint())
		if err != nil {
			return err
		}
		i := slices.IndexFunc(eps, func(e *ua.EndpointDescription) bool { return e.SecurityMode == ua.MessageSecurityModeSignAndEncrypt })
		require.GreaterOrEqual(t, i, 0)
		require.Equal(t, s.endpoint(), eps[i].EndpointURL)
		c, err := opcua.NewClient(s.endpoint(), opcua.SecurityFromEndpoint(eps[i], ua.UserTokenTypeAnonymous),
			opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(trusted))
		require.NoError(t, err)
		if err := c.Connect(ctx); err != nil {
			return err
		}
		defer func() { _ = c.Close(ctx) }()
		ns, err := c.FindNamespace(ctx, namespace)
		require.NoError(t, err)
		dv, err := c.ReadValue(ctx, ua.NewStringNodeID(ns, "Scalar.Int32"))
		require.NoError(t, err)
		require.Equal(t, int32(-123456789), dv.Value.Value())
		return nil
	}
	require.Error(t, read(p.ServerCertX509))
	s.checkRefused(t)
	require.NoError(t, read(cert))
	seen := s.checkSecured(t, cert)

	s.start(t)
	require.Equal(t, files, s.files(t))
	require.NoError(t, read(cert))
	require.Equal(t, seen, s.checkSecured(t, cert))

	// Garbage ends the connection.
	conn, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", s.rec.port()))
	require.NoError(t, err)
	_, err = conn.Write([]byte("HELF\xff\xff\xff\xff"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, conn.Close())
	require.Empty(t, s.rec.take())
}
