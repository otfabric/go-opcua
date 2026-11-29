// SPDX-License-Identifier: MIT

package security

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	stderrors "errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestSecurity_DefaultCertificate: a server installed without a certificate
// has a valid default ApplicationInstanceCertificate (ConformanceUnit
// Security Default ApplicationInstance Certificate, OPC 10000-7):
// server.WithDefaultCertificate creates it on the first start, a client that
// trusts it connects with Basic256Sha256 SignAndEncrypt, and the next start
// uses the same certificate.
func TestSecurity_DefaultCertificate(t *testing.T) {
	parallel(t)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "pki", "own", "certs", "server.pem")
	keyFile := filepath.Join(dir, "pki", "own", "private", "server.pem")
	opts := []server.Option{
		server.WithDefaultCertificate(certFile, keyFile),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
	}
	_, url := newServer(t, opts...)

	data, err := os.ReadFile(certFile)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.Contains(t, cert.DNSNames, "localhost")
	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	require.Equal(t, block.Bytes, ep.ServerCertificate)
	require.Equal(t, cert.URIs[0].String(), ep.Server.ApplicationURI)

	p := pki(t)
	c := newClient(t, url,
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(p.ClientCert),
		opcua.PrivateKey(p.ClientKey),
		opcua.TrustedCertificates(cert))
	dv, err := c.ReadValue(context.Background(), ua.NewNumericNodeID(0, id.ServerServerStatusState))
	require.NoError(t, err)
	require.Equal(t, int32(ua.ServerStateRunning), dv.Value.Value())

	// The next start reads the certificate it created.
	_, url2 := newServer(t, opts...)
	ep2 := endpointFor(t, url2, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	require.Equal(t, block.Bytes, ep2.ServerCertificate)
}

// TestSecurity_ClientDefaultCertificate: a client installed without a
// certificate has a valid default ApplicationInstanceCertificate (ConformanceUnit
// Security Default ApplicationInstance Certificate, OPC 10000-7):
// opcua.WithDefaultCertificate creates it on the first start, an
// administrator adds it to the server's trust list, and the next start
// connects with the same certificate.
func TestSecurity_ClientDefaultCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "pki", "own", "certs", "client.pem")
	keyFile := filepath.Join(dir, "pki", "own", "private", "client.pem")
	p := pki(t)

	var mu sync.Mutex
	var trusted, seen []byte
	f, url := secureServer(t, server.WithClientCertificateValidator(func(cert []byte) error {
		mu.Lock()
		defer mu.Unlock()
		seen = bytes.Clone(cert)
		if !bytes.Equal(cert, trusted) {
			return stderrors.New("not in the trust list")
		}
		return nil
	}))
	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	opts := []opcua.Option{
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.TrustedCertificates(p.ServerCertX509),
		opcua.ApplicationName("Conformance client"),
		opcua.WithDefaultCertificate(certFile, keyFile),
	}

	// First start: the server does not trust the new certificate.
	_, err := dialClient(t, url, opts...)
	require.Error(t, err)
	data, err := os.ReadFile(certFile)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	mu.Lock()
	require.Equal(t, block.Bytes, seen)
	trusted = block.Bytes
	mu.Unlock()

	// Next starts.
	for range 2 {
		c := newClient(t, url, opts...)
		dv, err := c.ReadValue(context.Background(), f.Int32)
		require.NoError(t, err)
		require.Equal(t, int32(42), dv.Value.Value())
	}
	after, err := os.ReadFile(certFile)
	require.NoError(t, err)
	require.Equal(t, data, after)
}
