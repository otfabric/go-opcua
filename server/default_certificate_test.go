// SPDX-License-Identifier: MIT

package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/appcert"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

// defaultCertConfig is the configuration of a server with
// WithDefaultCertificate in dir and the options opts.
func defaultCertConfig(t *testing.T, dir string, opts ...Option) (*serverConfig, string, string) {
	t.Helper()
	certFile, keyFile := filepath.Join(dir, "own", "cert.pem"), filepath.Join(dir, "own", "private", "key.pem")
	cfg := &serverConfig{applicationName: "Pump", manufacturerName: "Acme"}
	for _, o := range append([]Option{
		EndPoint("192.0.2.1", 4840), EndPoint("fe80::1%eth0", 4840), EndPoint("pump.example", 4840), EndPoint("pump.example", 4841),
		WithDefaultCertificate(certFile, keyFile),
	}, opts...) {
		require.NoError(t, o(cfg))
	}
	return cfg, certFile, keyFile
}

// readCert reads the certificate of a PEM file.
func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	require.Equal(t, "CERTIFICATE", block.Type)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

// TestDefaultCertificateCreated: the certificate WithDefaultCertificate
// creates is a valid self-signed ApplicationInstanceCertificate of OPC
// 10000-6 §6.2.2 Table 50, and the server uses it.
func TestDefaultCertificateCreated(t *testing.T) {
	t.Parallel()
	cfg, certFile, keyFile := defaultCertConfig(t, t.TempDir())
	require.NoError(t, cfg.applyDefaultCertificate())

	cert := readCert(t, certFile)
	hostname, err := os.Hostname()
	require.NoError(t, err)
	require.Equal(t, 3, cert.Version)
	require.Equal(t, "Pump", cert.Subject.CommonName)
	require.Equal(t, []string{"Acme"}, cert.Subject.Organization)
	require.Len(t, cert.URIs, 1)
	require.Equal(t, appcert.URN(hostname, "Pump"), cert.URIs[0].String())
	require.Equal(t, cert.URIs[0].String(), cfg.applicationURI)
	require.Equal(t, []string{"pump.example", hostname}, cert.DNSNames)
	require.Len(t, cert.IPAddresses, 2)
	require.True(t, cert.IPAddresses[0].Equal(net.ParseIP("192.0.2.1")))
	require.True(t, cert.IPAddresses[1].Equal(net.ParseIP("fe80::1")))
	require.Equal(t, x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment|x509.KeyUsageKeyEncipherment|
		x509.KeyUsageDataEncipherment|x509.KeyUsageCertSign, cert.KeyUsage)
	require.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, cert.ExtKeyUsage)
	require.True(t, cert.BasicConstraintsValid)
	require.False(t, cert.IsCA)
	require.Len(t, cert.SubjectKeyId, 20)
	require.Equal(t, cert.SubjectKeyId, cert.AuthorityKeyId)
	require.Equal(t, cert.Subject.String(), cert.Issuer.String())
	require.NoError(t, cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature))
	require.Equal(t, appcert.KeyBits, cert.PublicKey.(*rsa.PublicKey).N.BitLen())
	require.WithinDuration(t, time.Now().Add(appcert.Lifetime), cert.NotAfter, time.Minute)
	require.True(t, time.Now().After(cert.NotBefore))
	require.NoError(t, uapolicy.CheckCertificate(ua.SecurityPolicyURIBasic256Sha256, cert.Raw))

	info, err := os.Stat(keyFile)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	require.True(t, cfg.canSecure())
	der, key := cfg.primaryIdentity()
	require.Equal(t, cert.Raw, der)
	require.Equal(t, cert.PublicKey, key.Public())

	// The next start reads it.
	again, _, _ := defaultCertConfig(t, filepath.Dir(filepath.Dir(certFile)))
	require.NoError(t, again.applyDefaultCertificate())
	der2, _ := again.primaryIdentity()
	require.Equal(t, cert.Raw, der2)
}

// TestDefaultCertificateApplicationURI: the certificate carries the
// ApplicationUri of the ApplicationURI option, and one for another
// ApplicationUri is refused.
func TestDefaultCertificateApplicationURI(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg, certFile, _ := defaultCertConfig(t, dir, ApplicationURI("urn:acme:pump"))
	require.NoError(t, cfg.applyDefaultCertificate())
	require.Equal(t, "urn:acme:pump", readCert(t, certFile).URIs[0].String())

	other, _, _ := defaultCertConfig(t, dir, ApplicationURI("urn:acme:valve"))
	require.ErrorContains(t, other.applyDefaultCertificate(), "is not for the ApplicationUri urn:acme:valve")

	// An ApplicationUri that is no URI: nothing is created.
	bad, badCert, badKey := defaultCertConfig(t, t.TempDir(), ApplicationURI("urn:acme\x00pump"))
	require.ErrorContains(t, bad.applyDefaultCertificate(), "creating the default certificate")
	require.NoFileExists(t, badCert)
	require.NoFileExists(t, badKey)
}

// TestDefaultCertificateConfigured: a server with a certificate of its own
// neither reads nor creates the default.
func TestDefaultCertificateConfigured(t *testing.T) {
	t.Parallel()
	own, _, _ := defaultCertConfig(t, t.TempDir())
	require.NoError(t, own.applyDefaultCertificate())
	der, key := own.primaryIdentity()

	cfg, certFile, keyFile := defaultCertConfig(t, t.TempDir(), ApplicationIdentity(der, key))
	require.NoError(t, cfg.applyDefaultCertificate())
	require.NoFileExists(t, certFile)
	require.NoFileExists(t, keyFile)

	// Half an identity of its own is not completed or replaced either.
	for _, o := range []Option{Certificate(der), PrivateKey(key)} {
		half, certFile, _ := defaultCertConfig(t, t.TempDir(), o)
		require.NoError(t, half.applyDefaultCertificate())
		require.NoFileExists(t, certFile)
		require.False(t, half.canSecure())
	}

	require.Error(t, WithDefaultCertificate("", keyFile)(cfg))
	require.Error(t, WithDefaultCertificate(certFile, "")(cfg))
}

// TestDefaultCertificateRefused: files New cannot use.
func TestDefaultCertificateRefused(t *testing.T) {
	t.Parallel()
	good, goodCert, goodKey := defaultCertConfig(t, t.TempDir())
	require.NoError(t, good.applyDefaultCertificate())
	certPEM, err := os.ReadFile(goodCert)
	require.NoError(t, err)
	keyPEM, err := os.ReadFile(goodKey)
	require.NoError(t, err)
	other, otherCert, _ := defaultCertConfig(t, t.TempDir())
	require.NoError(t, other.applyDefaultCertificate())
	otherPEM, err := os.ReadFile(otherCert)
	require.NoError(t, err)
	key, err := uapolicy.ParsePrivateKey(keyPEM)
	require.NoError(t, err)
	tmpl := readCert(t, goodCert)
	tmpl.SerialNumber = big.NewInt(2)
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
	expired, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		cert, key []byte // nil: no file
		err       string
	}{
		{"OnlyTheCertificate", certPEM, nil, "reading the default certificate"},
		{"OnlyTheKey", nil, keyPEM, "reading the default certificate"},
		{"NoCertificate", []byte("garbage"), keyPEM, "default certificate"},
		{"NoKey", certPEM, []byte("garbage"), "default certificate key"},
		{"AnotherKey", otherPEM, keyPEM, "private key does not belong"},
		{"Expired", expired, keyPEM, "is valid from"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, certFile, keyFile := defaultCertConfig(t, t.TempDir())
			require.NoError(t, os.MkdirAll(filepath.Dir(keyFile), 0o700))
			for _, f := range []struct {
				path string
				data []byte
			}{{certFile, tc.cert}, {keyFile, tc.key}} {
				if f.data != nil {
					require.NoError(t, os.WriteFile(f.path, f.data, 0o600))
				}
			}
			require.ErrorContains(t, cfg.applyDefaultCertificate(), tc.err)
		})
	}

	// A DER certificate is read as well.
	cfg, certFile, keyFile := defaultCertConfig(t, t.TempDir())
	require.NoError(t, os.MkdirAll(filepath.Dir(keyFile), 0o700))
	require.NoError(t, os.WriteFile(certFile, readCert(t, goodCert).Raw, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	require.NoError(t, cfg.applyDefaultCertificate())
}

// TestDefaultCertificateNotWritten: a file that cannot be written fails
// New. The key file is a link to a file in a directory that does not exist:
// it does not exist itself, and writing it fails.
func TestDefaultCertificateNotWritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.pem")
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing", "key.pem"), keyFile))
	cfg := &serverConfig{applicationName: "Pump", manufacturerName: "Acme"}
	require.NoError(t, WithDefaultCertificate(filepath.Join(dir, "cert.pem"), keyFile)(cfg))
	require.ErrorContains(t, cfg.applyDefaultCertificate(), "creating the default certificate")
	require.NoFileExists(t, filepath.Join(dir, "cert.pem"))
}
