// SPDX-License-Identifier: MIT

package opcua

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/otfabric/go-opcua/internal/appcert"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

// defaultCertClient returns a client with WithDefaultCertificate in dir and
// the options opts, and the files.
func defaultCertClient(t *testing.T, dir string, opts ...Option) (*Client, string, string, error) {
	t.Helper()
	certFile, keyFile := filepath.Join(dir, "own", "cert.pem"), filepath.Join(dir, "own", "private", "key.pem")
	c, err := NewClient("opc.tcp://localhost:4840", append([]Option{
		SecurityPolicy(ua.SecurityPolicyURIBasic256Sha256),
		SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
		WithDefaultCertificate(certFile, keyFile),
	}, opts...)...)
	return c, certFile, keyFile, err
}

// TestWithDefaultCertificate: the client creates its default certificate on
// the first start and keeps it on the next ones.
func TestWithDefaultCertificate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c, certFile, keyFile, err := defaultCertClient(t, dir, ApplicationName("Historian"))
	require.NoError(t, err)
	cert, err := uapolicy.ParseCertificate(c.cfg.sechan.Certificate)
	require.NoError(t, err)
	hostname, err := os.Hostname()
	require.NoError(t, err)
	require.Equal(t, "Historian", cert.Subject.CommonName)
	require.Empty(t, cert.Subject.Organization)
	require.Len(t, cert.URIs, 1)
	require.Equal(t, appcert.URN(hostname, "Historian"), cert.URIs[0].String())
	require.Equal(t, cert.URIs[0].String(), c.cfg.session.ClientDescription.ApplicationURI)
	require.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, cert.ExtKeyUsage)
	require.Equal(t, cert.PublicKey, c.cfg.sechan.LocalKey.Public())
	require.NoError(t, uapolicy.CheckCertificate(ua.SecurityPolicyURIBasic256Sha256, cert.Raw))

	// The next start, with another ApplicationName.
	again, _, _, err := defaultCertClient(t, dir)
	require.NoError(t, err)
	require.Equal(t, cert.Raw, again.cfg.sechan.Certificate)
	require.Equal(t, cert.URIs[0].String(), again.cfg.session.ClientDescription.ApplicationURI)

	// Half the pair is gone: nothing is created in its place.
	require.NoError(t, os.Remove(certFile))
	_, _, _, err = defaultCertClient(t, dir)
	require.ErrorContains(t, err, "opcua: reading the default certificate")
	require.NoFileExists(t, certFile)
	require.FileExists(t, keyFile)
}

// TestWithDefaultCertificateApplicationURI: the ApplicationURI option, before
// or after, is the URI of the certificate, and the default without any name.
func TestWithDefaultCertificateApplicationURI(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c, _, _, err := defaultCertClient(t, dir, ApplicationURI("urn:acme:historian"))
	require.NoError(t, err)
	cert, err := uapolicy.ParseCertificate(c.cfg.sechan.Certificate)
	require.NoError(t, err)
	require.Equal(t, "urn:acme:historian", cert.URIs[0].String())
	require.Equal(t, "urn:acme:historian", c.cfg.session.ClientDescription.ApplicationURI)
	_, _, _, err = defaultCertClient(t, dir, ApplicationURI("urn:acme:other"))
	require.ErrorContains(t, err, "is not for the ApplicationUri urn:acme:other")

	hostname, err := os.Hostname()
	require.NoError(t, err)
	for _, opts := range [][]Option{nil, {ApplicationName("")}} {
		c, _, _, err = defaultCertClient(t, t.TempDir(), opts...)
		require.NoError(t, err)
		cert, err = uapolicy.ParseCertificate(c.cfg.sechan.Certificate)
		require.NoError(t, err)
		require.Equal(t, appcert.URN(hostname, "otfabric:opcua:client"), cert.URIs[0].String())
		require.Equal(t, DefaultSessionConfig().ClientDescription.ApplicationName.Text, cert.Subject.CommonName)
	}
}

// TestWithDefaultCertificateConfigured: a certificate or key of another
// option takes precedence, before or after WithDefaultCertificate, and the
// files are neither read nor created.
func TestWithDefaultCertificateConfigured(t *testing.T) {
	t.Parallel()
	own, ownCert, ownKey, err := defaultCertClient(t, t.TempDir())
	require.NoError(t, err)
	key, err := loadPrivateKey(ownKey)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for name, opts := range map[string][]Option{
		"Certificate and PrivateKey": {Certificate(own.cfg.sechan.Certificate), PrivateKey(own.cfg.sechan.LocalKey)},
		"Files":                      {CertificateFile(ownCert), PrivateKeyFile(ownKey)},
		"Only the certificate":       {Certificate(own.cfg.sechan.Certificate)},
		"Only the key":               {PrivateKeySigner(key)},
		"Only an ECC key":            {PrivateKeySigner(ecKey)},
	} {
		dir := t.TempDir()
		c, certFile, keyFile, err := defaultCertClient(t, dir, opts...)
		require.NoError(t, err, name)
		require.NoFileExists(t, certFile, name)
		require.NoFileExists(t, keyFile, name)
		// The options given first.
		first, err := NewClient("opc.tcp://localhost:4840", append(opts, InsecureNoSecurity(), WithDefaultCertificate(certFile, keyFile))...)
		require.NoError(t, err, name)
		require.NoFileExists(t, certFile, name)
		require.Equal(t, c.cfg.sechan.Certificate, first.cfg.sechan.Certificate, name)
		require.Equal(t, c.cfg.sechan.LocalKey, first.cfg.sechan.LocalKey, name)
	}

	for _, files := range [][2]string{{"", "key"}, {"cert", ""}} {
		_, err := NewClient("opc.tcp://localhost:4840", InsecureNoSecurity(), WithDefaultCertificate(files[0], files[1]))
		require.ErrorContains(t, err, "needs a certificate and a key file")
	}
}
