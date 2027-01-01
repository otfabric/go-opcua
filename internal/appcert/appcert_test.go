// SPDX-License-Identifier: MIT

package appcert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fileperm"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

// config is the configuration of a certificate in dir.
func config(dir string) Config {
	return Config{
		CertFile:     filepath.Join(dir, "own", "cert.pem"),
		KeyFile:      filepath.Join(dir, "own", "private", "key.pem"),
		DefaultName:  "Pump",
		CommonName:   "Pump",
		Organization: "Acme",
		Hosts:        []string{"192.0.2.1", "pump.example", "", "pump.example"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

// parse parses the certificate Load returns.
func parse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestLoadCreates(t *testing.T) {
	t.Parallel()
	c := config(t.TempDir())
	der, key, err := Load(c)
	require.NoError(t, err)
	cert := parse(t, der)
	hostname, err := os.Hostname()
	require.NoError(t, err)
	require.Equal(t, []string{"Acme"}, cert.Subject.Organization)
	require.Equal(t, "Pump", cert.Subject.CommonName)
	require.Len(t, cert.URIs, 1)
	require.Equal(t, URN(hostname, "Pump"), cert.URIs[0].String())
	require.Contains(t, cert.DNSNames, "pump.example")
	require.Contains(t, cert.DNSNames, hostname)
	require.Len(t, cert.IPAddresses, 1)
	require.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, cert.ExtKeyUsage)
	require.Equal(t, KeyBits, cert.PublicKey.(*rsa.PublicKey).N.BitLen())
	require.Equal(t, cert.PublicKey, key.Public())
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{c.KeyFile: 0o600, filepath.Dir(c.KeyFile): 0o700} {
			info, err := os.Stat(path)
			require.NoError(t, err)
			fileperm.Require(t, mode, info)
		}
	}

	// The files are the identity: they are read, not created again, and
	// need the ApplicationUri that is asked for.
	again, _, err := Load(c)
	require.NoError(t, err)
	require.Equal(t, der, again)
	c.ApplicationURI = cert.URIs[0].String()
	again, _, err = Load(c)
	require.NoError(t, err)
	require.Equal(t, der, again)
	c.ApplicationURI = "urn:acme:valve"
	_, _, err = Load(c)
	require.ErrorContains(t, err, "is not for the ApplicationUri urn:acme:valve")

	// A DER certificate is read as well.
	c.ApplicationURI = ""
	require.NoError(t, os.WriteFile(c.CertFile, der, 0o600))
	again, _, err = Load(c)
	require.NoError(t, err)
	require.Equal(t, der, again)
}

func TestLoadApplicationURI(t *testing.T) {
	t.Parallel()
	c := config(t.TempDir())
	c.ApplicationURI, c.Organization = "urn:acme:pump", ""
	der, _, err := Load(c)
	require.NoError(t, err)
	cert := parse(t, der)
	require.Equal(t, "urn:acme:pump", cert.URIs[0].String())
	require.Empty(t, cert.Subject.Organization)

	c = config(t.TempDir())
	c.ApplicationURI = "urn:acme\x00pump"
	_, _, err = Load(c)
	require.ErrorContains(t, err, "creating the default certificate")
	require.NoFileExists(t, c.CertFile)
	require.NoFileExists(t, c.KeyFile)
}

// TestLoadConcurrent: the callers of one process get the same certificate.
func TestLoadConcurrent(t *testing.T) {
	t.Parallel()
	c := config(t.TempDir())
	ders := make([][]byte, 8)
	var wg sync.WaitGroup
	for i := range ders {
		wg.Go(func() {
			der, _, err := Load(c)
			if err == nil {
				ders[i] = der
			}
		})
	}
	wg.Wait()
	require.NotEmpty(t, ders[0])
	for _, der := range ders {
		require.Equal(t, ders[0], der)
	}
}

func TestLoadRefused(t *testing.T) {
	t.Parallel()
	good, other := config(t.TempDir()), config(t.TempDir())
	der, key, err := Load(good)
	require.NoError(t, err)
	otherDER, _, err := Load(other)
	require.NoError(t, err)
	keyPEM, err := os.ReadFile(good.KeyFile)
	require.NoError(t, err)
	tmpl := parse(t, der)
	tmpl.SerialNumber = big.NewInt(2)
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
	expired, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(24*time.Hour), time.Now().Add(48*time.Hour)
	early, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	tmpl.NotBefore, tmpl.URIs = time.Now().Add(-time.Hour), nil
	noURI, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	tmpl.URIs = []*url.URL{{Scheme: "urn", Opaque: "acme:pump"}, {Scheme: "urn", Opaque: "acme:valve"}}
	twoURIs, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	damaged := bytes.Clone(der)
	damaged[len(damaged)-1] ^= 1 // in the signature
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edDER, err := x509.MarshalPKCS8PrivateKey(ed)
	require.NoError(t, err)
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})

	for _, tc := range []struct {
		name      string
		cert, key []byte // nil: no file
		err       string
	}{
		{"OnlyTheCertificate", der, nil, "reading the default certificate"},
		{"OnlyTheKey", nil, keyPEM, "reading the default certificate"},
		{"NoCertificate", []byte("garbage"), keyPEM, "default certificate"},
		{"NoKey", der, []byte("garbage"), "default certificate key"},
		{"AnotherKey", otherDER, keyPEM, "private key does not belong"},
		{"AnotherKeyType", der, edPEM, "private key does not belong"},
		{"Expired", expired, keyPEM, "is valid from"},
		{"NotYetValid", early, keyPEM, "is valid from"},
		{"NoURI", noURI, keyPEM, "has 0 URIs"},
		{"TwoURIs", twoURIs, keyPEM, "has 2 URIs"},
		{"DamagedSignature", damaged, keyPEM, "signature of the self-signed certificate is not valid"},
		{"TruncatedCertificate", der[:len(der)/2], keyPEM, "default certificate"},
		{"TruncatedKey", der, keyPEM[:len(keyPEM)/2], "default certificate key"},
		{"EmptyFiles", []byte{}, []byte{}, "default certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config(t.TempDir())
			require.NoError(t, os.MkdirAll(filepath.Dir(c.KeyFile), 0o700))
			for path, data := range map[string][]byte{c.CertFile: tc.cert, c.KeyFile: tc.key} {
				if data != nil {
					require.NoError(t, os.WriteFile(path, data, 0o600))
				}
			}
			_, _, err := Load(c)
			require.ErrorContains(t, err, tc.err)
			// Nothing was replaced or created.
			for path, data := range map[string][]byte{c.CertFile: tc.cert, c.KeyFile: tc.key} {
				got, err := os.ReadFile(path)
				if data == nil {
					require.ErrorIs(t, err, os.ErrNotExist)
					continue
				}
				require.NoError(t, err)
				require.Equal(t, data, got)
			}
		})
	}
}

// TestLoadNotWritten: files that cannot be written. A key file that appears
// meanwhile, here a dangling link, is not overwritten or followed.
func TestLoadNotWritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := config(dir)
	require.NoError(t, os.MkdirAll(filepath.Dir(c.KeyFile), 0o700))
	target := filepath.Join(dir, "target")
	require.NoError(t, os.Symlink(target, c.KeyFile))
	_, _, err := Load(c)
	require.ErrorContains(t, err, "creating the default certificate")
	require.NoFileExists(t, target)
	require.NoFileExists(t, c.CertFile)

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	// A directory that cannot be made.
	ro := filepath.Join(t.TempDir(), "ro")
	require.NoError(t, os.Mkdir(ro, 0o500))
	cleanup.Register(t, func() { _ = os.Chmod(ro, 0o700) })
	_, _, err = Load(config(ro))
	require.ErrorContains(t, err, "creating the default certificate")
}

// TestURN: the ApplicationUri is a URN of RFC 8141 (OPC 10000-6 §6.2.2 Table
// 50: "The URI shall be a valid URL (see IETF RFC 3986) or a valid URN (see
// IETF RFC 8141)").
func TestURN(t *testing.T) {
	t.Parallel()
	urn := regexp.MustCompile(`^urn:[A-Za-z0-9][A-Za-z0-9-]{0,30}[A-Za-z0-9]:(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-F]{2})(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-F]{2})*$`)
	for _, tc := range []struct{ host, name, want string }{
		{"pump-7", "Pump", "urn:pump-7:Pump"},
		{"pump-7.example.com", "Pump", "urn:pump-7:Pump"},
		{"pump_7", "My Pump/é", "urn:pump-7:My%20Pump%2F%C3%A9"},
		{"-pump-", "otfabric:opcua:client", "urn:pump:otfabric:opcua:client"},
		{strings.Repeat("a", 31) + "-b", "P", "urn:" + strings.Repeat("a", 31) + ":P"},
		{"", "P", "urn:localhost:P"},
		{"x", "", "urn:localhost:application"},
	} {
		got := URN(tc.host, tc.name)
		require.Equal(t, tc.want, got)
		require.Regexp(t, urn, got)
	}
}

// TestURNCertificate: a name with spaces gives a certificate with that URI.
func TestURNCertificate(t *testing.T) {
	t.Parallel()
	c := config(t.TempDir())
	c.DefaultName = "My Pump/é"
	der, _, err := Load(c)
	require.NoError(t, err)
	cert, err := uapolicy.ParseCertificate(der)
	require.NoError(t, err)
	hostname, _ := os.Hostname()
	require.Equal(t, URN(hostname, c.DefaultName), cert.URIs[0].String())
}
