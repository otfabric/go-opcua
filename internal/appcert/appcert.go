// SPDX-License-Identifier: MIT

// Package appcert creates and reads the default ApplicationInstanceCertificate
// of a client or server (ConformanceUnit Security Default ApplicationInstance
// Certificate, OPC 10000-7).
package appcert

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/uapolicy"
)

const (
	// KeyBits is the size of the RSA key: the smallest that every RSA
	// SecurityPolicy accepts (Basic256Sha256, Aes128_Sha256_RsaOaep and
	// Aes256_Sha256_RsaPss: 2048 to 4096 bits).
	KeyBits = 2048

	// Lifetime is how long a certificate that is created is valid.
	Lifetime = 365 * 24 * time.Hour
)

// Config tells where the certificate is and what Load creates.
type Config struct {
	// CertFile and KeyFile are the files of the certificate and its key.
	CertFile, KeyFile string

	// ApplicationURI is the ApplicationUri the certificate must have, empty
	// when the application did not set one.
	ApplicationURI string

	// DefaultName is the name after the host name in the ApplicationUri of
	// a certificate that is created when ApplicationURI is empty.
	DefaultName string

	// CommonName and Organization are the subject of a certificate that is
	// created; an empty Organization is left out.
	CommonName, Organization string

	// Hosts are the host names and addresses of the application besides
	// the host name of the machine.
	Hosts []string

	// ExtKeyUsage is the extendedKeyUsage of a certificate that is created.
	ExtKeyUsage []x509.ExtKeyUsage
}

// mu makes one caller of this process create the files and the others read
// them.
var mu sync.Mutex

// Load returns the certificate, DER encoded, and the private key in the files
// of c, and creates both when neither exists. It never replaces a file.
func Load(c Config) ([]byte, crypto.Signer, error) {
	mu.Lock()
	defer mu.Unlock()
	certData, certErr := os.ReadFile(c.CertFile)
	keyData, keyErr := os.ReadFile(c.KeyFile)
	if errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist) {
		var err error
		if certData, keyData, err = create(c); err != nil {
			return nil, nil, fmt.Errorf("creating the default certificate: %w", err)
		}
	} else if err := errors.Join(certErr, keyErr); err != nil {
		return nil, nil, fmt.Errorf("reading the default certificate: %w", err)
	}
	if block, _ := pem.Decode(certData); block != nil {
		certData = block.Bytes
	}
	cert, err := uapolicy.ParseCertificate(certData)
	if err != nil {
		return nil, nil, fmt.Errorf("default certificate %s: %w", c.CertFile, err)
	}
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, nil, fmt.Errorf("default certificate %s is valid from %s to %s only", c.CertFile, cert.NotBefore, cert.NotAfter)
	}
	// OPC 10000-4 §6.1.3 Table 100: "A Certificate with an invalid signature
	// shall always be rejected", and "A self-signed Certificate is its own
	// issuer". A peer refuses a damaged certificate.
	if bytes.Equal(cert.RawSubject, cert.RawIssuer) && !uapolicy.IsSelfSigned(cert) {
		return nil, nil, fmt.Errorf("default certificate %s: the signature of the self-signed certificate is not valid", c.CertFile)
	}
	// OPC 10000-6 §6.2.2 Table 50: the subjectAltName "shall have exactly one
	// URI", the ApplicationUri.
	if len(cert.URIs) != 1 {
		return nil, nil, fmt.Errorf("default certificate %s has %d URIs in its subjectAltName, not one, the ApplicationUri", c.CertFile, len(cert.URIs))
	}
	if c.ApplicationURI != "" && cert.URIs[0].String() != c.ApplicationURI {
		return nil, nil, fmt.Errorf("default certificate %s is not for the ApplicationUri %s", c.CertFile, c.ApplicationURI)
	}
	key, err := uapolicy.ParsePrivateKey(keyData)
	if err != nil {
		return nil, nil, fmt.Errorf("default certificate key %s: %w", c.KeyFile, err)
	}
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
		return nil, nil, fmt.Errorf("default certificate key %s: the private key does not belong to the certificate %s", c.KeyFile, c.CertFile)
	}
	return certData, key, nil
}

// create creates the certificate and key, writes them and returns their PEM
// encodings.
func create(c Config) (certPEM, keyPEM []byte, err error) {
	hostname, _ := os.Hostname()
	uri := c.ApplicationURI
	if uri == "" {
		uri = URN(hostname, c.DefaultName)
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: c.CommonName},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(Lifetime),
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment |
			x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage: c.ExtKeyUsage,
	}
	if c.Organization != "" {
		tmpl.Subject.Organization = []string{c.Organization}
	}
	for _, h := range append(slices.Clone(c.Hosts), hostname) {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" && !slices.Contains(tmpl.DNSNames, h) {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	var u *url.URL
	var key *rsa.PrivateKey
	var der, keyDER []byte
	u, err = url.Parse(uri)
	if err == nil {
		tmpl.URIs = []*url.URL{u}
		tmpl.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	}
	if err == nil {
		key, err = rsa.GenerateKey(rand.Reader, KeyBits)
	}
	if err == nil {
		// The key identifiers of RFC 5280 §4.2.1.1 and §4.2.1.2, the
		// leftmost 160 bits of the SHA-256 of the subjectPublicKey (RFC
		// 7093 §2 method 1); OPC 10000-6 §6.2.2: authorityKeyIdentifier
		// "should be specified for self-signed Certificates".
		ski := sha256.Sum256(x509.MarshalPKCS1PublicKey(&key.PublicKey))
		tmpl.SubjectKeyId, tmpl.AuthorityKeyId = ski[:20], ski[:20]
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	}
	if err == nil {
		keyDER, err = x509.MarshalPKCS8PrivateKey(key)
	}
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	// The key first. When only one file can be written, the next start
	// refuses the half pair until it is removed.
	if err = write(c.KeyFile, keyPEM, 0o600); err == nil {
		err = write(c.CertFile, certPEM, 0o644)
	}
	return certPEM, keyPEM, err
}

// write writes a file that does not exist yet, and its directory.
func write(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

// URN returns the ApplicationUri "urn:<host>:<name>": the first label of the
// host name, reduced to the characters and length of a URN namespace
// identifier (RFC 8141 §2: letters, digits and hyphens, 2 to 32, neither
// first nor last a hyphen), and the percent-encoded name ("application" when it is empty).
func URN(host, name string) string {
	label, _, _ := strings.Cut(host, ".")
	nid := strings.Trim(strings.Map(func(r rune) rune {
		if r < 0x80 && (r == '-' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return r
		}
		return '-'
	}, label), "-")
	if len(nid) > 32 {
		nid = strings.TrimRight(nid[:32], "-")
	}
	if len(nid) < 2 {
		nid = "localhost"
	}
	return "urn:" + nid + ":" + url.PathEscape(cmp.Or(name, "application"))
}
