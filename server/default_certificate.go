// SPDX-License-Identifier: MIT

package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	stderrors "errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/uapolicy"
)

// defaultCertificate is the configuration of WithDefaultCertificate.
type defaultCertificate struct {
	certFile, keyFile string
}

// defaultCertKeyBits is the size of the RSA key of a default certificate:
// the smallest that every RSA SecurityPolicy accepts (Basic256Sha256,
// Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss: 2048 to 4096 bits).
const defaultCertKeyBits = 2048

// WithDefaultCertificate gives the server a default ApplicationInstanceCertificate
// (ConformanceUnit Security Default ApplicationInstance Certificate, OPC
// 10000-7): the certificate and RSA private key in the files certFile and
// keyFile, which New creates when neither exists.
//
// The certificate New creates is a self-signed one as OPC 10000-6 §6.2.2
// (Table 50) describes it: X.509 v3, the ServerName as CommonName and the
// ManufacturerName as Organization of the subject (Table 50 recommends the
// organization that operates the server, which New does not know), the ApplicationUri as
// its only URI subjectAltName and the host names and addresses of the
// endpoints and of the machine as dNSName and iPAddress; keyUsage
// digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment and,
// for a self-signed certificate, keyCertSign; extendedKeyUsage serverAuth
// and clientAuth; basicConstraints with cA FALSE; subject and authority key
// identifiers. The key has 2048 bits, which every RSA SecurityPolicy
// accepts, and the certificate is valid for 365 days. The ApplicationUri is
// that of the ApplicationURI option, else "urn:<host name>:<ServerName>".
// Both files are PEM encoded; the key file (PKCS #8) is written with mode
// 0600, and missing directories with mode 0700.
//
// When the files exist, New reads them: a PEM or DER certificate and a key
// that uapolicy.ParsePrivateKey reads. It fails when only one of them
// exists, when the key does not belong to the certificate, when the
// certificate is not valid now (its validity period, OPC 10000-4 §6.1.3 Table 100) or
// when its URI is not the ApplicationUri of the ApplicationURI option (OPC
// 10000-6 §6.2.2); it does not replace them.
//
// A server configured with a certificate (Certificate and PrivateKey, or
// ApplicationIdentity) uses that one: the default is neither read nor
// created. A self-signed certificate is trusted by a client only when it is
// added to the client's trust list; replace it with a CA-signed one for
// production (docs/security.md).
func WithDefaultCertificate(certFile, keyFile string) Option {
	return func(s *serverConfig) error {
		if certFile == "" || keyFile == "" {
			return stderrors.New("server: WithDefaultCertificate needs a certificate and a key file")
		}
		s.defaultCert = &defaultCertificate{certFile: certFile, keyFile: keyFile}
		return nil
	}
}

// applyDefaultCertificate reads or creates the default certificate of a
// server that has no other. New calls it after the options.
func (s *serverConfig) applyDefaultCertificate() error {
	d := s.defaultCert
	if d == nil || s.canSecure() {
		return nil
	}
	certData, certErr := os.ReadFile(d.certFile)
	keyData, keyErr := os.ReadFile(d.keyFile)
	if stderrors.Is(certErr, fs.ErrNotExist) && stderrors.Is(keyErr, fs.ErrNotExist) {
		var err error
		if certData, keyData, err = s.createDefaultCertificate(d); err != nil {
			return fmt.Errorf("server: creating the default certificate: %w", err)
		}
	} else if err := stderrors.Join(certErr, keyErr); err != nil {
		return fmt.Errorf("server: reading the default certificate: %w", err)
	}
	if block, _ := pem.Decode(certData); block != nil {
		certData = block.Bytes
	}
	cert, err := uapolicy.ParseCertificate(certData)
	if err != nil {
		return fmt.Errorf("server: default certificate %s: %w", d.certFile, err)
	}
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("server: default certificate %s is valid from %s to %s only", d.certFile, cert.NotBefore, cert.NotAfter)
	}
	if s.applicationURISet && !slices.ContainsFunc(cert.URIs, func(u *url.URL) bool { return u.String() == s.applicationURI }) {
		return fmt.Errorf("server: default certificate %s is not for the ApplicationUri %s", d.certFile, s.applicationURI)
	}
	key, err := uapolicy.ParsePrivateKey(keyData)
	if err != nil {
		return fmt.Errorf("server: default certificate key %s: %w", d.keyFile, err)
	}
	return ApplicationIdentity(certData, key)(s)
}

// createDefaultCertificate creates the default certificate and key, writes
// them and returns their PEM encodings.
func (s *serverConfig) createDefaultCertificate(d *defaultCertificate) (certPEM, keyPEM []byte, err error) {
	hostname, _ := os.Hostname()
	uri := s.applicationURI
	if uri == "" {
		uri = "urn:" + hostname + ":" + s.applicationName
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: s.applicationName, Organization: []string{s.manufacturerName}},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(defaultCertLifetime * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment |
			x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	for _, h := range append(endpointHosts(s.endpoints), hostname) {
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
		key, err = rsa.GenerateKey(rand.Reader, defaultCertKeyBits)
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
	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{{d.keyFile, keyPEM, 0o600}, {d.certFile, certPEM, 0o644}} {
		if err = os.MkdirAll(filepath.Dir(f.path), 0o700); err == nil {
			err = os.WriteFile(f.path, f.data, f.mode)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return certPEM, keyPEM, nil
}

// endpointHosts returns the hosts of the endpoint URLs, an IPv6 address
// without its zone.
func endpointHosts(endpoints []string) []string {
	var hosts []string
	for _, e := range endpoints {
		if u, err := url.Parse(e); err == nil {
			h, _, _ := strings.Cut(u.Hostname(), "%")
			hosts = append(hosts, h)
		}
	}
	return hosts
}
