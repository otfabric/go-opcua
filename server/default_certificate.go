// SPDX-License-Identifier: MIT

package server

import (
	"crypto/x509"
	stderrors "errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/otfabric/go-opcua/internal/appcert"
)

// defaultCertificate is the configuration of WithDefaultCertificate.
type defaultCertificate struct {
	certFile, keyFile string
}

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
// that of the ApplicationURI option, else "urn:<host name>:<ServerName>" as
// a URN of RFC 8141: the first label of the host name and the
// percent-encoded ServerName. Both files are PEM encoded; the key file (PKCS #8) is written with mode
// 0600, and missing directories with mode 0700.
//
// When the files exist, New reads them: a PEM or DER certificate and a key
// that uapolicy.ParsePrivateKey reads. It fails when only one of them
// exists, when the key does not belong to the certificate, when the
// certificate is not valid now or its self-signature is not valid (OPC
// 10000-4 §6.1.3 Table 100), or when it does not have exactly one URI, which
// is the ApplicationUri of the ApplicationURI option (OPC 10000-6 §6.2.2); it
// does not replace them.
//
// A server configured with a certificate or key (Certificate, PrivateKey or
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
	if d == nil || len(s.certificate) > 0 || s.privateKey != nil || s.canSecure() {
		return nil
	}
	uri := ""
	if s.applicationURISet {
		uri = s.applicationURI
	}
	cert, key, err := appcert.Load(appcert.Config{
		CertFile:       d.certFile,
		KeyFile:        d.keyFile,
		ApplicationURI: uri,
		DefaultName:    s.applicationName,
		CommonName:     s.applicationName,
		Organization:   s.manufacturerName,
		Hosts:          endpointHosts(s.endpoints),
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return ApplicationIdentity(cert, key)(s)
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
