// SPDX-License-Identifier: MIT

package opcua

import (
	"crypto/x509"
	stderrors "errors"
	"fmt"
	"strings"

	"github.com/otfabric/go-opcua/internal/appcert"
)

// defaultCertificate is the configuration of WithDefaultCertificate.
type defaultCertificate struct {
	certFile, keyFile string
}

// WithDefaultCertificate gives the client a default
// ApplicationInstanceCertificate (ConformanceUnit Security Default
// ApplicationInstance Certificate, OPC 10000-7): the certificate and RSA
// private key in the files certFile and keyFile, which [NewClient] creates
// when neither exists. The files are the identity of the application: keep
// them, and give every client of the application the same ones.
//
// The certificate NewClient creates is a self-signed one as OPC 10000-6
// §6.2.2 (Table 50) describes it: X.509 v3, the ApplicationName as CommonName
// (no Organization, which Table 50 recommends to be the one that operates
// the client), the ApplicationUri as its only URI subjectAltName and the host
// name of the machine as dNSName; keyUsage digitalSignature, nonRepudiation,
// keyEncipherment, dataEncipherment and, for a self-signed certificate,
// keyCertSign; extendedKeyUsage clientAuth; basicConstraints with cA FALSE;
// subject and authority key identifiers. The key has 2048 bits, which every
// RSA SecurityPolicy accepts, and the certificate is valid for 365 days. The
// ApplicationUri is that of the [ApplicationURI] option, else "urn:<host
// name>:<ApplicationName>" as a URN of RFC 8141 (without [ApplicationName]
// "urn:<host name>:otfabric:opcua:client"). Both files are PEM encoded; the
// key file (PKCS #8) is written with mode 0600, and missing directories with
// mode 0700.
//
// When the files exist, NewClient reads them: a PEM or DER certificate and a
// key that uapolicy.ParsePrivateKey reads. It fails when only one of them
// exists, when the key does not belong to the certificate, when the
// certificate is not valid now or its self-signature is not valid (OPC
// 10000-4 §6.1.3 Table 100), or when it does not have exactly one URI, which
// is the ApplicationUri of the ApplicationURI option (OPC 10000-6 §6.2.2); it
// does not replace them. Delete both to have new ones created.
//
// A client configured with a certificate or key ([Certificate],
// [CertificateFile], [PrivateKey], [PrivateKeySigner], [PrivateKeyFile])
// uses that one, whatever the order of the options: the default is neither
// read nor created. A server trusts a self-signed certificate only when it is
// added to the server's trust list (docs/security.md).
func WithDefaultCertificate(certFile, keyFile string) Option {
	return func(cfg *Config) error {
		if certFile == "" || keyFile == "" {
			return stderrors.New("opcua: WithDefaultCertificate needs a certificate and a key file")
		}
		cfg.defaultCert = &defaultCertificate{certFile: certFile, keyFile: keyFile}
		return nil
	}
}

// applyDefaultCertificate reads or creates the default certificate of a
// client that has no certificate or key. NewClient calls it after the
// options.
func (cfg *Config) applyDefaultCertificate() error {
	d := cfg.defaultCert
	if d == nil || len(cfg.sechan.Certificate) > 0 || cfg.sechan.LocalKey != nil || cfg.sechan.LocalPrivateKey != nil {
		return nil
	}
	def := DefaultSessionConfig().ClientDescription
	name := cfg.session.ClientDescription.ApplicationName.Text
	uriName := name
	if name == "" || name == def.ApplicationName.Text {
		name, uriName = def.ApplicationName.Text, strings.TrimPrefix(def.ApplicationURI, "urn:")
	}
	cert, key, err := appcert.Load(appcert.Config{
		CertFile:       d.certFile,
		KeyFile:        d.keyFile,
		ApplicationURI: cfg.applicationURI,
		DefaultName:    uriName,
		CommonName:     name,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return fmt.Errorf("opcua: %w", err)
	}
	setLocalKey(cfg, key)
	return setCertificate(cert, cfg)
}
