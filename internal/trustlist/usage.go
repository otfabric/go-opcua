// SPDX-License-Identifier: MIT

package trustlist

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// Usage is the use a certificate is validated for in the step Certificate
// Usage, where "Each Certificate has a set of uses for the Certificate (see OPC
// 10000-6). These uses shall match use requested for the Certificate (i.e.
// Application, Software or CA)" (OPC 10000-4 §6.1.3 Table 100).
type Usage uint8

const (
	// UsageNone skips the step.
	UsageNone Usage = iota
	// UsageApplication validates the application instance certificate of a
	// peer, which may be a Client or a Server: an RSA certificate has to have
	// the extendedKeyUsage serverAuth or clientAuth (OPC 10000-6 §6.2.2
	// Table 50).
	UsageApplication
	// UsageServer validates the application instance certificate of a
	// Server: an RSA certificate has to have the extendedKeyUsage serverAuth.
	UsageServer
)

// Object identifiers of the extensions (RFC 5280 §4.2.1.3, §4.2.1.12).
var (
	oidKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// IsCA reports whether a certificate is one of a CA, whose "cA flag shall be
// TRUE" (OPC 10000-6 §6.2.4 Table 52). It also is in self-signed application
// instance certificates, for which "TRUE shall be accepted to ensure backward
// interoperability": they have their ApplicationUri in the subjectAltName
// (§6.2.2 Table 50).
func IsCA(cert *x509.Certificate) bool {
	return cert.BasicConstraintsValid && cert.IsCA && (len(cert.URIs) == 0 || !uapolicy.IsSelfSigned(cert))
}

// usageExtension returns the extension id of cert.
func usageExtension(cert *x509.Certificate, id asn1.ObjectIdentifier) (present, critical bool) {
	i := slices.IndexFunc(cert.Extensions, func(x pkix.Extension) bool { return x.Id.Equal(id) })
	if i < 0 {
		return false, false
	}
	return true, cert.Extensions[i].Critical
}

// usageFinding is a failed check of the step Certificate Usage. A finding that
// is not mandatory may be suppressed: "This error may be suppressed unless the
// Certificate indicates that the usage is mandatory" (OPC 10000-4 §6.1.3 Table
// 100). The certificate indicates it with a critical extension (RFC 5280 §4.2:
// "A certificate-using system MUST reject the certificate if it encounters a
// critical extension it does not recognize or a critical extension that
// contains information that it cannot process").
type usageFinding struct {
	mandatory bool
	err       error
}

// checkUsage checks the uses of the certificates of a chain: the first for
// the use u, or as a CA certificate if it is one (IsCA), and the others as
// issuers. It returns the findings that may be suppressed and the first that
// may not, if any.
func checkUsage(chain []*x509.Certificate, u Usage) (suppressible []error, _ error) {
	if u == UsageNone {
		return nil, nil
	}
	leaf := chain[0]
	var findings []usageFinding
	if IsCA(leaf) {
		findings = caUsage(leaf, ua.StatusBadCertificateUseNotAllowed)
	} else {
		findings = applicationUsage(leaf, u)
	}
	// "These steps are repeated for each Certificate in the chain" (OPC
	// 10000-4 §6.1.3). A self-signed certificate is the end of its chain.
	for _, issuer := range chain[1:] {
		if !issuer.Equal(leaf) {
			findings = append(findings, caUsage(issuer, ua.StatusBadCertificateIssuerUseNotAllowed)...)
		}
	}
	for _, f := range findings {
		if f.mandatory {
			return nil, f.err
		}
		suppressible = append(suppressible, f.err)
	}
	return suppressible, nil
}

// applicationUsage checks an application instance certificate against OPC
// 10000-6 §6.2.2 Table 50:
//
//   - keyUsage: "For RSA keys, the keyUsage shall include digitalSignature,
//     nonRepudiation, keyEncipherment and dataEncipherment. For ECC keys, the
//     keyUsage shall include digitalSignature. Other keyUsage bits are allowed
//     but not recommended. Self-signed Certificates shall also include
//     keyCertSign."
//   - extendedKeyUsage: "For RSA profiles, the extendedKeyUsage shall specify
//     serverAuth for Servers and shall specify clientAuth for Clients. [...]
//     For ECC profiles, serverAuth and clientAuth are optional. Other
//     extendedKeyUsage bits are allowed." anyExtendedKeyUsage does not restrict
//     the key (RFC 5280 §4.2.1.12).
//
// A key that is not RSA is an ECC key: ECDSA, Ed25519 or Ed448 (OPC 10000-6
// §6.8.1, "Certificates for ECC have a public-private key pair that are used
// to create and verify a digital signature").
func applicationUsage(cert *x509.Certificate, u Usage) []usageFinding {
	_, isRSA := cert.PublicKey.(*rsa.PublicKey)
	var out []usageFinding
	required := x509.KeyUsageDigitalSignature
	if isRSA {
		required |= x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
	}
	if uapolicy.IsSelfSigned(cert) {
		required |= x509.KeyUsageCertSign
	}
	switch present, critical := usageExtension(cert, oidKeyUsage); {
	case !present:
		out = append(out, usageFinding{false, fmt.Errorf("%w: %q has no keyUsage extension (OPC 10000-6 Table 50)",
			ua.StatusBadCertificateUseNotAllowed, cert.Subject)})
	case cert.KeyUsage&required != required:
		out = append(out, usageFinding{critical, fmt.Errorf("%w: the keyUsage of %q lacks %s (OPC 10000-6 Table 50)",
			ua.StatusBadCertificateUseNotAllowed, cert.Subject, strings.Join(keyUsageNames(required&^cert.KeyUsage), ", "))})
	}
	if !isRSA {
		return out
	}
	want := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if u == UsageServer {
		want = want[:1]
	}
	switch present, critical := usageExtension(cert, oidExtKeyUsage); {
	case !present:
		out = append(out, usageFinding{false, fmt.Errorf("%w: %q has no extendedKeyUsage extension (OPC 10000-6 Table 50)",
			ua.StatusBadCertificateUseNotAllowed, cert.Subject)})
	case !slices.ContainsFunc(cert.ExtKeyUsage, func(e x509.ExtKeyUsage) bool { return e == x509.ExtKeyUsageAny || slices.Contains(want, e) }):
		out = append(out, usageFinding{critical, fmt.Errorf("%w: the extendedKeyUsage of %q has none of %s (OPC 10000-6 Table 50)",
			ua.StatusBadCertificateUseNotAllowed, cert.Subject, strings.Join(extKeyUsageNames(want), ", "))})
	}
	return out
}

// caUsage checks a CA certificate, which issues certificates and the CRLs of
// their revocation status (OPC 10000-4 §6.1.3 Table 100, Find Revocation
// List: "Each CA Certificate may have a revocation list"), with the error sc.
// OPC 10000-6 §6.2.4 Table 52 describes its basicConstraints with RFC 5280,
// where:
//
//   - "Conforming CAs MUST include this extension [keyUsage] in certificates
//     that contain public keys that are used to validate digital signatures on
//     other public key certificates or CRLs" (§4.2.1.3);
//   - path validation verifies of every CA certificate "If a key usage
//     extension is present, verify that the keyCertSign bit is set" (§6.1.4
//     (n)): whether the extension is critical or not, the key does not sign
//     certificates;
//   - the key of a CRL issuer has cRLSign (§4.2.1.3, §6.3.3 (f)).
func caUsage(cert *x509.Certificate, sc ua.StatusCode) []usageFinding {
	present, critical := usageExtension(cert, oidKeyUsage)
	switch {
	case !present:
		return []usageFinding{{false, fmt.Errorf("%w: the CA certificate %q has no keyUsage extension (RFC 5280 §4.2.1.3)", sc, cert.Subject)}}
	case cert.KeyUsage&x509.KeyUsageCertSign == 0:
		return []usageFinding{{true, fmt.Errorf("%w: the keyUsage of the CA certificate %q lacks keyCertSign (RFC 5280 §6.1.4)", sc, cert.Subject)}}
	case cert.KeyUsage&x509.KeyUsageCRLSign == 0:
		return []usageFinding{{critical, fmt.Errorf("%w: the keyUsage of the CA certificate %q lacks cRLSign (RFC 5280 §4.2.1.3)", sc, cert.Subject)}}
	}
	return nil
}

// keyUsageNames returns the names of the bits of RFC 5280 §4.2.1.3 in k.
func keyUsageNames(k x509.KeyUsage) []string {
	names := []string{"digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
		"keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"}
	var out []string
	for i, n := range names {
		if k&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// extKeyUsageNames returns the names of serverAuth and clientAuth (RFC 5280
// §4.2.1.12) in e.
func extKeyUsageNames(e []x509.ExtKeyUsage) []string {
	names := map[x509.ExtKeyUsage]string{x509.ExtKeyUsageServerAuth: "serverAuth", x509.ExtKeyUsageClientAuth: "clientAuth"}
	out := make([]string, len(e))
	for i, x := range e {
		out[i] = names[x]
	}
	return out
}
