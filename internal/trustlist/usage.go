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
	// UsageClient validates the application instance certificate of a
	// Client: an RSA certificate has to have the extendedKeyUsage clientAuth.
	UsageClient
)

// CAFlag is what the validation of the application instance certificate of a
// peer (Options.Peer) does with one whose cA flag is TRUE. "The cA flag shall
// be FALSE for any ApplicationInstance Certificate, however, TRUE shall be
// accepted to ensure backward interoperability when validating
// ApplicationInstance Certificates, if revocation checks are enabled. If
// revocation checks are disabled then a Certificate with the cA flag set to
// TRUE should not be accepted. It should be possible to disable backward
// interoperability in configuration" (OPC 10000-6 §6.2.2 Table 50,
// basicConstraints).
type CAFlag uint8

const (
	// CAFlagAcceptWithRevocation accepts the certificate, subject to the
	// other checks, when revocation is checked, and refuses it otherwise.
	CAFlagAcceptWithRevocation CAFlag = iota
	// CAFlagAccept accepts it also when revocation is not checked, which the
	// table recommends against.
	CAFlagAccept
	// CAFlagRefuse refuses it: backward interoperability is disabled.
	CAFlagRefuse
)

// HasCAFlag reports whether the basicConstraints of cert have the cA flag
// TRUE. Of the application instance certificate of a peer that was accepted
// (Options.Peer), "If an application accepts an ApplicationInstance
// Certificate with cA flag set to TRUE, it shall write a warning to the log"
// (OPC 10000-6 §6.2.2 Table 50).
func HasCAFlag(cert *x509.Certificate) bool {
	return cert.BasicConstraintsValid && cert.IsCA
}

// isApplicationInstance reports whether cert is an application instance
// certificate: its subjectAltName "Shall include a uniformResourceIdentifier
// which is equal to the applicationUri" (OPC 10000-6 §6.2.2 Table 50), which
// the CA certificates of §6.2.4 Table 52 do not have. Whatever its cA flag, it
// issues no certificate in a chain that is validated: accepting an
// application instance certificate, a trusted one too, never makes it a
// trusted issuer.
func isApplicationInstance(cert *x509.Certificate) bool {
	return len(cert.URIs) > 0
}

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

// checkUsage checks the uses of the certificates of a chain, the step
// Certificate Usage: the first for the use o.Usage, the others as issuers.
// The first is checked as a CA certificate if it is one (IsCA), unless it is
// the application instance certificate of a peer (o.Peer), which is checked
// as one whatever its cA flag, with the uses the SecureChannel makes of its
// key, and with o.CAFlag; revoked tells whether the revocation status of the
// certificate is checked. With UsageNone only an issuer that is an
// application instance certificate is refused. It returns the findings that
// may be suppressed and the first that may not, if any.
func checkUsage(chain []*x509.Certificate, o Options, revoked bool) (suppressible []error, _ error) {
	leaf := chain[0]
	var findings []usageFinding
	switch {
	case o.Usage == UsageNone:
	case o.Peer:
		findings = slices.Concat(caFlag(leaf, o.CAFlag, revoked), channelUsage(leaf), applicationUsage(leaf, o.Usage))
	case IsCA(leaf):
		findings = caUsage(leaf, ua.StatusBadCertificateUseNotAllowed)
	default:
		findings = applicationUsage(leaf, o.Usage)
	}
	// "These steps are repeated for each Certificate in the chain" (OPC
	// 10000-4 §6.1.3). A self-signed certificate is the end of its chain.
	for _, issuer := range chain[1:] {
		switch {
		case issuer.Equal(leaf):
		case isApplicationInstance(issuer):
			findings = append(findings, applicationIssuer(issuer))
		case o.Usage != UsageNone:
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

// applicationIssuer refuses an application instance certificate that issued
// another certificate of the chain. "Each Certificate has a set of uses for
// the Certificate (see OPC 10000-6). These uses shall match use requested for
// the Certificate (i.e. Application, Software or CA)" (OPC 10000-4 §6.1.3 Table
// 100): that of an issuer is CA, which an application instance certificate
// does not have even with the cA flag TRUE, which Table 50 accepts only "for
// backward interoperability". It is refused whatever the options: otherwise
// the key of an application that is trusted, or of one whose certificate a CA
// issued with the flag, would make the certificates it signs trusted.
func applicationIssuer(issuer *x509.Certificate) usageFinding {
	return usageFinding{true, fmt.Errorf("%w: %q is an application instance certificate, not a CA certificate, and issues no certificate (OPC 10000-6 Table 50)",
		ua.StatusBadCertificateIssuerUseNotAllowed, issuer.Subject)}
}

// caFlag checks the cA flag of the application instance certificate of a peer
// against OPC 10000-6 §6.2.2 Table 50 (see CAFlag). The refusal is not one
// that may be suppressed: it is what the configuration asks for.
func caFlag(cert *x509.Certificate, policy CAFlag, revoked bool) []usageFinding {
	if !HasCAFlag(cert) {
		return nil
	}
	switch {
	case policy == CAFlagRefuse:
		return []usageFinding{{true, fmt.Errorf("%w: the application instance certificate %q has the cA flag TRUE, and backward interoperability is disabled (OPC 10000-6 Table 50)",
			ua.StatusBadCertificateUseNotAllowed, cert.Subject)}}
	case policy == CAFlagAcceptWithRevocation && !revoked:
		return []usageFinding{{true, fmt.Errorf("%w: the application instance certificate %q has the cA flag TRUE and its revocation is not checked (OPC 10000-6 Table 50)",
			ua.StatusBadCertificateUseNotAllowed, cert.Subject)}}
	}
	return nil
}

// channelUsage checks that the keyUsage of the application instance
// certificate of a peer, if it has one, allows what the SecureChannel does
// with its key: it signs with it, and an RSA key also encrypts the
// OpenSecureChannel messages, "signed and encrypted if the SecurityMode is not
// None (even if the SecurityMode is Sign)" (OPC 10000-6 §6.7.4), and the
// secrets of user identity tokens. "The key usage extension defines the
// purpose (e.g., encipherment, signature, certificate signing) of the key
// contained in the certificate" (RFC 5280 §4.2.1.3): a key that the
// certificate restricts to other uses is not used for these, whether the
// extension is critical or not. That error is not suppressed, as the
// application "may" (OPC 10000-4 §6.1.3 Table 100). An ECC key enciphers
// nothing: the ECC policies agree on keys with ephemeral keys (OPC 10000-6
// §6.8.1).
func channelUsage(cert *x509.Certificate) []usageFinding {
	if present, _ := usageExtension(cert, oidKeyUsage); !present {
		return nil
	}
	required := x509.KeyUsageDigitalSignature
	if _, isRSA := cert.PublicKey.(*rsa.PublicKey); isRSA {
		required |= x509.KeyUsageKeyEncipherment
	}
	if cert.KeyUsage&required == required {
		return nil
	}
	return []usageFinding{{true, fmt.Errorf("%w: the keyUsage of %q lacks %s, which the SecureChannel uses the key for (OPC 10000-6 §6.7.4)",
		ua.StatusBadCertificateUseNotAllowed, cert.Subject, strings.Join(keyUsageNames(required&^cert.KeyUsage), ", "))}}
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
//     serverAuth for Servers and shall specify clientAuth for Clients. The
//     extendedKeyUsage should also specify clientAuth for Servers. For ECC
//     profiles, serverAuth and clientAuth are optional. Other
//     extendedKeyUsage bits are allowed." anyExtendedKeyUsage does not restrict
//     the key (RFC 5280 §4.2.1.12). clientAuth for a Server is recommended,
//     not required: it is not checked. UsageApplication, a Client or a
//     Server, needs one of the two.
//
// The profile, RSA or ECC, is that of the key: a SecureChannel with an RSA
// SecurityPolicy needs an RSA key, one with an ECC SecurityPolicy an ECC key,
// and the key of another kind fails it (OPC 10000-7, the profiles of the
// SecurityPolicies).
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
	switch u {
	case UsageServer:
		want = want[:1]
	case UsageClient:
		want = want[1:]
	case UsageNone, UsageApplication:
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
