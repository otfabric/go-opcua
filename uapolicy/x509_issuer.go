// SPDX-License-Identifier: MIT

package uapolicy

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
)

// The authority to issue certificates.
//
// A trust list holds certificates of two kinds that crypto/x509 does not tell
// apart: application instance certificates, trusted for themselves (OPC
// 10000-6 §6.2.2 Table 50), and the certificates of CAs, trusted for what they
// issue (§6.2.4 Table 52). Both may have the cA flag TRUE: "TRUE shall be
// accepted to ensure backward interoperability when validating
// ApplicationInstance Certificates" (Table 50). That flag is all crypto/x509
// asks of an issuer, so the key of an application instance certificate with it
// would make the certificates it signs trusted. The uses of a certificate
// "shall match use requested for the Certificate (i.e. Application, Software
// or CA)" (OPC 10000-4 §6.1.3 Table 100): an issuer needs the uses of a CA, not
// only the flag.
//
// An issuer of a chain, a certificate that issued another certificate of it,
// has the authority of a CA when it has the cA flag TRUE and
//
//   - keyCertSign in its keyUsage, if it has one (RFC 5280 §6.1.4 (n));
//   - cRLSign in its keyUsage too, if the keyUsage has a use of the key of an
//     application: keyEncipherment, dataEncipherment or keyAgreement (Table 50
//     asks the first two of every RSA application instance certificate);
//   - a keyUsage with keyCertSign and cRLSign, if it has a URI in its
//     subjectAltName: the ApplicationUri of an application instance
//     certificate, whose subjectAltName "shall have exactly one URI" (Table
//     50).
//
// cRLSign, the use of a CA that issues the revocation lists of OPC 10000-4
// §6.1.3 (RFC 5280 §4.2.1.3), is what Table 50 never asks of an application
// instance certificate, while it asks keyCertSign of a self-signed one. A
// certificate with the profile of an application and without it is not an
// issuer: its authority is not established, and it is refused.
//
// A CA certificate with a URI keeps its authority with the keyUsage of a CA,
// and one without a URI and without a keyUsage, as older tools made them,
// keeps it too. The extendedKeyUsage plays no part: CAs may restrict theirs
// to serverAuth and clientAuth. Whether a certificate is trusted plays no
// part: a trusted application instance certificate is trusted as itself,
// never as an issuer. A chain through a certificate without the authority is
// not a chain: Bad_CertificateIssuerUseNotAllowed, which no option
// suppresses.

// oidKeyUsage is the keyUsage extension (RFC 5280 §4.2.1.3).
var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// applicationKeyUses are uses of the key of an application instance
// certificate.
const applicationKeyUses = x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement

// issuerAuthority returns why c, which issued another certificate of a chain,
// has not the authority of a CA; nil if it has.
func issuerAuthority(c *x509.Certificate) error {
	refuse := func(why string) error {
		return fmt.Errorf("%w: %w: %q is not a CA certificate: %s (OPC 10000-6 §6.2.2 Table 50, §6.2.4 Table 52)",
			errors.ErrInvalidCertificate, ua.StatusBadCertificateIssuerUseNotAllowed, c.Subject.String(), why)
	}
	hasKeyUsage := slices.ContainsFunc(c.Extensions, func(x pkix.Extension) bool { return x.Id.Equal(oidKeyUsage) })
	switch {
	case !c.BasicConstraintsValid || !c.IsCA:
		return refuse("its cA flag is not TRUE")
	case hasKeyUsage && c.KeyUsage&x509.KeyUsageCertSign == 0:
		return refuse("its keyUsage lacks keyCertSign")
	case c.KeyUsage&applicationKeyUses != 0 && c.KeyUsage&x509.KeyUsageCRLSign == 0:
		return refuse("its keyUsage has a use of an application key and no cRLSign")
	case len(c.URIs) > 0 && (!hasKeyUsage || c.KeyUsage&x509.KeyUsageCRLSign == 0):
		return refuse("it has a URI, the ApplicationUri of an application instance certificate, and no keyUsage with keyCertSign and cRLSign")
	}
	return nil
}

// authorizedChains returns the chains whose issuers all have the authority of
// a CA, and the error of the first issuer without it when there is none.
func authorizedChains(chains [][]*x509.Certificate) ([][]*x509.Certificate, error) {
	var first error
	out := slices.DeleteFunc(chains, func(ch []*x509.Certificate) bool {
		for _, issuer := range ch[1:] {
			if issuer.Equal(ch[0]) {
				continue // a self-signed certificate is its own issuer
			}
			if err := issuerAuthority(issuer); err != nil {
				if first == nil {
					first = err
				}
				return true
			}
		}
		return false
	})
	if len(out) == 0 && first != nil {
		return nil, first
	}
	return out, nil
}
