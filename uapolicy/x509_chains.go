// SPDX-License-Identifier: MIT

package uapolicy

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/errors"
)

// maxChains bounds the number of chains with Ed448 signatures that
// VerifyCertificateChains returns.
const maxChains = 16

// VerifyCertificateChains verifies certs like VerifyCertificate, any number of
// them, and returns the verified chains, each running from certs[0] to a trust anchor. Every
// certificate in a chain is linked to the next one by a verified signature,
// so a check that has to follow the certification path, such as the
// revocation of the issuers (Part 4 §6.1.3), can use them.
func VerifyCertificateChains(certs []*x509.Certificate, roots *x509.CertPool, anchors []*x509.Certificate) ([][]*x509.Certificate, error) {
	return VerifyCertificateChainsAt(certs, roots, anchors, time.Now())
}

// VerifyCertificateChainsAt is VerifyCertificateChains with now as the time
// the validity periods are checked against.
//
// A chain is returned only when each certificate that issued another one of it
// has the authority of a CA, not only the cA flag TRUE: an application instance
// certificate, trusted or not, issues no certificate (OPC 10000-6 §6.2.2 Table
// 50, §6.2.4 Table 52). Without such a chain the error wraps
// ua.StatusBadCertificateIssuerUseNotAllowed.
func VerifyCertificateChainsAt(certs []*x509.Certificate, roots *x509.CertPool, anchors []*x509.Certificate, now time.Time) ([][]*x509.Certificate, error) {
	chains, err := verifyChainsAt(certs, roots, anchors, now)
	if err != nil {
		return nil, err
	}
	return authorizedChains(chains)
}

// verifyChainsAt is VerifyCertificateChainsAt without the authority of the
// issuers.
func verifyChainsAt(certs []*x509.Certificate, roots *x509.CertPool, anchors []*x509.Certificate, now time.Time) ([][]*x509.Certificate, error) {
	if len(certs) == 0 || certs[0] == nil {
		return nil, fmt.Errorf("%w: no certificate", errors.ErrInvalidCertificate)
	}
	if hasLargeKey(certs[0]) {
		return nil, errLargeKey
	}
	certs = slices.DeleteFunc(slices.Clone(certs), hasLargeKey)
	chains, err := x509Chains(certs, roots, now)
	if !slices.ContainsFunc(certs, hasEd448Signature) {
		return chains, err
	}
	extended, extErr := ed448Chains(certs[0], certs[1:], anchors, now)
	if err != nil {
		return extended, extErr
	}
	for _, ch := range extended {
		if len(ch) > 1 { // a certificate that is an anchor is one of chains
			chains = append(chains, ch)
		}
	}
	return chains, nil
}

// x509Chains returns the chains crypto/x509 verifies.
func x509Chains(certs []*x509.Certificate, roots *x509.CertPool, now time.Time) ([][]*x509.Certificate, error) {
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if roots == nil {
		roots = x509.NewCertPool() // never the system roots by accident
	}
	return certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   now,
	})
}

// ed448Chains returns the chains with an Ed448 signature, and that of a
// certificate that is an anchor.
func ed448Chains(leaf *x509.Certificate, intermediates, anchors []*x509.Certificate, now time.Time) ([][]*x509.Certificate, error) {
	if err := checkCertificateValidity(leaf, now); err != nil {
		return nil, err
	}
	for _, a := range anchors {
		if a != nil && a.Equal(leaf) {
			return [][]*x509.Certificate{{leaf}}, nil
		}
	}
	b := newEd448Builder(intermediates, anchors, now)
	var chains [][]*x509.Certificate
	err := b.collect([]*x509.Certificate{leaf}, &chains)
	if len(chains) > 0 {
		return chains, nil
	}
	return nil, err
}

// collect extends chain to every trust anchor it reaches, as build does,
// within the same bounds, and adds the complete chains to out.
func (b *ed448Builder) collect(chain []*x509.Certificate, out *[][]*x509.Certificate) error {
	c := chain[len(chain)-1]
	err := fmt.Errorf("%w: certificate %q: %w", errors.ErrInvalidCertificate, c.Subject.String(), x509.UnknownAuthorityError{Cert: c})
	if len(chain) >= maxChainLength {
		return fmt.Errorf("%w: certificate chain is too long", errors.ErrInvalidCertificate)
	}
	for _, a := range b.anchors {
		if a == nil || len(*out) >= maxChains {
			continue
		}
		e := b.checkAnchor(chain, a)
		if e == nil {
			*out = append(*out, append(chain[:len(chain):len(chain)], a))
			continue
		}
		if e == errChainWork {
			return e
		}
		if e != errNotIssuer {
			err = e
		}
	}
	for _, ic := range b.intermediates {
		if inChain(chain, ic) || len(*out) >= maxChains {
			continue
		}
		e := b.checkIssuer(chain, ic)
		if e == nil {
			e = b.collect(append(chain[:len(chain):len(chain)], ic), out)
		}
		if e == errChainWork {
			return e
		}
		if e != nil && e != errNotIssuer {
			err = e
		}
	}
	if len(*out) > 0 {
		return nil
	}
	return err
}

// IsSelfSigned reports whether c names itself as its issuer and carries a
// valid signature made with its own key: "a self-signed Certificate is its
// own issuer" (Part 4 §6.1.3). It need not be a CA.
func IsSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && checkCertificateSignature(c, c) == nil
}

// CertificateChain returns the leaf of certificate followed by its issuers
// among issuers, DER encoded: "Chains are stored in a ByteString by simply
// appending the DER encoded form of the Certificates. The first Certificate
// shall be the end Certificate followed by its issuer. If the root CA is sent
// as part of the chain, it is the last Certificate" (Part 6 §6.2.6).
//
// The issuer of a certificate is the first CA certificate of issuers with the
// name of its issuer and the key that signed it. The chain is partial when one
// is missing; without any, the result is the leaf. Validity periods are not
// checked: the receiver validates the chain.
func CertificateChain(certificate []byte, issuers []*x509.Certificate) ([]byte, error) {
	leaf, err := LeafCertificate(certificate)
	if err != nil {
		return nil, err
	}
	chain := []*x509.Certificate{leaf}
	out := bytes.Clone(leaf.Raw)
	for c := leaf; len(chain) < maxChainLength && !IsSelfSigned(c); {
		i := slices.IndexFunc(issuers, func(p *x509.Certificate) bool { return p != nil && !inChain(chain, p) && hasIssued(p, c) })
		if i < 0 {
			break
		}
		c = issuers[i]
		chain, out = append(chain, c), append(out, c.Raw...)
	}
	return out, nil
}

// hasIssued reports whether parent is a CA certificate with the name and the
// key of the issuer of c.
func hasIssued(parent, c *x509.Certificate) bool {
	return parent.BasicConstraintsValid && parent.IsCA && bytes.Equal(c.RawIssuer, parent.RawSubject) &&
		checkCertificateSignature(c, parent) == nil
}
