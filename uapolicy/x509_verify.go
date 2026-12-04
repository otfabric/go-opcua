// SPDX-License-Identifier: MIT

package uapolicy

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/errors"
)

// maxChainLength bounds the chains ed448Builder builds: leaf,
// intermediates and trust anchor.
const maxChainLength = 8

var oidExtensionNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

// VerifyCertificate verifies a certificate chain as an OPC UA application
// does (Part 4 §6.1.3): certs[0] is the certificate to verify, the others are
// candidate intermediates. Certificates are parsed with ParseCertificate.
//
// roots are the trust anchors for (*x509.Certificate).Verify, which verifies
// every chain without Ed448 signatures, those with Brainpool keys included.
// crypto/x509 cannot verify an Ed448 signature: a chain in which a
// certificate is signed with Ed448 is verified against anchors instead,
// which should hold the same certificates as roots (system roots aside, which
// never carry Ed448 keys), with these rules of RFC 5280 §6.1: every
// certificate is valid at the current time and has no unknown critical
// extension; every issuer is a CA (basicConstraints) whose key usage, if
// present, includes keyCertSign and whose path length constraint holds; names
// chain issuer to subject and key identifiers match where both are present.
// A CA with name constraints is not accepted on that path, and neither is a
// signature with SHA-1 or MD5, as in crypto/x509. A certificate that
// is itself a trust anchor is trusted.
//
// Every certificate that issued another one of a chain needs the authority of
// a CA, on both paths: an application instance certificate, even one with the
// cA flag TRUE that is a trust anchor, issues no certificate
// (ua.StatusBadCertificateIssuerUseNotAllowed; see VerifyCertificateChainsAt).
//
// Any extended key usage is accepted.
//
// At most 128 certificates are accepted, and no signature is verified with an
// RSA key of more than 16384 bits that is not the one of a trust anchor. These
// are limits of this library.
func VerifyCertificate(certs []*x509.Certificate, roots *x509.CertPool, anchors []*x509.Certificate) error {
	if len(certs) > maxCertificates {
		return fmt.Errorf("%w: %d certificates, more than %d", errors.ErrInvalidCertificate, len(certs), maxCertificates)
	}
	_, err := VerifyCertificateChains(certs, roots, anchors)
	return err
}

// Bounds of the work ed448Builder does for one certificate. Like
// crypto/x509, which stops after 100 signature checks, they keep a set of
// certificates that issue each other from turning the search for a path
// into a combinatorial one.
const (
	// maxChainSignatureChecks bounds the signatures verified.
	maxChainSignatureChecks = 100
	// maxChainCandidates bounds the issuer candidates looked at.
	maxChainCandidates = 10000
)

// Bounds of the certificates themselves.
const (
	// maxCertificates bounds the certificates of VerifyCertificate.
	maxCertificates = 128
	// maxRSABits bounds the RSA keys.
	maxRSABits = 16384
)

// hasLargeKey reports whether the key of c is an RSA key of more than
// maxRSABits.
func hasLargeKey(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*rsa.PublicKey)
	return ok && k.N.BitLen() > maxRSABits
}

// errLargeKey reports such a key.
var errLargeKey = fmt.Errorf("%w: RSA key of more than %d bits", errors.ErrInvalidCertificate, maxRSABits)

// errChainWork reports a search for a chain that went over its bounds.
var errChainWork = fmt.Errorf("%w: too many candidate certificates to build a chain", errors.ErrInvalidCertificate)

// ed448Builder searches a path from a leaf to a trust anchor.
type ed448Builder struct {
	intermediates []*x509.Certificate
	anchors       []*x509.Certificate
	now           time.Time

	// sigs holds the outcome of every signature check: a signature is
	// verified once per certificate and issuer key, however many paths
	// or certificates with that key lead to it.
	sigs       map[sigEdge]error
	sigChecks  int
	candidates int
}

// sigEdge is a certificate and the public key of an issuer.
type sigEdge struct {
	cert string // raw certificate
	key  string // raw SubjectPublicKeyInfo of the issuer
}

func newEd448Builder(intermediates, anchors []*x509.Certificate, now time.Time) *ed448Builder {
	return &ed448Builder{
		intermediates: dedupCertificates(intermediates),
		anchors:       anchors,
		now:           now,
		sigs:          make(map[sigEdge]error),
	}
}

// dedupCertificates returns certs without nil entries and duplicates.
func dedupCertificates(certs []*x509.Certificate) []*x509.Certificate {
	out := make([]*x509.Certificate, 0, len(certs))
	seen := make(map[string]struct{}, len(certs))
	for _, c := range certs {
		if c == nil {
			continue
		}
		if _, ok := seen[string(c.Raw)]; ok {
			continue
		}
		seen[string(c.Raw)] = struct{}{}
		out = append(out, c)
	}
	return out
}

// checkAnchor is checkIssuer for a trust anchor, which completes the chain.
// One without an Ed448 signature is for crypto/x509 to verify.
func (b *ed448Builder) checkAnchor(chain []*x509.Certificate, anchor *x509.Certificate) error {
	if !slices.ContainsFunc(chain, hasEd448Signature) {
		return errNotIssuer
	}
	return b.checkIssuer(chain, anchor)
}

// checkIssuer is the package's checkIssuer within the bounds of the
// builder, with the signature checks remembered.
func (b *ed448Builder) checkIssuer(chain []*x509.Certificate, parent *x509.Certificate) error {
	c := chain[len(chain)-1]
	if !bytes.Equal(c.RawIssuer, parent.RawSubject) {
		return errNotIssuer
	}
	b.candidates++
	if b.candidates > maxChainCandidates {
		return errChainWork
	}
	return checkIssuer(chain, parent, b.now, func(c, parent *x509.Certificate) error {
		edge := sigEdge{cert: string(c.Raw), key: string(parent.RawSubjectPublicKeyInfo)}
		if err, ok := b.sigs[edge]; ok {
			return err
		}
		b.sigChecks++
		if b.sigChecks > maxChainSignatureChecks {
			return errChainWork
		}
		err := checkChainSignature(c, parent)
		b.sigs[edge] = err
		return err
	})
}

// checkChainSignature verifies that parent signed c. A signature other than
// Ed448 is verified as crypto/x509 verifies those of a chain, which accepts
// none made with SHA-1 or MD5.
func checkChainSignature(c, parent *x509.Certificate) error {
	if hasEd448Signature(c) {
		return checkCertificateSignature(c, parent)
	}
	return c.CheckSignatureFrom(parent)
}

func inChain(chain []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range chain {
		if x.Equal(c) {
			return true
		}
	}
	return false
}

// errNotIssuer reports a candidate whose names or key identifiers do not fit.
var errNotIssuer = fmt.Errorf("%w: not the issuer", errors.ErrInvalidCertificate)

// checkIssuer reports whether parent issued the last certificate of chain
// and may do so; checkSig verifies the signature.
func checkIssuer(chain []*x509.Certificate, parent *x509.Certificate, now time.Time, checkSig func(c, parent *x509.Certificate) error) error {
	c := chain[len(chain)-1]
	if !bytes.Equal(c.RawIssuer, parent.RawSubject) {
		return errNotIssuer
	}
	if len(c.AuthorityKeyId) > 0 && len(parent.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, parent.SubjectKeyId) {
		return errNotIssuer
	}
	if err := checkCertificateValidity(parent, now); err != nil {
		return err
	}
	if !parent.BasicConstraintsValid || !parent.IsCA {
		return fmt.Errorf("%w: issuer %q is not a CA", errors.ErrInvalidCertificate, parent.Subject)
	}
	if parent.KeyUsage != 0 && parent.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("%w: issuer %q may not sign certificates", errors.ErrInvalidCertificate, parent.Subject)
	}
	// The intermediates below parent: the chain without its leaf.
	if parent.MaxPathLen >= 0 && len(chain)-1 > parent.MaxPathLen {
		return fmt.Errorf("%w: path length constraint of %q exceeded", errors.ErrInvalidCertificate, parent.Subject)
	}
	for _, ext := range parent.Extensions {
		if ext.Id.Equal(oidExtensionNameConstraints) {
			return fmt.Errorf("%w: name constraints of %q are not supported for Ed448 chains", errors.ErrInvalidCertificate, parent.Subject)
		}
	}
	return checkSig(c, parent)
}

func checkCertificateValidity(c *x509.Certificate, now time.Time) error {
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return fmt.Errorf("%w: certificate %q: %w", errors.ErrInvalidCertificate, c.Subject.String(), x509.CertificateInvalidError{
			Cert: c, Reason: x509.Expired, Detail: "not valid at " + now.Format(time.RFC3339),
		})
	}
	if len(c.UnhandledCriticalExtensions) > 0 {
		return fmt.Errorf("%w: certificate %q has an unknown critical extension", errors.ErrInvalidCertificate, c.Subject.String())
	}
	return nil
}
