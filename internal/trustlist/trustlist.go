// SPDX-License-Identifier: MIT

// Package trustlist validates peer certificates against the trust list of
// OPC 10000-12 §7.8.2.8 (TrustListDataType): the trusted certificates, the
// issuer certificates that complete chains, and the revocation lists of
// both. The server's push management and the client share it.
package trustlist

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// MaxEntries bounds each of the four lists of a trust list.
const MaxEntries = 1024

// List is an immutable trust list, parsed.
type List struct {
	trusted []*x509.Certificate
	issuers []*x509.Certificate
	roots   *x509.CertPool // the trusted certificates

	// revoked holds the serial numbers revoked by a CRL whose issuer is a
	// certificate of the lists, by the RawSubject of that issuer.
	revoked map[string]map[string]bool
	// crls holds every CRL by its issuer name, also one whose issuer is
	// not a certificate of the lists.
	crls map[string][]*x509.RevocationList
}

// New parses the four lists of d, whatever its SpecifiedLists. Every
// certificate must be a single DER certificate and every CRL a DER CRL: it
// returns Bad_CertificateInvalid for an entry that does not parse and
// Bad_EncodingLimitsExceeded for a list of more than MaxEntries entries.
func New(d *ua.TrustListDataType) (*List, ua.StatusCode) {
	for _, l := range [][][]byte{d.TrustedCertificates, d.TrustedCrls, d.IssuerCertificates, d.IssuerCrls} {
		if len(l) > MaxEntries {
			return nil, ua.StatusBadEncodingLimitsExceeded
		}
	}
	l := &List{roots: x509.NewCertPool(), revoked: map[string]map[string]bool{}, crls: map[string][]*x509.RevocationList{}}
	var ok bool
	if l.trusted, ok = parse(d.TrustedCertificates); !ok {
		return nil, ua.StatusBadCertificateInvalid
	}
	if l.issuers, ok = parse(d.IssuerCertificates); !ok {
		return nil, ua.StatusBadCertificateInvalid
	}
	for _, c := range l.trusted {
		l.roots.AddCert(c)
	}
	cas := slices.Concat(l.trusted, l.issuers)
	for _, der := range slices.Concat(d.TrustedCrls, d.IssuerCrls) {
		crl, err := uapolicy.ParseRevocationList(der)
		if err != nil {
			return nil, ua.StatusBadCertificateInvalid
		}
		l.crls[string(crl.RawIssuer)] = append(l.crls[string(crl.RawIssuer)], crl)
		// A CRL counts only with the signature of a CA (RSA, ECDSA on the
		// NIST and Brainpool curves, Ed25519 or Ed448). One whose issuer is
		// missing is kept in the list but not used here.
		for _, ca := range cas {
			if !bytes.Equal(ca.RawSubject, crl.RawIssuer) || uapolicy.CheckRevocationListSignature(crl, ca) != nil {
				continue
			}
			set := l.revoked[string(crl.RawIssuer)]
			if set == nil {
				set = map[string]bool{}
				l.revoked[string(crl.RawIssuer)] = set
			}
			for _, e := range crl.RevokedCertificateEntries {
				if e.SerialNumber != nil {
					set[e.SerialNumber.String()] = true
				}
			}
			break
		}
	}
	return l, ua.StatusOK
}

func parse(ders [][]byte) ([]*x509.Certificate, bool) {
	out := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		c, err := uapolicy.ParseCertificate(der)
		if err != nil || !bytes.Equal(c.Raw, der) {
			return nil, false // not one DER certificate
		}
		out = append(out, c)
	}
	return out, true
}

// Trusted returns the trusted certificates.
func (l *List) Trusted() []*x509.Certificate { return l.trusted }

// Issuers returns the issuer certificates.
func (l *List) Issuers() []*x509.Certificate { return l.issuers }

// isRevoked reports whether a CRL of a CA of the list revokes c.
func (l *List) isRevoked(c *x509.Certificate) bool {
	set := l.revoked[string(c.RawIssuer)]
	return set != nil && c.SerialNumber != nil && set[c.SerialNumber.String()]
}

// Verify validates a client certificate (chain) as Part 4 §6.1.3 does with
// the trust list: certs[0] must chain, through the certificates presented
// after it and the issuer certificates, to a trusted certificate, or be
// trusted itself; neither it nor an issuer on its chain may be revoked by a
// CRL of the list. The issuers are those of the verified chains, each
// linked to the certificate below it by its signature; a certificate that
// merely carries the name of an issuer has no say. With several chains one
// without a revoked issuer suffices.
//
// now is the time validity periods are checked against. It returns
// Bad_CertificateUntrusted, Bad_CertificateRevoked or
// Bad_CertificateIssuerRevoked.
func (l *List) Verify(certs []*x509.Certificate, now time.Time) ua.StatusCode {
	chain := slices.Concat(certs, l.issuers)
	chains, err := uapolicy.VerifyCertificateChainsAt(chain, l.roots, l.trusted, now)
	if err != nil || len(chains) == 0 {
		return ua.StatusBadCertificateUntrusted
	}
	if l.isRevoked(certs[0]) {
		return ua.StatusBadCertificateRevoked
	}
	for _, ch := range chains {
		if !slices.ContainsFunc(ch[1:], l.isRevoked) {
			return ua.StatusOK
		}
	}
	return ua.StatusBadCertificateIssuerRevoked
}

// Options are the options of VerifyPeer.
type Options struct {
	// Trusted are certificates trusted besides those of the list.
	Trusted []*x509.Certificate
	// AcceptUntrusted continues with the remaining checks when the trust
	// list check fails; VerifyPeer then returns false without an error.
	AcceptUntrusted bool
	// SuppressRevocationUnknown and SuppressIssuerRevocationUnknown ignore
	// a missing revocation list of the issuer of the certificate, and of
	// the issuers of its issuers (Part 12 §7.8.2.10, bits 2 and 4).
	SuppressRevocationUnknown       bool
	SuppressIssuerRevocationUnknown bool
	// SuppressValidityPeriod ignores the validity periods of the
	// certificates.
	SuppressValidityPeriod bool
	// Now is the time the validity periods and the revocation lists are
	// checked against, the current one by default.
	Now time.Time
}

// VerifyPeer validates a peer certificate (chain) with the steps of Part 4
// §6.1.3 Table 100 that need the lists:
//
//   - Build Certificate Chain and Signature: certs[0] chains, through the
//     certificates presented after it and those of the lists, to a
//     self-signed certificate.
//   - Trust List Check: a certificate of the chain is trusted.
//   - Validity Period of every certificate of the chain.
//   - Find Revocation List and Revocation Check, for every certificate that
//     is not self-signed.
//
// It reports whether the certificate is trusted. The error carries the
// StatusCode of the failed step. With several chains one that passes
// suffices.
func (l *List) VerifyPeer(certs []*x509.Certificate, o Options) (bool, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	trusted := slices.Concat(l.trusted, o.Trusted)
	issuers := l.issuers
	if o.SuppressValidityPeriod {
		certs, trusted, issuers = undated(certs, o.Now), undated(trusted, o.Now), undated(issuers, o.Now)
	}
	leaf, presented := certs[0], certs[1:]
	listed := slices.Concat(trusted, issuers)

	// The chain ends at a self-signed certificate. One of the lists is
	// there as it is, whatever the algorithm of its signature; one the peer
	// presents has to prove that it signed itself.
	var roots, rest []*x509.Certificate
	for _, c := range listed {
		if selfIssued(c) {
			roots = append(roots, c)
		} else {
			rest = append(rest, c)
		}
	}
	for _, c := range certs {
		if uapolicy.IsSelfSigned(c) {
			roots = append(roots, c)
		}
	}
	rest = slices.Concat(presented, rest)
	pool := x509.NewCertPool()
	for _, c := range roots {
		pool.AddCert(c)
	}
	chains, err := uapolicy.VerifyCertificateChainsAt(slices.Concat([]*x509.Certificate{leaf}, rest), pool, roots, o.Now)
	if err != nil {
		return false, fmt.Errorf("%w: %w", chainStatus(leaf, err, o.Now), err)
	}

	isTrusted := func(c *x509.Certificate) bool { return slices.ContainsFunc(trusted, c.Equal) }
	ok := slices.DeleteFunc(slices.Clone(chains), func(ch []*x509.Certificate) bool { return !slices.ContainsFunc(ch, isTrusted) })
	verified := len(ok) > 0
	if verified {
		chains = ok
	} else if !o.AcceptUntrusted {
		return false, ua.StatusBadCertificateUntrusted
	}

	var first error
	for _, ch := range chains {
		err := l.checkRevocation(ch, o)
		if err == nil {
			return verified, nil
		}
		if first == nil {
			first = err
		}
	}
	return false, first
}

// undated returns copies of certs that are valid at now.
func undated(certs []*x509.Certificate, now time.Time) []*x509.Certificate {
	out := make([]*x509.Certificate, len(certs))
	for i, c := range certs {
		u := *c
		u.NotBefore, u.NotAfter = now, now
		out[i] = &u
	}
	return out
}

// selfIssued reports whether c names itself as its issuer.
func selfIssued(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) &&
		(len(c.AuthorityKeyId) == 0 || len(c.SubjectKeyId) == 0 || bytes.Equal(c.AuthorityKeyId, c.SubjectKeyId))
}

// chainStatus is the StatusCode of a chain that could not be verified.
func chainStatus(leaf *x509.Certificate, err error, now time.Time) ua.StatusCode {
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return ua.StatusBadCertificateTimeInvalid
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return ua.StatusBadCertificateIssuerTimeInvalid
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return ua.StatusBadCertificateChainIncomplete
	}
	return ua.StatusBadCertificateInvalid
}

// checkRevocation checks the certificates of a verified chain, which ends at
// a self-signed certificate, against the CRLs of their issuers. A
// certificate known to be revoked counts before a missing CRL.
func (l *List) checkRevocation(chain []*x509.Certificate, o Options) error {
	var unknown error
	for i := range len(chain) - 1 {
		found, revoked := l.revocation(chain[i], chain[i+1], o.Now)
		sc, missing, suppress := ua.StatusBadCertificateRevoked, ua.StatusBadCertificateRevocationUnknown, o.SuppressRevocationUnknown
		if i > 0 {
			sc, missing, suppress = ua.StatusBadCertificateIssuerRevoked, ua.StatusBadCertificateIssuerRevocationUnknown, o.SuppressIssuerRevocationUnknown
		}
		if revoked {
			return fmt.Errorf("%w: %q is on the revocation list of %q", sc, chain[i].Subject, chain[i+1].Subject)
		}
		if !found && !suppress && unknown == nil {
			unknown = fmt.Errorf("%w: no current revocation list of %q", missing, chain[i+1].Subject)
		}
	}
	return unknown
}

// revocation looks for CRLs the issuer of c signed. found tells whether one
// of them decides the revocation status (RFC 5280 §6.3): its nextUpdate has
// not passed, and it has no critical extension, of the list or of an entry,
// as all that RFC 5280 defines make the list a partial or an indirect one
// (§5.2.4, §5.2.5, §5.3.3). A certificate on any of the lists is revoked.
func (l *List) revocation(c, issuer *x509.Certificate, now time.Time) (found, revoked bool) {
	revoked = l.isRevoked(c)
	for _, crl := range l.crls[string(issuer.RawSubject)] {
		if uapolicy.CheckRevocationListSignature(crl, issuer) != nil {
			continue
		}
		usable := crl.NextUpdate.IsZero() || !now.After(crl.NextUpdate)
		for _, x := range crl.Extensions {
			usable = usable && !x.Critical
		}
		for _, e := range crl.RevokedCertificateEntries {
			for _, x := range e.Extensions {
				usable = usable && !x.Critical
			}
			if e.SerialNumber != nil && e.SerialNumber.Cmp(c.SerialNumber) == 0 {
				revoked = true
			}
		}
		found = found || usable
	}
	return found, revoked
}
