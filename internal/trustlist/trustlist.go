// SPDX-License-Identifier: MIT

// Package trustlist validates peer certificates against the trust list of
// OPC 10000-12 §7.8.2.8 (TrustListDataType): the trusted certificates, the
// issuer certificates that complete chains, and the revocation lists of
// both. The server and the client share it: there is one policy for revocation
// status (Options, ParseValidation), and it holds for both roles.
package trustlist

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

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
	// Usage, unless UsageNone, checks the uses of the certificates of the
	// chain (step Certificate Usage). A use that a critical extension makes
	// mandatory, or a CA certificate whose key may not sign certificates,
	// fails the chain with Bad_CertificateUseNotAllowed, or for an issuer
	// Bad_CertificateIssuerUseNotAllowed.
	Usage Usage
	// SuppressUsage ignores the errors of the step Certificate Usage that
	// may be suppressed.
	SuppressUsage bool
	// Peer tells that certs[0] is the application instance certificate a
	// peer presents for a SecureChannel or a Session, with Usage
	// UsageClient or UsageServer: the step Certificate Usage checks it as one
	// whatever its cA flag, refuses a keyUsage that does not allow what the
	// SecureChannel does with the key, and applies CAFlag to a cA flag
	// TRUE. Revocation counts as checked unless SuppressRevocationUnknown.
	Peer bool
	// CAFlag is what a Peer certificate with the cA flag TRUE gets.
	CAFlag CAFlag
	// Identity, if set, makes the steps Host Name and URI (Part 4 §6.1.3
	// Table 100) of certs[0], which the caller knows the values of, in their
	// place: after the Trust List Check and the Validity Period, before
	// Certificate Usage.
	Identity func(leaf *x509.Certificate) error
	// Now is the time the validity periods and the revocation lists are
	// checked against, the current one by default.
	Now time.Time
	// OnSuppressed, if set, is called with every error that the options
	// suppressed for a certificate that passes: "Suppressed validation errors
	// are always reported via auditing" (Part 4 §6.1.3). The error has the
	// StatusCode of the step. The validity periods that
	// SuppressValidityPeriod ignores are not reported.
	OnSuppressed func(error)
}

// SupportedValidation are the TrustListValidationOptions (Part 12 §7.8.2.10)
// that ParseValidation accepts.
const SupportedValidation = ua.TrustListValidationOptionsSuppressRevocationStatusUnknown |
	ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown |
	ua.TrustListValidationOptionsCheckRevocationStatusOffline

// ParseValidation returns the options of VerifyPeer for v. The default of the
// DataType "only has the CheckRevocationStatusOffline bit set" (Part 12
// §7.8.2.10): the revocation lists are always checked, whether v has the bit
// or not, and v can only suppress an unknown revocation status. A bit that is
// not supported is an error.
func ParseValidation(v ua.TrustListValidationOptions) (Options, error) {
	if x := v &^ SupportedValidation; x != 0 {
		return Options{}, fmt.Errorf("trust list validation option not supported: %s", x)
	}
	return Options{
		SuppressRevocationUnknown:       v&ua.TrustListValidationOptionsSuppressRevocationStatusUnknown != 0,
		SuppressIssuerRevocationUnknown: v&ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown != 0,
	}, nil
}

// ServiceStatus is the StatusCode a server reports to a client whose
// certificate it refuses with sc. For the steps Certificate Structure, Build
// Certificate Chain, Signature, Security Policy Check, Trust List Check, Find
// Revocation List and Revocation Check, "If this check fails on the Server
// side, the error Bad_SecurityChecksFailed shall be reported back to the
// Client" (Part 4 §6.1.3 Table 100); the audit event has the detail. The
// StatusCodes of the other steps, and those that are about no certificate,
// are reported as they are.
func ServiceStatus(sc ua.StatusCode) ua.StatusCode {
	switch sc {
	case ua.StatusBadCertificateInvalid, ua.StatusBadCertificateChainIncomplete,
		ua.StatusBadCertificatePolicyCheckFailed, ua.StatusBadCertificateUntrusted,
		ua.StatusBadCertificateRevocationUnknown, ua.StatusBadCertificateIssuerRevocationUnknown,
		ua.StatusBadCertificateRevoked, ua.StatusBadCertificateIssuerRevoked:
		return ua.StatusBadSecurityChecksFailed
	default:
		return sc
	}
}

// Limits of the certificates a peer presents, which are checked before any of
// their signatures is. They are limits of this library.
const (
	// maxPresented bounds the certificates: the one of the peer and its
	// issuers.
	maxPresented = 16
	// maxPresentedRSABits bounds the RSA keys.
	maxPresentedRSABits = 16384
)

// ParsePeer parses the certificate a peer presents, which may be followed by
// its issuers (Part 6 §6.2.6), and checks its limits: at most 16
// certificates, and RSA keys of at most 16384 bits. The result is not empty.
// The error carries the StatusCode of the step Certificate Structure (Part 4
// §6.1.3 Table 100).
func ParsePeer(der []byte) ([]*x509.Certificate, error) {
	rest, n := cryptobyte.String(der), 0
	for !rest.Empty() {
		var elem cryptobyte.String
		if !rest.ReadASN1Element(&elem, cbasn1.SEQUENCE) {
			return nil, fmt.Errorf("%w: malformed certificate", ua.StatusBadCertificateInvalid)
		}
		if n++; n > maxPresented {
			return nil, fmt.Errorf("%w: more than %d certificates presented", ua.StatusBadCertificateInvalid, maxPresented)
		}
	}
	if n == 0 {
		return nil, fmt.Errorf("%w: no certificate presented", ua.StatusBadCertificateInvalid)
	}
	certs, err := uapolicy.ParseCertificates(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ua.StatusBadCertificateInvalid, err)
	}
	for _, c := range certs {
		if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() > maxPresentedRSABits {
			return nil, fmt.Errorf("%w: RSA key of %d bits presented, more than %d", ua.StatusBadCertificateInvalid, k.N.BitLen(), maxPresentedRSABits)
		}
	}
	return certs, nil
}

// VerifyPeer validates a peer certificate (chain) with the steps of Part 4
// §6.1.3 Table 100 that need the lists:
//
//   - Build Certificate Chain and Signature: certs[0] chains, through the
//     certificates presented after it and those of the lists, to a
//     self-signed certificate.
//   - Trust List Check: a certificate of the chain is trusted.
//   - Validity Period of every certificate of the chain.
//   - Certificate Usage, with Options.Usage.
//   - Find Revocation List and Revocation Check, for every certificate that
//     is not self-signed.
//
// It reports whether the certificate is trusted. The error carries the
// StatusCode of the failed step. With several chains one that passes
// suffices. Certificates of a peer come from ParsePeer.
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
	if o.Identity != nil {
		if err := o.Identity(leaf); err != nil {
			return false, err
		}
	}
	if err := pickChain(chains, o, l.checkChain); err != nil {
		return false, err
	}
	return verified, nil
}

// pickChain checks chains with check and accepts the first that passes
// without an error, else the first that passes with suppressed errors, which
// it reports to o.OnSuppressed. It returns the error of the first chain when
// none passes.
func pickChain(chains [][]*x509.Certificate, o Options, check func([]*x509.Certificate, Options) ([]error, error)) error {
	var first error
	var excused []error
	accepted := false
	for _, ch := range chains {
		suppressed, err := check(ch, o)
		switch {
		case err != nil:
			if first == nil {
				first = err
			}
		case len(suppressed) == 0:
			return nil
		case !accepted:
			accepted, excused = true, suppressed
		}
	}
	if !accepted {
		return first
	}
	if o.OnSuppressed != nil {
		for _, err := range excused {
			o.OnSuppressed(err)
		}
	}
	return nil
}

// CheckChains makes the step Certificate Usage (Part 4 §6.1.3 Table 100) of
// chains that were verified without a trust list, and without revocation
// lists: each runs from the certificate of a peer to a trusted certificate.
// One that passes suffices, one without suppressed errors first; o.OnSuppressed
// is told the errors suppressed for it. It returns the error of the first chain
// when none passes, and Bad_CertificateChainIncomplete without chains.
func CheckChains(chains [][]*x509.Certificate, o Options) error {
	if len(chains) == 0 {
		return ua.StatusBadCertificateChainIncomplete
	}
	return pickChain(chains, o, func(ch []*x509.Certificate, o Options) ([]error, error) {
		usage, err := checkUsage(ch, o, false)
		if err != nil {
			return nil, err
		}
		if len(usage) > 0 && !o.SuppressUsage {
			return nil, usage[0]
		}
		return usage, nil
	})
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
	if errors.Is(err, ua.StatusBadCertificateIssuerUseNotAllowed) {
		return ua.StatusBadCertificateIssuerUseNotAllowed
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return ua.StatusBadCertificateChainIncomplete
	}
	return ua.StatusBadCertificateInvalid
}

// checkChain checks the uses of the certificates of a verified chain and then
// their revocation, in the order of OPC 10000-4 §6.1.3 Table 100: Certificate
// Usage, Find Revocation List, Revocation Check. It returns the errors that the
// options suppress.
func (l *List) checkChain(chain []*x509.Certificate, o Options) ([]error, error) {
	usage, err := checkUsage(chain, o, !o.SuppressRevocationUnknown)
	if err != nil {
		return nil, err
	}
	if len(usage) > 0 && !o.SuppressUsage {
		return nil, usage[0]
	}
	suppressed, err := l.checkRevocation(chain, o)
	if err != nil {
		return nil, err
	}
	return slices.Concat(usage, suppressed), nil
}

// checkRevocation checks the certificates of a verified chain, which ends at
// a self-signed certificate, against the CRLs of their issuers. A
// certificate known to be revoked counts before a missing CRL. It returns the
// errors that the options suppress.
func (l *List) checkRevocation(chain []*x509.Certificate, o Options) (suppressed []error, _ error) {
	var unknown error
	for i := range len(chain) - 1 {
		found, revoked := l.revocation(chain[i], chain[i+1], o.Now)
		sc, missing, suppress := ua.StatusBadCertificateRevoked, ua.StatusBadCertificateRevocationUnknown, o.SuppressRevocationUnknown
		if i > 0 {
			sc, missing, suppress = ua.StatusBadCertificateIssuerRevoked, ua.StatusBadCertificateIssuerRevocationUnknown, o.SuppressIssuerRevocationUnknown
		}
		if revoked {
			return nil, fmt.Errorf("%w: %q is on the revocation list of %q", sc, chain[i].Subject, chain[i+1].Subject)
		}
		if found {
			continue
		}
		err := fmt.Errorf("%w: no current revocation list of %q for %q", missing, chain[i+1].Subject, chain[i].Subject)
		if suppress {
			suppressed = append(suppressed, err)
		} else if unknown == nil {
			unknown = err
		}
	}
	return suppressed, unknown
}

// revocation looks for CRLs the issuer of c signed. found tells whether one
// of them decides the revocation status (RFC 5280 §6.3): its thisUpdate, "the
// issue date" (§5.1.2.4), is not to come and its nextUpdate has not passed,
// and it has no critical extension, of the list or of an entry, as all that
// RFC 5280 defines make the list a partial or an indirect one (§5.2.4,
// §5.2.5, §5.3.3). A certificate on any of the lists is revoked.
func (l *List) revocation(c, issuer *x509.Certificate, now time.Time) (found, revoked bool) {
	revoked = l.isRevoked(c)
	for _, crl := range l.crls[string(issuer.RawSubject)] {
		if uapolicy.CheckRevocationListSignature(crl, issuer) != nil {
			continue
		}
		usable := !now.Before(crl.ThisUpdate) && (crl.NextUpdate.IsZero() || !now.After(crl.NextUpdate))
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

// SameCertificate reports whether a and b are the same certificate. Either may
// be followed by its issuers (OPC 10000-6 §6.7.2), and need not be in the other.
func SameCertificate(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	x, err := uapolicy.LeafCertificate(a)
	if err != nil {
		return false
	}
	y, err := uapolicy.LeafCertificate(b)
	return err == nil && x.Equal(y)
}
