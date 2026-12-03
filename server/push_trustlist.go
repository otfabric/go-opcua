// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

const (
	// defaultMaxTrustListSize is the MaxTrustListSize of a server that does
	// not set one: the most bytes the encoded TrustListDataType may have.
	defaultMaxTrustListSize = 1 << 20
	// maxTrustListEntries bounds each of the four lists of a trust list.
	maxTrustListEntries = trustlist.MaxEntries
)

// trustList is an immutable snapshot of the trust list of a certificate
// group (Part 12 §7.8.2): the certificates and CRLs with
// what client certificate validation needs of them. A validation loads one
// snapshot and uses only it, so an update never leaves a channel checked
// against half a trust list.
type trustList struct {
	data *ua.TrustListDataType // SpecifiedLists is TrustListMasksAll
	size int                   // encoded size of data

	list    *trustlist.List
	trusted []*x509.Certificate
	issuers []*x509.Certificate
}

// emptyTrustListData returns a trust list without certificates and CRLs.
func emptyTrustListData() *ua.TrustListDataType {
	return &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksAll)}
}

// cloneTrustListData returns a copy of d whose lists can be changed.
func cloneTrustListData(d *ua.TrustListDataType) *ua.TrustListDataType {
	return &ua.TrustListDataType{
		SpecifiedLists:      uint32(ua.TrustListMasksAll),
		TrustedCertificates: slices.Clone(d.TrustedCertificates),
		TrustedCrls:         slices.Clone(d.TrustedCrls),
		IssuerCertificates:  slices.Clone(d.IssuerCertificates),
		IssuerCrls:          slices.Clone(d.IssuerCrls),
	}
}

// mergeTrustList returns base with the lists that upd specifies replaced by
// those of upd (Part 12 §7.8.2.4: CloseAndUpdate changes only the lists
// named by SpecifiedLists).
func mergeTrustList(base, upd *ua.TrustListDataType) *ua.TrustListDataType {
	out := cloneTrustListData(base)
	m := ua.TrustListMasks(upd.SpecifiedLists)
	if m&ua.TrustListMasksTrustedCertificates != 0 {
		out.TrustedCertificates = slices.Clone(upd.TrustedCertificates)
	}
	if m&ua.TrustListMasksTrustedCrls != 0 {
		out.TrustedCrls = slices.Clone(upd.TrustedCrls)
	}
	if m&ua.TrustListMasksIssuerCertificates != 0 {
		out.IssuerCertificates = slices.Clone(upd.IssuerCertificates)
	}
	if m&ua.TrustListMasksIssuerCrls != 0 {
		out.IssuerCrls = slices.Clone(upd.IssuerCrls)
	}
	return out
}

// maskTrustList returns the lists of d that masks selects, as OpenWithMasks
// reads them.
func maskTrustList(d *ua.TrustListDataType, masks ua.TrustListMasks) *ua.TrustListDataType {
	masks &= ua.TrustListMasksAll
	out := &ua.TrustListDataType{SpecifiedLists: uint32(masks)}
	if masks&ua.TrustListMasksTrustedCertificates != 0 {
		out.TrustedCertificates = d.TrustedCertificates
	}
	if masks&ua.TrustListMasksTrustedCrls != 0 {
		out.TrustedCrls = d.TrustedCrls
	}
	if masks&ua.TrustListMasksIssuerCertificates != 0 {
		out.IssuerCertificates = d.IssuerCertificates
	}
	if masks&ua.TrustListMasksIssuerCrls != 0 {
		out.IssuerCrls = d.IssuerCrls
	}
	return out
}

// dedupe drops the repeated entries of a list.
func dedupe(xs [][]byte) [][]byte {
	out := make([][]byte, 0, len(xs))
	seen := make(map[string]bool, len(xs))
	for _, x := range xs {
		if !seen[string(x)] {
			seen[string(x)] = true
			out = append(out, x)
		}
	}
	return out
}

// newTrustList validates a complete trust list and builds its snapshot.
// Every certificate must be a single DER certificate and every CRL a DER
// CRL; the encoded list may have at most maxSize bytes (0: no limit).
//
// It returns Bad_CertificateInvalid for an entry that does not parse and
// Bad_RequestTooLarge for a list that is too large (Part 12 §7.8.2.5).
func newTrustList(d *ua.TrustListDataType, maxSize uint32) (*trustList, ua.StatusCode) {
	if d == nil {
		d = emptyTrustListData()
	}
	for _, l := range [][][]byte{d.TrustedCertificates, d.TrustedCrls, d.IssuerCertificates, d.IssuerCrls} {
		if len(l) > maxTrustListEntries {
			return nil, ua.StatusBadRequestTooLarge
		}
	}
	d = &ua.TrustListDataType{
		SpecifiedLists:      uint32(ua.TrustListMasksAll),
		TrustedCertificates: dedupe(d.TrustedCertificates),
		TrustedCrls:         dedupe(d.TrustedCrls),
		IssuerCertificates:  dedupe(d.IssuerCertificates),
		IssuerCrls:          dedupe(d.IssuerCrls),
	}
	b, err := ua.Encode(d)
	if err != nil {
		return nil, ua.StatusBadEncodingError
	}
	if maxSize > 0 && len(b) > int(maxSize) {
		return nil, ua.StatusBadRequestTooLarge
	}
	l, sc := trustlist.New(d)
	if sc != ua.StatusOK {
		return nil, sc
	}
	return &trustList{data: d, size: len(b), list: l, trusted: l.Trusted(), issuers: l.Issuers()}, ua.StatusOK
}

// verifyOwn validates a new application instance certificate of the server
// (Part 12 §7.10.5): "the Server shall verify the Certificate using the
// validation process defined in OPC 10000-4. All suppressible errors shall be
// ignored", with the issuers of the trust list ("The validation process
// requires that the TrustList associated with the CertificateGroup already
// contains the IssuerCertificates"). What may not be suppressed of Part 4
// §6.1.3 Table 100 is the chain, its signatures, the trust list check and the
// revocation; the errors that are ignored are the suppressed ones of the check.
// The use of the certificate is that of a Server (Part 6 §6.2.2 Table 50).
func (tl *trustList) verifyOwn(cert *x509.Certificate) certCheck {
	return tl.verify(cert, false, trustlist.UsageServer)
}

// verifyEntries validates certificates of a TrustList for application instance
// certificates (Part 12 §7.8.2.5, §7.8.2.6): "the Server shall verify that every
// Certificate in the new TrustList is valid using the validation process defined
// in OPC 10000-4. All suppressible errors shall be ignored", with the
// certificates and CRLs of the list. An issuer certificate is not asked to be
// trusted, which is what being in the other list would mean. The result "may be
// returned after the first failed validation check".
//
// The step Certificate Usage (Part 4 §6.1.3 Table 100) checks a CA certificate
// as one, and another as the application instance certificate of a Client or
// a Server (Part 6 §6.2.2 Table 50): "This error may be suppressed unless the
// Certificate indicates that the usage is mandatory", with a critical
// extension. A CA certificate whose keyUsage lacks keyCertSign is refused (RFC
// 5280 §6.1.4). A refusal is Bad_CertificateUseNotAllowed, or
// Bad_CertificateIssuerUseNotAllowed for an issuer in the chain.
func (tl *trustList) verifyEntries(report *pushReport, trusted, issuers []*x509.Certificate) ua.StatusCode {
	for i, cert := range slices.Concat(trusted, issuers) {
		check := tl.verify(cert, i >= len(trusted), trustlist.UsageApplication)
		if check.err != nil || len(check.suppressed) > 0 {
			report.checked(cert.Raw, check)
		}
		if check.err != nil {
			return check.status()
		}
	}
	return ua.StatusOK
}

// needs reports whether a certificate of the list was issued by ca and by no
// other certificate of it: ca "is a CA Certificate needed to validate another
// Certificate in the TrustList" (Part 12 §7.8.2.7).
func (tl *trustList) needs(ca *x509.Certificate) bool {
	all := slices.Concat(tl.trusted, tl.issuers)
	return slices.ContainsFunc(all, func(c *x509.Certificate) bool {
		return !c.Equal(ca) && issuedBy(c, ca) &&
			!slices.ContainsFunc(all, func(x *x509.Certificate) bool { return issuedBy(c, x) })
	})
}

// withoutCRLsOf returns the CRLs but those of the CA whose certificate removed
// is: its key signed them ("all CRLs for that CA shall be removed as well", OPC
// 10000-12 §7.8.2.7). The CRLs of another CA of the same name stay, and those that
// one of the certificates left verifies, such as a renewed one of the CA.
func withoutCRLsOf(crls [][]byte, removed *x509.Certificate, left [][]byte) [][]byte {
	return slices.DeleteFunc(crls, func(der []byte) bool {
		crl, err := uapolicy.ParseRevocationList(der)
		if err != nil || !bytes.Equal(crl.RawIssuer, removed.RawSubject) || uapolicy.CheckRevocationListSignature(crl, removed) != nil {
			return false
		}
		return !slices.ContainsFunc(left, func(der []byte) bool {
			c, err := uapolicy.ParseCertificate(der)
			return err == nil && uapolicy.CheckRevocationListSignature(crl, c) == nil
		})
	})
}

// issuedBy reports whether ca issued c, or may have: a signature that cannot be
// checked is not held against it.
func issuedBy(c, ca *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, ca.RawSubject) {
		return false
	}
	err := c.CheckSignatureFrom(ca)
	return err == nil || errors.Is(err, x509.ErrUnsupportedAlgorithm)
}

// verify validates cert for the use u with the trust list, in which it need
// not be trusted with untrusted. The errors that may be suppressed are.
func (tl *trustList) verify(cert *x509.Certificate, untrusted bool, u trustlist.Usage) certCheck {
	var c certCheck
	o := trustlist.Options{
		AcceptUntrusted:                 untrusted,
		SuppressRevocationUnknown:       true,
		SuppressIssuerRevocationUnknown: true,
		Usage:                           u,
		SuppressUsage:                   true,
		Now:                             time.Now(),
		OnSuppressed:                    func(err error) { c.suppressed = append(c.suppressed, err) },
	}
	_, err := tl.list.VerifyPeer([]*x509.Certificate{cert}, o)
	if err == nil {
		return c
	}
	o.SuppressValidityPeriod = true
	if _, err := tl.list.VerifyPeer([]*x509.Certificate{cert}, o); err != nil {
		return certCheck{err: err}
	}
	sc := ua.StatusBadCertificateIssuerTimeInvalid
	if o.Now.Before(cert.NotBefore) || o.Now.After(cert.NotAfter) {
		sc = ua.StatusBadCertificateTimeInvalid
	}
	c.suppressed = append(c.suppressed, fmt.Errorf("%w: %w", sc, err))
	return c
}
