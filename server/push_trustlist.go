// SPDX-License-Identifier: MIT

package server

import (
	"crypto/x509"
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
// Bad_EncodingLimitsExceeded for a list that is too large.
func newTrustList(d *ua.TrustListDataType, maxSize uint32) (*trustList, ua.StatusCode) {
	if d == nil {
		d = emptyTrustListData()
	}
	for _, l := range [][][]byte{d.TrustedCertificates, d.TrustedCrls, d.IssuerCertificates, d.IssuerCrls} {
		if len(l) > maxTrustListEntries {
			return nil, ua.StatusBadEncodingLimitsExceeded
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
		return nil, ua.StatusBadEncodingLimitsExceeded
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
func (tl *trustList) verifyOwn(cert *x509.Certificate) certCheck {
	var c certCheck
	o := trustlist.Options{
		SuppressRevocationUnknown:       true,
		SuppressIssuerRevocationUnknown: true,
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

// crlIssuer returns the RawIssuer of a DER CRL, nil if it does not parse.
func crlIssuer(der []byte) []byte {
	crl, err := uapolicy.ParseRevocationList(der)
	if err != nil {
		return nil
	}
	return crl.RawIssuer
}
