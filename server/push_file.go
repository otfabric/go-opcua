// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/otfabric/go-opcua/uapolicy"
)

const (
	// maxTrustListRead is the most one Read of the trust list returns.
	maxTrustListRead = 1 << 20
	// maxTrustListHandles bounds the open handles of the trust list.
	maxTrustListHandles = 32
)

// encodeTrustList returns the content of the TrustList file: the
// TrustListDataType in the OPC UA Binary encoding (Part 12 §7.8.2.1).
func encodeTrustList(d *ua.TrustListDataType) ([]byte, error) {
	return ua.Encode(d)
}

// decodeTrustList decodes what a client wrote to the TrustList file. The
// file must hold exactly one TrustListDataType.
func decodeTrustList(b []byte) (*ua.TrustListDataType, ua.StatusCode) {
	d := new(ua.TrustListDataType)
	n, err := ua.Decode(b, d)
	if err != nil || n != len(b) {
		return nil, ua.StatusBadDecodingError
	}
	if d.SpecifiedLists&^uint32(ua.TrustListMasksAll) != 0 {
		return nil, ua.StatusBadInvalidArgument
	}
	return d, ua.StatusOK
}

// initFiles gives every group the TrustList file of Part 12 §7.8.2.1: Open
// takes Read and Write with EraseExisting only, a reader sees the trust
// list at the time of the Open, and what a client writes stays with its
// handle until CloseAndUpdate.
func (m *pushManager) initFiles() {
	for _, g := range m.groups {
		g.file, _ = m.s.NewFile(FileConfig{ // the configuration is valid
			Backend: &SnapshotFile{
				Content: func(context.Context) ([]byte, error) {
					return encodeTrustList(maskTrustList(g.trust.Load().data, ua.TrustListMasksAll))
				},
				MaxSize:      int(m.cfg.MaxTrustListSize),
				SizeExceeded: ua.StatusBadEncodingLimitsExceeded,
			},
			Writable:            true,
			Modes:               trustListModes,
			MaxByteStringLength: maxTrustListRead,
			MaxHandles:          maxTrustListHandles,
			OnChange:            m.changed,
		})
	}
}

// trustListModes are the modes Open of a TrustList takes: "Only Read and
// Write with EraseExisting is allowed" (Part 12 §7.8.2.1).
var trustListModes = []ua.OpenFileMode{fileModeRead, fileModeWrite | fileModeEraseExisting}

// readContent returns the lists of the active trust list masks selects.
func (m *pushManager) readContent(g *certGroup, masks ua.TrustListMasks) ([]byte, ua.StatusCode) {
	b, err := encodeTrustList(maskTrustList(g.trust.Load().data, masks))
	if err != nil {
		return nil, ua.StatusBadInternalError
	}
	return b, ua.StatusOK
}

// fileOpen is Open (Part 12 §7.8.2.2). It holds m.mu, so that no handle is
// opened while AddCertificate or RemoveCertificate checks that none is.
//
// "If a transaction is in progress on another Session then the Server shall
// return Bad_TransactionPending if Open is called with the Write Mode bit set",
// and one that opens it "creates a new transaction or continues an existing
// transaction". With ApplyImmediately there are none.
func (m *pushManager) fileOpen(ctx context.Context, c *MethodCaller, g *certGroup, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	mode, sc := trustListMode(ctx, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	writes := mode&fileModeWrite != 0
	if writes && m.otherTxLocked(c.SessionID) {
		return nil, ua.StatusBadTransactionPending
	}
	out, sc := g.file.handleOpen(ctx, nil, nil, args)
	if sc == ua.StatusOK && writes && !m.cfg.ApplyImmediately {
		_, sc = m.txLocked(c.SessionID) // checked above
	}
	return out, sc
}

// fileOpenWithMasks is OpenWithMasks (Part 12 §7.8.2.2): reads only the
// lists of the masks.
func (m *pushManager) fileOpenWithMasks(ctx context.Context, _ *MethodCaller, g *certGroup, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeOpenWithMasksInput](ctx, uamethod.TrustListTypeOpenWithMasks, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	b, sc := m.readContent(g, ua.TrustListMasks(in.Masks))
	if sc != ua.StatusOK {
		return nil, sc
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h, sc := g.file.OpenBytes(ctx, b)
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.TrustListTypeOpenWithMasksOutput{FileHandle: h}
	return out.Pack(), ua.StatusOK
}

// fileMethod returns a Method of FileType of the TrustList of a group.
func (m *pushManager) fileMethod(name string) func(context.Context, *MethodCaller, *certGroup, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	return func(ctx context.Context, _ *MethodCaller, g *certGroup, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return g.file.Method(name)(ctx, nil, nil, args)
	}
}

// fileCloseAndUpdate is CloseAndUpdate (Part 12 §7.8.2.5): closes a handle
// opened for writing and replaces the lists the written TrustListDataType
// specifies. The output tells whether ApplyChanges is required.
func (m *pushManager) fileCloseAndUpdate(ctx context.Context, c *MethodCaller, g *certGroup, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeCloseAndUpdateInput](ctx, uamethod.TrustListTypeCloseAndUpdate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// The handle is closed whatever the outcome: the client cannot fix
	// what it wrote.
	b, sc := g.file.CloseAndTake(ctx, in.FileHandle, nil)
	if sc != ua.StatusOK {
		return nil, fileHandleStatus(ctx, sc, uamethod.TrustListTypeCloseAndUpdate)
	}
	upd, sc := decodeTrustList(b)
	if sc != ua.StatusOK {
		return nil, sc
	}
	tl, sc := newTrustList(mergeTrustList(m.baseTrustLocked(g, c.SessionID).data, upd), m.cfg.MaxTrustListSize)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if g.forApplications() {
		if sc := tl.verifyEntries(pushReportOf(ctx), tl.trusted, tl.issuers); sc != ua.StatusOK {
			return nil, sc
		}
	}
	required, sc := m.changeTrustLocked(ctx, c.SessionID, g, tl)
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.TrustListTypeCloseAndUpdateOutput{ApplyChangesRequired: required}
	return out.Pack(), ua.StatusOK
}

// openLocked reports whether the trust list has open handles, during which
// AddCertificate and RemoveCertificate are refused.
func (m *pushManager) openLocked(g *certGroup) bool {
	return g.file.OpenCount() > 0
}

// changeLocked reports whether AddCertificate and RemoveCertificate may change
// the trust list: they "cannot be called if the containing TrustList Object is
// open" and return "Bad_TransactionPending if a transaction is in progress",
// also that of the session (Part 12 §7.8.2.6, §7.8.2.7).
func (m *pushManager) changeLocked(g *certGroup, session *ua.NodeID) ua.StatusCode {
	switch {
	case m.openLocked(g):
		return ua.StatusBadInvalidState
	case m.tx != nil && m.tx.session.Equal(session), m.otherTxLocked(session):
		return ua.StatusBadTransactionPending
	}
	return ua.StatusOK
}

// trustedCertificate returns the certificate that AddCertificate adds to the
// trusted certificates: "if FALSE", for an issuer certificate,
// "Bad_CertificateInvalid is returned", and "CA Certificates and their CRLs
// shall be managed with the Write Method" (Part 12 §7.8.2.6).
func trustedCertificate(in *uamethod.TrustListTypeAddCertificateInput) (*x509.Certificate, ua.StatusCode) {
	cert, err := uapolicy.ParseCertificate(in.Certificate)
	if err != nil || !bytes.Equal(cert.Raw, in.Certificate) || !in.IsTrustedCertificate || isCACertificate(cert) {
		return nil, ua.StatusBadCertificateInvalid
	}
	return cert, ua.StatusOK
}

// isCACertificate reports whether a certificate is one of a CA, whose "cA flag
// shall be TRUE" (Part 6 §6.2.4 Table 52). It also is in self-signed
// application instance certificates, for which "TRUE shall be accepted to
// ensure backward interoperability": they have their ApplicationUri in the
// subjectAltName (§6.2.2 Table 50).
func isCACertificate(cert *x509.Certificate) bool {
	selfSigned := bytes.Equal(cert.RawIssuer, cert.RawSubject)
	return cert.BasicConstraintsValid && cert.IsCA && (!selfSigned || len(cert.URIs) == 0)
}

// addCertificate is AddCertificate (Part 12 §7.8.2.6): adds one certificate
// to the trusted certificates.
func (m *pushManager) addCertificate(ctx context.Context, c *MethodCaller, g *certGroup, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeAddCertificateInput](ctx, uamethod.TrustListTypeAddCertificate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	cert, sc := trustedCertificate(in)
	if sc != ua.StatusOK {
		return nil, sc
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if sc := m.changeLocked(g, c.SessionID); sc != ua.StatusOK {
		return nil, sc
	}
	d := cloneTrustListData(g.trust.Load().data)
	d.TrustedCertificates = append(d.TrustedCertificates, cert.Raw)
	tl, sc := newTrustList(d, m.cfg.MaxTrustListSize)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if g.forApplications() {
		if sc := tl.verifyEntries(pushReportOf(ctx), []*x509.Certificate{cert}, nil); sc != ua.StatusOK {
			return nil, sc
		}
	}
	if _, sc := m.changeTrustLocked(ctx, c.SessionID, g, tl); sc != ua.StatusOK {
		return nil, sc
	}
	return nil, ua.StatusOK
}

// removeCertificate is RemoveCertificate (Part 12 §7.8.2.7): removes the
// certificate with the thumbprint (hexadecimal SHA-1) from the trusted or
// the issuer certificates, with the CRLs it issued.
func (m *pushManager) removeCertificate(ctx context.Context, c *MethodCaller, g *certGroup, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeRemoveCertificateInput](ctx, uamethod.TrustListTypeRemoveCertificate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	thumb, trusted := in.Thumbprint, in.IsTrustedCertificate
	m.mu.Lock()
	defer m.mu.Unlock()
	if sc := m.changeLocked(g, c.SessionID); sc != ua.StatusOK {
		return nil, sc
	}
	base := g.trust.Load()
	d := cloneTrustListData(base.data)
	certs, crls, parsed := &d.TrustedCertificates, &d.TrustedCrls, base.trusted
	if !trusted {
		certs, crls, parsed = &d.IssuerCertificates, &d.IssuerCrls, base.issuers
	}
	i := slices.IndexFunc(*certs, func(der []byte) bool {
		return strings.EqualFold(hex.EncodeToString(uapolicy.Thumbprint(der)), strings.TrimSpace(thumb))
	})
	if i < 0 {
		return nil, unknownThumbprint(ctx)
	}
	cert := parsed[i]
	*certs = slices.Delete(*certs, i, i+1)
	*crls = slices.DeleteFunc(*crls, func(der []byte) bool {
		return bytes.Equal(crlIssuer(der), cert.RawSubject)
	})
	tl, sc := newTrustList(d, m.cfg.MaxTrustListSize)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if tl.needs(cert) {
		return nil, ua.StatusBadCertificateChainIncomplete
	}
	if _, sc := m.changeTrustLocked(ctx, c.SessionID, g, tl); sc != ua.StatusOK {
		return nil, sc
	}
	return nil, ua.StatusOK
}
