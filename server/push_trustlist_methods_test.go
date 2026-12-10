// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// chainPKI is a root CA, a CA below it and application certificates of both.
type chainPKI struct {
	root, sub, leaf, rootLeaf, self, expired []byte
	rootCRL                                  []byte // revokes rootLeaf
}

func newChainPKI(t *testing.T) chainPKI {
	t.Helper()
	serial := int64(0)
	make := func(name string, ca bool, parent *x509.Certificate, parentKey crypto.Signer, notAfter time.Time) (*x509.Certificate, crypto.Signer) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		serial++
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter,
			IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if ca {
			tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		}
		if parent == nil {
			parent, parentKey = tmpl, key
			// "Self-signed Certificates shall also include keyCertSign"
			// (Part 6 §6.2.2 Table 50).
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		}
		return mustParse(t, issueCert(t, tmpl, parent, pub, parentKey)), key
	}
	later := time.Now().Add(time.Hour)
	root, rootKey := make("root", true, nil, nil, later)
	sub, subKey := make("sub", true, root, rootKey, later)
	leaf, _ := make("leaf", false, sub, subKey, later)
	rootLeaf, _ := make("rootLeaf", false, root, rootKey, later)
	self, _ := make("self", false, nil, nil, later)
	expired, _ := make("expired", false, nil, nil, time.Now().Add(-time.Hour))
	return chainPKI{root.Raw, sub.Raw, leaf.Raw, rootLeaf.Raw, self.Raw, expired.Raw, testCRL(t, root, rootKey, rootLeaf.SerialNumber)}
}

// TestTrustListMethods_CloseAndUpdate: "the Server shall verify that every
// Certificate in the new TrustList is valid using the validation process defined
// in OPC 10000-4. All suppressible errors shall be ignored" (Part 12 §7.8.2.5)
// and "if any errors occur, the new TrustList shall be discarded".
//
// Regression: a certificate whose issuer is not in the list, or which a CRL of
// it revokes, was accepted.
func TestTrustListMethods_CloseAndUpdate(t *testing.T) {
	t.Parallel()
	c := newChainPKI(t)
	list := func(certs ...[]byte) [][]byte { return certs }
	for _, tc := range []struct {
		name   string
		tl     *ua.TrustListDataType
		want   ua.StatusCode
		cert   []byte // of the event
		event  uint32
		status ua.StatusCode
	}{
		{"chain", &ua.TrustListDataType{TrustedCertificates: list(c.leaf), IssuerCertificates: list(c.sub, c.root)},
			ua.StatusOK, c.leaf, id.AuditCertificateRevokedEventType, ua.StatusBadCertificateRevocationUnknown},
		{"trusted CA", &ua.TrustListDataType{TrustedCertificates: list(c.root)}, ua.StatusOK, nil, 0, 0},
		{"issuers only", &ua.TrustListDataType{IssuerCertificates: list(c.root)}, ua.StatusOK, nil, 0, 0},
		{"expired", &ua.TrustListDataType{TrustedCertificates: list(c.expired)},
			ua.StatusOK, c.expired, id.AuditCertificateExpiredEventType, ua.StatusBadCertificateTimeInvalid},
		{"no issuer", &ua.TrustListDataType{TrustedCertificates: list(c.self, c.leaf)},
			ua.StatusBadCertificateChainIncomplete, c.leaf, id.AuditCertificateInvalidEventType, ua.StatusBadCertificateChainIncomplete},
		{"no issuer of an issuer", &ua.TrustListDataType{TrustedCertificates: list(c.self), IssuerCertificates: list(c.sub)},
			ua.StatusBadCertificateChainIncomplete, c.sub, id.AuditCertificateInvalidEventType, ua.StatusBadCertificateChainIncomplete},
		{"revoked", &ua.TrustListDataType{TrustedCertificates: list(c.rootLeaf), IssuerCertificates: list(c.root), IssuerCrls: list(c.rootCRL)},
			ua.StatusBadCertificateRevoked, c.rootLeaf, id.AuditCertificateRevokedEventType, ua.StatusBadCertificateRevoked},
	} {
		tc.tl.SpecifiedLists = uint32(ua.TrustListMasksAll)
		check := func(t *testing.T, s *Server, audits func(uint32) []*HistoricalEvent, sc ua.StatusCode) {
			t.Helper()
			require.Equal(t, tc.want, sc)
			if tc.event != 0 {
				var found *HistoricalEvent
				for _, ev := range audits(tc.event) {
					if string(fieldOf(ev, "Certificate").([]byte)) == string(tc.cert) && fieldOf(ev, "StatusCodeId") == tc.status {
						require.Nil(t, found)
						found = ev
					}
				}
				require.NotNil(t, found)
				require.Equal(t, tc.want == ua.StatusOK, fieldOf(found, "Status"))
				reqs := audits(id.TrustListUpdateRequestedAuditEventType)
				require.Len(t, reqs, 1)
				if tc.want != ua.StatusOK {
					require.Contains(t, auditMessage(reqs[0]), hex.EncodeToString(found.EventID()), "Part 4 §6.1.3")
				}
			}
			for _, typ := range []uint32{id.AuditCertificateExpiredEventType, id.AuditCertificateInvalidEventType,
				id.AuditCertificateUntrustedEventType, id.AuditCertificateRevokedEventType} {
				if typ != tc.event {
					require.Empty(t, audits(typ))
				}
			}
		}
		t.Run(tc.name, func(t *testing.T) {
			s := newPushServer(t, PushManagement{})
			_, audits := auditHistory(t, s)
			ctx, _ := adminCtx(s)
			before := s.TrustList()
			_, sc := writeTrustList(t, s, ctx, encodeTL(t, tc.tl))
			check(t, s, audits, sc)
			if tc.want != ua.StatusOK {
				require.Empty(t, s.push.tx.trust, "the transaction of Open has no change")
				require.Equal(t, before, s.TrustList())
				return
			}
			_, sc = pushCall(t, s, ctx, scObj, mApply)
			require.Equal(t, ua.StatusOK, sc)
			require.ElementsMatch(t, tc.tl.TrustedCertificates, s.TrustList().TrustedCertificates)
			require.ElementsMatch(t, tc.tl.IssuerCertificates, s.TrustList().IssuerCertificates)
		})
		t.Run(tc.name+", object", func(t *testing.T) {
			store := &tlStore{tl: &ua.TrustListDataType{}}
			s, _ := newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update,
				Purpose: ua.NewNumericNodeID(0, id.ApplicationCertificateType)})
			_, audits := auditHistory(t, s)
			ctx, _ := adminCtx(s)
			_, sc := writeTrustList(t, s, ctx, encodeTL(t, tc.tl))
			check(t, s, audits, sc)
			if tc.want != ua.StatusOK {
				require.Empty(t, store.load().TrustedCertificates)
				require.Empty(t, store.load().IssuerCertificates)
			}
		})
	}
}

// TestTrustListMethods_AddCertificate: "This Method will return a validation
// error if the Certificate is issued by a CA and the Certificate for the issuer
// is not in the TrustList" and "If FALSE Bad_CertificateInvalid is returned"
// (Part 12 §7.8.2.6).
//
// Regression: it was accepted, and an issuer certificate was.
func TestTrustListMethods_AddCertificate(t *testing.T) {
	c := newChainPKI(t)
	for _, object := range []bool{false, true} {
		var s *Server
		if object {
			store := &tlStore{tl: &ua.TrustListDataType{IssuerCertificates: [][]byte{c.root}, IssuerCrls: [][]byte{c.rootCRL}}}
			s, _ = newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update,
				Purpose: ua.NewNumericNodeID(0, id.ApplicationCertificateType)})
		} else {
			s = newPushServer(t, PushManagement{ApplyImmediately: true,
				TrustList: &ua.TrustListDataType{IssuerCertificates: [][]byte{c.root}, IssuerCrls: [][]byte{c.rootCRL}}})
		}
		_, audits := auditHistory(t, s)
		ctx, _ := adminCtx(s)
		add := func(want ua.StatusCode, cert []byte, trusted bool) {
			t.Helper()
			_, sc := tlCall(t, s, ctx, mAdd, cert, trusted)
			require.Equal(t, want, sc)
		}
		add(ua.StatusOK, c.self, true)
		add(ua.StatusOK, c.expired, true)
		evs := audits(id.AuditCertificateExpiredEventType)
		require.Len(t, evs, 1)
		require.Equal(t, true, fieldOf(evs[0], "Status"))
		add(ua.StatusBadCertificateChainIncomplete, c.leaf, true)
		evs = audits(id.AuditCertificateInvalidEventType)
		require.Len(t, evs, 1)
		require.Equal(t, c.leaf, fieldOf(evs[0], "Certificate"))
		add(ua.StatusBadCertificateRevoked, c.rootLeaf, true)
		add(ua.StatusBadCertificateInvalid, c.self, false)
		add(ua.StatusBadCertificateInvalid, c.sub, false)
		// "CA Certificates and their CRLs shall be managed with the Write
		// Method on the containing TrustList Object."
		add(ua.StatusBadCertificateInvalid, c.sub, true)
		add(ua.StatusBadCertificateInvalid, c.root, true)
		_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
			SpecifiedLists: uint32(ua.TrustListMasksIssuerCertificates), IssuerCertificates: [][]byte{c.root, c.sub}}))
		require.Equal(t, ua.StatusOK, sc)
		add(ua.StatusOK, c.leaf, true)
	}
	// The rules of other Purposes are not defined.
	s := newPushServer(t, PushManagement{})
	ctx, _ := adminCtx(s)
	trustIn(t, s, ctx, groupUserToken, c.leaf)
	store := &tlStore{tl: &ua.TrustListDataType{}}
	s, _ = newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update})
	ctx, _ = adminCtx(s)
	_, sc := tlCall(t, s, ctx, mAdd, c.leaf, true)
	require.Equal(t, ua.StatusOK, sc)
}

// TestTrustListMethods_RemoveCertificate: Bad_CertificateChainIncomplete "if the
// Certificate is a CA Certificate needed to validate another Certificate in the
// TrustList" (Part 12 §7.8.2.7).
//
// Regression: it was removed.
func TestTrustListMethods_RemoveCertificate(t *testing.T) {
	c := newChainPKI(t)
	tl := &ua.TrustListDataType{
		TrustedCertificates: [][]byte{c.leaf, c.root, c.self},
		IssuerCertificates:  [][]byte{c.sub, c.root},
		IssuerCrls:          [][]byte{c.rootCRL},
	}
	for _, object := range []bool{false, true} {
		var s *Server
		store := &tlStore{tl: tl}
		if object {
			s, _ = newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update})
		} else {
			s = newPushServer(t, PushManagement{ApplyImmediately: true, TrustList: tl})
		}
		ctx, _ := adminCtx(s)
		remove := func(want ua.StatusCode, cert []byte, trusted bool) {
			t.Helper()
			_, sc := tlCall(t, s, ctx, mRemove, hex.EncodeToString(uapolicy.Thumbprint(cert)), trusted)
			require.Equal(t, want, sc)
		}
		remove(ua.StatusBadCertificateChainIncomplete, c.sub, false)
		remove(ua.StatusOK, c.root, true) // it is an issuer certificate, too
		remove(ua.StatusBadCertificateChainIncomplete, c.root, false)
		remove(ua.StatusOK, c.self, true)
		remove(ua.StatusOK, c.leaf, true)
		remove(ua.StatusOK, c.sub, false)
		remove(ua.StatusOK, c.root, false)
		got := s.TrustList()
		if object {
			got = store.load()
		}
		require.Empty(t, got.TrustedCertificates)
		require.Empty(t, got.IssuerCertificates)
		require.Empty(t, got.IssuerCrls)
	}
	// An entry that does not parse, of an application, is removed.
	store := &tlStore{tl: &ua.TrustListDataType{TrustedCertificates: [][]byte{{1}, c.self}}}
	s, _ := newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update})
	ctx, _ := adminCtx(s)
	_, sc := tlCall(t, s, ctx, mRemove, hex.EncodeToString(uapolicy.Thumbprint([]byte{1})), true)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, [][]byte{c.self}, store.load().TrustedCertificates)
}

// TestTrustListMethods_Transaction: "This Method returns Bad_TransactionPending
// if a transaction is in progress" (Part 12 §7.8.2.6, §7.8.2.7), of whatever
// session and Method, until it ends.
//
// Regression: the changes of the own session went into its transaction.
func TestTrustListMethods_Transaction(t *testing.T) {
	c := newChainPKI(t)
	s := newPushServer(t, PushManagement{})
	a, sessA := adminCtx(s)
	b, _ := adminCtx(s)
	both := func(ctx context.Context, want ua.StatusCode) {
		t.Helper()
		_, sc := tlCall(t, s, ctx, mAdd, c.self, true)
		require.Equal(t, want, sc)
		if want == ua.StatusOK {
			_, sc = pushCall(t, s, ctx, scObj, mApply)
			require.Equal(t, ua.StatusOK, sc)
		}
		_, sc = tlCall(t, s, ctx, mRemove, hex.EncodeToString(uapolicy.Thumbprint(c.self)), true)
		require.Equal(t, want, sc)
		if want == ua.StatusOK {
			_, sc = pushCall(t, s, ctx, scObj, mApply)
			require.Equal(t, ua.StatusOK, sc)
		}
	}
	both(a, ua.StatusOK)
	_, sc := pushCall(t, s, a, scObj, mUpdate, httpsGroup, httpsType, s.HTTPSCertificate(), [][]byte{}, "", []byte{})
	require.Equal(t, ua.StatusOK, sc)
	both(a, ua.StatusBadTransactionPending)
	both(b, ua.StatusBadTransactionPending)
	// An open TrustList is Bad_InvalidState.
	out, sc := tlCall(t, s, a, mOpen, byte(0x06))
	require.Equal(t, ua.StatusOK, sc)
	both(a, ua.StatusBadInvalidState)
	_, sc = tlCall(t, s, a, mClose, out[0].Value())
	require.Equal(t, ua.StatusOK, sc)
	_, sc = pushCall(t, s, a, scObj, mCancel)
	require.Equal(t, ua.StatusOK, sc)
	both(b, ua.StatusOK)
	// The session of the transaction is closed.
	_, sc = tlCall(t, s, a, mAdd, c.self, true)
	require.Equal(t, ua.StatusOK, sc)
	require.NoError(t, s.sb.Close(sessA.AuthTokenID))
	both(b, ua.StatusOK)
}

// TestTrustListMethods_RequestTooLarge: "The changes would result in a TrustList
// that exceeds the MaxTrustListSize" (Part 12 §7.8.2.5, §7.8.2.6).
func TestTrustListMethods_RequestTooLarge(t *testing.T) {
	c := newChainPKI(t)
	size := len(encodeTL(t, &ua.TrustListDataType{TrustedCertificates: [][]byte{c.root}})) + 8
	store := &tlStore{tl: &ua.TrustListDataType{TrustedCertificates: [][]byte{c.root}}}
	s, _ := newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update, MaxSize: uint32(size)})
	ctx, _ := adminCtx(s)
	_, sc := tlCall(t, s, ctx, mAdd, c.self, true)
	require.Equal(t, ua.StatusBadRequestTooLarge, sc)
	_, sc = writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
		SpecifiedLists: uint32(ua.TrustListMasksIssuerCertificates), IssuerCertificates: [][]byte{c.self}}))
	require.Equal(t, ua.StatusBadRequestTooLarge, sc)
}
