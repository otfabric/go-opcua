// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

// countingStore counts the CRLs that are stored.
type countingStore struct {
	*MemoryStore
	issuers atomic.Int32
}

func (s *countingStore) PutIssuer(ctx context.Context, i *Issuer) error {
	s.issuers.Add(1)
	return s.MemoryStore.PutIssuer(ctx, i)
}

// TestCertificates_IssuedBound: the certificates of an application that have
// not expired are bounded, and its unregistration makes one CRL of them.
func TestCertificates_IssuedBound(t *testing.T) {
	t.Parallel()
	st := &countingStore{MemoryStore: NewMemoryStore()}
	var clk clock
	e := newEnv(t, Config{SelfAdmin: selfAdminAll, AutoApprove: true, MaxCertificates: 3, MaxRequests: 2,
		CertificateLifetime: 48 * time.Hour, Store: st, Now: clk.now})
	ctx := ctxT(t)
	appID := e.registerClient()
	self := e.anonymous()
	csr := csrFor(t, newKey(t, testpki.CurveP256), testClientURI)
	start := func() (*ua.NodeID, error) { return self.StartSigningRequest(ctx, appID, nil, nil, csr) }
	issue := func() {
		t.Helper()
		rid, err := start()
		require.NoError(t, err)
		e.approve(rid)
		_, err = self.FinishRequest(ctx, appID, rid)
		require.NoError(t, err)
	}
	issue()
	issue()
	rid, err := start()
	require.NoError(t, err)
	_, err = start()
	require.ErrorIs(t, err, ua.StatusBadTooManyOperations, "two certificates and a request")
	_, err = self.FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
	_, err = start()
	require.ErrorIs(t, err, ua.StatusBadTooManyOperations, "three certificates")
	_, err = self.StartNewKeyPairRequest(ctx, appID, nil)
	require.ErrorIs(t, err, ua.StatusBadTooManyOperations)

	// Expired certificates do not count, and are forgotten.
	clk.advance(49 * time.Hour)
	issue()
	issued := func() int {
		e.gds.mu.Lock()
		defer e.gds.mu.Unlock()
		return len(e.gds.apps[e.gds.guidOf(appID)].Certificates)
	}
	require.Equal(t, 1, issued())
	issue()

	before := st.issuers.Load()
	require.NoError(t, self.UnregisterApplication(ctx, appID))
	require.Equal(t, int32(1), st.issuers.Load()-before, "one CRL for the two certificates")
	e.gds.mu.Lock()
	defer e.gds.mu.Unlock()
	require.Len(t, e.gds.cas["NistP256"].crl.RevokedCertificateEntries, 2)
}

// TestCertificates_ApplicationURIFixedAtRequest: a certificate has the
// ApplicationUri that was checked and approved. A change drops the requests.
func TestCertificates_ApplicationURIFixedAtRequest(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	ctx := ctxT(t)
	admin, ca := e.admin(), e.caAdmin()
	appID, err := admin.RegisterApplication(ctx, clientRecord())
	require.NoError(t, err)
	request := func() []*ua.NodeID {
		t.Helper()
		a, err := ca.StartSigningRequest(ctx, appID, nil, nil, csrFor(t, newKey(t, testpki.CurveP256), testClientURI))
		require.NoError(t, err)
		b, err := ca.StartNewKeyPairRequest(ctx, appID, nil)
		require.NoError(t, err)
		for _, r := range e.gds.Requests() {
			require.Equal(t, testClientURI, r.ApplicationURI)
			require.NoError(t, e.gds.ApproveRequest(ctx, r.ID, true))
		}
		return []*ua.NodeID{a, b}
	}
	rids := request()
	rec, err := admin.GetApplication(ctx, appID)
	require.NoError(t, err)
	rec.ProductURI = "urn:other:product"
	require.NoError(t, admin.UpdateApplication(ctx, rec))
	require.Len(t, e.gds.Requests(), 2, "another change keeps them")

	// The request of another application stays.
	otherRec := clientRecord()
	otherRec.ApplicationURI = "urn:other:kept"
	otherID, err := admin.RegisterApplication(ctx, otherRec)
	require.NoError(t, err)
	_, err = ca.StartNewKeyPairRequest(ctx, otherID, nil)
	require.NoError(t, err)

	rec.ApplicationURI = "urn:other:application"
	failOn(e.store, "DeleteRequest")
	require.Error(t, admin.UpdateApplication(ctx, rec))
	failOn(e.store)
	require.NoError(t, admin.UpdateApplication(ctx, rec))
	left := e.gds.Requests()
	require.Len(t, left, 1)
	require.Equal(t, otherRec.ApplicationURI, left[0].ApplicationURI)
	for _, rid := range rids {
		_, err = ca.FinishRequest(ctx, appID, rid)
		require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	}
}

// TestCA_ExpiredEntries: a CRL lists a certificate until one was signed after
// its expiry.
func TestCA_ExpiredEntries(t *testing.T) {
	t.Parallel()
	now := time.Now()
	rec, err := newCA("NistP256", "test", now, 1000*time.Hour, 0)
	require.NoError(t, err)
	c, err := loadCA(rec)
	require.NoError(t, err)
	rec.Revoked = []*RevokedCertificate{
		{SerialNumber: big.NewInt(1).Bytes(), RevokedAt: now, NotAfter: now.Add(time.Hour)},
		{SerialNumber: big.NewInt(2).Bytes(), RevokedAt: now, NotAfter: now.Add(100 * time.Hour)},
		{SerialNumber: big.NewInt(3).Bytes(), RevokedAt: now}, // of an older version
	}
	for i, want := range []int{3, 3, 2, 2} {
		require.NoError(t, c.makeCRL(now.Add(time.Duration(2*i)*time.Hour), time.Hour, true))
		require.Len(t, c.crl.RevokedCertificateEntries, want, "%d", i)
		require.Len(t, rec.Revoked, want, "%d", i)
	}
}

// TestCA_RevokedAfterExpiry: a certificate that expired before it was revoked is
// on one CRL.
func TestCA_RevokedAfterExpiry(t *testing.T) {
	t.Parallel()
	now := time.Now()
	rec, err := newCA("NistP256", "test", now, 1000*time.Hour, 0)
	require.NoError(t, err)
	c, err := loadCA(rec)
	require.NoError(t, err)
	require.NoError(t, c.makeCRL(now, time.Hour, false))
	rec.Revoked = []*RevokedCertificate{{SerialNumber: big.NewInt(1).Bytes(), RevokedAt: now, NotAfter: now.Add(-time.Hour)}}
	for i, want := range []int{1, 0} {
		require.NoError(t, c.makeCRL(now.Add(time.Duration(i+1)*time.Hour), time.Hour, true))
		require.Len(t, c.crl.RevokedCertificateEntries, want, "%d", i)
		require.Len(t, rec.Revoked, want, "%d", i)
	}
}

// TestRevokeLocked_Invalid: a certificate the GDS cannot read is not revoked.
func TestRevokeLocked_Invalid(t *testing.T) {
	require.Equal(t, ua.StatusBadCertificateInvalid, (&GDS{}).revokeLocked(context.Background(), &IssuedCertificate{Certificate: []byte{1}}))
}
