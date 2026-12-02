// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// fixedClock is a clock that stands still.
type fixedClock struct{ t atomic.Int64 }

func newFixedClock() *fixedClock {
	c := &fixedClock{}
	c.set(time.Now().Truncate(time.Second))
	return c
}

func (c *fixedClock) now() time.Time          { return time.Unix(0, c.t.Load()) }
func (c *fixedClock) set(t time.Time)         { c.t.Store(t.UnixNano()) }
func (c *fixedClock) advance(d time.Duration) { c.t.Add(int64(d)) }

func testCA(t *testing.T, now time.Time) *ca {
	t.Helper()
	rec, err := newCA("NistP256", "test", now, 10000*time.Hour, 0)
	require.NoError(t, err)
	c, err := loadCA(rec)
	require.NoError(t, err)
	return c
}

func revokedCert(serial int64, notAfter time.Time) *RevokedCertificate {
	return &RevokedCertificate{SerialNumber: big.NewInt(serial).Bytes(), RevokedAt: time.Now().UTC(), NotAfter: notAfter}
}

// serials are the serial numbers on the CRL.
func (c *ca) serials() []int64 {
	out := []int64{}
	for _, e := range c.crl.RevokedCertificateEntries {
		out = append(out, e.SerialNumber.Int64())
	}
	slices.Sort(out)
	return out
}

// TestCRL_Boundary: the CRL that counts was signed after the expiry, by its
// thisUpdate, in whole seconds.
func TestCRL_Boundary(t *testing.T) {
	t.Parallel()
	base := time.Now().Truncate(time.Second)
	for name, x := range map[string]struct {
		at   time.Duration // of the thisUpdate, after NotAfter
		want bool
	}{
		"before":       {-time.Second, false},
		"at":           {0, false},
		"same second":  {999 * time.Millisecond, false},
		"after":        {time.Second, true},
		"later second": {1500 * time.Millisecond, true},
	} {
		c := testCA(t, base)
		c.rec.Revoked = []*RevokedCertificate{revokedCert(1, base.Add(time.Hour)), revokedCert(2, base.Add(time.Hour*100)), revokedCert(3, time.Time{})}
		at := base.Add(time.Hour + crlBackdate + x.at)
		require.NoError(t, c.makeCRL(at, time.Hour, true), name)
		require.Equal(t, []int64{1, 2, 3}, c.serials(), name)
		require.Equal(t, x.want, c.rec.Revoked[0].Listed, name)
		require.False(t, c.rec.Revoked[1].Listed || c.rec.Revoked[2].Listed, name)
		require.NoError(t, c.makeCRL(at, time.Hour, false), name)
		if !x.want {
			require.Equal(t, []int64{1, 2, 3}, c.serials(), name)
			continue
		}
		require.Equal(t, []int64{2, 3}, c.serials(), name)
		require.Len(t, c.rec.History, 1, name)
		c.index()
		for _, s := range []string{"1", "2", "3"} {
			require.True(t, c.revoked[s], name)
		}
	}
}

// issueOne issues a certificate to the test client.
func (e *env) issueOne(appID *ua.NodeID) []byte {
	e.t.Helper()
	ctx := ctxT(e.t)
	ca := e.caAdmin()
	rid, err := ca.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(e.t, err)
	e.approve(rid)
	res, err := ca.FinishRequest(ctx, appID, rid)
	require.NoError(e.t, err)
	return res.Certificate
}

// revoke revokes a certificate that the GDS issued, whether its application has
// it or not.
func (e *env) revoke(cert []byte) {
	e.t.Helper()
	e.gds.mu.Lock()
	defer e.gds.mu.Unlock()
	require.Equal(e.t, ua.StatusOK, e.gds.revokeLocked(context.Background(), &IssuedCertificate{Certificate: cert}))
}

// onCRL tells whether the CRL of the trust list has the certificate.
func (e *env) onCRL(cert []byte) bool {
	e.t.Helper()
	crl, err := uapolicy.ParseRevocationList(e.gds.TrustList().TrustedCrls[0])
	require.NoError(e.t, err)
	require.False(e.t, e.gds.now().Before(crl.ThisUpdate))
	c, err := uapolicy.ParseCertificate(cert)
	require.NoError(e.t, err)
	for _, x := range crl.RevokedCertificateEntries {
		if x.SerialNumber.Cmp(c.SerialNumber) == 0 {
			return true
		}
	}
	return false
}

func (e *env) requireRevoked(certs ...[]byte) {
	e.t.Helper()
	c := e.anonymous()
	for _, cert := range certs {
		status, _, err := c.CheckRevocationStatus(ctxT(e.t), cert)
		require.NoError(e.t, err)
		require.Equal(e.t, ua.StatusBadCertificateRevoked, status)
	}
}

// TestCRL_Schedule: a CRL that a revocation makes is not a regularly scheduled
// one. What the CRL no longer lists stays revoked, after a restart too.
func TestCRL_Schedule(t *testing.T) {
	t.Parallel()
	for name, store := range map[string]func(*testing.T) Store{
		"memory": func(*testing.T) Store { return NewMemoryStore() },
		"file":   func(t *testing.T) Store { s, _ := newFileStore(t); return s },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clk := newFixedClock()
			e := newEnv(t, Config{Store: store(t), AutoApprove: true, Now: clk.now, CertificateLifetime: 48 * time.Hour})
			appID := e.registerClient()
			certs := make([][]byte, 4)
			for i := range certs {
				certs[i] = e.issueOne(appID)
			}
			e.revoke(certs[0])
			clk.advance(72 * time.Hour) // it has expired
			e.revoke(certs[1])
			e.revoke(certs[2])
			require.True(t, e.onCRL(certs[0]))
			e.restart()
			require.True(t, e.onCRL(certs[0]), "two CRLs, none of them scheduled")

			clk.advance(DefaultCRLLifetime/2 - 72*time.Hour - time.Second)
			valid := e.issueOne(appID)
			e.revoke(valid)
			require.True(t, e.onCRL(certs[0]))
			// Half the lifetime of the first CRL is over, however many were made since.
			clk.advance(time.Second)
			require.True(t, e.onCRL(certs[0]), "the scheduled CRL lists it")
			e.restart()
			require.True(t, e.onCRL(certs[0]))
			e.revoke(certs[3])
			require.False(t, e.onCRL(certs[0]), "the next one does not")
			require.True(t, e.onCRL(certs[3]), "it was on no scheduled CRL")
			require.True(t, e.onCRL(valid))

			e.requireRevoked(append(certs, valid)...)
			e.restart()
			require.False(t, e.onCRL(certs[0]))
			e.requireRevoked(append(certs, valid)...)
		})
	}
}

// TestCRL_ClockSetBack: a certificate that left the CRL as the clock was ahead
// is listed again.
func TestCRL_ClockSetBack(t *testing.T) {
	t.Parallel()
	for _, restart := range []bool{false, true} {
		clk := newFixedClock()
		start := clk.now()
		e := newEnv(t, Config{AutoApprove: true, Now: clk.now, CertificateLifetime: 48 * time.Hour})
		appID := e.registerClient()
		cert := e.issueOne(appID)
		e.revoke(cert)
		for range 3 {
			clk.advance(DefaultCRLLifetime)
			e.gds.TrustList()
		}
		require.False(t, e.onCRL(cert))
		clk.set(start.Add(time.Hour))
		if restart {
			e.restart()
		}
		require.True(t, e.onCRL(cert), "the certificate is valid")
		e.requireRevoked(cert)
		e.gds.mu.Lock()
		rec := cloneIssuer(e.gds.cas["NistP256"].rec)
		e.gds.mu.Unlock()
		require.Empty(t, rec.History)
		require.False(t, rec.Revoked[0].Listed)

		// The schedule goes on.
		for range 3 {
			clk.advance(DefaultCRLLifetime)
			e.gds.TrustList()
		}
		require.False(t, e.onCRL(cert))
		e.requireRevoked(cert)
	}
}

// TestCRL_Due: which CRLs are needed, and which are regularly scheduled.
func TestCRL_Due(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	now := time.Now().Truncate(time.Second)
	c := testCA(t, now)
	check := func(at time.Time, wantDue, wantScheduled bool) {
		t.Helper()
		due, scheduled := c.due(at, 30*day)
		require.Equal(t, wantDue, due)
		require.Equal(t, wantScheduled, scheduled)
	}
	check(now, true, false) // no CRL
	require.NoError(t, c.makeCRL(now, 30*day, false))
	check(now, false, false)
	check(now.Add(15*day-time.Second), false, false)
	check(now.Add(15*day), true, true)
	check(now.Add(-crlBackdate), false, false)
	check(now.Add(-crlBackdate-time.Second), true, true)
	// A CRL that a revocation makes does not delay the next one.
	require.NoError(t, c.makeCRL(now.Add(10*day), 30*day, false))
	check(now.Add(10*day), false, false)
	check(now.Add(15*day), true, true)
	check(now.Add(9*day), true, false) // its thisUpdate is to come
	require.NoError(t, c.makeCRL(now.Add(15*day), 30*day, true))
	check(now.Add(15*day), false, false)
	// A record of an earlier version.
	c.rec.ScheduledCRL = time.Time{}
	check(now.Add(15*day), false, false)
	check(now.Add(30*day), true, true)
	// A certificate of the history that has not expired.
	c.rec.History = []*RevokedCertificate{revokedCert(1, now.Add(16*day)), revokedCert(2, now)}
	c.index()
	check(now.Add(16*day+crlBackdate), true, false)
	check(now.Add(16*day+crlBackdate+time.Second), false, false)
}

// TestCRL_CAs: the CAs have revocations of their own.
func TestCRL_CAs(t *testing.T) {
	t.Parallel()
	clk := newFixedClock()
	store := NewMemoryStore()
	e := newEnv(t, Config{Store: store, Now: clk.now, CertificateTypes: []*ua.NodeID{
		ua.NewNumericNodeID(0, id.EccNistP256ApplicationCertificateType), ua.NewNumericNodeID(0, id.EccNistP384ApplicationCertificateType),
	}})
	// The same serial number, revoked by both: one has expired.
	for name, end := range map[string]time.Duration{"NistP256": time.Hour, "NistP384": 10000 * time.Hour} {
		e.gds.mu.Lock()
		require.NoError(t, e.gds.newCRLLocked(context.Background(), e.gds.cas[name], false, revokedCert(7, clk.now().Add(end))))
		e.gds.mu.Unlock()
	}
	for range 3 {
		clk.advance(DefaultCRLLifetime)
		e.gds.TrustList()
	}
	check := func() {
		e.gds.mu.Lock()
		defer e.gds.mu.Unlock()
		a, b := e.gds.cas["NistP256"], e.gds.cas["NistP384"]
		require.Empty(t, a.serials())
		require.Len(t, a.rec.History, 1)
		require.Equal(t, []int64{7}, b.serials())
		require.Empty(t, b.rec.History)
		require.True(t, a.revoked["7"] && b.revoked["7"])
	}
	check()
	e.restart()
	check()
}

// TestCRL_EarlierVersion: a record of an earlier version has no marks: what
// its CRL lists goes by the rule.
func TestCRL_EarlierVersion(t *testing.T) {
	t.Parallel()
	clk := newFixedClock()
	store, dir := newFileStore(t)
	e := newEnv(t, Config{Store: store, AutoApprove: true, Now: clk.now, CertificateLifetime: 48 * time.Hour})
	appID := e.registerClient()
	cert, other := e.issueOne(appID), e.issueOne(appID)
	e.revoke(cert)
	clk.advance(72 * time.Hour)
	e.gds.TrustList()
	file := filepath.Join(dir, dirIssuers, "NistP256.json")
	b, err := os.ReadFile(file)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	delete(m, "History")
	delete(m, "ScheduledCRL")
	for _, r := range m["Revoked"].([]any) {
		delete(r.(map[string]any), "Listed")
	}
	b, err = json.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, b, 0o600))
	e.restart()
	require.True(t, e.onCRL(cert))
	e.revoke(other)
	require.True(t, e.onCRL(cert))
	clk.advance(DefaultCRLLifetime / 2)
	require.True(t, e.onCRL(cert), "scheduled")
	clk.advance(DefaultCRLLifetime / 2)
	require.False(t, e.onCRL(cert))
	e.requireRevoked(cert, other)
}

// TestCRL_UnknownExpiry: an expiry that a record of an earlier version does not
// have is taken from the certificates of the applications, of the same CA.
func TestCRL_UnknownExpiry(t *testing.T) {
	t.Parallel()
	clk := newFixedClock()
	store := NewMemoryStore()
	e := newEnv(t, Config{Store: store, AutoApprove: true, Now: clk.now, CertificateLifetime: 48 * time.Hour, CertificateTypes: []*ua.NodeID{
		ua.NewNumericNodeID(0, id.EccNistP256ApplicationCertificateType), ua.NewNumericNodeID(0, id.EccNistP384ApplicationCertificateType),
	}})
	appID := e.registerClient()
	certs := [][]byte{e.issueOne(appID), e.issueOne(appID), e.issueOne(appID)}
	ctx := ctxT(t)
	require.NoError(t, e.caAdmin().RevokeCertificate(ctx, appID, certs[0]))
	require.NoError(t, e.caAdmin().RevokeCertificate(ctx, appID, certs[1]))
	require.NoError(t, e.caAdmin().RevokeCertificate(ctx, appID, certs[2]))
	parsed := make([]*big.Int, 3)
	for i := range certs {
		c, err := uapolicy.ParseCertificate(certs[i])
		require.NoError(t, err)
		parsed[i] = c.SerialNumber
	}
	st, err := store.Load(ctx)
	require.NoError(t, err)
	for _, iss := range st.Issuers {
		if iss.Name == "NistP256" {
			require.Len(t, iss.Revoked, 3)
			for _, r := range iss.Revoked {
				r.NotAfter = time.Time{}
			}
		} else {
			// The serial number of another CA.
			iss.Revoked = []*RevokedCertificate{{SerialNumber: parsed[0].Bytes(), RevokedAt: clk.now()}}
		}
		require.NoError(t, store.PutIssuer(ctx, iss))
	}
	// The application no longer has one of them, and has one that cannot be read.
	app := st.Applications[0]
	require.Len(t, app.Certificates, 3)
	app.Certificates = append([]*IssuedCertificate{{Certificate: []byte("no certificate")}}, app.Certificates[:2]...)
	require.NoError(t, store.PutApplication(ctx, app))
	e.restart()
	st, err = store.Load(ctx)
	require.NoError(t, err)
	for _, iss := range st.Issuers {
		for _, r := range iss.Revoked {
			want := iss.Name == "NistP256" && r.key() != serialKey(parsed[2])
			require.Equal(t, want, !r.NotAfter.IsZero(), iss.Name)
		}
	}
	for range 3 {
		clk.advance(DefaultCRLLifetime)
		e.gds.TrustList()
	}
	e.requireRevoked(certs...)
	require.False(t, e.onCRL(certs[0]) || e.onCRL(certs[1]))
	require.True(t, e.onCRL(certs[2]), "its expiry is not known")
}

// TestCRL_StoreFails: a CRL that is not stored changes nothing.
func TestCRL_StoreFails(t *testing.T) {
	t.Parallel()
	clk := newFixedClock()
	e := newEnv(t, Config{AutoApprove: true, Now: clk.now, CertificateLifetime: 48 * time.Hour})
	cert := e.issueOne(e.registerClient())
	e.revoke(cert)
	clk.advance(DefaultCRLLifetime)
	require.True(t, e.onCRL(cert))
	clk.advance(DefaultCRLLifetime / 2)
	failOn(e.store, "PutIssuer")
	require.True(t, e.onCRL(cert))
	e.requireRevoked(cert)
	failOn(e.store)
	require.False(t, e.onCRL(cert))
	e.requireRevoked(cert)
}

// TestCRL_Retention: the history is kept for a time, and has a bound.
func TestCRL_Retention(t *testing.T) {
	t.Parallel()
	clk := newFixedClock()
	e := newEnv(t, Config{Now: clk.now, RevocationRetention: 100 * 24 * time.Hour})
	end := clk.now().Add(time.Hour)
	e.gds.mu.Lock()
	require.NoError(t, e.gds.newCRLLocked(context.Background(), e.gds.cas["NistP256"], false, revokedCert(7, end)))
	e.gds.mu.Unlock()
	known := func(at time.Time) bool {
		clk.set(at)
		e.gds.TrustList()
		e.gds.mu.Lock()
		defer e.gds.mu.Unlock()
		return e.gds.cas["NistP256"].revoked["7"]
	}
	require.True(t, known(end.Add(20*24*time.Hour)))
	require.True(t, known(end.Add(40*24*time.Hour)))
	require.True(t, known(end.Add(100*24*time.Hour)))
	require.False(t, known(end.Add(120*24*time.Hour)))
	e.restart()
	require.False(t, known(end.Add(120*24*time.Hour)))

	now := time.Now()
	c := &ca{rec: &Issuer{History: []*RevokedCertificate{revokedCert(1, now), revokedCert(2, now.Add(-2*time.Hour)), revokedCert(3, now.Add(-time.Hour))}}}
	c.forget(now.Add(-2*time.Hour), 3)
	require.Len(t, c.rec.History, 3)
	c.forget(now.Add(-2*time.Hour), 2)
	require.Len(t, c.rec.History, 2)
	c.index()
	require.True(t, c.revoked["1"] && c.revoked["3"])
	c.forget(now, 2)
	require.Len(t, c.rec.History, 1)
}
