// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

// heldMemoryStore holds its next PutApplication until proceed is closed.
type heldMemoryStore struct {
	*MemoryStore
	hold    chan struct{}
	entered chan struct{}
	proceed chan struct{}
}

func (h *heldMemoryStore) PutApplication(ctx context.Context, app *Application) error {
	select {
	case <-h.hold:
		h.entered <- struct{}{}
		<-h.proceed
	default:
	}
	return h.MemoryStore.PutApplication(ctx, app)
}

// TestStoreWithoutLock: the Store is called without the lock of the GDS:
// while a change writes it, the state is read as it was, and another change
// waits for it at most Config.StoreWait, then fails with Bad_ServerTooBusy
// (ErrStoreBusy) and changes nothing.
func TestStoreWithoutLock(t *testing.T) {
	t.Parallel()
	st := &heldMemoryStore{MemoryStore: NewMemoryStore(), hold: make(chan struct{}, 1), entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	e := newEnv(t, Config{Store: st, SelfAdmin: selfAdminAll, StoreWait: 20 * time.Millisecond})
	ctx := ctxT(t)
	admin, self := e.admin(), e.anonymous()
	appID := e.registerClient()
	key := newKey(t, testpki.CurveP256)
	reqID, err := self.StartSigningRequest(ctx, appID, nil, nil, csrFor(t, key, testClientURI))
	require.NoError(t, err)
	require.NoError(t, e.gds.ApproveRequest(ctx, e.gds.RequestID(reqID), true))
	rec, err := admin.GetApplication(ctx, appID)
	require.NoError(t, err)

	st.hold <- struct{}{}
	done := make(chan error, 1)
	go func() { done <- admin.UpdateApplication(ctx, rec) }()
	<-st.entered
	found, err := e.admin().FindApplications(ctx, rec.ApplicationURI)
	require.NoError(t, err)
	require.Len(t, found, 1)
	busy := func(name string, err error) {
		t.Helper()
		require.ErrorIs(t, err, ua.StatusBadServerTooBusy, name)
	}
	_, err = e.admin().RegisterApplication(ctx, record("urn:test:busy"))
	busy("RegisterApplication", err)
	busy("UpdateApplication", e.admin().UpdateApplication(ctx, rec))
	busy("UnregisterApplication", e.admin().UnregisterApplication(ctx, appID))
	_, err = e.anonymous().StartSigningRequest(ctx, appID, nil, nil, csrFor(t, key, testClientURI))
	busy("StartSigningRequest", err)
	_, err = e.caAdmin().StartNewKeyPairRequest(ctx, appID, nil)
	busy("StartNewKeyPairRequest", err)
	_, err = e.anonymous().FinishRequest(ctx, appID, reqID)
	busy("FinishRequest", err)
	busy("RevokeCertificate", e.caAdmin().RevokeCertificate(ctx, appID, pkiOf(t).ClientCert))
	require.ErrorIs(t, e.gds.ApproveRequest(ctx, e.gds.RequestID(reqID), true), ErrStoreBusy)
	push := gds.New(e.dial(dialOpts{user: userCAAdmin}))
	push.TrustList = e.gds.node(gdsid.DirectoryCertificateGroupsDefaultApplicationGroupTrustList)
	busy("the TrustList", push.AddCertificate(ctx, pkiOf(t).StrangerCert, true))

	close(st.proceed)
	require.NoError(t, <-done)

	// The change of FinishRequest after the certificate is issued.
	e.gds.issued = func() { e.gds.gate <- struct{}{} }
	_, err = self.FinishRequest(ctx, appID, reqID)
	busy("FinishRequest after it issued", err)
	<-e.gds.gate
	e.gds.issued = nil
	_, err = self.FinishRequest(ctx, appID, reqID)
	require.NoError(t, err)
}

// TestCRLRenewalLeftForLater: a CRL that is due is renewed by a read once no
// change holds the gate.
func TestCRLRenewalLeftForLater(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	g := e.gds
	g.mu.Lock()
	var c *ca
	for _, x := range g.cas {
		c = x
	}
	c.crl = nil
	g.mu.Unlock()
	g.gate <- struct{}{}
	_ = g.trustList()
	g.mu.Lock()
	require.Nil(t, c.crl, "left for later")
	g.mu.Unlock()
	<-g.gate
	_ = g.trustList()
	g.mu.Lock()
	require.NotNil(t, c.crl)
	g.mu.Unlock()
}

// TestLoadCompletedRequest: a request whose application has the
// certificate issued for it is completed: it is not loaded as open, and it
// is deleted from the Store again.
func TestLoadCompletedRequest(t *testing.T) {
	t.Parallel()
	st := NewMemoryStore()
	ctx := context.Background()
	require.NoError(t, st.PutApplication(ctx, &Application{ID: "a", RecordID: 1, Record: &gds.ApplicationRecord{ApplicationURI: "urn:a", ApplicationType: ua.ApplicationTypeClient},
		Certificates: []*IssuedCertificate{{RequestID: "r"}}}))
	require.NoError(t, st.PutRequest(ctx, &Request{ID: "r", ApplicationID: "a", Created: time.Now()}))
	e := newEnv(t, Config{Store: st})
	require.Empty(t, e.gds.Requests())
	require.True(t, e.gds.done["r"])
}

// TestLockChangeContext: a change waiting for the gate ends its wait with
// its context.
func TestLockChangeContext(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	e.gds.gate <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, e.gds.ApproveRequest(ctx, "x", true), context.Canceled)
	// A wait that the change in progress ends.
	done := make(chan error, 1)
	go func() { done <- e.gds.ApproveRequest(context.Background(), "x", true) }()
	require.Never(t, func() bool { return len(done) > 0 }, 50*time.Millisecond, time.Millisecond)
	<-e.gds.gate
	require.ErrorIs(t, <-done, ErrUnknownRequest)
}

// TestPruneDeleteFails: an expired request whose deletion fails stays, and
// is deleted with a later change.
func TestPruneDeleteFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{SelfAdmin: selfAdminAll})
	ctx := ctxT(t)
	self := e.anonymous()
	appID := e.registerClient()
	key := newKey(t, testpki.CurveP256)
	reqID, err := self.StartSigningRequest(ctx, appID, nil, nil, csrFor(t, key, testClientURI))
	require.NoError(t, err)
	rid := e.gds.RequestID(reqID)
	e.gds.mu.Lock()
	e.gds.reqs[rid].Created = time.Now().Add(-48 * time.Hour)
	e.gds.mu.Unlock()
	failOn(e.store, "DeleteRequest")
	_, err = self.StartSigningRequest(ctx, appID, nil, nil, csrFor(t, key, testClientURI))
	require.NoError(t, err)
	e.gds.mu.Lock()
	require.Contains(t, e.gds.reqs, rid)
	e.gds.mu.Unlock()
	e.store.failWith(nil)
	_, err = self.StartSigningRequest(ctx, appID, nil, nil, csrFor(t, key, testClientURI))
	require.NoError(t, err)
	e.gds.mu.Lock()
	require.NotContains(t, e.gds.reqs, rid)
	e.gds.mu.Unlock()
}
