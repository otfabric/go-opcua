// SPDX-License-Identifier: MIT

package gdsserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

// hashOf is Request.ClientCertificateHash of a certificate (DER).
func hashOf(der []byte) []byte {
	sum := sha256.Sum256(der)
	return sum[:]
}

// storedRequest returns a copy of the request the GDS holds.
func (e *env) storedRequest(rid *ua.NodeID) *Request {
	e.t.Helper()
	e.gds.mu.Lock()
	defer e.gds.mu.Unlock()
	r := e.gds.reqs[e.gds.guidOf(rid)]
	require.NotNil(e.t, r)
	return cloneRequest(r)
}

// TestFinishRequest_ClientCertificate: FinishRequest is called with the client
// certificate StartSigningRequest or StartNewKeyPairRequest was called with
// ("the Client Certificate shall be the same as the one used to call
// StartSigningRequest or StartNewKeyPairRequest", Part 12 §7.9.5). A
// CertificateAuthorityAdmin over another certificate gets Bad_UserAccessDenied,
// while the request waits and once it is approved, and nothing changes: the
// request stays and is finished afterwards over the certificate it was made
// with, on a new Session.
func TestFinishRequest_ClientCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{SelfAdmin: selfAdminAll})
	ctx := ctxT(t)
	appID := e.registerClient()
	// Another certificate the server trusts: one the GDS issued to another
	// application.
	_, otherCert, otherKey := e.enroll("urn:test:other", "opc.tcp://other.example:4840")
	certA := pkiOf(t).ECC.Client[testpki.CurveP256].Cert

	for name, start := range map[string]func(p *gds.PullClient) (*ua.NodeID, error){
		"StartSigningRequest": func(p *gds.PullClient) (*ua.NodeID, error) {
			return p.StartSigningRequest(ctx, appID, nil, nil, csrFor(t, newKey(t, testpki.CurveP256), testClientURI))
		},
		"StartNewKeyPairRequest": func(p *gds.PullClient) (*ua.NodeID, error) {
			return p.StartNewKeyPairRequest(ctx, appID, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rid, err := start(e.caAdmin())
			require.NoError(t, err)
			require.Equal(t, hashOf(certA), e.storedRequest(rid).ClientCertificateHash)

			other := e.pull(dialOpts{user: userCAAdmin, cert: otherCert, key: otherKey})
			_, err = other.FinishRequest(ctx, appID, rid)
			require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "waiting")
			e.approve(rid)
			res, err := other.FinishRequest(ctx, appID, rid)
			require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "approved")
			require.Nil(t, res, "no certificate and no key")
			require.Equal(t, RequestApproved, e.pending(rid).State, "the request stays")

			// The certificate the request was made with, on a new Session.
			res, err = e.caAdmin().FinishRequest(ctx, appID, rid)
			require.NoError(t, err)
			require.NotEmpty(t, res.Certificate)
			if name == "StartNewKeyPairRequest" {
				require.NotEmpty(t, res.PrivateKey)
			}
		})
	}
}

// TestFinishRequest_SelfAdminClientCertificate: a request the application made
// for itself is finished by no CertificateAuthorityAdmin over another
// certificate (Part 12 §7.9.5), and by the application itself.
func TestFinishRequest_SelfAdminClientCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{SelfAdmin: selfAdminAll})
	ctx := ctxT(t)
	appID := e.registerClient()
	_, otherCert, otherKey := e.enroll("urn:test:other", "opc.tcp://other.example:4840")
	rid, err := e.anonymous().StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.approve(rid)
	_, err = e.pull(dialOpts{user: userCAAdmin, cert: otherCert, key: otherKey}).FinishRequest(ctx, appID, rid)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	_, err = e.anonymous().FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
}

// TestFinishRequest_EarlierVersionRequest: a request stored by an earlier
// version records no client certificate; FinishRequest refuses it with
// Bad_UserAccessDenied, approved or not, and leaves it.
func TestFinishRequest_EarlierVersionRequest(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	e := newEnv(t, Config{Store: store, SelfAdmin: selfAdminAll})
	ctx := ctxT(t)
	appID := e.registerClient()
	const rid = "0d7c8a7e-9a52-4c5b-9a8d-333333333333"
	require.NoError(t, store.PutRequest(context.Background(), &Request{ID: rid, ApplicationID: e.gds.guidOf(appID),
		CertificateType: id.EccNistP256ApplicationCertificateType, Created: time.Now(), PrivateKeyFormat: gds.PrivateKeyFormatPEM,
		ApplicationURI: testClientURI, ApplicationName: "App"}))
	e.restart()
	reqID := e.gds.guidNode(rid)
	ca := e.caAdmin()
	_, err := ca.FinishRequest(ctx, appID, reqID)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "waiting")
	e.approve(reqID)
	_, err = ca.FinishRequest(ctx, appID, reqID)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "approved")
	_, err = e.anonymous().FinishRequest(ctx, appID, reqID)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "the application itself")
	require.Equal(t, RequestApproved, e.pending(reqID).State)
}

// TestRequest_BoundTo: the binding of a request to a client certificate.
func TestRequest_BoundTo(t *testing.T) {
	t.Parallel()
	p := pkiOf(t)
	a, err := x509.ParseCertificate(p.ECC.Client[testpki.CurveP256].Cert)
	require.NoError(t, err)
	b, err := x509.ParseCertificate(p.ClientCert)
	require.NoError(t, err)
	r := &Request{ClientCertificateHash: certBinding(a)}
	require.True(t, r.boundTo(a))
	require.False(t, r.boundTo(b))
	require.False(t, r.boundTo(nil))
	require.False(t, (&Request{}).boundTo(a), "an earlier version recorded none")
	require.False(t, (&Request{ClientCertificateHash: certBinding(a)[:16]}).boundTo(a))
}

// TestSelfAdmin_RevokedIssuedCertificate: a certificate the GDS issued to the
// application and revoked, by RevokeCertificate or on the CRL of its CA,
// manages the application no longer, and Config.SelfAdmin is not asked about
// it: the hook decides about certificates the GDS did not issue. A certificate
// the GDS did not issue that the hook accepts still manages it.
func TestSelfAdmin_RevokedIssuedCertificate(t *testing.T) {
	t.Parallel()
	var asked atomic.Pointer[[]byte]
	e := newEnv(t, Config{AutoApprove: true, SelfAdmin: func(_ *gds.ApplicationRecord, cert *x509.Certificate) bool {
		raw := bytes.Clone(cert.Raw)
		asked.Store(&raw)
		return true
	}})
	ctx := ctxT(t)
	askedFor := func(der []byte) bool {
		p := asked.Swap(nil)
		return p != nil && bytes.Equal(*p, der)
	}

	// Revoked by RevokeCertificate.
	appID, cert, key := e.enroll("urn:test:revoked", "opc.tcp://app.example:4840")
	_, err := e.pull(dialOpts{cert: cert, key: key}).GetCertificateGroups(ctx, appID)
	require.NoError(t, err)
	require.False(t, askedFor(cert), "issued: the hook is not asked")
	require.NoError(t, e.caAdmin().RevokeCertificate(ctx, appID, cert))
	require.True(t, e.issued(appID, cert).Revoked)
	_, err = e.pull(dialOpts{cert: cert, key: key}).GetCertificateGroups(ctx, appID)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	require.False(t, askedFor(cert), "revoked: the hook is not asked")

	// On the CRL of its CA only.
	appID, cert, key = e.enroll("urn:test:crl", "opc.tcp://app.example:4840")
	e.revoke(cert)
	require.False(t, e.issued(appID, cert).Revoked)
	_, err = e.pull(dialOpts{cert: cert, key: key}).GetCertificateGroups(ctx, appID)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	require.False(t, askedFor(cert), "revoked by the CA: the hook is not asked")

	// A certificate the GDS did not issue: the hook decides.
	appID = e.registerClient()
	_, err = e.anonymous().GetCertificateGroups(ctx, appID)
	require.NoError(t, err)
	require.True(t, askedFor(pkiOf(t).ECC.Client[testpki.CurveP256].Cert))
}

// TestSelfAdmin_ApplicationChangedMeanwhile: Config.SelfAdmin is asked
// without the lock. Its answer still counts when another call of the
// application gave it a certificate in the meantime (the caller was refused
// with Bad_UserAccessDenied), and is a refusal when its record changed or the
// application is gone.
func TestSelfAdmin_ApplicationChangedMeanwhile(t *testing.T) {
	t.Parallel()
	var meanwhile atomic.Pointer[func()]
	e := newEnv(t, Config{AutoApprove: true, SelfAdmin: func(*gds.ApplicationRecord, *x509.Certificate) bool {
		if f := meanwhile.Swap(nil); f != nil {
			(*f)()
		}
		return true
	}})
	ctx := ctxT(t)
	appID := e.registerClient()
	c, other, admin := e.anonymous(), e.anonymous(), e.admin()
	ask := func(f func()) error {
		meanwhile.Store(&f)
		_, err := c.GetCertificateGroups(ctx, appID)
		require.Nil(t, meanwhile.Load(), "the hook was asked")
		return err
	}

	reqID, err := other.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.approve(reqID)
	require.NoError(t, ask(func() {
		_, err := other.FinishRequest(ctx, appID, reqID)
		assert.NoError(t, err)
	}))

	rec, err := admin.GetApplication(ctx, appID)
	require.NoError(t, err)
	rec.ProductURI += ":changed"
	require.ErrorIs(t, ask(func() { assert.NoError(t, admin.UpdateApplication(ctx, rec)) }), ua.StatusBadUserAccessDenied)
	require.ErrorIs(t, ask(func() { assert.NoError(t, admin.UnregisterApplication(ctx, appID)) }), ua.StatusBadUserAccessDenied)
}
