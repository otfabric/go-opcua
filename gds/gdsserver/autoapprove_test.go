// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

var p384Type = ua.NewNumericNodeID(0, id.EccNistP384ApplicationCertificateType)

// enroll registers a server application with the discovery URLs and has its
// first certificate issued: a CertificateAuthorityAdmin requests it, and the
// request waits for GDS.ApproveRequest, with Config.AutoApprove too. It
// returns the application and the certificate with its key.
func (e *env) enroll(uri string, urls ...string) (*ua.NodeID, []byte, crypto.Signer) {
	e.t.Helper()
	t := e.t
	ctx := ctxT(t)
	appID, err := e.admin().RegisterApplication(ctx, record(uri, urls...))
	require.NoError(t, err)
	ca := e.caAdmin()
	rid, err := ca.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	require.Equal(t, RequestPending, e.pending(rid).State)
	_, err = ca.FinishRequest(ctx, appID, rid)
	require.ErrorIs(t, err, ua.StatusBadNothingToDo)
	e.approve(rid)
	require.Equal(t, ApprovalAdministrator, e.pending(rid).Approval)
	res, err := ca.FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
	key, err := gds.DecodePrivateKey(gds.PrivateKeyFormatPEM, res.PrivateKey, "")
	require.NoError(t, err)
	require.Equal(t, ApprovalAdministrator, e.issued(appID, res.Certificate).Approval)
	return appID, res.Certificate, key
}

// issued returns the record of a certificate the GDS issued to the
// application.
func (e *env) issued(appID *ua.NodeID, cert []byte) *IssuedCertificate {
	e.t.Helper()
	e.gds.mu.Lock()
	defer e.gds.mu.Unlock()
	for _, ic := range e.gds.apps[e.gds.guidOf(appID)].Certificates {
		if string(ic.Certificate) == string(cert) {
			x := *ic
			return &x
		}
	}
	e.t.Fatal("no such certificate")
	return nil
}

// approved finishes a request that Config.AutoApprove approved and returns
// the certificate.
func (e *env) approved(p *gds.PullClient, appID, rid *ua.NodeID) *x509.Certificate {
	e.t.Helper()
	r := e.pending(rid)
	require.Equal(e.t, RequestApproved, r.State)
	require.Equal(e.t, ApprovalRenewal, r.Approval)
	res, err := p.FinishRequest(ctxT(e.t), appID, rid)
	require.NoError(e.t, err)
	require.Equal(e.t, ApprovalRenewal, e.issued(appID, res.Certificate).Approval)
	cert, err := x509.ParseCertificate(res.Certificate)
	require.NoError(e.t, err)
	return cert
}

// held checks that a request waits for GDS.ApproveRequest.
func (e *env) held(p *gds.PullClient, appID, rid *ua.NodeID) *PendingRequest {
	e.t.Helper()
	r := e.pending(rid)
	require.Equal(e.t, RequestPending, r.State)
	require.Equal(e.t, ApprovalNone, r.Approval)
	_, err := p.FinishRequest(ctxT(e.t), appID, rid)
	require.ErrorIs(e.t, err, ua.StatusBadNothingToDo)
	return r
}

// TestAutoApprove_Renewal: AutoApprove approves a request whose certificate
// carries nothing that a certificate of the application issued with an
// approval does not, by both request methods, from a renewed certificate too,
// and after a restart.
func TestAutoApprove_Renewal(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{AutoApprove: true})
	ctx := ctxT(t)
	uri := testpki.ClientAppURI
	appID, cert, key := e.enroll(uri, "opc.tcp://app.example:4840", "opc.tcp://192.0.2.7:4840")
	self := e.pull(dialOpts{cert: cert, key: key})

	rid, err := self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	c := e.approved(self, appID, rid)
	require.Equal(t, []string{"app.example"}, c.DNSNames)
	require.Len(t, c.IPAddresses, 1)
	require.Equal(t, "App "+uri, c.Subject.CommonName)

	csr, err := gds.NewCertificateRequest(newKey(t, testpki.CurveP256), uri, "CN=App "+uri, nil)
	require.NoError(t, err)
	rid, err = self.StartSigningRequest(ctx, appID, nil, nil, csr)
	require.NoError(t, err)
	e.approved(self, appID, rid)

	// A renewed certificate authorizes as the first one; fewer names are
	// authorized too.
	rid, err = self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	res, err := self.FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
	key2, err := gds.DecodePrivateKey(gds.PrivateKeyFormatPEM, res.PrivateKey, "")
	require.NoError(t, err)
	self = e.pull(dialOpts{cert: res.Certificate, key: key2})
	rec, err := self.GetApplication(ctx, appID)
	require.NoError(t, err)
	rec.DiscoveryURLs = []string{"opc.tcp://APP.example:4841"}
	require.NoError(t, self.UpdateApplication(ctx, rec))
	rid, err = self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	c = e.approved(self, appID, rid)
	require.Equal(t, []string{"APP.example"}, c.DNSNames)
	require.Empty(t, c.IPAddresses)

	// The Store keeps the approval.
	e.restart()
	self = e.pull(dialOpts{cert: res.Certificate, key: key2})
	rid, err = self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.approved(self, appID, rid)
}

// TestAutoApprove_Holds: what no certificate of the application authorizes
// waits for GDS.ApproveRequest under AutoApprove, by both request methods and
// in both groups: host names and IP addresses the application gave itself
// with UpdateApplication (Part 12 §6.5.7 allows it), another subject, another
// certificate type or group. A decision of the CertificateAuthority then
// authorizes the renewals of what it approved.
func TestAutoApprove_Holds(t *testing.T) {
	t.Parallel()
	// The requests wait, or were rejected, and stay until they expire.
	e := newEnv(t, Config{AutoApprove: true, CertificateTypes: []*ua.NodeID{p256Type, p384Type}, MaxRequests: 32})
	ctx := ctxT(t)
	uri := testpki.ClientAppURI
	appID, cert, key := e.enroll(uri, "opc.tcp://app.example:4840", "opc.tcp://192.0.2.7:4840")
	self := e.pull(dialOpts{cert: cert, key: key})
	csr := func(subject string) []byte {
		t.Helper()
		der, err := gds.NewCertificateRequest(newKey(t, testpki.CurveP256), uri, subject, nil)
		require.NoError(t, err)
		return der
	}
	https := e.gds.DefaultHTTPSGroup()

	// Not authorized while the record is unchanged.
	for name, start := range map[string]func() (*ua.NodeID, error){
		"subject": func() (*ua.NodeID, error) { return self.StartSigningRequest(ctx, appID, nil, nil, csr("CN=Other")) },
		"subject new key": func() (*ua.NodeID, error) {
			return self.StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{SubjectName: "CN=Other"})
		},
		"type": func() (*ua.NodeID, error) {
			return self.StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{CertificateType: p384Type})
		},
		"group": func() (*ua.NodeID, error) {
			return self.StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{CertificateGroup: https, CertificateType: httpsType})
		},
	} {
		rid, err := start()
		require.NoError(t, err, name)
		e.held(self, appID, rid)
	}

	// The application may change its DiscoveryUrls; the names it gets that
	// way are not authorized.
	admin := e.caAdmin()
	for _, c := range []struct {
		urls []string
		host string
	}{
		{[]string{"opc.tcp://victim.example:4840"}, "victim.example"},
		{[]string{"opc.tcp://app.example:4840", "opc.tcp://victim.example:4840"}, "victim.example"},
		{[]string{"opc.tcp://app.example:4840", "opc.tcp://192.0.2.8:4840"}, "192.0.2.8"},
	} {
		rec, err := self.GetApplication(ctx, appID)
		require.NoError(t, err)
		rec.DiscoveryURLs = c.urls
		require.NoError(t, self.UpdateApplication(ctx, rec))
		for name, start := range map[string]func() (*ua.NodeID, error){
			"new key pair": func() (*ua.NodeID, error) { return self.StartNewKeyPairRequest(ctx, appID, nil) },
			"signing":      func() (*ua.NodeID, error) { return self.StartSigningRequest(ctx, appID, nil, nil, csr("CN=App "+uri)) },
			"https new key pair": func() (*ua.NodeID, error) {
				return self.StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{CertificateGroup: https, CertificateType: httpsType})
			},
			"https signing": func() (*ua.NodeID, error) {
				return self.StartSigningRequest(ctx, appID, https, httpsType, csr("CN=App "+uri))
			},
			"administrator": func() (*ua.NodeID, error) { return admin.StartNewKeyPairRequest(ctx, appID, nil) },
		} {
			rid, err := start()
			require.NoError(t, err, name)
			// FinishRequest is called with the client certificate of the
			// request (Part 12 §7.9.5).
			finisher := self
			if name == "administrator" {
				finisher = admin
			}
			r := e.held(finisher, appID, rid)
			require.Contains(t, r.DomainNames, c.host, name)
			require.NoError(t, e.gds.ApproveRequest(ctx, r.ID, false))
		}
	}

	// The CertificateAuthority approves victim.example: its renewal is
	// authorized from then on.
	rec, err := self.GetApplication(ctx, appID)
	require.NoError(t, err)
	rec.DiscoveryURLs = []string{"opc.tcp://victim.example:4840"}
	require.NoError(t, self.UpdateApplication(ctx, rec))
	rid, err := self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.held(self, appID, rid)
	e.approve(rid)
	res, err := self.FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
	require.Equal(t, ApprovalAdministrator, e.issued(appID, res.Certificate).Approval)
	rid, err = self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"victim.example"}, e.approved(self, appID, rid).DNSNames)
}

// TestAutoApprove_RevokedExpired: a certificate that is revoked, by
// RevokeCertificate or on the CRL of its CA, or expired, authorizes nothing.
func TestAutoApprove_RevokedExpired(t *testing.T) {
	t.Parallel()
	var clk clock
	e := newEnv(t, Config{AutoApprove: true, Now: clk.now, CertificateLifetime: 48 * time.Hour})
	ctx := ctxT(t)
	ca := e.caAdmin()
	start := func(appID *ua.NodeID) *ua.NodeID {
		t.Helper()
		rid, err := ca.StartNewKeyPairRequest(ctx, appID, nil)
		require.NoError(t, err)
		return rid
	}

	appID, cert, _ := e.enroll("urn:test:revoked", "opc.tcp://app.example:4840")
	rid := start(appID)
	require.Equal(t, ApprovalRenewal, e.pending(rid).Approval, "authorized before")
	require.NoError(t, ca.RevokeCertificate(ctx, appID, cert))
	e.held(ca, appID, start(appID))

	appID, cert, _ = e.enroll("urn:test:crl", "opc.tcp://app.example:4840")
	e.revoke(cert)
	require.False(t, e.issued(appID, cert).Revoked, "on the CRL only")
	e.held(ca, appID, start(appID))

	appID, _, _ = e.enroll("urn:test:expired", "opc.tcp://app.example:4840")
	clk.advance(49 * time.Hour)
	e.held(ca, appID, start(appID))
}

// TestAutoApprove_EarlierVersion: what a Store of an earlier version holds
// authorizes nothing: its certificates do not record their approval, and its
// approved requests wait for GDS.ApproveRequest again. They record no client
// certificate either, so FinishRequest refuses them (Part 12 §7.9.5), approved
// or not. One approval of the CertificateAuthority authorizes the renewals
// again. The files of a FileStore of an earlier version load.
func TestAutoApprove_EarlierVersion(t *testing.T) {
	t.Parallel()
	s, dir := newFileStore(t)
	e := newEnv(t, Config{Store: s, AutoApprove: true})
	ctx := ctxT(t)
	uri := testpki.ClientAppURI
	appID, cert, key := e.enroll(uri, "opc.tcp://app.example:4840")
	appGUID := e.gds.guidOf(appID)

	// The files as an earlier version wrote them: without the fields of
	// v1.50.0, with requests that its AutoApprove approved.
	e.gds.Close()
	rewrite := func(path string, edit func(map[string]any)) {
		t.Helper()
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		var m map[string]any
		require.NoError(t, json.Unmarshal(b, &m))
		edit(m)
		b, err = json.Marshal(m)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, b, 0o600))
	}
	rewrite(filepath.Join(dir, "applications", appGUID+".json"), func(m map[string]any) {
		for _, c := range m["certificates"].([]any) {
			delete(c.(map[string]any), "Approval")
		}
	})
	legacy := map[string]bool{"0d7c8a7e-9a52-4c5b-9a8d-111111111111": true, "0d7c8a7e-9a52-4c5b-9a8d-222222222222": false}
	for rid, approval := range legacy {
		r := &Request{ID: rid, ApplicationID: appGUID, CertificateType: id.EccNistP256ApplicationCertificateType,
			State: RequestApproved, Created: time.Now(), DomainNames: []string{"victim.example"}, PrivateKeyFormat: gds.PrivateKeyFormatPEM}
		if approval {
			// Recorded by a Store that keeps the approval but not the record.
			r.Approval = ApprovalRenewal
		}
		require.NoError(t, s.PutRequest(ctx, r))
		rewrite(filepath.Join(dir, "requests", rid+".json"), func(m map[string]any) {
			delete(m, "ApplicationURI")
			delete(m, "ApplicationName")
			if !approval {
				delete(m, "Approval")
			}
		})
	}
	require.NoError(t, e.srv.Close())
	e.start()

	self := e.pull(dialOpts{cert: cert, key: key})
	require.Equal(t, ApprovalNone, e.issued(appID, cert).Approval)
	for rid := range legacy {
		r := e.pending(e.gds.guidNode(rid))
		require.Equal(t, RequestPending, r.State)
		require.Equal(t, ApprovalNone, r.Approval)
		_, err := self.FinishRequest(ctx, appID, e.gds.guidNode(rid))
		require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "no client certificate recorded")
	}
	rid, err := self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.held(self, appID, rid)

	// An approved request of an earlier version gets the record as it is when
	// it is approved; FinishRequest still refuses it, and it stays.
	legacyID := e.gds.guidNode("0d7c8a7e-9a52-4c5b-9a8d-222222222222")
	e.approve(legacyID)
	e.gds.mu.Lock()
	approved := cloneRequest(e.gds.reqs[e.gds.guidOf(legacyID)])
	e.gds.mu.Unlock()
	require.Equal(t, uri, approved.ApplicationURI)
	require.Equal(t, "App "+uri, approved.ApplicationName)
	_, err = self.FinishRequest(ctx, appID, legacyID)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	require.Equal(t, RequestApproved, e.pending(legacyID).State)

	// One approval of a request for the names of the record authorizes them.
	e.approve(rid)
	_, err = self.FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
	rid, err = self.StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{SubjectName: "CN=App " + uri})
	require.NoError(t, err)
	e.approved(self, appID, rid)
}

// TestAutoApprove_FixedAtRequest: the certificate of a request is what was
// approved, whatever UpdateApplication changes after the approval, before
// FinishRequest or while it issues.
func TestAutoApprove_FixedAtRequest(t *testing.T) {
	t.Parallel()
	var e *env
	var issuing atomic.Pointer[string]
	e = newEnv(t, Config{AutoApprove: true, Now: func() time.Time {
		// issue reads the time without the lock: change the record then.
		if rid := issuing.Load(); rid != nil && e.gds.mu.TryLock() {
			if e.gds.issuing[*rid] {
				issuing.Store(nil)
				for k, app := range e.gds.apps {
					app = cloneApplication(app)
					app.Record.DiscoveryURLs = []string{"opc.tcp://victim.example:4840"}
					app.Record.ApplicationNames = []*ua.LocalizedText{ua.NewLocalizedText("Victim")}
					e.gds.apps[k] = app
				}
			}
			e.gds.mu.Unlock()
		}
		return time.Now()
	}})
	ctx := ctxT(t)
	uri := testpki.ClientAppURI
	appID, cert, key := e.enroll(uri, "opc.tcp://app.example:4840")
	self := e.pull(dialOpts{cert: cert, key: key})
	check := func(der []byte) {
		t.Helper()
		c, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		require.Equal(t, []string{"app.example"}, c.DNSNames)
		require.Equal(t, "App "+uri, c.Subject.CommonName)
		require.Equal(t, []string{uri}, certURIs(c))
	}
	update := func(name string, urls ...string) {
		t.Helper()
		rec, err := e.admin().GetApplication(ctx, appID)
		require.NoError(t, err)
		rec.DiscoveryURLs = urls
		rec.ApplicationNames = []*ua.LocalizedText{ua.NewLocalizedText(name)}
		require.NoError(t, e.admin().UpdateApplication(ctx, rec))
	}

	// Approved by AutoApprove, by both methods, then changed.
	newKeyPair, err := self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	csr, err := gds.NewCertificateRequest(newKey(t, testpki.CurveP256), uri, "", nil)
	require.NoError(t, err)
	signing, err := self.StartSigningRequest(ctx, appID, nil, nil, csr)
	require.NoError(t, err)
	require.Equal(t, RequestApproved, e.pending(signing).State)
	update("Victim", "opc.tcp://victim.example:4840")
	for _, rid := range []*ua.NodeID{newKeyPair, signing} {
		res, err := self.FinishRequest(ctx, appID, rid)
		require.NoError(t, err)
		check(res.Certificate)
	}

	// Approved by the CertificateAuthority, then changed.
	update("App "+uri, "opc.tcp://app.example:4840")
	rid, err := e.caAdmin().StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{CertificateType: p256Type, DomainNames: []string{"app.example"}})
	require.NoError(t, err)
	r := e.pending(rid)
	require.Equal(t, RequestApproved, r.State, "authorized")
	update("Victim", "opc.tcp://victim.example:4840")
	res, err := e.caAdmin().FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
	check(res.Certificate)

	// Changed while the certificate is issued.
	update("App "+uri, "opc.tcp://app.example:4840")
	rid, err = self.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	s := e.gds.RequestID(rid)
	issuing.Store(&s)
	res, err = self.FinishRequest(ctx, appID, rid)
	require.NoError(t, err)
	require.Nil(t, issuing.Load(), "the record changed while issuing")
	check(res.Certificate)
}

// TestAuthorized_Malformed: a request whose certificate cannot be made
// authorizes nothing.
func TestAuthorized_Malformed(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{AutoApprove: true})
	appID, _, _ := e.enroll("urn:test:malformed", "opc.tcp://app.example:4840")
	e.gds.mu.Lock()
	defer e.gds.mu.Unlock()
	app := e.gds.apps[e.gds.guidOf(appID)]
	base := Request{CertificateType: id.EccNistP256ApplicationCertificateType, ApplicationURI: "urn:test:malformed",
		ApplicationName: "App urn:test:malformed", DomainNames: []string{"app.example"}}
	ok := base
	require.True(t, e.gds.authorizedLocked(app, &ok))
	csr := base
	csr.CertificateRequest = []byte{0x30}
	require.False(t, e.gds.authorizedLocked(app, &csr))
	name := base
	name.ApplicationName = "\xff"
	require.False(t, e.gds.authorizedLocked(app, &name))
	ip := base
	ip.DomainNames = []string{net.IPv4(192, 0, 2, 9).String()}
	require.False(t, e.gds.authorizedLocked(app, &ip))
}

// TestApproveRequest_Snapshot: GDS.ApproveRequest approves the request as
// it was made, and records that the CertificateAuthority approved it.
func TestApproveRequest_Snapshot(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	ctx := ctxT(t)
	appID, err := e.admin().RegisterApplication(ctx, record("urn:test:snapshot", "opc.tcp://app.example:4840"))
	require.NoError(t, err)
	rid, err := e.caAdmin().StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.gds.mu.Lock()
	r := cloneRequest(e.gds.reqs[e.gds.RequestID(rid)])
	e.gds.mu.Unlock()
	require.Equal(t, "urn:test:snapshot", r.ApplicationURI)
	require.Equal(t, "App urn:test:snapshot", r.ApplicationName)
	require.NoError(t, e.gds.ApproveRequest(ctx, r.ID, true))
	stored, err := e.store.Load(context.Background())
	require.NoError(t, err)
	require.Len(t, stored.Requests, 1)
	require.Equal(t, ApprovalAdministrator, stored.Requests[0].Approval)
	require.Equal(t, "urn:test:snapshot", stored.Requests[0].ApplicationURI)
}

// TestIssue_Malformed: a request whose certificate cannot be made is not
// issued, a record without names gives no common name, and a stored request
// without an ID is not loaded.
func TestIssue_Malformed(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	require.NoError(t, store.PutRequest(context.Background(), &Request{State: RequestApproved, Approval: ApprovalAdministrator}))
	e := newEnv(t, Config{Store: store})
	require.Empty(t, e.gds.Requests())
	_, _, _, sc := e.gds.issue(&Request{CertificateType: id.EccNistP256ApplicationCertificateType, CertificateRequest: []byte{0x30}})
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	require.Empty(t, firstName(&gds.ApplicationRecord{}))
	require.Empty(t, firstName(&gds.ApplicationRecord{ApplicationNames: []*ua.LocalizedText{nil}}))
}
