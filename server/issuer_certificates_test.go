// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

func caOf(t *testing.T, p *testpki.PKI) *testpki.Identity {
	t.Helper()
	c, err := uapolicy.ParseCertificate(p.CACert)
	require.NoError(t, err)
	return &testpki.Identity{Cert: p.CACert, Key: p.CAKey, X509: c}
}

func TestIssuerCertificatesOption(t *testing.T) {
	p := pushPKI(t)
	for _, der := range [][]byte{nil, {1}, p.ServerCert} {
		_, err := New(InsecureNoSecurity(), IssuerCertificates(p.CACert, der))
		require.ErrorIs(t, err, errors.ErrInvalidCertificate)
	}

	// Without a certificate, and without push management, there is nothing
	// to send.
	s, err := New(InsecureNoSecurity(), IssuerCertificates(p.CACert))
	require.NoError(t, err)
	require.Nil(t, s.cfg.certificateFor(ua.SecurityPolicyURINone))
	require.Nil(t, (&SessionService{srv: s}).serverCertificate(nil))

	// Each certificate is sent with its own issuers.
	leaf, err := testpki.Issue(p.ServerKey, "s", testpki.ServerAppURI, false, caOf(t, p))
	require.NoError(t, err)
	p256 := p.ECC.IssuedByCA[testpki.CurveP256]
	self := p.ECC.Server[testpki.CurveP384]
	s, err = New(ApplicationIdentity(leaf.Cert, leaf.Key), ApplicationIdentity(self.Cert, self.Key), ApplicationIdentity(p256.Cert, p256.Key),
		IssuerCertificates(slices.Concat(p.CACert, p.ECC.CAs[testpki.CurveP256].Cert)),
		EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign), EnableSecurity(ua.SecurityPolicyURIECCNistP384, ua.MessageSecurityModeSign))
	require.NoError(t, err)
	for policy, want := range map[string][]byte{
		ua.SecurityPolicyURIBasic256Sha256: slices.Concat(leaf.Cert, p.CACert),
		ua.SecurityPolicyURINone:           slices.Concat(leaf.Cert, p.CACert),
		ua.SecurityPolicyURIECCNistP384:    self.Cert,
	} {
		require.Equal(t, want, s.cfg.certificateFor(policy), policy)
		if policy != ua.SecurityPolicyURINone {
			cert, _, err := s.cfg.localIdentity(policy)
			require.NoError(t, err)
			require.Equal(t, want, cert)
		}
	}
	require.Equal(t, slices.Concat(p256.Cert, p.ECC.CAs[testpki.CurveP256].Cert), s.cfg.withIssuers(p256.Cert))
	require.Equal(t, slices.Concat(leaf.Cert, p.CACert), (&SessionService{srv: s}).serverCertificate(nil))
	// The password over TLS is still encrypted for the certificate.
	require.Equal(t, ua.SecurityPolicyURIBasic256Sha256,
		s.tokenPolicyOverTLS(ua.TransportProfileHTTPS, ua.SecurityPolicyURINone, s.cfg.certificateFor(ua.SecurityPolicyURINone)))
}

// TestIssuerCertificates_Push: the issuers of a certificate "are already
// required to be in the associated TrustList" (OPC 10000-12 §7.10.5).
func TestIssuerCertificates_Push(t *testing.T) {
	p := pushPKI(t)
	ca := caOf(t, p)
	leaf, err := testpki.Issue(p.ServerKey, "s", testpki.ServerAppURI, false, ca)
	require.NoError(t, err)
	s := newPushServer(t, PushManagement{}, IssuerCertificates(), EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign))
	advertised := func(want ...[]byte) {
		t.Helper()
		require.NotEmpty(t, s.Endpoints())
		for _, ep := range s.Endpoints() {
			require.Equal(t, slices.Concat(want...), ep.ServerCertificate)
		}
	}
	advertised(p.ServerCert)
	ctx, _ := adminCtx(s)
	call := func(method uint32, args ...any) {
		t.Helper()
		_, sc := pushCall(t, s, ctx, scObj, method, args...)
		require.Equal(t, ua.StatusOK, sc)
	}

	// UpdateCertificate: its IssuerCertificates are ignored, those of the
	// trust list are sent.
	trustCerts(t, s, ctx, p.CACert)
	call(mUpdate, defaultGroup, rsaType, leaf.Cert, [][]byte{p.UserCert}, "", []byte{})
	call(mApply)
	advertised(leaf.Cert, p.CACert)
	require.Equal(t, leaf.Cert, s.cfg.identityCerts()[0].certificate, "the certificate is the same")

	// A certificate that endpoints advertise with its issuers is in use.
	p256 := p.ECC.IssuedByCA[testpki.CurveP256]
	s.cfg.addIdentity(p256.Cert, p256.Key)
	s.cfg.enabledSec = append(s.cfg.enabledSec, security{secPolicy: ua.SecurityPolicyURIECCNistP256, secMode: ua.MessageSecurityModeSign})
	p256CA := p.ECC.CAs[testpki.CurveP256]
	app := s.push.groups[groupApplication]
	set := func(d *ua.TrustListDataType) {
		t.Helper()
		require.NoError(t, s.SetGroupTrustList(context.Background(), app.node, d))
	}
	set(&ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}, IssuerCertificates: [][]byte{p.CACert, p256CA.Cert}})
	var found bool
	for _, ep := range s.Endpoints() {
		if ep.SecurityPolicyURI == ua.SecurityPolicyURIECCNistP256 {
			found = true
			require.Equal(t, slices.Concat(p256.Cert, p256CA.Cert), ep.ServerCertificate)
		}
	}
	require.True(t, found)
	s.push.mu.Lock()
	sc := s.push.checkDeletesLocked([]*pendingCert{{key: certKey{groupApplication, 0}, old: p256.Cert}})
	s.push.mu.Unlock()
	require.Equal(t, ua.StatusBadInvalidState, sc)
	s.cfg.enabledSec = s.cfg.enabledSec[:len(s.cfg.enabledSec)-1]

	// A trust list that loses the issuers, and a transaction that only
	// changes it.
	set(&ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}})
	advertised(leaf.Cert)
	trustCerts(t, s, ctx, p.CACert)
	advertised(leaf.Cert)
	call(mApply)
	advertised(leaf.Cert, p.CACert)
}

// TestIssuerCertificates_PushNotSent: without the option the certificate alone
// is sent.
func TestIssuerCertificates_PushNotSent(t *testing.T) {
	p := pushPKI(t)
	leaf, err := testpki.Issue(p.ServerKey, "s", testpki.ServerAppURI, false, caOf(t, p))
	require.NoError(t, err)
	s := newPushServer(t, PushManagement{}, EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign))
	ctx, _ := adminCtx(s)
	trustCerts(t, s, ctx, p.CACert)
	_, sc := pushCall(t, s, ctx, scObj, mUpdate, defaultGroup, rsaType, leaf.Cert, [][]byte{p.CACert}, "", []byte{})
	require.Equal(t, ua.StatusOK, sc)
	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	for _, ep := range s.Endpoints() {
		require.Equal(t, leaf.Cert, ep.ServerCertificate)
	}
}
