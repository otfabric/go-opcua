// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// The step Certificate Usage of OPC 10000-4 §6.1.3 Table 100 with the
// application instance certificates of OPC 10000-6 §6.2.2 Table 50, end to
// end: the server validating the certificate of a client, and the client that
// of a server, when a SecureChannel is opened, its SecurityToken renewed and a
// Session created.

// p256App makes a P-256 application instance certificate for uri with the
// keyUsage ku (critical or not) and the cA flag ca, self-signed without an
// issuer.
func p256App(t *testing.T, cn, uri string, ku x509.KeyUsage, critical, ca bool, issuer *testpki.Identity) *testpki.Identity {
	t.Helper()
	key, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
	tmpl := testpki.CertTemplate(cn, uri)
	tmpl.IsCA = ca
	require.NoError(t, testpki.SetUsage(tmpl, ku, critical, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, false))
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.X509, issuer.Key
	}
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	require.NoError(t, err)
	c, err := uapolicy.ParseCertificate(der)
	require.NoError(t, err)
	return &testpki.Identity{Cert: der, Key: key, X509: c}
}

const (
	kuSelf = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign
	kuNone = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment // no keyCertSign
)

// serverWarnings records the SecurityCertificateWarning events of a server.
type serverWarnings struct {
	mu     sync.Mutex
	events []server.SecurityEvent
}

func (w *serverWarnings) ObserveSecurity(e server.SecurityEvent) {
	if e.Kind == server.SecurityCertificateWarning {
		w.mu.Lock()
		w.events = append(w.events, e)
		w.mu.Unlock()
	}
}

func (w *serverWarnings) get() []server.SecurityEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]server.SecurityEvent(nil), w.events...)
}

// clientWarnings records the SecurityEventCertificateWarning events of a
// client.
type clientWarnings struct {
	mu     sync.Mutex
	events []opcua.ClientSecurityEvent
}

func (w *clientWarnings) ObserveSecurity(e opcua.ClientSecurityEvent) {
	if e.Kind == opcua.SecurityEventCertificateWarning {
		w.mu.Lock()
		w.events = append(w.events, e)
		w.mu.Unlock()
	}
}

func (w *clientWarnings) get() []opcua.ClientSecurityEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]opcua.ClientSecurityEvent(nil), w.events...)
}

// TestSecurity_ClientCertificateUsage: the server validates the uses of the
// application instance certificate of a client (Table 50) and its cA flag, at
// OpenSecureChannel and CreateSession.
func TestSecurity_ClientCertificateUsage(t *testing.T) {
	srvID := p256App(t, "usage server", serverAppURI, kuSelf, true, false, nil)
	// The uses Table 50 asks of a self-signed application instance certificate,
	// with the cA flag TRUE and no cRLSign: it has not the authority of a CA
	// (with cRLSign it would be a CA certificate with a URI, which may issue).
	legacy := p256App(t, "legacy client", "urn:legacy:client", kuSelf, true, true, nil)

	for _, tc := range []struct {
		name   string
		client *testpki.Identity
		trust  []*testpki.Identity // nil: the client
		opts   []server.Option
		want   ua.StatusCode
		// warning is the Status of the SecurityCertificateWarning, if any.
		warning ua.StatusCode
		reason  string
	}{
		{name: "the uses of Table 50", client: p256App(t, "good", clientAppURI, kuSelf, true, false, nil)},
		{name: "without keyCertSign, critical", client: p256App(t, "mandatory", clientAppURI, kuNone, true, false, nil),
			want: ua.StatusBadCertificateUseNotAllowed},
		{name: "without keyCertSign, not critical", client: p256App(t, "suppressible", clientAppURI, kuNone, false, false, nil),
			warning: ua.StatusBadCertificateUseNotAllowed, reason: "keyCertSign"},
		{name: "without keyCertSign, not critical, strict", client: p256App(t, "strict", clientAppURI, kuNone, false, false, nil),
			opts: []server.Option{server.WithStrictClientCertificateUsage()}, want: ua.StatusBadCertificateUseNotAllowed},
		{name: "cA TRUE", client: p256App(t, "cA", clientAppURI, kuSelf, true, true, nil),
			warning: ua.StatusOK, reason: "cA flag TRUE"},
		{name: "cA TRUE, refused", client: p256App(t, "cA refused", clientAppURI, kuSelf, true, true, nil),
			opts: []server.Option{server.WithClientCertificateCAFlag(server.CAFlagRefuse)}, want: ua.StatusBadCertificateUseNotAllowed},
		{name: "cA TRUE, without revocation", client: p256App(t, "cA no revocation", clientAppURI, kuSelf, true, true, nil),
			opts: []server.Option{server.WithTrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown)},
			want: ua.StatusBadCertificateUseNotAllowed},
		{name: "cA TRUE, without revocation, accepted", client: p256App(t, "cA accepted", clientAppURI, kuSelf, true, true, nil),
			opts: []server.Option{
				server.WithTrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown),
				server.WithClientCertificateCAFlag(server.CAFlagAccept),
			},
			warning: ua.StatusOK, reason: "cA flag TRUE"},
		{name: "signed by a trusted application certificate", client: p256App(t, "minted", clientAppURI, kuNone, true, false, legacy),
			trust: []*testpki.Identity{legacy}, opts: []server.Option{server.WithClientCertificateCAFlag(server.CAFlagAccept)},
			want: ua.StatusBadCertificateIssuerUseNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parallel(t)
			trust := tc.trust
			if trust == nil {
				trust = []*testpki.Identity{tc.client}
			}
			var certs [][]byte
			for _, id := range trust {
				certs = append(certs, id.Cert)
			}
			obs := &serverWarnings{}
			_, u := newServer(t, append([]server.Option{
				server.ApplicationIdentity(srvID.Cert, srvID.Key),
				server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
				server.WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: certs}),
				server.WithSecurityObserver(obs, server.SecurityObserverOptions{}),
			}, tc.opts...)...)
			ep := endpointFor(t, u, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt)
			c, err := dialClient(t, u,
				opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
				opcua.Certificate(tc.client.Cert), opcua.PrivateKeySigner(tc.client.Key),
				opcua.TrustedCertificates(srvID.X509))
			if tc.want != ua.StatusOK {
				// Certificate Usage is not one of the steps that the client is
				// told Bad_SecurityChecksFailed for (Table 100).
				require.ErrorIs(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			require.NoError(t, c.Close(context.Background()))
			if tc.reason == "" {
				require.Never(t, func() bool { return len(obs.get()) > 0 }, 200*time.Millisecond, 20*time.Millisecond)
				return
			}
			// OpenSecureChannel and CreateSession validate the certificate.
			eventually(t, func() bool { return len(obs.get()) >= 2 }, "the server reports no warning")
			for _, e := range obs.get() {
				require.Equal(t, tc.warning, e.Status)
				require.Contains(t, e.Reason, tc.reason)
				require.Equal(t, fmt.Sprintf("%X", uapolicy.Thumbprint(tc.client.Cert)), e.Detail["certificate_thumbprint"])
			}
		})
	}

	t.Run("not with a validator", func(t *testing.T) {
		parallel(t)
		for _, o := range []server.Option{server.WithClientCertificateCAFlag(server.CAFlagRefuse), server.WithStrictClientCertificateUsage()} {
			_, err := server.New(server.WithClientCertificateValidator(func([]byte) error { return nil }), o)
			require.ErrorContains(t, err, "ClientCertificateValidator")
			_, err = server.New(server.WithInsecureAcceptUntrustedClientCertificates(), o)
			require.Error(t, err)
		}
		_, err := server.New(server.WithClientCertificateCAFlag(server.CAFlagRefuse + 1))
		require.Error(t, err)
	})
}

// TestSecurity_ServerCertificateUsage: the client validates the uses of the
// application instance certificate of the server (Table 50) and its cA flag,
// at OpenSecureChannel, CreateSession and every renewal of the SecurityToken.
func TestSecurity_ServerCertificateUsage(t *testing.T) {
	legacy := p256App(t, "legacy server", serverAppURI, kuSelf, true, true, nil)
	lax := p256App(t, "lax server", serverAppURI, kuNone, false, false, nil)
	trustOnly := func(id *testpki.Identity) *ua.TrustListDataType {
		return &ua.TrustListDataType{TrustedCertificates: [][]byte{id.Cert}}
	}
	for _, tc := range []struct {
		name    string
		id      *testpki.Identity
		opts    []opcua.Option
		want    ua.StatusCode
		warning ua.StatusCode
		reason  string
	}{
		{name: "cA TRUE without revocation lists", id: legacy,
			opts: []opcua.Option{opcua.TrustedCertificates(legacy.X509)}, want: ua.StatusBadCertificateUseNotAllowed},
		{name: "cA TRUE without revocation lists, accepted", id: legacy,
			opts:    []opcua.Option{opcua.TrustedCertificates(legacy.X509), opcua.ServerCertificateCAFlag(opcua.CAFlagAccept)},
			warning: ua.StatusOK, reason: "cA flag TRUE"},
		{name: "cA TRUE with a trust list", id: legacy,
			opts:    []opcua.Option{opcua.TrustList(trustOnly(legacy))},
			warning: ua.StatusOK, reason: "cA flag TRUE"},
		{name: "cA TRUE with a trust list, refused", id: legacy,
			opts: []opcua.Option{opcua.TrustList(trustOnly(legacy)), opcua.ServerCertificateCAFlag(opcua.CAFlagRefuse)},
			want: ua.StatusBadCertificateUseNotAllowed},
		{name: "cA TRUE, revocation suppressed", id: legacy,
			opts: []opcua.Option{opcua.TrustList(trustOnly(legacy)), opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown)},
			want: ua.StatusBadCertificateUseNotAllowed},
		{name: "without keyCertSign, not critical", id: lax,
			opts:    []opcua.Option{opcua.TrustedCertificates(lax.X509)},
			warning: ua.StatusBadCertificateUseNotAllowed, reason: "keyCertSign"},
		{name: "without keyCertSign, not critical, strict", id: lax,
			opts: []opcua.Option{opcua.TrustedCertificates(lax.X509), opcua.StrictServerCertificateUsage()},
			want: ua.StatusBadCertificateUseNotAllowed},
		{name: "without keyCertSign, not critical, untrusted", id: lax,
			opts:    []opcua.Option{opcua.InsecureAcceptAnyValidCertificate()},
			warning: ua.StatusBadCertificateUseNotAllowed, reason: "keyCertSign"},
		{name: "without keyCertSign, not critical, strict, untrusted", id: lax,
			opts: []opcua.Option{opcua.InsecureAcceptAnyValidCertificate(), opcua.StrictServerCertificateUsage()},
			want: ua.StatusBadCertificateUseNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parallel(t)
			u, ep := eccServer(t, tc.id)
			obs := &clientWarnings{}
			opts := append(trustClientOpts(t, ep, tc.opts...), opcua.WithSecurityObserver(obs, 0), opcua.Lifetime(2*time.Second))
			c, err := dialClient(t, u, opts...)
			if tc.want != ua.StatusOK {
				require.ErrorIs(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			defer func() { require.NoError(t, c.Close(context.Background())) }()
			// The SecureChannel and the CreateSession response, then the
			// renewal of the SecurityToken after 75 % of its lifetime.
			eventually(t, func() bool { return len(obs.get()) >= 2 }, "the client reports no warning")
			first := len(obs.get())
			eventually(t, func() bool { return len(obs.get()) > first }, "the renewal reports no warning")
			for _, e := range obs.get() {
				require.Equal(t, tc.warning, e.Status)
				require.Contains(t, e.Reason, tc.reason)
				require.NotEmpty(t, e.CertificateThumbprint)
			}
			pc, ok := c.PeerCertificate()
			require.True(t, ok)
			require.Equal(t, tc.id.Cert, pc.Certificate)
		})
	}

	t.Run("policy", func(t *testing.T) {
		parallel(t)
		_, err := opcua.NewClient("opc.tcp://localhost:4840", opcua.InsecureNoSecurity(), opcua.ServerCertificateCAFlag(opcua.CAFlagRefuse+1))
		require.Error(t, err)
	})
}
