// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	opcuaerrors "github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// trustPKI is a root CA, a CA below it and a server certificate of that CA.
type trustPKI struct {
	root, inter, server *testpki.Identity
}

func newTrustPKI(t *testing.T) *trustPKI {
	t.Helper()
	root, err := testpki.NewCA(testpki.CurveP256, "trust root")
	require.NoError(t, err)
	tmpl := testpki.CertTemplate("trust intermediate", "")
	tmpl.IsCA = true
	tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	inter := issueP256(t, tmpl, root)
	srv, err := testpki.NewIdentity(testpki.CurveP256, "trust server", serverAppURI, inter.X509, inter.Key)
	require.NoError(t, err)
	return &trustPKI{root: root, inter: inter, server: srv}
}

// issueP256 issues a certificate, self-signed without an issuer.
func issueP256(t *testing.T, tmpl *x509.Certificate, issuer *testpki.Identity) *testpki.Identity {
	t.Helper()
	key, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.X509, issuer.Key
	} else {
		tmpl.KeyUsage |= x509.KeyUsageCertSign // self-signed (OPC 10000-6 §6.2.2 Table 50)
	}
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	require.NoError(t, err)
	c, err := uapolicy.ParseCertificate(der)
	require.NoError(t, err)
	return &testpki.Identity{Cert: der, Key: key, X509: c}
}

func crlOf(t *testing.T, ca *testpki.Identity, revoked ...*testpki.Identity) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour)}
	for _, c := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: c.X509.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)})
	}
	der, err := uapolicy.CreateRevocationList(rand.Reader, tmpl, ca.X509, ca.Key)
	require.NoError(t, err)
	return der
}

// list is a complete trust list: the root is trusted, the intermediate an
// issuer, with a revocation list of both.
func (p *trustPKI) list(t *testing.T) *ua.TrustListDataType {
	t.Helper()
	return &ua.TrustListDataType{
		SpecifiedLists:      uint32(ua.TrustListMasksAll),
		TrustedCertificates: [][]byte{p.root.Cert},
		TrustedCrls:         [][]byte{crlOf(t, p.root)},
		IssuerCertificates:  [][]byte{p.inter.Cert},
		IssuerCrls:          [][]byte{crlOf(t, p.inter)},
	}
}

// eccServer serves ECC_nistP256 with the certificate id.
func eccServer(t *testing.T, id *testpki.Identity) (string, *ua.EndpointDescription) {
	t.Helper()
	_, u := newServer(t,
		server.ApplicationIdentity(id.Cert, id.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt))
	return u, endpointFor(t, u, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt)
}

func trustClientOpts(t *testing.T, ep *ua.EndpointDescription, opts ...opcua.Option) []opcua.Option {
	t.Helper()
	id := conformkit.PKI(t).ECC.Client[testpki.CurveP256]
	return append([]opcua.Option{
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(id.Cert),
		opcua.PrivateKeySigner(id.Key),
	}, opts...)
}

// TestSecurity_ClientTrustList: a client validates the server certificate
// against a whole TrustListDataType (Part 12 §7.8.2.8), with the steps and
// StatusCodes of Part 4 §6.1.3 Table 100.
func TestSecurity_ClientTrustList(t *testing.T) {
	p := newTrustPKI(t)
	u, ep := eccServer(t, p.server)
	with := func(change func(d *ua.TrustListDataType)) *ua.TrustListDataType {
		d := p.list(t)
		change(d)
		return d
	}
	for _, tt := range []struct {
		name string
		list *ua.TrustListDataType
		opts []opcua.Option
		want ua.StatusCode
	}{
		{name: "Accepted", list: p.list(t)},
		{name: "TrustedCertificatesToo", list: with(func(d *ua.TrustListDataType) { d.TrustedCertificates = nil }), opts: []opcua.Option{opcua.TrustedCertificates(p.root.X509)}},
		{name: "IssuerMissing", list: with(func(d *ua.TrustListDataType) { d.IssuerCertificates = nil }), want: ua.StatusBadCertificateChainIncomplete},
		{name: "Untrusted", list: &ua.TrustListDataType{IssuerCertificates: [][]byte{p.root.Cert, p.inter.Cert}}, want: ua.StatusBadCertificateUntrusted},
		{name: "Revoked", list: with(func(d *ua.TrustListDataType) { d.IssuerCrls = [][]byte{crlOf(t, p.inter, p.server)} }), want: ua.StatusBadCertificateRevoked},
		{name: "IssuerRevoked", list: with(func(d *ua.TrustListDataType) { d.TrustedCrls = [][]byte{crlOf(t, p.root, p.inter)} }), want: ua.StatusBadCertificateIssuerRevoked},
		{name: "RevocationUnknown", list: with(func(d *ua.TrustListDataType) { d.IssuerCrls = nil }), want: ua.StatusBadCertificateRevocationUnknown},
		{name: "RevocationUnknownSuppressed", list: with(func(d *ua.TrustListDataType) { d.IssuerCrls = nil }),
			opts: []opcua.Option{opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown)}},
		{name: "IssuerRevocationUnknown", list: with(func(d *ua.TrustListDataType) { d.TrustedCrls = nil }), want: ua.StatusBadCertificateIssuerRevocationUnknown},
		{name: "IssuerRevocationUnknownSuppressed", list: with(func(d *ua.TrustListDataType) { d.TrustedCrls = nil }),
			opts: []opcua.Option{opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown | ua.TrustListValidationOptionsCheckRevocationStatusOffline)}},
		{name: "RevokedNotSuppressed", list: with(func(d *ua.TrustListDataType) { d.IssuerCrls = [][]byte{crlOf(t, p.inter, p.server)} }),
			opts: []opcua.Option{opcua.InsecureAcceptAnyValidCertificate(), opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown | ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown)},
			want: ua.StatusBadCertificateRevoked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := dialClient(t, u, trustClientOpts(t, ep, append(tt.opts, opcua.TrustList(tt.list))...)...)
			if tt.want != ua.StatusOK {
				require.ErrorIs(t, err, tt.want)
				return
			}
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = c.Close(context.Background()) })
			pc, ok := c.PeerCertificate()
			require.True(t, ok)
			require.True(t, pc.Verified)
		})
	}
}

// TestSecurity_ClientSetTrustList: a trust list pulled later replaces the
// first one; the client leaves a server whose certificate it revokes (Part 4
// §6.1.7) and returns when a later list accepts it again.
func TestSecurity_ClientSetTrustList(t *testing.T) {
	p := newTrustPKI(t)
	u, ep := eccServer(t, p.server)
	revoked := p.list(t)
	revoked.IssuerCrls = [][]byte{crlOf(t, p.inter, p.server)}
	ctx := context.Background()

	c, err := opcua.NewClient(u, trustClientOpts(t, ep, opcua.TrustList(p.list(t)), opcua.ReconnectInterval(20*time.Millisecond))...)
	require.NoError(t, err)
	require.NoError(t, c.SetTrustList(revoked), "before Connect")
	require.ErrorIs(t, c.Connect(ctx), ua.StatusBadCertificateRevoked)
	require.NoError(t, c.Close(ctx))

	c = newClient(t, u, trustClientOpts(t, ep, opcua.TrustList(p.list(t)), opcua.AutoReconnect(true), opcua.ReconnectInterval(20*time.Millisecond))...)
	require.ErrorIs(t, c.SetTrustList(nil), opcuaerrors.ErrInvalidSecurityConfig)
	require.NoError(t, c.SetTrustList(p.list(t)))
	require.Equal(t, opcua.Connected, c.State())

	require.NoError(t, c.SetTrustList(revoked))
	eventually(t, func() bool { return c.State() != opcua.Connected }, "the client stays connected to a revoked server")
	_, err = c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewNumericNodeID(0, 2258), AttributeID: ua.AttributeIDValue}}})
	require.Error(t, err)

	require.NoError(t, c.SetTrustList(p.list(t)))
	eventually(t, func() bool { return c.State() == opcua.Connected }, "the client does not reconnect")

	// Without a session nothing reads the errors: a second one does not block.
	c, err = opcua.NewClient(u, trustClientOpts(t, ep, opcua.TrustList(p.list(t)))...)
	require.NoError(t, err)
	require.NoError(t, c.Dial(ctx))
	require.NoError(t, c.SetTrustList(revoked))
	require.NoError(t, c.SetTrustList(revoked))
	require.NoError(t, c.Close(ctx))

	// Without automatic reconnect the client is closed.
	c = newClient(t, u, trustClientOpts(t, ep, opcua.TrustList(p.list(t)))...)
	require.NoError(t, c.SetTrustList(revoked))
	eventually(t, func() bool { return c.State() == opcua.Closed }, "the client stays connected to a revoked server")
}

// TestSecurity_ClientUntrustedCertificate: an unknown server certificate is
// refused by default, and accepted by administration only when it is
// otherwise valid (ConformanceUnit Security Administration: "define how to
// react to unknown Certificates", "allow accepting any valid Certificate").
func TestSecurity_ClientUntrustedCertificate(t *testing.T) {
	self := issueP256(t, testpki.CertTemplate("unknown server", serverAppURI), nil)
	u, ep := eccServer(t, self)

	_, err := dialClient(t, u, trustClientOpts(t, ep)...)
	require.ErrorIs(t, err, opcuaerrors.ErrInvalidCertificate, "the default")
	_, err = dialClient(t, u, trustClientOpts(t, ep, opcua.TrustList(&ua.TrustListDataType{}))...)
	require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)

	t.Run("AnyValid", func(t *testing.T) {
		for _, opts := range [][]opcua.Option{
			{opcua.InsecureAcceptAnyValidCertificate()},
			{opcua.InsecureAcceptAnyValidCertificate(), opcua.TrustList(&ua.TrustListDataType{})},
		} {
			c := newClient(t, u, trustClientOpts(t, ep, opts...)...)
			pc, ok := c.PeerCertificate()
			require.True(t, ok)
			require.False(t, pc.Verified)
			require.Empty(t, pc.ApplicationURI)
			require.Equal(t, self.Cert, pc.Certificate)
		}
	})

	t.Run("Handler", func(t *testing.T) {
		var calls atomic.Int32
		c := newClient(t, u, trustClientOpts(t, ep, opcua.OnUntrustedCertificate(func(chain []*x509.Certificate) error {
			calls.Add(1)
			if len(chain) != 1 || !chain[0].Equal(self.X509) {
				return errors.New("another certificate")
			}
			return nil
		}))...)
		require.Equal(t, opcua.Connected, c.State())
		require.EqualValues(t, 2, calls.Load(), "the SecureChannel and the CreateSession response")

		// A handler that decides too slowly refuses the connection.
		_, err := dialClient(t, u, trustClientOpts(t, ep, opcua.UntrustedCertificateWait(20*time.Millisecond),
			opcua.OnUntrustedCertificate(func([]*x509.Certificate) error { time.Sleep(time.Second); return nil }))...)
		require.ErrorIs(t, err, ua.StatusBadTimeout)

		refused := errors.New("refused by the administrator")
		_, err = dialClient(t, u, trustClientOpts(t, ep, opcua.OnUntrustedCertificate(func([]*x509.Certificate) error { return refused }))...)
		require.ErrorIs(t, err, refused)
		require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
	})

	t.Run("TrustedNotAsked", func(t *testing.T) {
		c := newClient(t, u, trustClientOpts(t, ep, opcua.TrustedCertificates(self.X509),
			opcua.OnUntrustedCertificate(func([]*x509.Certificate) error { return errors.New("asked") }))...)
		pc, _ := c.PeerCertificate()
		require.True(t, pc.Verified)
	})

	t.Run("OtherHost", func(t *testing.T) {
		tmpl := testpki.CertTemplate("server of another host", serverAppURI)
		tmpl.DNSNames, tmpl.IPAddresses = []string{"elsewhere"}, nil
		u, ep := eccServer(t, issueP256(t, tmpl, nil))
		_, err := dialClient(t, u, trustClientOpts(t, ep, opcua.InsecureAcceptAnyValidCertificate())...)
		require.ErrorIs(t, err, ua.StatusBadCertificateHostNameInvalid)
	})

	t.Run("OtherApplication", func(t *testing.T) {
		u, ep := eccServer(t, issueP256(t, testpki.CertTemplate("another application", "urn:another:application"), nil))
		forged := *ep
		app := *ep.Server
		app.ApplicationURI = serverAppURI
		forged.Server = &app
		_, err := dialClient(t, u, trustClientOpts(t, &forged, opcua.InsecureAcceptAnyValidCertificate())...)
		require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid)
	})

	t.Run("ApplicationUnknown", func(t *testing.T) {
		id := conformkit.PKI(t).ECC.Client[testpki.CurveP256]
		_, err := dialClient(t, u,
			opcua.SecurityPolicy("ECC_nistP256"), opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
			opcua.RemoteCertificate(self.Cert), opcua.Certificate(id.Cert), opcua.PrivateKeySigner(id.Key),
			opcua.InsecureAcceptAnyValidCertificate())
		require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid)
	})

	t.Run("KeyUsage", func(t *testing.T) {
		tmpl := testpki.CertTemplate("no signatures", serverAppURI)
		tmpl.KeyUsage = x509.KeyUsageDataEncipherment
		u, ep := eccServer(t, issueP256(t, tmpl, nil))
		_, err := dialClient(t, u, trustClientOpts(t, ep, opcua.InsecureAcceptAnyValidCertificate())...)
		require.ErrorIs(t, err, ua.StatusBadCertificateUseNotAllowed)
	})

	t.Run("Expired", func(t *testing.T) {
		tmpl := testpki.CertTemplate("expired", serverAppURI)
		tmpl.NotAfter = time.Now().Add(-time.Minute)
		u, ep := eccServer(t, issueP256(t, tmpl, nil))
		_, err := dialClient(t, u, trustClientOpts(t, ep, opcua.InsecureAcceptAnyValidCertificate())...)
		require.ErrorIs(t, err, ua.StatusBadCertificateTimeInvalid)
	})

	t.Run("IssuerUnknown", func(t *testing.T) {
		p := newTrustPKI(t)
		u, ep := eccServer(t, p.server)
		_, err := dialClient(t, u, trustClientOpts(t, ep, opcua.InsecureAcceptAnyValidCertificate())...)
		require.ErrorIs(t, err, ua.StatusBadCertificateChainIncomplete)
	})
}
