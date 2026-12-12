// SPDX-License-Identifier: MIT

package opcua_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	opcuaerrors "github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/internal/testutil/testport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// OPC 10000-4 §6.1.7: "ApplicationInstanceCertificates verification shall be
// executed every time the SecurityToken is renewed for a SecureChannel."

const renewalServerURI = "urn:otfabric:opcua:test:renewal"

// renewalPKI is a root CA, a CA below it and a server certificate of that
// CA, valid for the given times from now on.
type renewalPKI struct {
	root, inter, server *testpki.Identity
	crlValidity         time.Duration
}

func newRenewalPKI(t *testing.T, root, inter, leaf, crl time.Duration) *renewalPKI {
	t.Helper()
	ca := func(name string, valid time.Duration, issuer *testpki.Identity) *testpki.Identity {
		tmpl := testpki.CertTemplate(name, "")
		tmpl.NotAfter = time.Now().Add(valid)
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		return issueRenewal(t, tmpl, issuer)
	}
	p := &renewalPKI{crlValidity: crl}
	p.root = ca("renewal root", root, nil)
	p.inter = ca("renewal intermediate", inter, p.root)
	p.server = p.leaf(t, leaf)
	return p
}

// leaf issues a server certificate.
func (p *renewalPKI) leaf(t *testing.T, valid time.Duration) *testpki.Identity {
	t.Helper()
	tmpl := testpki.CertTemplate("renewal server", renewalServerURI)
	tmpl.NotAfter = time.Now().Add(valid)
	return issueRenewal(t, tmpl, p.inter)
}

// issueRenewal issues a P-256 certificate, self-signed without an issuer.
func issueRenewal(t *testing.T, tmpl *x509.Certificate, issuer *testpki.Identity) *testpki.Identity {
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

func (p *renewalPKI) crl(t *testing.T, ca *testpki.Identity, revoked ...*testpki.Identity) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(p.crlValidity)}
	for _, c := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: c.X509.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)})
	}
	der, err := uapolicy.CreateRevocationList(rand.Reader, tmpl, ca.X509, ca.Key)
	require.NoError(t, err)
	return der
}

// list is a complete trust list: the root is trusted, the intermediate an
// issuer, with a revocation list of both; the one of the intermediate
// revokes revoked.
func (p *renewalPKI) list(t *testing.T, revoked ...*testpki.Identity) *ua.TrustListDataType {
	t.Helper()
	return &ua.TrustListDataType{
		TrustedCertificates: [][]byte{p.root.Cert},
		TrustedCrls:         [][]byte{p.crl(t, p.root)},
		IssuerCertificates:  [][]byte{p.inter.Cert},
		IssuerCrls:          [][]byte{p.crl(t, p.inter, revoked...)},
	}
}

// testClock is a clock a test moves.
type testClock struct{ ahead atomic.Int64 }

func (c *testClock) now() time.Time          { return time.Now().Add(time.Duration(c.ahead.Load())) }
func (c *testClock) advance(d time.Duration) { c.ahead.Store(int64(d)) }

func renewalServer(t *testing.T, id *testpki.Identity, opts ...server.Option) (*server.Server, *ua.EndpointDescription, string) {
	t.Helper()
	srv, url := newScriptedServer(t, nil, append([]server.Option{
		server.ApplicationIdentity(id.Cert, id.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
	}, opts...)...)
	eps, err := opcua.GetEndpoints(context.Background(), url)
	require.NoError(t, err)
	for _, ep := range eps {
		if ep.SecurityPolicyURI == ua.SecurityPolicyURIECCNistP256 {
			return srv, ep, url
		}
	}
	t.Fatal("no ECC_nistP256 endpoint")
	return nil, nil, ""
}

func renewalClientOpts(t *testing.T, ep *ua.EndpointDescription, opts ...opcua.Option) []opcua.Option {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	id := p.ECC.Client[testpki.CurveP256]
	return append([]opcua.Option{
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(id.Cert),
		opcua.PrivateKeySigner(id.Key),
		opcua.ReconnectInterval(20 * time.Millisecond),
	}, opts...)
}

func readCurrentTime(c *opcua.Client) error {
	_, err := c.ReadValue(context.Background(), ua.NewNumericNodeID(0, 2258))
	return err
}

func waitState(t *testing.T, c *opcua.Client, want opcua.ConnState) {
	t.Helper()
	require.Eventually(t, func() bool { return c.State() == want }, recoveryTimeout, 5*time.Millisecond, "state %v", want)
}

// requireTerminated checks that nothing is sent on the channel sc any more.
func requireTerminated(t *testing.T, c *opcua.Client, sc *uasc.SecureChannel) {
	t.Helper()
	waitState(t, c, opcua.Closed) // without AutoReconnect
	select {
	case <-sc.Disconnected():
	case <-time.After(recoveryTimeout):
		t.Fatal("the channel stays open")
	}
	require.Error(t, readCurrentTime(c))
}

// TestClientRenewalCertificate: the renewal of the SecurityToken runs the
// validation of OPC 10000-4 §6.1.3 Table 100 that the opening ran, at the
// current time, with the configured options. One that fails closes the
// channel and is not sent.
func TestClientRenewalCertificate(t *testing.T) {
	t.Parallel()
	const (
		short = time.Hour
		long  = 12 * time.Hour
		later = 2 * time.Hour
	)
	for _, tt := range []struct {
		name                   string
		root, inter, leaf, crl time.Duration
		list                   func(t *testing.T, p *renewalPKI) *ua.TrustListDataType
		opts                   func(t *testing.T, p *renewalPKI) []opcua.Option
		want                   ua.StatusCode
	}{
		{name: "Valid", root: long, inter: long, leaf: long, crl: long},
		{name: "LeafExpires", root: long, inter: long, leaf: short, crl: long, want: ua.StatusBadCertificateTimeInvalid},
		{name: "IssuerExpires", root: long, inter: short, leaf: long, crl: long, want: ua.StatusBadCertificateIssuerTimeInvalid},
		{name: "RootExpires", root: short, inter: long, leaf: long, crl: long, want: ua.StatusBadCertificateIssuerTimeInvalid},
		{name: "ExpiredNotAcceptedByAdministration", root: long, inter: long, leaf: short, crl: long,
			opts: func(*testing.T, *renewalPKI) []opcua.Option {
				return []opcua.Option{opcua.InsecureAcceptAnyValidCertificate()}
			}, want: ua.StatusBadCertificateTimeInvalid},
		{name: "RevocationListsExpire", root: long, inter: long, leaf: long, crl: short, want: ua.StatusBadCertificateRevocationUnknown},
		{name: "RevocationListsExpireLeafSuppressed", root: long, inter: long, leaf: long, crl: short,
			opts: func(*testing.T, *renewalPKI) []opcua.Option {
				return []opcua.Option{opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown)}
			}, want: ua.StatusBadCertificateIssuerRevocationUnknown},
		{name: "RevocationListsExpireIssuerSuppressed", root: long, inter: long, leaf: long, crl: short,
			opts: func(*testing.T, *renewalPKI) []opcua.Option {
				return []opcua.Option{opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown)}
			}, want: ua.StatusBadCertificateRevocationUnknown},
		{name: "RevocationListsExpireSuppressed", root: long, inter: long, leaf: long, crl: short,
			opts: func(*testing.T, *renewalPKI) []opcua.Option {
				return []opcua.Option{opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown |
					ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown)}
			}},
		{name: "ServerCertificateTrusted", root: long, inter: long, leaf: long, crl: long,
			list: func(t *testing.T, p *renewalPKI) *ua.TrustListDataType {
				d := p.list(t)
				d.TrustedCertificates, d.IssuerCertificates = [][]byte{p.server.Cert}, [][]byte{p.root.Cert, p.inter.Cert}
				return d
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newRenewalPKI(t, tt.root, tt.inter, tt.leaf, tt.crl)
			_, ep, url := renewalServer(t, p.server)
			list, opts := p.list(t), []opcua.Option(nil)
			if tt.list != nil {
				list = tt.list(t, p)
			}
			if tt.opts != nil {
				opts = tt.opts(t, p)
			}
			var clock testClock
			c := connectCovClient(t, url, renewalClientOpts(t, ep, append(opts, opcua.TrustList(list), opcua.TestingTrustListClock(clock.now))...)...)
			ctx := context.Background()
			sc := c.SecureChannel()
			for range 3 {
				require.NoError(t, sc.Renew(ctx))
				require.NoError(t, readCurrentTime(c))
			}

			clock.advance(later)
			if tt.want == ua.StatusOK {
				for range 3 {
					require.NoError(t, sc.Renew(ctx))
					require.NoError(t, readCurrentTime(c))
				}
				require.Equal(t, opcua.Connected, c.State())
				pc, ok := c.PeerCertificate()
				require.True(t, ok)
				require.True(t, pc.Verified)
				return
			}
			require.ErrorIs(t, sc.Renew(ctx), tt.want)
			requireTerminated(t, c, sc)
		})
	}
}

// TestClientRenewalSelfSigned: a self-signed server certificate that is
// trusted itself needs no revocation list, at its renewals either.
func TestClientRenewalSelfSigned(t *testing.T) {
	t.Parallel()
	self := issueRenewal(t, testpki.CertTemplate("renewal self-signed", renewalServerURI), nil)
	_, ep, url := renewalServer(t, self)
	c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{self.Cert}}))...)
	for range 3 {
		require.NoError(t, c.SecureChannel().Renew(context.Background()))
		require.NoError(t, readCurrentTime(c))
	}
}

// TestClientRenewalWithoutValidation: InsecureSkipVerify skips the renewals
// too, and a channel without security has no certificate to check.
func TestClientRenewalWithoutValidation(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, time.Hour, time.Hour, time.Hour, time.Hour)
	_, ep, url := renewalServer(t, p.server)
	for _, c := range []*opcua.Client{
		connectCovClient(t, url, renewalClientOpts(t, ep, opcua.InsecureSkipVerify())...),
		connectCovClient(t, url),
	} {
		require.NoError(t, c.SecureChannel().Renew(context.Background()))
		require.NoError(t, readCurrentTime(c))
	}
}

// TestClientRenewalScheduled: the renewals the client schedules itself check
// the certificate; a running connection ends at the first that fails, and
// with AutoReconnect the client runs the full validation at every attempt to
// return.
func TestClientRenewalScheduled(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, time.Hour, 12*time.Hour)
	_, ep, url := renewalServer(t, p.server)
	var clock testClock
	var checks atomic.Int32
	now := func() time.Time { checks.Add(1); return clock.now() }
	c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(p.list(t)), opcua.TestingTrustListClock(now),
		opcua.AutoReconnect(true), opcua.Lifetime(2*time.Second))...)
	before := checks.Load()
	require.Eventually(t, func() bool { return checks.Load() >= before+3 }, recoveryTimeout, 5*time.Millisecond, "three renewals")
	require.NoError(t, readCurrentTime(c))

	clock.advance(2 * time.Hour)
	waitState(t, c, opcua.Reconnecting)
	before = checks.Load()
	require.Eventually(t, func() bool { return checks.Load() >= before+3 }, recoveryTimeout, 5*time.Millisecond, "three attempts")
	require.NotEqual(t, opcua.Connected, c.State())
	require.Error(t, readCurrentTime(c))

	clock.advance(0)
	waitState(t, c, opcua.Connected)
	require.NoError(t, readCurrentTime(c))
}

// TestClientSetTrustListAnchors: a trust list without any trust anchor ends
// the connection, unless the client accepts certificates that are not
// trusted; a renewal decides the same way.
func TestClientSetTrustListAnchors(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	_, ep, url := renewalServer(t, p.server)
	none := p.list(t)
	none.TrustedCertificates, none.IssuerCertificates = nil, [][]byte{p.root.Cert, p.inter.Cert}
	ctx := context.Background()

	t.Run("Refused", func(t *testing.T) {
		t.Parallel()
		c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(p.list(t)))...)
		sc := c.SecureChannel()
		require.NoError(t, c.SetTrustList(none))
		requireTerminated(t, c, sc)
		require.Error(t, sc.Renew(ctx))
	})
	t.Run("Empty", func(t *testing.T) {
		t.Parallel()
		c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(p.list(t)))...)
		sc := c.SecureChannel()
		require.NoError(t, c.SetTrustList(&ua.TrustListDataType{}))
		requireTerminated(t, c, sc)
	})
	t.Run("AnyValid", func(t *testing.T) {
		t.Parallel()
		c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(p.list(t)), opcua.InsecureAcceptAnyValidCertificate())...)
		verified := func() bool {
			pc, ok := c.PeerCertificate()
			require.True(t, ok)
			require.Equal(t, p.server.Cert, pc.Certificate)
			require.Equal(t, pc.Verified, pc.ApplicationURI != "")
			return pc.Verified
		}
		require.True(t, verified())
		require.NoError(t, c.SetTrustList(none))
		require.False(t, verified())
		require.NoError(t, c.SecureChannel().Renew(ctx))
		require.NoError(t, readCurrentTime(c))
		require.NoError(t, c.SetTrustList(p.list(t)))
		require.True(t, verified())
	})
	t.Run("Handler", func(t *testing.T) {
		t.Parallel()
		refused := errors.New("refused by the administrator")
		var refuse atomic.Bool
		c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(none), opcua.OnUntrustedCertificate(func([]*x509.Certificate) error {
			if refuse.Load() {
				return refused
			}
			return nil
		}))...)
		require.NoError(t, c.SecureChannel().Renew(ctx))
		refuse.Store(true)
		sc := c.SecureChannel()
		err := sc.Renew(ctx)
		require.ErrorIs(t, err, refused)
		require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
		requireTerminated(t, c, sc)
	})
	t.Run("HandlerBeforeRequests", func(t *testing.T) {
		t.Parallel()
		// A client that reconnects has a session. It sends nothing on the new
		// channel before the server is accepted.
		var again atomic.Bool
		asked, answer := make(chan struct{}), make(chan struct{})
		c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(none), opcua.AutoReconnect(true), opcua.OnUntrustedCertificate(func([]*x509.Certificate) error {
			if again.CompareAndSwap(true, false) {
				close(asked)
				<-answer
			}
			return nil
		}))...)
		old := c.SecureChannel()
		again.Store(true)
		c.TestingInjectChannelError(io.EOF)
		<-asked
		sc := c.SecureChannel()
		require.True(t, sc == nil || sc == old, "the new channel is not used yet")
		require.ErrorIs(t, readCurrentTime(c), ua.StatusBadServerNotConnected)
		close(answer)
		require.Eventually(t, func() bool { return readCurrentTime(c) == nil }, recoveryTimeout, 10*time.Millisecond)
	})
	t.Run("RevokedNotAccepted", func(t *testing.T) {
		t.Parallel()
		c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(p.list(t)), opcua.InsecureAcceptAnyValidCertificate(),
			opcua.TrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown|ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown))...)
		sc := c.SecureChannel()
		require.NoError(t, c.SetTrustList(p.list(t, p.server)))
		requireTerminated(t, c, sc)
	})
}

// TestClientRenewalRacesSetTrustList replaces the trust list and renews the
// token at the same time: whatever the interleaving, no channel outlives the
// list that revokes its server, and Close can come at any point.
func TestClientRenewalRacesSetTrustList(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	_, ep, url := renewalServer(t, p.server)
	good, other, revoked := p.list(t), p.list(t), p.list(t, p.server)
	ctx := context.Background()
	for i := range 8 {
		c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(good))...)
		sc := c.SecureChannel()
		var wg sync.WaitGroup
		start := make(chan struct{})
		run := func(f func()) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				f()
			}()
		}
		for range 2 {
			run(func() {
				for sc.Renew(ctx) == nil {
				}
			})
		}
		run(func() {
			for readCurrentTime(c) == nil {
			}
		})
		run(func() {
			for j := range 4 {
				if err := c.SetTrustList([]*ua.TrustListDataType{good, other}[j%2]); err != nil {
					t.Error(err)
				}
			}
			if i%4 == 3 {
				_ = c.Close(ctx)
				return
			}
			if err := c.SetTrustList(revoked); err != nil {
				t.Error(err)
			}
			if sc.Renew(ctx) == nil {
				t.Error("renewed after the trust list revoked the server")
			}
		})
		close(start)
		wg.Wait()
		requireTerminated(t, c, sc)
	}
}

// TestClientRecoversWithNewServerCertificate: a server whose certificate is
// refused gets another one. The client finds it with GetEndpoints (OPC
// 10000-4 §6.7: "In case of security failures, the Client shall use the
// GetEndpoints Service to fetch the most up to date security information
// from the Server"), validates it and goes on.
func TestClientRecoversWithNewServerCertificate(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	rsaTmpl := func(name string) (*testpki.Identity, error) { // a certificate of the CA with an RSA key
		der, key, err := testpki.SelfSigned(name, renewalServerURI)
		if err != nil {
			return nil, err
		}
		self, err := uapolicy.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		tmpl := testpki.CertTemplate(name, renewalServerURI)
		der, err = uapolicy.CreateCertificate(rand.Reader, tmpl, p.inter.X509, self.PublicKey, p.inter.Key)
		if err != nil {
			return nil, err
		}
		c, err := uapolicy.ParseCertificate(der)
		return &testpki.Identity{Cert: der, Key: key, X509: c}, err
	}
	pki, err := testpki.Get()
	require.NoError(t, err)
	for _, tt := range []struct {
		policy string
		issue  func() *testpki.Identity
		client []opcua.Option
	}{
		{ua.SecurityPolicyURIECCNistP256, func() *testpki.Identity { return p.leaf(t, 12*time.Hour) }, []opcua.Option{
			opcua.Certificate(pki.ECC.Client[testpki.CurveP256].Cert), opcua.PrivateKeySigner(pki.ECC.Client[testpki.CurveP256].Key)}},
		{ua.SecurityPolicyURIBasic256Sha256, func() *testpki.Identity {
			id, err := rsaTmpl("renewal rsa server")
			require.NoError(t, err)
			return id
		}, []opcua.Option{opcua.Certificate(pki.ClientCert), opcua.PrivateKey(pki.ClientKey)}},
	} {
		t.Run(ua.FormatSecurityPolicyURI(tt.policy), func(t *testing.T) {
			t.Parallel()
			first, second := tt.issue(), tt.issue()
			port := testport.TCP(t)
			start := func(id *testpki.Identity) *server.Server {
				return startScriptedServer(t, nil, server.EndPoint("localhost", port),
					server.ApplicationIdentity(id.Cert, id.Key), server.EnableSecurity(tt.policy, ua.MessageSecurityModeSignAndEncrypt))
			}
			srv := start(first)
			url := fmt.Sprintf("opc.tcp://localhost:%d", port)
			eps, err := opcua.GetEndpoints(context.Background(), url)
			require.NoError(t, err)
			var ep *ua.EndpointDescription
			for _, e := range eps {
				if e.SecurityPolicyURI == tt.policy {
					ep = e
				}
			}
			c := connectCovClient(t, url, append([]opcua.Option{
				opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
				opcua.TrustList(p.list(t)), opcua.AutoReconnect(true), opcua.ReconnectInterval(20 * time.Millisecond),
				opcua.DialTimeout(10 * time.Second),
			}, tt.client...)...)
			require.NoError(t, c.SetTrustList(p.list(t, first)))
			waitState(t, c, opcua.Reconnecting)

			require.NoError(t, srv.Close())
			start(second)
			waitState(t, c, opcua.Connected)
			require.NoError(t, readCurrentTime(c))
			pc, ok := c.PeerCertificate()
			require.True(t, ok)
			require.Equal(t, second.Cert, pc.Certificate)
			require.True(t, pc.Verified)
		})
	}
}

// TestClientServerCertificateOfSession: a session is not activated again on a
// channel to a server with another certificate than the session was created
// with; the client creates a new one.
func TestClientServerCertificateOfSession(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	_, ep, url := renewalServer(t, p.server)
	c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(p.list(t)), opcua.AutoReconnect(true))...)
	for _, other := range []bool{false, true} {
		old := c.TestingSessionAuthToken()
		if other {
			c.TestingSetSessionCertificate(p.leaf(t, 12*time.Hour).Cert)
		}
		sc := c.SecureChannel()
		c.TestingInjectChannelError(io.EOF)
		require.Eventually(t, func() bool {
			now := c.SecureChannel()
			return now != nil && now != sc && c.State() == opcua.Connected
		}, recoveryTimeout, 10*time.Millisecond)
		require.NoError(t, readCurrentTime(c))
		require.Equal(t, other, !c.TestingSessionAuthToken().Equal(old))
	}

	// Nor by the application.
	c.TestingSetSessionCertificate(p.leaf(t, 12*time.Hour).Cert)
	require.ErrorIs(t, c.ActivateSession(context.Background(), c.Session()), ua.StatusBadSecurityChecksFailed)
}

// TestIsSecurityFailure: the errors after which the client fetches the
// certificate of the server again.
func TestIsSecurityFailure(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		opcuaerrors.ErrInvalidCertificate, opcuaerrors.ErrNoCertificate,
		x509.CertificateInvalidError{Reason: x509.Expired}, x509.UnknownAuthorityError{},
		ua.StatusBadSecurityChecksFailed, ua.StatusBadCertificateInvalid, ua.StatusBadCertificateIssuerRevoked,
	} {
		require.True(t, opcua.TestingIsSecurityFailure(fmt.Errorf("wrapped: %w", err)), err)
	}
	for _, err := range []error{nil, io.EOF, ua.StatusBadTimeout, ua.StatusBadSecureChannelIDInvalid, errors.New("other")} {
		require.False(t, opcua.TestingIsSecurityFailure(err), err)
	}
}

// TestClientRefetchServerCertificate: the certificate of the endpoint with
// the security of the client is taken over, if there is one, and only after
// a security failure; a client that validates no certificate keeps the one it
// was given.
func TestClientRefetchServerCertificate(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	srv, ep, url := renewalServer(t, p.server)
	ctx := context.Background()
	stale := *ep
	stale.ServerCertificate = p.root.Cert

	c := newCovClient(t, url, renewalClientOpts(t, &stale, opcua.TrustList(p.list(t)))...)
	require.True(t, c.TestingRefetchAfter(ua.StatusBadCertificateRevoked))
	require.False(t, c.TestingRefetchAfter(io.EOF))
	require.Equal(t, p.server.Cert, c.TestingRefetchServerCertificate(ctx))
	require.Equal(t, p.root.Cert, c.TestingDropCandidate(), "no session verified it")
	require.Equal(t, p.root.Cert, c.TestingDropCandidate())

	skip := newCovClient(t, url, renewalClientOpts(t, &stale, opcua.InsecureSkipVerify())...)
	require.False(t, skip.TestingRefetchAfter(ua.StatusBadCertificateInvalid))
	require.False(t, skip.TestingRefetchAfter(ua.StatusBadSecurityChecksFailed))

	other := newCovClient(t, url, renewalClientOpts(t, &stale, opcua.SecurityMode(ua.MessageSecurityModeSign))...)
	require.Equal(t, p.root.Cert, other.TestingRefetchServerCertificate(ctx), "no endpoint with this security")

	require.NoError(t, srv.Close())
	c = newCovClient(t, url, renewalClientOpts(t, &stale)...)
	require.Equal(t, p.root.Cert, c.TestingRefetchServerCertificate(ctx), "the server cannot be reached")
}

// TestClientRefetchedCandidate: a certificate from GetEndpoints, which came
// without security, has to pass the validation of a connection, and to be for
// the host and for the application the client knows.
func TestClientRefetchedCandidate(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	other := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	self := issueRenewal(t, testpki.CertTemplate("renewal server", renewalServerURI), nil)
	unnamed := issueRenewal(t, testpki.CertTemplate("renewal server", ""), nil)
	leaf := func(change func(*x509.Certificate)) []byte {
		tmpl := testpki.CertTemplate("renewal server", renewalServerURI)
		change(tmpl)
		return issueRenewal(t, tmpl, p.inter).Cert
	}
	revoked := p.leaf(t, 12*time.Hour)
	// An application instance certificate with the cA flag TRUE, accepted for
	// backward interoperability (OPC 10000-6 §6.2.2 Table 50), and one that
	// its key signed: an application certificate issues none.
	appCA := issueRenewal(t, func() *x509.Certificate {
		tmpl := testpki.CertTemplate("renewal server", renewalServerURI)
		tmpl.IsCA = true
		return tmpl
	}(), p.inter)
	minted := issueRenewal(t, testpki.CertTemplate("renewal server", renewalServerURI), appCA)
	const url = "opc.tcp://localhost:4840"
	ep := &ua.EndpointDescription{
		EndpointURL: url, SecurityPolicyURI: ua.SecurityPolicyURIECCNistP256, SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
		ServerCertificate: p.server.Cert, Server: &ua.ApplicationDescription{ApplicationURI: renewalServerURI},
	}
	accept := opcua.InsecureAcceptAnyValidCertificate()
	for _, tt := range []struct {
		name  string
		der   []byte
		opts  []opcua.Option
		taken bool
	}{
		{"renewed", p.leaf(t, 12*time.Hour).Cert, nil, true},
		{"untrusted, left to the handler", self.Cert, []opcua.Option{accept}, true},
		{"untrusted", other.server.Cert, nil, false},
		{"another application", leaf(func(c *x509.Certificate) { c.URIs = testpki.CertTemplate("", "urn:other:server").URIs }), nil, false},
		{"no application and untrusted", unnamed.Cert, []opcua.Option{accept}, false},
		{"another host", leaf(func(c *x509.Certificate) { c.DNSNames, c.IPAddresses = []string{"other"}, nil }), nil, false},
		{"another use", leaf(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageContentCommitment }), nil, false},
		{"expired", leaf(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), nil, false},
		{"revoked", revoked.Cert, nil, false},
		{"cA TRUE", appCA.Cert, nil, true},
		{"cA TRUE, refused", appCA.Cert, []opcua.Option{opcua.ServerCertificateCAFlag(opcua.CAFlagRefuse)}, false},
		{"issued by an application", append(slices.Clone(minted.Cert), appCA.Cert...), nil, false},
		{"malformed", p.server.Cert[1:], nil, false},
		{"no certificate", nil, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := newCovClient(t, url, renewalClientOpts(t, ep, append(tt.opts, opcua.TrustList(p.list(t, revoked)))...)...)
			candidate := *ep
			candidate.ServerCertificate = tt.der
			want := p.server.Cert
			if tt.taken {
				want = tt.der
			}
			require.Equal(t, want, c.TestingUseRefetched([]*ua.EndpointDescription{nil, &candidate}))
			require.Equal(t, p.server.Cert, c.TestingDropCandidate())
		})
	}

	t.Run("no application known", func(t *testing.T) {
		t.Parallel()
		unnamed := *ep
		unnamed.Server = nil
		c := newCovClient(t, url, renewalClientOpts(t, &unnamed, opcua.TrustList(p.list(t)))...)
		require.Equal(t, p.server.Cert, c.TestingUseRefetched([]*ua.EndpointDescription{{
			SecurityPolicyURI: ep.SecurityPolicyURI, SecurityMode: ep.SecurityMode, ServerCertificate: p.leaf(t, 12*time.Hour).Cert,
		}}))
	})
}

// warnings is a slog.Handler that tells of the warnings with a message.
type warnings struct {
	msg string
	got chan struct{}
}

func (w warnings) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (w warnings) WithAttrs([]slog.Attr) slog.Handler           { return w }
func (w warnings) WithGroup(string) slog.Handler                { return w }
func (w warnings) Handle(_ context.Context, r slog.Record) error {
	if r.Message == w.msg {
		select {
		case w.got <- struct{}{}:
		default:
		}
	}
	return nil
}

// TestClientRecoveryKeepsTheApplication: a client that was given the
// certificate of its server, and no ApplicationUri, knows it from the session
// it had. It does not connect with the certificate of another application
// that the endpoints it fetches after a security failure have, whatever
// trusts that certificate, and does with a new one of its own server.
func TestClientRecoveryKeepsTheApplication(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	const otherURI = "urn:other:server"
	tmpl := testpki.CertTemplate("other server", otherURI)
	other, renewed := issueRenewal(t, tmpl, p.inter), p.leaf(t, 12*time.Hour)
	port := testport.TCP(t)
	start := func(id *testpki.Identity) *server.Server {
		return startScriptedServer(t, nil, server.EndPoint("localhost", port), server.ApplicationIdentity(id.Cert, id.Key),
			server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt))
	}
	srv := start(p.server)
	pki, err := testpki.Get()
	require.NoError(t, err)
	id := pki.ECC.Client[testpki.CurveP256]
	refused := warnings{"refusing the server certificate fetched after a security failure", make(chan struct{}, 1)}
	c := connectCovClient(t, fmt.Sprintf("opc.tcp://localhost:%d", port),
		opcua.SecurityPolicy(ua.SecurityPolicyURIECCNistP256), opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
		opcua.RemoteCertificate(p.server.Cert), opcua.Certificate(id.Cert), opcua.PrivateKeySigner(id.Key),
		opcua.TrustList(p.list(t)), opcua.AutoReconnect(true), opcua.ReconnectInterval(20*time.Millisecond),
		opcua.DialTimeout(10*time.Second), opcua.WithLogger(slog.New(callback.SyncHandler{Handler: refused})))

	require.NoError(t, srv.Close())
	srv = start(other)
	<-refused.got
	require.Equal(t, opcua.Reconnecting, c.State())

	require.NoError(t, srv.Close())
	start(renewed)
	waitState(t, c, opcua.Connected)
	require.NoError(t, readCurrentTime(c))
	pc, ok := c.PeerCertificate()
	require.True(t, ok)
	require.Equal(t, renewed.Cert, pc.Certificate)
}

// TestRecoveryRefetchesEndpoints: the endpoints a client fetches again after a
// security failure (OPC 10000-4 §6.7) come over a channel without security.
// If they were changed on the way, CreateSession refuses them; the client
// fetches them again instead of comparing every session with them.
func TestRecoveryRefetchesEndpoints(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	port := testport.TCP(t)
	start := func() *server.Server {
		return startScriptedServer(t, nil, server.EndPoint("localhost", port), server.ApplicationIdentity(p.server.Cert, p.server.Key),
			server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt))
	}
	srv := start()
	url := fmt.Sprintf("opc.tcp://localhost:%d", port)
	eps, err := opcua.GetEndpoints(context.Background(), url)
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	var changed []*ua.EndpointDescription
	for _, e := range eps {
		if e.SecurityPolicyURI == ua.SecurityPolicyURIECCNistP256 {
			ep = e
		}
		other := *e
		other.SecurityLevel ^= 1
		changed = append(changed, &other)
	}
	c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TrustList(p.list(t)), opcua.AutoReconnect(true),
		opcua.DialTimeout(10*time.Second))...)
	c.TestingUseRefetchedEndpoints(changed)
	require.NoError(t, srv.Close()) // and with it the session
	waitState(t, c, opcua.Reconnecting)
	start()
	waitState(t, c, opcua.Connected)
	require.NoError(t, readCurrentTime(c))
}

// renewalHTTPS starts a server with an opc.https endpoint and returns its URL
// and the endpoint of ECC_nistP256.
func renewalHTTPS(t *testing.T, id *testpki.Identity, opts ...server.Option) (*ua.EndpointDescription, string) {
	t.Helper()
	return renewalHTTPSHandlers(t, nil, id, opts...)
}

// renewalHTTPSHandlers is renewalHTTPS for a server with handlers.
func renewalHTTPSHandlers(t *testing.T, handlers map[uint16]server.Handler, id *testpki.Identity, opts ...server.Option) (*ua.EndpointDescription, string) {
	t.Helper()
	srv, _ := newScriptedServer(t, handlers, append([]server.Option{
		server.HTTPSEndPoint("localhost", 0), server.TLSConfig(testutil.TLS(t).ServerConfig()),
		server.ApplicationIdentity(id.Cert, id.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSign),
	}, opts...)...)
	for _, u := range srv.URLs() {
		if ua.TransportProfileForURL(u) != ua.TransportProfileHTTPS {
			continue
		}
		eps, err := opcua.GetEndpoints(context.Background(), u, opcua.TLSConfig(testutil.TLS(t).ClientConfig()))
		require.NoError(t, err)
		ep, err := opcua.SelectEndpointForTransport(eps, ua.TransportProfileHTTPS, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeInvalid, id.Cert)
		require.NoError(t, err)
		return ep, u
	}
	t.Fatal("no opc.https URL")
	return nil, ""
}

// TestClientHTTPSCertificate: "If the SecureChannel does not use
// ApplicationInstanceCertificates, the OPC UA Application should execute
// ApplicationInstanceCertificate checks for the Session at a rate used for
// SecureChannel renewals" (OPC 10000-4 §6.1.7). The client of opc.https ends a
// connection whose server certificate it no longer accepts, however long TLS
// connections are kept, and returns only with one it accepts.
func TestClientHTTPSCertificate(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, time.Hour, 12*time.Hour)
	ep, url := renewalHTTPS(t, p.server)
	var clock testClock
	var checks atomic.Int32
	now := func() time.Time { checks.Add(1); return clock.now() }
	c := connectCovClient(t, url, renewalClientOpts(t, ep, opcua.TLSConfig(testutil.TLS(t).ClientConfig()),
		opcua.TrustList(p.list(t)), opcua.TestingTrustListClock(now),
		opcua.AutoReconnect(true), opcua.Lifetime(400*time.Millisecond))...)
	before := checks.Load()
	require.Eventually(t, func() bool { return checks.Load() >= before+3 }, recoveryTimeout, 5*time.Millisecond, "three checks")
	require.NoError(t, readCurrentTime(c))
	require.True(t, c.ChannelEncrypted(), "a SecurityPolicy other than None")

	clock.advance(2 * time.Hour)
	waitState(t, c, opcua.Reconnecting)
	before = checks.Load()
	require.Eventually(t, func() bool { return checks.Load() >= before+3 }, recoveryTimeout, 5*time.Millisecond, "three attempts")
	require.NotEqual(t, opcua.Connected, c.State())
	require.Error(t, readCurrentTime(c))

	clock.advance(0)
	waitState(t, c, opcua.Connected)
	require.NoError(t, readCurrentTime(c))

	// A trust list that no longer contains it.
	require.NoError(t, c.SetTrustList(p.list(t, p.server)))
	waitState(t, c, opcua.Reconnecting)
	require.NoError(t, c.SetTrustList(p.list(t)))
	waitState(t, c, opcua.Connected)
	require.NoError(t, readCurrentTime(c))
}

// TestClientHTTPSSessionCertificate: the certificate that counts on opc.https
// is the one of the CreateSession response, whose key the server proved, and
// not the one of the endpoint (OPC 10000-4 §6.1.8).
func TestClientHTTPSSessionCertificate(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, time.Hour, 12*time.Hour)
	other := p.leaf(t, 12*time.Hour)
	ep, url := renewalHTTPS(t, p.server)
	named := *ep
	named.ServerCertificate = other.Cert
	for name, lifetime := range map[string]time.Duration{"Lifetime": 400 * time.Millisecond, "DefaultLifetime": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := connectCovClient(t, url, renewalClientOpts(t, &named, opcua.TLSConfig(testutil.TLS(t).ClientConfig()),
				opcua.TrustList(p.list(t)), opcua.Lifetime(lifetime), opcua.AutoReconnect(true))...)
			pc, ok := c.PeerCertificate()
			require.True(t, ok)
			require.Equal(t, p.server.Cert, pc.Certificate)
			require.True(t, pc.Verified)

			// Another channel for the same session: its certificate is that
			// of the session still.
			id := c.Session().SessionID().String()
			c.TestingInjectChannelError(io.EOF)
			require.Eventually(t, func() bool {
				pc, ok := c.PeerCertificate()
				return ok && bytes.Equal(pc.Certificate, p.server.Cert) && c.State() == opcua.Connected
			}, recoveryTimeout, 5*time.Millisecond)
			require.Equal(t, id, c.Session().SessionID().String())

			// The session does not go on when it is refused, though the
			// certificate of the endpoint is accepted.
			require.NoError(t, c.SetTrustList(p.list(t, p.server)))
			require.Eventually(t, func() bool { return c.Session() == nil }, recoveryTimeout, 5*time.Millisecond)
			require.Error(t, readCurrentTime(c))
			require.NoError(t, c.SetTrustList(p.list(t)))
			waitState(t, c, opcua.Connected)
			require.NoError(t, readCurrentTime(c))
			require.NotEqual(t, id, c.Session().SessionID().String())
		})
	}
}

// TestClientHTTPSRefusedSession: the session of a server whose certificate is
// refused does not stay on the server.
func TestClientHTTPSRefusedSession(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, time.Hour, 12*time.Hour)
	other := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, time.Hour, 12*time.Hour)
	closed := make(chan struct{}, 1)
	ep, url := renewalHTTPSHandlers(t, map[uint16]server.Handler{
		id.CloseSessionRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			closed <- struct{}{}
			return &ua.CloseSessionResponse{ResponseHeader: okHeader(r)}, nil
		},
	}, other.server)
	named := *ep
	named.ServerCertificate = p.server.Cert
	c := newCovClient(t, url, renewalClientOpts(t, &named, opcua.TLSConfig(testutil.TLS(t).ClientConfig()), opcua.TrustList(p.list(t)))...)
	require.Error(t, c.Connect(context.Background()))
	<-closed
}

// TestClientHTTPSTrustListDuringReconnect: a trust list that comes between the
// checks of a new channel of opc.https and its use counts for that channel
// (OPC 10000-4 §6.1.7), not only at the next check.
func TestClientHTTPSTrustListDuringReconnect(t *testing.T) {
	t.Parallel()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, time.Hour, 12*time.Hour)
	ep, url := renewalHTTPS(t, p.server)
	named := *ep
	named.ServerCertificate = p.leaf(t, 12*time.Hour).Cert
	c := connectCovClient(t, url, renewalClientOpts(t, &named, opcua.TLSConfig(testutil.TLS(t).ClientConfig()),
		opcua.TrustList(p.list(t)), opcua.AutoReconnect(true))...)

	checked, changing, release := c.TestingHoldInstall(io.EOF)
	released := false
	defer func() {
		if !released {
			release()
		}
	}()
	require.Eventually(t, checked, recoveryTimeout, time.Millisecond)
	set := make(chan error, 1)
	go func() { set <- c.SetTrustList(p.list(t, p.server)) }()
	require.Eventually(t, func() bool { return len(set) > 0 || changing() }, recoveryTimeout, time.Millisecond)
	released = true
	release()
	require.NoError(t, <-set)
	require.Eventually(t, func() bool { return c.Session() == nil }, recoveryTimeout, time.Millisecond)
	require.Error(t, readCurrentTime(c))

	require.NoError(t, c.SetTrustList(p.list(t)))
	waitState(t, c, opcua.Connected)
	require.NoError(t, readCurrentTime(c))
}
