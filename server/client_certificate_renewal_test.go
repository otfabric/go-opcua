// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
)

// OPC 10000-4 §6.1.7: "ApplicationInstanceCertificates verification shall be
// executed every time the SecurityToken is renewed for a SecureChannel", on
// the server the one of the client.

// renewalIssue issues a P-256 certificate, self-signed without an issuer.
func renewalIssue(t *testing.T, tmpl *x509.Certificate, valid time.Duration, issuer *testpki.Identity) *testpki.Identity {
	t.Helper()
	tmpl.NotAfter = time.Now().Add(valid)
	key, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.X509, issuer.Key
	} else {
		// "Self-signed Certificates shall also include keyCertSign" (Part 6
		// §6.2.2 Table 50).
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	require.NoError(t, err)
	c, err := uapolicy.ParseCertificate(der)
	require.NoError(t, err)
	return &testpki.Identity{Cert: der, Key: key, X509: c}
}

func renewalCA(t *testing.T, valid time.Duration) *testpki.Identity {
	t.Helper()
	tmpl := testpki.CertTemplate("renewal client CA", "")
	tmpl.IsCA = true
	tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	return renewalIssue(t, tmpl, valid, nil)
}

func renewalClient(t *testing.T, valid time.Duration, ca *testpki.Identity) *testpki.Identity {
	t.Helper()
	return renewalIssue(t, testpki.CertTemplate("renewal client", testpki.ClientAppURI), valid, ca)
}

func renewalCRL(t *testing.T, ca *testpki.Identity, revoked ...*testpki.Identity) []byte {
	t.Helper()
	return renewalCRLUntil(t, ca, time.Now().Add(24*time.Hour), revoked...)
}

func renewalCRLUntil(t *testing.T, ca *testpki.Identity, nextUpdate time.Time, revoked ...*testpki.Identity) []byte {
	t.Helper()
	var certs []*x509.Certificate
	for _, c := range revoked {
		certs = append(certs, c.X509)
	}
	der, err := testpki.NewCRL(ca.X509, ca.Key, func(l *x509.RevocationList) { l.NextUpdate = nextUpdate }, certs...)
	require.NoError(t, err)
	return der
}

// renewalServer starts a server with ECC_nistP256; prepare runs before.
func renewalServer(t *testing.T, prepare func(*server.Server), opts ...server.Option) string {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	id := p.ECC.Server[testpki.CurveP256]
	srv, err := server.New(append([]server.Option{
		server.EndPoint("localhost", 0),
		server.InsecureNoSecurity(),
		server.ApplicationIdentity(id.Cert, id.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		testutil.AdminRoles(),
	}, opts...)...)
	require.NoError(t, err)
	if prepare != nil {
		prepare(srv)
	}
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
}

func renewalDial(t *testing.T, url string, id *testpki.Identity, opts ...opcua.Option) (*opcua.Client, error) {
	t.Helper()
	return renewalDialAs(t, url, id, ua.UserTokenTypeAnonymous, opts...)
}

func renewalDialAs(t *testing.T, url string, id *testpki.Identity, user ua.UserTokenType, opts ...opcua.Option) (*opcua.Client, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, url)
	require.NoError(t, err)
	ep, err := opcua.SelectEndpoint(eps, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt, id.Cert)
	require.NoError(t, err)
	server, err := uapolicy.ParseCertificate(ep.ServerCertificate)
	require.NoError(t, err)
	c, err := opcua.NewClient(url, append([]opcua.Option{
		opcua.SecurityFromEndpoint(ep, user),
		opcua.Certificate(id.Cert), opcua.PrivateKeySigner(id.Key),
		opcua.TrustedCertificates(server),
		opcua.AutoReconnect(false), opcua.DialTimeout(30 * time.Second), opcua.RequestTimeout(30 * time.Second),
	}, opts...)...)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c, c.Connect(ctx)
}

func renewalConnect(t *testing.T, url string, id *testpki.Identity, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	c, err := renewalDial(t, url, id, opts...)
	require.NoError(t, err)
	return c
}

func renewalRead(c *opcua.Client) error {
	_, err := c.ReadValue(context.Background(), ua.NewNumericNodeID(0, 2258))
	return err
}

func requireChannelEnds(t *testing.T, c *opcua.Client) {
	t.Helper()
	require.Eventually(t, func() bool { return c.State() == opcua.Closed }, 30*time.Second, 5*time.Millisecond, "the connection stays")
	require.Error(t, renewalRead(c))
}

// TestClientCertificateRenewal: with push management the certificate of a
// client is validated against the trust list and the time at every renewal.
func TestClientCertificateRenewal(t *testing.T) {
	t.Parallel()
	const (
		short = time.Hour
		long  = 12 * time.Hour
	)
	for _, tt := range []struct {
		name     string
		ca, leaf time.Duration // ca 0: self-signed
		crl      time.Duration
		opts     ua.TrustListValidationOptions
		want     ua.StatusCode
	}{
		{"Valid", long, long, long, 0, ua.StatusOK},
		{"SelfSigned", 0, long, 0, 0, ua.StatusOK},
		{"LeafExpires", long, short, long, 0, ua.StatusBadCertificateTimeInvalid},
		{"IssuerExpires", short, long, long, 0, ua.StatusBadCertificateIssuerTimeInvalid},
		{"SelfSignedExpires", 0, short, 0, 0, ua.StatusBadCertificateTimeInvalid},
		{"RevocationListExpires", long, long, short, 0, ua.StatusBadSecurityChecksFailed},
		{"RevocationListExpiresOtherSuppressed", long, long, short, ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown, ua.StatusBadSecurityChecksFailed},
		{"RevocationListExpiresSuppressed", long, long, short, ua.TrustListValidationOptionsSuppressRevocationStatusUnknown, ua.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var ca *testpki.Identity
			if tt.ca > 0 {
				ca = renewalCA(t, tt.ca)
			}
			id := renewalClient(t, tt.leaf, ca)
			list := &ua.TrustListDataType{TrustedCertificates: [][]byte{id.Cert}}
			if ca != nil {
				list = &ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRLUntil(t, ca, time.Now().Add(tt.crl))}}
			}
			var ahead atomic.Int64
			url := renewalServer(t, func(s *server.Server) {
				server.SetTrustClock(s, func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })
			}, server.WithPushManagement(server.PushManagement{TrustList: list}), server.WithTrustListValidation(tt.opts))
			c := renewalConnect(t, url, id)
			ctx := context.Background()
			for range 3 {
				require.NoError(t, c.SecureChannel().Renew(ctx))
				require.NoError(t, renewalRead(c))
			}
			ahead.Store(int64(2 * time.Hour))
			err := c.SecureChannel().Renew(ctx)
			if tt.want == ua.StatusOK {
				require.NoError(t, err)
				require.NoError(t, renewalRead(c))
				return
			}
			require.ErrorIs(t, err, tt.want)
			requireChannelEnds(t, c)
			_, err = renewalDial(t, url, id)
			require.ErrorIs(t, err, tt.want, "the same validation opens a channel")
		})
	}
}

// TestClientCertificateRenewalValidator: what the validator of the
// application decides at a renewal holds. A client it refuses gets no
// response any more, not for a request that waits either; others stay.
func TestClientCertificateRenewalValidator(t *testing.T) {
	t.Parallel()
	first, second := renewalClient(t, time.Hour, nil), renewalClient(t, time.Hour, nil)
	var refuse atomic.Bool
	url := renewalServer(t, nil, server.WithClientCertificateValidator(func(der []byte) error {
		if refuse.Load() && string(der) == string(first.Cert) {
			return ua.StatusBadCertificateRevoked
		}
		return nil
	}))
	a, b := renewalConnect(t, url, first), renewalConnect(t, url, second)
	ctx := context.Background()
	notifs := make(chan *opcua.PublishNotificationData, 64)
	sub, err := a.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond, MaxKeepAliveCount: 1}, notifs)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	require.NoError(t, a.SecureChannel().Renew(ctx))

	refuse.Store(true)
	require.ErrorIs(t, a.SecureChannel().Renew(ctx), ua.StatusBadSecurityChecksFailed)
	requireChannelEnds(t, a)
	require.NoError(t, b.SecureChannel().Renew(ctx))
	require.NoError(t, renewalRead(b))
	_, err = renewalDial(t, url, first)
	require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
}

// TestClientCertificateRenewalTrustList: static trust lists are checked at a
// renewal as at the opening.
func TestClientCertificateRenewalTrustList(t *testing.T) {
	t.Parallel()
	ca := renewalCA(t, time.Hour)
	id := renewalClient(t, time.Hour, ca)
	var srv *server.Server
	url := renewalServer(t, func(s *server.Server) {
		srv = s
		require.NoError(t, s.SetClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRL(t, ca)}}))
	}, server.WithClientCertificateTrustList(ca.Cert))
	c := renewalConnect(t, url, id)
	for range 3 {
		require.NoError(t, c.SecureChannel().Renew(context.Background()))
		require.NoError(t, renewalRead(c))
	}
	plain := renewalPlain(t, url)
	require.NoError(t, srv.SetClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: [][]byte{renewalCRL(t, ca, id)}}))
	requireChannelEnds(t, c)
	require.NoError(t, renewalRead(plain), "a channel without a certificate stays")
}

// TestSetClientTrustListSuppressed: a list without the revocation list of a CA
// closes the channels of its clients, unless the validation option excuses it;
// a revocation never is.
func TestSetClientTrustListSuppressed(t *testing.T) {
	t.Parallel()
	ca := renewalCA(t, time.Hour)
	id, revoked := renewalClient(t, time.Hour, ca), renewalClient(t, time.Hour, ca)
	list := func(crls ...[]byte) *ua.TrustListDataType {
		return &ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: crls}
	}
	for _, o := range []ua.TrustListValidationOptions{0, ua.TrustListValidationOptionsSuppressRevocationStatusUnknown} {
		var srv *server.Server
		url := renewalServer(t, func(s *server.Server) { srv = s }, server.WithClientTrustList(list(renewalCRL(t, ca))), server.WithTrustListValidation(o))
		a, b := renewalConnect(t, url, id), renewalConnect(t, url, revoked)
		require.NoError(t, srv.SetClientTrustList(list(renewalCRL(t, ca))), "the next revocation list")
		require.NoError(t, renewalRead(a))
		require.NoError(t, renewalRead(b))
		require.NoError(t, srv.SetClientTrustList(list(renewalCRLUntil(t, ca, time.Now().Add(-time.Minute), revoked))), "an expired one")
		requireChannelEnds(t, b)
		if o == 0 {
			requireChannelEnds(t, a)
			_, err := renewalDial(t, url, id)
			require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
			require.NoError(t, srv.SetClientTrustList(list(renewalCRL(t, ca))))
			renewalConnect(t, url, id)
			continue
		}
		require.NoError(t, a.SecureChannel().Renew(context.Background()))
		require.NoError(t, renewalRead(a))
		_, err := renewalDial(t, url, revoked)
		require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed, "a revocation is never suppressed")
	}
}

// TestPushWithoutRevocationList: a trust list without a revocation list is
// accepted ("All suppressible errors shall be ignored", OPC 10000-12
// §7.8.2.5) and applied, also when it locks out the administrator: the
// response of ApplyChanges is sent first, "Note that some Clients may not be
// able to reconnect because they are no longer trusted" (§7.10.9).
func TestPushWithoutRevocationList(t *testing.T) {
	t.Parallel()
	ca := renewalCA(t, time.Hour)
	admin, id, self := renewalClient(t, time.Hour, ca), renewalClient(t, time.Hour, ca), renewalClient(t, time.Hour, nil)
	list := func(crls ...[]byte) *ua.TrustListDataType {
		return &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksAll), TrustedCertificates: [][]byte{ca.Cert, self.Cert}, TrustedCrls: crls}
	}
	url := renewalServer(t, nil, server.WithPushManagement(server.PushManagement{TrustList: list(renewalCRL(t, ca)), Authorizer: allowPush}))
	ctx := context.Background()
	a, b, c := renewalConnect(t, url, admin), renewalConnect(t, url, id), renewalConnect(t, url, self)
	g := gds.New(a)
	_, err := g.WriteTrustList(ctx, list())
	require.NoError(t, err)
	require.NoError(t, a.SecureChannel().Renew(ctx), "not applied yet")
	require.NoError(t, renewalRead(b))
	require.NoError(t, g.ApplyChanges(ctx))
	requireChannelEnds(t, a)
	requireChannelEnds(t, b)
	for _, x := range []*testpki.Identity{admin, id} {
		_, err = renewalDial(t, url, x)
		require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
	}

	// One with a self-signed certificate needs no revocation list, and
	// brings the one of the CA.
	require.NoError(t, renewalRead(c))
	g = gds.New(c)
	_, err = g.WriteTrustList(ctx, list(renewalCRL(t, ca)))
	require.NoError(t, err)
	require.NoError(t, g.ApplyChanges(ctx))
	renewalConnect(t, url, admin)
}

// TestPushUserTrustListSessions: "If a TrustList change only affects
// UserIdentity associated with a Session then Servers shall re-evaluate the
// UserIdentity and if it is no longer valid the Session and associated
// Subscriptions are closed" (OPC 10000-12 §7.10.9).
func TestPushUserTrustListSessions(t *testing.T) {
	t.Parallel()
	ca := renewalCA(t, time.Hour)
	app, user, self := renewalClient(t, time.Hour, nil), renewalClient(t, time.Hour, ca), renewalClient(t, time.Hour, nil)
	list := func(crls ...[]byte) *ua.TrustListDataType {
		return &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksAll), TrustedCertificates: [][]byte{ca.Cert, self.Cert}, TrustedCrls: crls}
	}
	url := renewalServer(t, nil, server.EnableAuthMode(ua.UserTokenTypeCertificate), server.WithPushManagement(server.PushManagement{
		TrustList:          &ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}},
		UserTokenTrustList: list(renewalCRL(t, ca)),
		Authorizer:         allowPush,
	}))
	asUser := func(id *testpki.Identity) (*opcua.Client, error) {
		return renewalDialAs(t, url, app, ua.UserTokenTypeCertificate, opcua.AuthCertificate(id.Cert), opcua.AuthPrivateKeySigner(id.Key))
	}
	a, err := asUser(user)
	require.NoError(t, err)
	b, err := asUser(self)
	require.NoError(t, err)
	anonymous := renewalConnect(t, url, app)
	ctx := context.Background()
	g := gds.New(anonymous)
	apply := func(d *ua.TrustListDataType) {
		t.Helper()
		_, err := g.WithTrustList(gds.UserTokenTrustList).WriteTrustList(ctx, d)
		require.NoError(t, err)
		require.NoError(t, renewalRead(a), "not applied yet")
		require.NoError(t, g.ApplyChanges(ctx))
	}
	apply(list(renewalCRL(t, ca)))
	require.NoError(t, renewalRead(a))
	apply(list())
	require.Eventually(t, func() bool { return renewalRead(a) != nil }, 30*time.Second, 5*time.Millisecond, "the session of the user stays")
	_, err = asUser(user)
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected)
	require.NoError(t, renewalRead(b), "a trusted self-signed certificate needs no revocation list")
	require.NoError(t, renewalRead(anonymous))
}

// TestReverseConnectRevocation: a client the server connects to is validated
// as any other.
func TestReverseConnectRevocation(t *testing.T) {
	t.Parallel()
	ca := renewalCA(t, time.Hour)
	id := renewalClient(t, time.Hour, ca)
	for _, crls := range [][][]byte{nil, {renewalCRL(t, ca)}} {
		var srv *server.Server
		url := renewalServer(t, func(s *server.Server) { srv = s },
			server.WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Cert}, TrustedCrls: crls}))
		l, err := uacp.ListenReverse(context.Background(), "127.0.0.1:0", nil)
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = l.Close() })
		_, err = srv.AddReverseConnect("opc.tcp://"+l.Addr().String(), server.ReverseConnectRetryInterval(10*time.Millisecond, 50*time.Millisecond))
		require.NoError(t, err)
		_, err = renewalDial(t, url, id, opcua.ReverseConnectListener(l))
		if crls == nil {
			require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
		} else {
			require.NoError(t, err)
		}
	}
}

// TestApplyChangesRacesRenewal applies a trust list that revokes a client
// while the client renews its token and opens channels: once it is applied
// no channel of the client is left.
func TestApplyChangesRacesRenewal(t *testing.T) {
	t.Parallel()
	ca := renewalCA(t, time.Hour)
	admin := renewalClient(t, time.Hour, nil)
	victim := renewalClient(t, time.Hour, ca)
	list := func(revoked ...*testpki.Identity) *ua.TrustListDataType {
		return &ua.TrustListDataType{
			SpecifiedLists:      uint32(ua.TrustListMasksAll),
			TrustedCertificates: [][]byte{ca.Cert, admin.Cert},
			TrustedCrls:         [][]byte{renewalCRL(t, ca, revoked...)},
		}
	}
	url := renewalServer(t, nil,
		server.WithPushManagement(server.PushManagement{TrustList: list(), Authorizer: allowPush}))
	ctx := context.Background()
	g := gds.New(renewalConnect(t, url, admin))
	apply := func(d *ua.TrustListDataType) {
		t.Helper()
		_, err := g.WriteTrustList(ctx, d)
		require.NoError(t, err)
		require.NoError(t, g.ApplyChanges(ctx))
	}
	for range 4 {
		c := renewalConnect(t, url, victim)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for c.SecureChannel().Renew(ctx) == nil {
			}
		}()
		opened := make(chan *opcua.Client, 64)
		go func() {
			defer wg.Done()
			defer close(opened)
			for range cap(opened) {
				n, err := renewalDial(t, url, victim)
				if err != nil {
					return
				}
				opened <- n
			}
		}()
		apply(list(victim))
		wg.Wait()
		requireChannelEnds(t, c)
		for n := range opened {
			requireChannelEnds(t, n)
		}
		_, err := renewalDial(t, url, victim)
		require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
		apply(list())
	}
}

// TestResetToServerDefaultsRechecksChannels: the trust list
// ResetToServerDefaults restores decides about the open channels too.
func TestResetToServerDefaultsRechecksChannels(t *testing.T) {
	t.Parallel()
	admin, added := renewalClient(t, time.Hour, nil), renewalClient(t, time.Hour, nil)
	url := renewalServer(t, nil, server.WithPushManagement(server.PushManagement{
		TrustList:  &ua.TrustListDataType{TrustedCertificates: [][]byte{admin.Cert}},
		Authorizer: allowPush,
	}))
	ctx := context.Background()
	g := gds.New(renewalConnect(t, url, admin))
	require.NoError(t, g.AddCertificate(ctx, added.Cert, true))
	require.NoError(t, g.ApplyChanges(ctx))
	c, plain := renewalConnect(t, url, added), renewalPlain(t, url)
	require.NoError(t, g.ResetToServerDefaults(ctx))
	requireChannelEnds(t, c)
	require.NoError(t, renewalRead(plain), "a channel without a certificate stays")
	_, err := g.GetRejectedList(ctx)
	require.NoError(t, err)
}

// renewalPlain connects without security.
func renewalPlain(t *testing.T, url string) *opcua.Client {
	t.Helper()
	c, err := opcua.NewClient(url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	require.NoError(t, c.Connect(context.Background()))
	return c
}

func allowPush(context.Context, *server.MethodCaller, string) ua.StatusCode { return ua.StatusOK }

// TestClientCertificateRefusedDuringRecheck: a change of the trust list while
// an OpenSecureChannel request is being refused does not close the connection
// before the Error message with the reason is sent (OPC 10000-6 §7.1.5).
func TestClientCertificateRefusedDuringRecheck(t *testing.T) {
	t.Parallel()
	asked, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	var srv *server.Server
	url := renewalServer(t, func(s *server.Server) { srv = s }, server.WithClientCertificateValidator(func([]byte) error {
		if first.CompareAndSwap(false, true) {
			close(asked)
			<-release
		}
		return ua.StatusBadCertificateUntrusted
	}))
	done := make(chan error, 1)
	go func() {
		_, err := renewalDial(t, url, renewalClient(t, time.Hour, nil))
		done <- err
	}()
	<-asked
	server.RecheckChannels(srv)
	var err error
	select {
	case err = <-done:
		close(release)
	case <-time.After(200 * time.Millisecond):
		close(release)
		err = <-done
	}
	require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
}
