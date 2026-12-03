// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// pullEndpoint is an element of SecurityKeyServices for the SKS at url,
// as Part 14 §6.2.5.4 Table 40 has it.
func pullEndpoint(url string) *ua.EndpointDescription {
	return &ua.EndpointDescription{
		Server: &ua.ApplicationDescription{
			ApplicationURI: testpki.ServerAppURI, ApplicationType: ua.ApplicationTypeServer, DiscoveryURLs: []string{url},
		},
		SecurityMode:      encrypt,
		SecurityPolicyURI: policy256,
	}
}

// testDialer is the EndpointDialer of the user "pub".
func testDialer(t *testing.T) *EndpointDialer {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	return &EndpointDialer{
		Options: []opcua.Option{
			opcua.AutoReconnect(false), opcua.AuthUsername("pub", "pw"),
			opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509),
		},
		Certificate: p.ClientCert,
		AuthType:    ua.UserTokenTypeUserName,
	}
}

func TestEndpointDialer(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	d := testDialer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	c, err := d.Dial(ctx, pullEndpoint(s.url))
	require.NoError(t, err)
	_, err = GetSecurityKeys(ctx, c, "sg", 0, 0)
	require.NoError(t, err)
	require.NoError(t, c.Close(ctx))

	// An EndpointUrl without DiscoveryUrls (a tolerance), and a first URL
	// that fails before one that answers.
	ep := pullEndpoint(s.url)
	ep.Server.DiscoveryURLs, ep.EndpointURL = nil, s.url
	c, err = d.Dial(ctx, ep)
	require.NoError(t, err)
	require.NoError(t, c.Close(ctx))
	ep = pullEndpoint(s.url)
	ep.Server.DiscoveryURLs = []string{"opc.tcp://127.0.0.1:1", s.url}
	c, err = d.Dial(ctx, ep)
	require.NoError(t, err)
	require.NoError(t, c.Close(ctx))

	for name, ep := range map[string]*ua.EndpointDescription{
		"nil":       nil,
		"no Server": {SecurityMode: encrypt},
		"push":      {Server: &ua.ApplicationDescription{ApplicationType: ua.ApplicationTypeClient, DiscoveryURLs: []string{s.url}}},
		"no URL":    {Server: &ua.ApplicationDescription{ApplicationType: ua.ApplicationTypeServer}},
	} {
		_, err := d.Dial(ctx, ep)
		assert.ErrorIs(t, err, ErrEndpoint, name)
	}
	ep = pullEndpoint(s.url)
	ep.Server.ApplicationURI = "urn:other"
	_, err = d.Dial(ctx, ep)
	assert.ErrorIs(t, err, ua.StatusBadServerURIInvalid)
	ep = pullEndpoint(s.url)
	ep.SecurityPolicyURI = ua.SecurityPolicyURIAes256Sha256RsaPss
	_, err = d.Dial(ctx, ep)
	assert.Error(t, err, "no endpoint of the policy")
	_, err = d.Dial(ctx, pullEndpoint("opc.tcp://127.0.0.1:1"))
	assert.Error(t, err)
	_, err = (&EndpointDialer{Options: []opcua.Option{opcua.SecurityPolicy("nope")}}).Dial(ctx, pullEndpoint(s.url))
	assert.Error(t, err, "a client that cannot be made")
	// An option the discovery takes that the session client does not.
	applied := 0
	second := opcua.Option(func(*opcua.Config) error {
		if applied++; applied > 1 {
			return errors.New("refused")
		}
		return nil
	})
	d2 := testDialer(t)
	d2.Options = append(d2.Options, second)
	_, err = d2.Dial(ctx, pullEndpoint(s.url))
	assert.ErrorContains(t, err, "refused")
	bad := &EndpointDialer{Options: []opcua.Option{opcua.AutoReconnect(false), opcua.AuthUsername("pub", "wrong")}, AuthType: ua.UserTokenTypeUserName}
	_, err = bad.Dial(ctx, pullEndpoint(s.url))
	assert.Error(t, err, "a session the SKS refuses")
}

// activated gives the EndpointUrl of every session a client activates.
type activated struct {
	server.BaseSessionObserver
	urls chan string
}

func (a *activated) OnSessionActivated(i server.SessionInfo) { a.urls <- i.EndpointURL }

// TestEndpointDialerHost: without an ApplicationUri the client connects to the
// host of the DiscoveryUrl, not to the one GetEndpoints names, and the
// certificate of the SKS has to be for it. No option makes the channel less than
// the endpoint.
func TestEndpointDialerHost(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := testpki.CertTemplate("sks-host", testpki.ServerAppURI)
	tmpl.IPAddresses = nil                 // localhost alone
	tmpl.KeyUsage |= x509.KeyUsageCertSign // self-signed (OPC 10000-6 §6.2.2 Table 50)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	p, err := testpki.Get()
	require.NoError(t, err)
	obs := &activated{urls: make(chan string, 16)}
	srv, err := server.New(
		server.EndPoint("localhost", 0), server.ListenOn("0.0.0.0:0"), server.ApplicationURI(testpki.ServerAppURI),
		server.Certificate(der), server.PrivateKey(key),
		server.InsecureNoSecurity(),
		server.EnableSecurity(policy256, encrypt),
		server.WithClientCertificateTrustList(p.ClientCert), // the client of d
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithSessionObserver(obs),
	)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })
	// Its EndpointUrls name localhost.
	byIP, byName := fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.Port()), fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())

	d := &EndpointDialer{Certificate: p.ClientCert, Options: []opcua.Option{
		opcua.AutoReconnect(false), opcua.InsecureNoSecurity(),
		opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(cert),
	}}
	dial := func(url, uri string) (string, error) {
		ep := pullEndpoint(url)
		ep.Server.ApplicationURI = uri
		c, err := d.Dial(ctx, ep)
		if err != nil {
			return "", err
		}
		assert.True(t, c.ChannelEncrypted())
		require.NoError(t, c.Close(ctx))
		return <-obs.urls, nil
	}
	_, err = dial(byIP, "")
	require.ErrorIs(t, err, ua.StatusBadCertificateHostNameInvalid)
	require.Empty(t, obs.urls, "no session is activated")
	got, err := dial(byName, "")
	require.NoError(t, err)
	require.Equal(t, byName, got)
	got, err = dial(byIP, testpki.ServerAppURI)
	require.NoError(t, err)
	require.Equal(t, byName, got, "the ApplicationUri verifies the SKS")
}

func TestEndpointURL(t *testing.T) {
	for _, tc := range []struct{ discovery, ep, want string }{
		{"opc.tcp://sks:4840", "opc.tcp://SKS:4841/x", "opc.tcp://SKS:4841/x"},
		{"opc.tcp://sks:4840/d", "opc.tcp://other:4841/x", "opc.tcp://sks:4841/x"},
		{"opc.tcp://sks:4840", "opc.tcp://other", "opc.tcp://sks"},
		{"opc.tcp://sks", "opc.tcp://other:4841", "opc.tcp://sks:4841"},
		{"opc.tcp://[::1]:4840", "opc.tcp://other:4841/x", "opc.tcp://[::1]:4841/x"},
		{"opc.tcp://[::1]:4840", "opc.tcp://other/x", "opc.tcp://[::1]/x"},
		{"opc.tcp://sks:4840", "", "opc.tcp://sks:4840"},
		{"opc.tcp://sks:4840", "opc.tcp:other", "opc.tcp://sks:4840"},
		{"opc.tcp://sks:4840", "opc.tcp://%zz", "opc.tcp://sks:4840"},
	} {
		assert.Equal(t, tc.want, endpointURL(tc.discovery, tc.ep), "%+v", tc)
	}
	p, err := testpki.Get()
	require.NoError(t, err)
	for url, want := range map[string]bool{
		"opc.tcp://LOCALHOST:4840": true, "opc.tcp://127.0.0.1": true, "opc.tcp://127.0.0.2": false,
		"opc.tcp://other": false, "opc.tcp:": false, "opc.tcp://%zz": false,
	} {
		assert.Equal(t, want, forHost(p.ServerCert, url), url)
	}
	assert.False(t, forHost([]byte{1}, "opc.tcp://localhost"), "no certificate")
}

// TestEndpointDialer_KeyCredential: the user name and password of an SKS with
// the UserTokenType USERNAME are those of the KeyCredential whose ResourceUri is
// its ApplicationUri (OPC 10000-14 §6.2.5.4 Table 40), over SignAndEncrypt only.
func TestEndpointDialer_KeyCredential(t *testing.T) {
	s := startSKS(t, newKeyService(t, time.Hour, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	userAt := func(url string, types ...ua.UserTokenType) *ua.EndpointDescription {
		ep := pullEndpoint(url)
		ep.UserIdentityTokens = []*ua.UserTokenPolicy{nil}
		for _, typ := range types {
			ep.UserIdentityTokens = append(ep.UserIdentityTokens, &ua.UserTokenPolicy{TokenType: typ})
		}
		return ep
	}
	user := func(types ...ua.UserTokenType) *ua.EndpointDescription { return userAt(s.url, types...) }
	cred := pubsub.KeyCredential{ResourceURI: testpki.ServerAppURI, ProfileURI: pubsub.ProfileUserNamePassword, EndpointURLs: []string{s.url}, CredentialID: "pub", Secret: "pw"}
	var asked string
	dialer := func(creds ...pubsub.KeyCredential) *EndpointDialer {
		d := testDialer(t)
		// Another identity, and less security: the credential and the endpoint win.
		applied := 0
		d.Options = append(d.Options, opcua.AuthUsername("pub", "wrong"), func(cfg *opcua.Config) error {
			if applied++; applied == 1 {
				return nil // the discovery
			}
			return opcua.SecurityMode(ua.MessageSecurityModeSign)(cfg)
		})
		d.KeyCredentials = func(uri string) []pubsub.KeyCredential { asked = uri; return creds }
		return d
	}
	with := func(f func(c *pubsub.KeyCredential)) pubsub.KeyCredential {
		c := cred
		f(&c)
		return c
	}
	wrong := []pubsub.KeyCredential{
		with(func(c *pubsub.KeyCredential) { c.ResourceURI = "urn:other" }),
		with(func(c *pubsub.KeyCredential) { c.ProfileURI = pubsub.ProfileMQTTUserName }),
		with(func(c *pubsub.KeyCredential) { c.CredentialID = "" }),
		with(func(c *pubsub.KeyCredential) {
			c.EndpointURLs = []string{"opc.tcp://other:4840", "opc.https://" + s.url[len("opc.tcp://"):]}
		}),
	}
	c, err := dialer(append(wrong, cred)...).Dial(ctx, user(ua.UserTokenTypeUserName))
	require.NoError(t, err)
	assert.Equal(t, testpki.ServerAppURI, asked)
	_, err = GetSecurityKeys(ctx, c, "sg", 0, 0)
	require.NoError(t, err, "SignAndEncrypt")
	require.NoError(t, c.Close(ctx))
	// OnAttempt has the result of each attempt, unless the caller ended it.
	var attempts []error
	asking := with(func(c *pubsub.KeyCredential) {
		c.EndpointURLs = append(c.EndpointURLs, "opc.tcp://127.0.0.1:1")
		c.OnAttempt = func(err error) { attempts = append(attempts, err) }
	})
	c, err = dialer(asking).Dial(ctx, user(ua.UserTokenTypeUserName))
	require.NoError(t, err)
	require.NoError(t, c.Close(ctx))
	require.Equal(t, []error{nil}, attempts)
	asking.Secret = "wrong"
	_, err = dialer(asking).Dial(ctx, user(ua.UserTokenTypeUserName))
	require.Error(t, err)
	require.Len(t, attempts, 2)
	require.Error(t, attempts[1])
	unreachable := user(ua.UserTokenTypeUserName)
	unreachable.Server.DiscoveryURLs = []string{"opc.tcp://127.0.0.1:1"}
	_, err = dialer(asking).Dial(ctx, unreachable)
	require.Error(t, err)
	require.Len(t, attempts, 3)
	require.Error(t, attempts[2])
	// An SKS that takes no user name.
	p, err := testpki.Get()
	require.NoError(t, err)
	srv, err := server.New(server.EndPoint("localhost", 0), server.Certificate(p.ServerCert), server.PrivateKey(p.ServerKey), server.EnableSecurity(policy256, encrypt),
		server.WithClientCertificateTrustList(p.ClientCert))
	require.NoError(t, err)
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })
	url := fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
	_, err = dialer(with(func(c *pubsub.KeyCredential) { c.EndpointURLs, c.OnAttempt = []string{url}, asking.OnAttempt })).Dial(ctx, userAt(url, ua.UserTokenTypeUserName))
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)
	require.Len(t, attempts, 4)
	require.ErrorIs(t, attempts[3], ua.StatusBadIdentityTokenInvalid)
	ended, end := context.WithCancel(ctx)
	end()
	_, err = dialer(asking).Dial(ended, unreachable)
	require.Error(t, err)
	require.Len(t, attempts, 4)

	d := dialer(wrong...)
	d.AuthType = ua.UserTokenTypeAnonymous
	_, err = d.Dial(ctx, user(ua.UserTokenTypeUserName))
	require.ErrorIs(t, err, ErrKeyCredential)
	assert.NotContains(t, err.Error(), "pw")
	_, err = dialer(with(func(c *pubsub.KeyCredential) { c.Secret = "s3cret" })).Dial(ctx, user(ua.UserTokenTypeUserName))
	require.Error(t, err, "a secret the SKS refuses")
	assert.NotContains(t, err.Error(), "s3cret")

	// The identity of the application: no KeyCredential, and it is one of the
	// UserIdentityTokens; no USERNAME; no lookup.
	for _, ep := range []*ua.EndpointDescription{user(ua.UserTokenTypeUserName), user(ua.UserTokenTypeCertificate), user()} {
		d := testDialer(t)
		d.KeyCredentials = func(string) []pubsub.KeyCredential { return wrong }
		c, err := d.Dial(ctx, ep)
		require.NoError(t, err)
		require.NoError(t, c.Close(ctx))
	}
	c, err = testDialer(t).Dial(ctx, user(ua.UserTokenTypeUserName))
	require.NoError(t, err)
	require.NoError(t, c.Close(ctx))

	for _, tc := range []struct {
		ep   *ua.EndpointDescription
		want error
	}{
		{&ua.EndpointDescription{SecurityMode: ua.MessageSecurityModeSign, SecurityPolicyURI: policy256}, ua.StatusBadSecurityModeInsufficient},
		{&ua.EndpointDescription{SecurityMode: encrypt, SecurityPolicyURI: ua.SecurityPolicyURINone}, ua.StatusBadSecurityModeInsufficient},
		{&ua.EndpointDescription{SecurityMode: encrypt, SecurityPolicyURI: policy256}, ua.StatusBadIdentityTokenInvalid},
	} {
		assert.ErrorIs(t, takesUserName(tc.ep), tc.want)
	}
	a, b := user(ua.UserTokenTypeUserName), user(ua.UserTokenTypeAnonymous)
	assert.True(t, sameEndpoint(a, a))
	assert.False(t, sameEndpoint(a, b), "another identity")
	assert.False(t, sameEndpoint(user(), &ua.EndpointDescription{Server: a.Server, SecurityPolicyURI: a.SecurityPolicyURI, UserIdentityTokens: []*ua.UserTokenPolicy{{}}}))
}

// securedConfig is a runtime configuration with a WriterGroup and a
// ReaderGroup of the SecurityGroup "sg" that pull from eps, and a
// DataSetReader of "rd" that takes the SecurityKeyServices of its group.
func securedConfig(eps ...*ua.EndpointDescription) *ua.PubSubConfigurationDataType {
	wg := pubsub.WriterGroup("WG", 1, time.Hour)
	wg.SecurityMode, wg.SecurityGroupID, wg.SecurityKeyServices = encrypt, "sg", eps
	r := pubsub.DataSetReader("R", nil, 0, 0, pubsub.MetaData("m", pubsub.Field{Name: "x", Type: ua.TypeIDDouble}))
	r.SecurityMode, r.SecurityGroupID = ua.MessageSecurityModeSign, "rd"
	rg := pubsub.ReaderGroup("RG", r)
	rg.SecurityMode, rg.SecurityGroupID, rg.SecurityKeyServices = encrypt, "sg", eps
	plain := pubsub.WriterGroup("Plain", 2, time.Hour)
	plain.SecurityGroupID, plain.SecurityKeyServices = "none", eps
	return pubsub.NewConfiguration(nil,
		pubsub.AttachReaderGroups(pubsub.AttachWriterGroups(pubsub.UDPConnection("C", "opc.udp://127.0.0.1:4840", uint16(1)), wg, plain), rg))
}

func TestPullGroups(t *testing.T) {
	eps := func(e ...*ua.EndpointDescription) []*ua.EndpointDescription { return e }
	ep := pullEndpoint("opc.tcp://a")
	push := &ua.EndpointDescription{Server: &ua.ApplicationDescription{ApplicationType: ua.ApplicationTypeClient}}
	got := pullGroups(securedConfig(ep, push, nil, &ua.EndpointDescription{}, pullEndpoint("opc.tcp://a")), nil)
	assert.Equal(t, map[string]*pullGroup{"sg": {endpoints: eps(ep)}, "rd": {endpoints: eps(ep)}}, got, "pull endpoints only, once, of secured components")
	assert.Empty(t, pullGroups(nil, nil))
	cfg := securedConfig(ep)
	cfg.Connections = append(cfg.Connections, nil, &ua.PubSubConnectionDataType{
		WriterGroups: []*ua.WriterGroupDataType{nil}, ReaderGroups: []*ua.ReaderGroupDataType{nil, {DataSetReaders: []*ua.DataSetReaderDataType{nil}}},
	})
	assert.Len(t, pullGroups(cfg, nil), 2)

	// The DefaultSecurityKeyServices are those of what has none (§6.2.12.4).
	def := pullEndpoint("opc.tcp://default")
	assert.Equal(t, map[string]*pullGroup{"sg": {endpoints: eps(ep)}, "rd": {endpoints: eps(ep)}}, pullGroups(securedConfig(ep), []*ua.EndpointDescription{def}))
	assert.Equal(t, map[string]*pullGroup{"sg": {endpoints: eps(def)}, "rd": {endpoints: eps(def)}}, pullGroups(securedConfig(), []*ua.EndpointDescription{push, def}))
	assert.Empty(t, pullGroups(securedConfig(), nil))

	// The SksPullRetryInterval of the connection (§6.2.7.4 Table 47), the
	// shortest of those of the SecurityGroup.
	cfg = securedConfig(ep)
	cfg.Connections = append(cfg.Connections, securedConfig(ep).Connections...)
	cfg.Connections = append(cfg.Connections, securedConfig(ep).Connections...)
	cfg.Connections[1].ConnectionProperties = []*ua.KeyValuePair{retryInterval(1500.0)}
	cfg.Connections[2].ConnectionProperties = []*ua.KeyValuePair{retryInterval(2500.0)}
	assert.Equal(t, 1500*time.Millisecond, pullGroups(cfg, nil)["sg"].retry)
	cfg.Connections[0].ConnectionProperties = []*ua.KeyValuePair{retryInterval(500.0)}
	assert.Equal(t, 500*time.Millisecond, pullGroups(cfg, nil)["rd"].retry)
}

// retryInterval is the connection property 0:SksPullRetryInterval.
func retryInterval(v any) *ua.KeyValuePair {
	return &ua.KeyValuePair{Key: &ua.QualifiedName{Name: "SksPullRetryInterval"}, Value: ua.MustVariant(v)}
}

func TestPullRetryInterval(t *testing.T) {
	assert.Equal(t, 2500*time.Millisecond, pullRetryInterval([]*ua.KeyValuePair{
		nil, {}, {Key: &ua.QualifiedName{Name: "SksPullRetryInterval"}}, {Key: &ua.QualifiedName{NamespaceIndex: 1, Name: "SksPullRetryInterval"}, Value: ua.MustVariant(1.0)},
		{Key: &ua.QualifiedName{Name: "Other"}, Value: ua.MustVariant(1.0)},
		retryInterval("1"), retryInterval(0.0), retryInterval(-1.0), retryInterval(math.NaN()), retryInterval(2500.0), retryInterval(1.0),
	}))
	assert.Equal(t, time.Millisecond, pullRetryInterval([]*ua.KeyValuePair{retryInterval(0.001)}))
	assert.Zero(t, pullRetryInterval(nil))
}

// TestPullerRetryInterval: a failed first fetch is tried again after the
// SksPullRetryInterval of the connection, not with the backoff.
func TestPullerRetryInterval(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	cfg := securedConfig(pullEndpoint(s.url))
	cfg.Connections[0].ReaderGroups = nil
	cfg.Connections[0].ConnectionProperties = []*ua.KeyValuePair{retryInterval(5.0)}
	rt, err := pubsub.New(cfg)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	d := testDialer(t)
	var dials atomic.Int32
	p, err := NewPuller(rt, PullerOptions{
		Dial: func(ctx context.Context, ep *ua.EndpointDescription) (*opcua.Client, error) {
			if dials.Add(1) < 3 {
				return nil, errors.New("down")
			}
			return d.Dial(ctx, ep)
		},
		Source: Config{MinRetry: time.Hour},
	})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 1 }, 20*time.Second, 10*time.Millisecond)
	p.mu.Lock()
	assert.Equal(t, 5*time.Millisecond, p.sources["sg"].cfg.retry, "and of the fetches after it")
	p.mu.Unlock()
}

// TestPullerDefaultServices: a Puller takes the keys of a group that names no
// SKS from the DefaultSecurityKeyServices (OPC 10000-14 §6.2.12.4), once there
// are any.
func TestPullerDefaultServices(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	wg := pubsub.WriterGroup("WG", 1, time.Hour)
	wg.SecurityMode, wg.SecurityGroupID = encrypt, "sg"
	rt, err := pubsub.New(pubsub.NewConfiguration(nil, pubsub.AttachWriterGroups(pubsub.UDPConnection("C", "opc.udp://127.0.0.1:4840", uint16(1)), wg)))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	var mu sync.Mutex
	var defaults []*ua.EndpointDescription
	p, err := NewPuller(rt, PullerOptions{Dial: testDialer(t).Dial, Interval: 10 * time.Millisecond,
		DefaultSecurityKeyServices: func() []*ua.EndpointDescription {
			mu.Lock()
			defer mu.Unlock()
			return defaults
		}})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	p.Sync()
	require.Empty(t, p.SecurityGroups())
	mu.Lock()
	defaults = []*ua.EndpointDescription{pullEndpoint(s.url)}
	mu.Unlock()
	require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 1 }, 20*time.Second, 10*time.Millisecond)
}

// TestPuller: a Puller supplies the keys of the secured groups from the SKS
// their SecurityKeyServices name, leaves a group with keys of another
// source alone, retries a first fetch that fails and drops the keys of a
// group that is gone.
func TestPuller(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	require.NoError(t, ks.AddSecurityGroup(security.SecurityGroupConfig{SecurityGroupID: "rd", SecurityPolicyURI: security.PolicyURIAes128CTR, KeyLifetime: time.Hour}))
	s := startSKS(t, ks)
	static := security.NewKeyRing("static", security.Aes128CTR())
	cfg := securedConfig(pullEndpoint("opc.tcp://127.0.0.1:1"), pullEndpoint(s.url))
	wg := pubsub.WriterGroup("Static", 3, time.Hour)
	wg.SecurityMode, wg.SecurityGroupID, wg.SecurityKeyServices = encrypt, "static", []*ua.EndpointDescription{pullEndpoint(s.url)}
	cfg.Connections[0].WriterGroups = append(cfg.Connections[0].WriterGroups, wg)
	rt, err := pubsub.New(cfg, pubsub.WithKeySource("static", static))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })

	_, err = NewPuller(nil, PullerOptions{Dial: testDialer(t).Dial})
	require.Error(t, err)
	_, err = NewPuller(rt, PullerOptions{})
	require.Error(t, err)

	var mu sync.Mutex
	failures := map[string]int{}
	p, err := NewPuller(rt, PullerOptions{
		Dial: testDialer(t).Dial, Interval: 10 * time.Millisecond,
		Source: Config{MinRetry: 10 * time.Millisecond, MaxRetry: 20 * time.Millisecond},
		OnError: func(g string, _ error) {
			mu.Lock()
			failures[g]++
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 2 }, 20*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"rd", "sg"}, p.SecurityGroups(), "the static group is not the Puller's")
	want, err := ks.GetSecurityKeys("sg", 0, 0)
	require.NoError(t, err)
	got, err := rt.KeySource("sg").CurrentKeys()
	require.NoError(t, err)
	assert.Equal(t, want.Keys[0], append(append(append([]byte{}, got.SigningKey...), got.EncryptingKey...), got.KeyNonce...), "the keys of the SKS")
	assert.Same(t, static, rt.KeySource("static"))

	// A group whose SKS refuses: retried with backoff, reported.
	bad := pubsub.WriterGroup("Unknown", 4, time.Hour)
	bad.SecurityMode, bad.SecurityGroupID, bad.SecurityKeyServices = encrypt, "unknown", []*ua.EndpointDescription{pullEndpoint(s.url)}
	conn := rt.Components()
	var connID pubsub.ComponentID
	for _, c := range conn {
		if c.Kind == pubsub.KindConnection {
			connID = c.ID
		}
	}
	gid, err := rt.AddWriterGroup(connID, bad)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return failures["unknown"] >= 2
	}, 20*time.Second, 10*time.Millisecond)
	// Gone while it is retried, and the group "sg" gone: dropped.
	require.NoError(t, rt.RemoveWriterGroup(gid))
	for _, c := range rt.Components() {
		if c.Kind == pubsub.KindWriterGroup || c.Kind == pubsub.KindReaderGroup {
			if c.Name == "WG" || c.Name == "RG" {
				require.NoError(t, rt.RemoveGroup(c.ID))
			}
		}
	}
	p.Sync()
	assert.Empty(t, p.SecurityGroups())
	assert.Nil(t, rt.KeySource("sg"))
	require.NoError(t, p.Close())
	require.NoError(t, p.Close())
	p.Sync() // after Close: nothing
}

// TestPullerClose: Close cancels a fetch in progress and removes the keys
// it set; a fetch that completes after its group went is not installed.
func TestPullerClose(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	rt, err := pubsub.New(securedConfig(pullEndpoint(s.url)))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	release := make(chan struct{})
	dialed := make(chan struct{}, 4)
	d := testDialer(t)
	p, err := NewPuller(rt, PullerOptions{Dial: func(ctx context.Context, ep *ua.EndpointDescription) (*opcua.Client, error) {
		dialed <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return d.Dial(ctx, ep)
	}, Interval: time.Hour, Source: Config{MinRetry: time.Hour}})
	require.NoError(t, err)
	<-dialed
	require.NoError(t, p.Close())
	assert.Nil(t, rt.KeySource("sg"))

	// install after the fetch was cancelled.
	p2 := &Puller{rt: rt, sources: map[string]*KeySource{}, pending: map[string]*pullFetch{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	src, err := NewKeySource(context.Background(), Config{SecurityGroupID: "sg", Dial: func(ctx context.Context) (*opcua.Client, error) { return d.Dial(ctx, pullEndpoint(s.url)) }})
	require.NoError(t, err)
	p2.install(ctx, "sg", &pullGroup{}, src)
	assert.Nil(t, rt.KeySource("sg"))
	assert.Empty(t, p2.SecurityGroups())
	close(release)
}

// TestPullerRetryCancelled: a fetch waiting for its retry ends when its
// group goes.
func TestPullerRetryCancelled(t *testing.T) {
	rt, err := pubsub.New(securedConfig(pullEndpoint("opc.tcp://127.0.0.1:1")))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	errs := make(chan error, 8)
	p, err := NewPuller(rt, PullerOptions{
		Dial:    func(context.Context, *ua.EndpointDescription) (*opcua.Client, error) { return nil, errors.New("down") },
		OnError: func(_ string, err error) { errs <- err },
		Source:  Config{MinRetry: time.Hour},
	})
	require.NoError(t, err)
	assert.Error(t, <-errs)
	for _, c := range rt.Components() {
		if c.Kind == pubsub.KindConnection {
			require.NoError(t, rt.RemoveConnection(c.ID))
		}
	}
	p.Sync()
	require.NoError(t, p.Close())
}

// TestPullerDefaults: the Interval and the retry bounds of a Puller
// without them.
func TestPullerDefaults(t *testing.T) {
	rt, err := pubsub.New(nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	p, err := NewPuller(rt, PullerOptions{Dial: func(context.Context, *ua.EndpointDescription) (*opcua.Client, error) {
		return nil, errors.New("unused")
	}})
	require.NoError(t, err)
	assert.Equal(t, DefaultPullInterval, p.opts.Interval)
	assert.Equal(t, DefaultMinRetry, p.opts.Source.MinRetry)
	assert.Equal(t, DefaultMaxRetry, p.opts.Source.MaxRetry)
	assert.Empty(t, p.SecurityGroups())
	require.NoError(t, p.Close())
	require.NoError(t, p.Close(), "twice")
}

// blockedPuller is a Puller of the group "sg" whose Dial of the first SKS
// waits for release, and tells of every Dial.
func blockedPuller(t *testing.T, rt *pubsub.PubSub, first string, opts PullerOptions) (p *Puller, dialed chan string, release func()) {
	t.Helper()
	gate := make(chan struct{})
	dialed, release = make(chan string, 64), sync.OnceFunc(func() { close(gate) })
	d := testDialer(t)
	opts.Interval = time.Hour
	opts.Dial = func(ctx context.Context, ep *ua.EndpointDescription) (*opcua.Client, error) {
		dialed <- ep.Server.DiscoveryURLs[0]
		if ep.Server.DiscoveryURLs[0] == first {
			<-gate // also when ctx ends
		}
		return d.Dial(context.WithoutCancel(ctx), ep)
	}
	p, err := NewPuller(rt, opts)
	require.NoError(t, err)
	cleanup.Register(t, func() { release(); _ = p.Close() })
	return p, dialed, release
}

// rawKeys are the keys of a KeySource as an SKS has them.
func rawKeys(t *testing.T, src security.KeySource) []byte {
	t.Helper()
	require.NotNil(t, src)
	k, err := src.CurrentKeys()
	require.NoError(t, err)
	return append(append(append([]byte{}, k.SigningKey...), k.EncryptingKey...), k.KeyNonce...)
}

// TestPullerPendingServicesChanged: the keys are those of the SKS the
// configuration names when they are set: a first fetch that is not done begins
// again with the changed ones, whether the Puller has read the configuration
// meanwhile or not.
func TestPullerPendingServicesChanged(t *testing.T) {
	for _, read := range []bool{true, false} {
		ksA, ksB := newKeyService(t, time.Hour, 1), newKeyService(t, time.Hour, 1)
		a, b := startSKS(t, ksA), startSKS(t, ksB)
		wg := pubsub.WriterGroup("WG", 1, time.Hour)
		wg.SecurityMode, wg.SecurityGroupID = encrypt, "sg"
		rt, err := pubsub.New(pubsub.NewConfiguration(nil, pubsub.AttachWriterGroups(pubsub.UDPConnection("C", "opc.udp://127.0.0.1:4840", uint16(1)), wg)))
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = rt.Close() })
		var defaults atomic.Pointer[[]*ua.EndpointDescription]
		defaults.Store(&[]*ua.EndpointDescription{pullEndpoint(a.url)})
		p, dialed, release := blockedPuller(t, rt, a.url, PullerOptions{
			DefaultSecurityKeyServices: func() []*ua.EndpointDescription { return *defaults.Load() },
		})
		require.Equal(t, a.url, <-dialed)
		p.Sync() // the same: goes on
		require.Empty(t, dialed)
		defaults.Store(&[]*ua.EndpointDescription{pullEndpoint(b.url)})
		if read {
			p.Sync()
			require.Eventually(t, func() bool { return len(dialed) > 0 }, 20*time.Second, time.Millisecond)
			require.Equal(t, b.url, <-dialed)
			require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 1 }, 20*time.Second, time.Millisecond)
		}
		release()
		require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 1 }, 20*time.Second, time.Millisecond)
		want, err := ksB.GetSecurityKeys("sg", 0, 0)
		require.NoError(t, err)
		require.Equal(t, want.Keys[0], rawKeys(t, rt.KeySource("sg")))
		require.NoError(t, p.Close())
		require.Nil(t, rt.KeySource("sg"))
	}
}

// TestPullerPendingKeySourceSet: a KeySource that the application sets stays,
// during the first fetch and after it, when the Puller reads the configuration
// and when it ends.
func TestPullerPendingKeySourceSet(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	own := security.NewKeyRing("sg", security.Aes128CTR())
	for _, read := range []bool{true, false} {
		cfg := securedConfig(pullEndpoint(s.url))
		cfg.Connections[0].ReaderGroups = nil
		rt, err := pubsub.New(cfg)
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = rt.Close() })
		p, dialed, release := blockedPuller(t, rt, s.url, PullerOptions{})
		<-dialed
		rt.SetKeySource("sg", own)
		if read {
			p.Sync()
		}
		release()
		require.Eventually(t, func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			return len(p.pending) == 0
		}, 20*time.Second, time.Millisecond)
		require.NoError(t, p.Close())
		require.Empty(t, p.SecurityGroups())
		require.Same(t, own, rt.KeySource("sg"))

		// Set over that of the Puller.
		rt.SetKeySource("sg", nil)
		p, err = NewPuller(rt, PullerOptions{Dial: testDialer(t).Dial, Interval: time.Hour})
		require.NoError(t, err)
		require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 1 }, 20*time.Second, time.Millisecond)
		rt.SetKeySource("sg", own)
		if read {
			for _, c := range rt.Components() {
				if c.Kind == pubsub.KindConnection {
					require.NoError(t, rt.RemoveConnection(c.ID))
				}
			}
			p.Sync()
			require.Empty(t, p.SecurityGroups())
		}
		require.NoError(t, p.Close())
		require.Same(t, own, rt.KeySource("sg"))
	}
}

// TestPullerConflict: a Puller pulls nothing for a SecurityGroupId whose objects name
// different SKSs with its DefaultSecurityKeyServices, reports it once, and begins when
// they name one.
func TestPullerConflict(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	other := pullEndpoint(s.url)
	other.Server.ApplicationURI = "urn:other"
	group := func(name string, id uint16, services ...*ua.EndpointDescription) *ua.WriterGroupDataType {
		g := pubsub.Secure(pubsub.WriterGroup(name, id, time.Hour), encrypt, "sg")
		g.SecurityKeyServices = services
		return g
	}
	rt, err := pubsub.New(pubsub.NewConfiguration(nil, pubsub.AttachWriterGroups(pubsub.UDPConnection("C", "opc.udp://127.0.0.1:4840", uint16(1)),
		group("explicit", 1, pullEndpoint(s.url)), group("default", 2))))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	errs := make(chan error, 16)
	var defaults atomic.Pointer[ua.EndpointDescription]
	defaults.Store(other)
	p, err := NewPuller(rt, PullerOptions{Dial: testDialer(t).Dial, Interval: time.Hour,
		DefaultSecurityKeyServices: func() []*ua.EndpointDescription { return []*ua.EndpointDescription{defaults.Load()} },
		OnError:                    func(_ string, err error) { errs <- err }})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	var ce *pubsub.ConfigError
	require.ErrorAs(t, <-errs, &ce)
	require.Contains(t, ce.Msg, "urn:other")
	p.Sync()
	require.Empty(t, errs)
	require.Nil(t, rt.KeySource("sg"))

	defaults.Store(pullEndpoint(s.url))
	p.Sync()
	require.Eventually(t, func() bool { return rt.KeySource("sg") != nil }, 20*time.Second, time.Millisecond)
	// The KeySource stays: it is not replaced by one of another SKS.
	have := rt.KeySource("sg")
	defaults.Store(other)
	p.Sync()
	require.Same(t, have, rt.KeySource("sg"))
	require.Empty(t, errs)
}
