// SPDX-License-Identifier: MIT

package opcua_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// activations is a server.SessionObserver that records the identities of the
// sessions.
type activations struct {
	server.BaseSessionObserver
	mu   sync.Mutex
	list []server.SessionInfo
}

func (a *activations) OnSessionActivated(s server.SessionInfo) {
	a.mu.Lock()
	a.list = append(a.list, s)
	a.mu.Unlock()
}

// last is the identity and the session of the last activation.
func (a *activations) last() (identity string, session *ua.NodeID, n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.list[len(a.list)-1]
	return fmt.Sprintf("%s %s", s.IdentityType, s.User), s.ID, len(a.list)
}

// atLeast is last once n activations were reported: the SessionObserver is
// told after the activation.
func (a *activations) atLeast(t *testing.T, n int) (identity string, session *ua.NodeID, count int) {
	t.Helper()
	require.Eventually(t, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return len(a.list) >= n
	}, 10*time.Second, time.Millisecond, "%d activations", n)
	return a.last()
}

// until waits for a last activation for which ok holds, and returns it.
func (a *activations) until(t *testing.T, ok func(identity string, session *ua.NodeID) bool) (identity string, session *ua.NodeID) {
	t.Helper()
	require.Eventually(t, func() bool {
		a.mu.Lock()
		empty := len(a.list) == 0
		a.mu.Unlock()
		if empty {
			return false
		}
		identity, session, _ = a.last()
		return ok(identity, session)
	}, 10*time.Second, time.Millisecond)
	return identity, session
}

// is is an until of the identity want.
func is(want string) func(string, *ua.NodeID) bool {
	return func(identity string, _ *ua.NodeID) bool { return identity == want }
}

// impersonateUser is the validator of the servers of these tests.
func impersonateUser(user, pass string) error {
	if pass == "secret-"+user {
		return nil
	}
	return ua.StatusBadUserAccessDenied
}

// impersonateServer starts a server with every kind of identity, on a secure
// endpoint, behind proxy.
func impersonateServer(t *testing.T, proxy *testutil.ChaosProxy, extra ...server.Option) (*testpki.PKI, *activations, *ua.EndpointDescription) {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	seen := &activations{}
	srv := startScriptedServer(t, nil, append([]server.Option{
		server.EndPoint("localhost", proxy.Port()), server.ListenOn("localhost:0"),
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.EnableAuthMode(ua.UserTokenTypeCertificate),
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.WithUsernameValidator(impersonateUser),
		server.WithX509UserValidator(func(der []byte) error {
			if bytes.Equal(der, p.UserCert) {
				return nil
			}
			return ua.StatusBadIdentityTokenRejected
		}),
		server.WithIssuedTokenOwner(func(*ua.IssuedIdentityToken) string { return "carol" }),
		server.WithIssuedTokenValidator(func(tok *ua.IssuedIdentityToken) error {
			if bytes.HasPrefix(tok.TokenData, []byte(tokenPrefix)) {
				return nil
			}
			return ua.StatusBadIdentityTokenRejected
		}),
		server.WithSessionObserver(seen),
	}, extra...)...)
	proxy.SetBackend(fmt.Sprintf("localhost:%d", srv.Port()))
	eps, err := opcua.GetEndpoints(context.Background(), proxy.EndpointURL())
	require.NoError(t, err)
	for _, ep := range eps {
		if ep.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 {
			return p, seen, ep
		}
	}
	t.Fatal("no Basic256Sha256 endpoint")
	return nil, nil, nil
}

func impersonateOptions(p *testpki.PKI, ep *ua.EndpointDescription, auth ua.UserTokenType, opts ...opcua.Option) []opcua.Option {
	return append([]opcua.Option{
		opcua.SecurityFromEndpoint(ep, auth),
		opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
		opcua.InsecureSkipVerify(),
	}, opts...)
}

// TestImpersonate changes the identity of a session to every kind and back
// (Part 4 §5.7.3.1): the session and its subscriptions stay, and a refused
// identity leaves the one it has.
func TestImpersonate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, "", 1)
	p, seen, ep := impersonateServer(t, proxy)
	rec := &recorder{}
	c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeAnonymous, rec.options()...)...)
	s, subID := c.Session(), subscribe(t, c)
	rec.reset()

	steps := []struct {
		auth []opcua.Option
		want string
		err  error
	}{
		{[]opcua.Option{opcua.AuthUsername("alice", "secret-alice")}, "UserTokenTypeUserName alice", nil},
		{[]opcua.Option{opcua.AuthUsername("bob", "wrong")}, "", ua.StatusBadUserAccessDenied},
		{[]opcua.Option{opcua.AuthUsername("bob", "secret-bob")}, "UserTokenTypeUserName bob", nil},
		{[]opcua.Option{opcua.AuthCertificate(p.UserCert), opcua.AuthPrivateKey(p.ClientKey)}, "", ua.StatusBadUserSignatureInvalid},
		{[]opcua.Option{opcua.AuthCertificate(p.UserCert), opcua.AuthPrivateKey(p.UserKey)}, "UserTokenTypeCertificate CN=conformance user", nil},
		{[]opcua.Option{opcua.AuthIssuedToken([]byte("other"))}, "", ua.StatusBadIdentityTokenRejected},
		{[]opcua.Option{opcua.AuthPolicyID("issuedtoken_basic256sha256"), opcua.AuthIssuedToken([]byte(tokenPrefix))}, "UserTokenTypeIssuedToken ", nil},
		{[]opcua.Option{opcua.AuthAnonymous()}, "UserTokenTypeAnonymous ", nil},
	}
	before, sessionID, n := seen.atLeast(t, 1)
	for _, step := range steps {
		err := c.Impersonate(ctx, step.auth...)
		if step.err != nil {
			require.ErrorIs(t, err, step.err)
			step.want = before
		} else {
			require.NoError(t, err)
			n++
		}
		got, id, count := seen.atLeast(t, n)
		require.Equal(t, n, count)
		require.Contains(t, got, step.want)
		require.Equal(t, sessionID, id)
		require.Same(t, s, c.Session())
		readState(t, c)
		before = got
		// The identity the client activates is the one the session has.
		require.NoError(t, c.ActivateSession(ctx, s))
		n++
		got, _, count = seen.atLeast(t, n)
		require.Equal(t, n, count)
		require.Equal(t, before, got)
	}
	states, events := rec.snapshot()
	require.Empty(t, states, "no reconnect")
	require.Empty(t, events)
	require.Contains(t, c.SubscriptionIDs(), subID)
}

// TestImpersonateReconnect: a reconnect activates the session, or a new one,
// with the identity of Impersonate, also more than once.
func TestImpersonateReconnect(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, "", 1)
	p, seen, ep := impersonateServer(t, proxy)
	rec := &recorder{}
	c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeUserName,
		append(rec.options(), opcua.AuthUsername("alice", "secret-alice"))...)...)
	s := c.Session()
	require.NoError(t, c.Impersonate(ctx, opcua.AuthUsername("bob", "secret-bob")))

	rec.reset()
	proxy.DropAll()
	rec.waitRecovered(t, c)
	_, first := seen.until(t, is("UserTokenTypeUserName bob"))
	require.Same(t, s, c.Session())

	// The server lost the session.
	previous := first
	for range 2 {
		rec.reset()
		c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid)
		rec.waitRecovered(t, c)
		_, next := seen.until(t, func(identity string, id *ua.NodeID) bool {
			return identity == "UserTokenTypeUserName bob" && !id.Equal(previous)
		})
		require.Equal(t, s.SessionID(), first)
		previous = next
	}

	// An identity of an issued token source, in a new session too.
	ts := &tokens{}
	require.NoError(t, c.Impersonate(ctx, opcua.AuthIssuedTokenSource(ts.source)))
	rec.reset()
	c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid)
	rec.waitRecovered(t, c)
	seen.until(t, is("UserTokenTypeIssuedToken "))
	ts.wait(t, "a token for the new session", func() bool { return ts.n == 2 })

	// A session of the application has the identity of its configuration.
	s2, err := c.CreateSession(ctx, c.TestingSessionConfig())
	require.NoError(t, err)
	require.NoError(t, c.ActivateSession(ctx, s2))
	seen.until(t, is("UserTokenTypeUserName alice"))
	rec.reset()
	c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid)
	rec.waitRecovered(t, c)
	seen.until(t, is("UserTokenTypeUserName alice"))
}

// TestImpersonateNotAnswered: without a response the client does not know the
// identity of the session and goes back to the one it had.
func TestImpersonateNotAnswered(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		dir      testutil.Direction // what is lost
		cancel   bool
		recreate bool
	}{
		{"request lost", testutil.ClientToServer, false, false},
		{"response lost", testutil.ServerToClient, false, true},
		{"context ends", testutil.ServerToClient, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			proxy := testutil.NewChaosProxy(t, "", 1)
			p, seen, ep := impersonateServer(t, proxy)
			rec := &recorder{}
			c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeUserName,
				append(rec.options(), opcua.AuthUsername("alice", "secret-alice"),
					opcua.RequestTimeout(2*time.Second), opcua.SessionKeepAlive(0))...)...)
			s := c.Session()
			rec.reset()
			proxy.SetBlackhole(tc.dir, true)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := error(ua.StatusBadTimeout)
			if tc.cancel {
				want = context.Canceled
				_, _, n := seen.atLeast(t, 1)
				go func() {
					defer cancel()
					for i := 0; i < 1000; i++ {
						if _, _, now := seen.last(); now > n {
							return
						}
						time.Sleep(5 * time.Millisecond)
					}
				}()
			}
			require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthUsername("bob", "secret-bob")), want)
			proxy.DropAll()
			proxy.SetBlackhole(tc.dir, false)
			rec.waitRecovered(t, c)
			got, _ := seen.until(t, is("UserTokenTypeUserName alice"))
			require.Equal(t, "UserTokenTypeUserName alice", got)
			require.Equal(t, tc.recreate, s != c.Session())
			readState(t, c)
			require.NoError(t, c.Impersonate(context.Background(), opcua.AuthUsername("bob", "secret-bob")))
		})
	}
}

// TestImpersonateResponses: a response the client cannot use leaves it without
// the identity of the session; one that refuses the identity does not.
func TestImpersonateResponses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		res  func(ua.Request) ua.Response
		lost bool
	}{
		{"fault", func(r ua.Request) ua.Response { return &ua.ServiceFault{ResponseHeader: okHeader(r)} }, false},
		{"bad response", func(r ua.Request) ua.Response {
			return &ua.ActivateSessionResponse{ResponseHeader: okHeader(r), ServerNonce: make([]byte, 32)}
		}, false},
		{"other response", func(r ua.Request) ua.Response { return &ua.ReadResponse{ResponseHeader: okHeader(r)} }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var first sync.Once
			_, url := newScriptedServer(t, map[uint16]server.Handler{
				id.ActivateSessionRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
					var res ua.Response
					first.Do(func() {
						res = &ua.ActivateSessionResponse{ResponseHeader: okHeader(r), ServerNonce: make([]byte, 32)}
					})
					if res == nil {
						res = tc.res(r)
						if !tc.lost {
							res.Header().ServiceResult = ua.StatusBadIdentityTokenInvalid
						}
					}
					return res, nil
				},
			})
			var states recorder
			c := connectCovClient(t, url, append(states.options(), opcua.AutoReconnect(false), opcua.SkipNamespaceUpdate())...)
			err := c.Impersonate(context.Background(), opcua.AuthAnonymous())
			if !tc.lost {
				require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)
				require.Equal(t, opcua.Connected, c.State())
				return
			}
			var invalid *opcua.InvalidResponseTypeError
			require.ErrorAs(t, err, &invalid)
			require.Eventually(t, func() bool { return c.State() == opcua.Closed }, recoveryTimeout, 5*time.Millisecond)
		})
	}
}

// TestImpersonateRenewal: the token of a source that Impersonate brings is
// renewed, and no longer when the session has another identity.
func TestImpersonateRenewal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, "", 1)
	p, seen, ep := impersonateServer(t, proxy)
	c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeAnonymous)...)
	ts := &tokens{life: 2 * time.Second}
	require.NoError(t, c.Impersonate(ctx, opcua.AuthIssuedTokenSource(ts.source)))
	ts.wait(t, "two renewals", func() bool { return ts.n >= 3 })
	require.Equal(t, opcua.Connected, c.State())

	require.NoError(t, c.Impersonate(ctx, opcua.AuthUsername("alice", "secret-alice")))
	var n int
	ts.set(func() { n = ts.n })
	time.Sleep(2500 * time.Millisecond)
	require.False(t, c.TestingRenewToken())
	ts.set(func() { require.Equal(t, n, ts.n) })
	got, _, _ := seen.last()
	require.Equal(t, "UserTokenTypeUserName alice", got)
}

// TestImpersonateSourceFails: a source that fails changes nothing.
func TestImpersonateSourceFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, "", 1)
	p, seen, ep := impersonateServer(t, proxy)
	c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeAnonymous)...)
	_, _, n := seen.atLeast(t, 1)
	failure := errors.New("no token")
	ts := &tokens{err: failure}
	require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthIssuedTokenSource(ts.source)), failure)
	_, _, count := seen.last()
	require.Equal(t, n, count)
	readState(t, c)
}

// TestImpersonateConcurrent: calls at the same time, and activations, one
// after the other.
func TestImpersonateConcurrent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, "", 1)
	p, _, ep := impersonateServer(t, proxy)
	c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeAnonymous)...)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch {
			case i%4 == 3:
				errs[i] = c.ActivateSession(ctx, c.Session())
			case i%2 == 0:
				errs[i] = c.Impersonate(ctx, opcua.AuthUsername("alice", "secret-alice"))
			default:
				errs[i] = c.Impersonate(ctx, opcua.AuthCertificate(p.UserCert), opcua.AuthPrivateKeySigner(p.UserKey))
			}
		}()
	}
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err, i)
	}
	readState(t, c)
}

// TestImpersonateErrors: what does not get to the server.
func TestImpersonateErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := testpki.Get()
	require.NoError(t, err)
	seen := &activations{}
	_, url := newScriptedServer(t, nil, server.WithSessionObserver(seen))
	c := newCovClient(t, url)
	require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthAnonymous()), ua.StatusBadServerNotConnected)
	require.NoError(t, c.Dial(ctx))
	require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthAnonymous()), ua.StatusBadSessionIDInvalid)
	s, err := c.CreateSession(ctx, c.TestingSessionConfig())
	require.NoError(t, err)
	require.NoError(t, c.ActivateSession(ctx, s))
	_, _, n := seen.atLeast(t, 1)

	require.ErrorContains(t, c.Impersonate(ctx), "no identity")
	require.ErrorContains(t, c.Impersonate(ctx, opcua.AuthPolicyID("x")), "no identity")
	require.ErrorContains(t, c.Impersonate(ctx, opcua.AuthAnonymous(), opcua.SessionName("other")), "not about the identity")
	require.ErrorContains(t, c.Impersonate(ctx, opcua.AuthAnonymous(), opcua.AutoReconnect(false)), "not about the identity")
	require.ErrorContains(t, c.Impersonate(ctx, opcua.AuthCertificate(p.UserCert)), "without a private key")
	require.Error(t, c.Impersonate(ctx, opcua.AuthIssuedTokenSource(nil)))
	require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthUsername("alice", "x")), ua.StatusBadIdentityTokenRejected)
	require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthCertificate(p.UserCert), opcua.AuthPrivateKey(p.UserKey)), ua.StatusBadIdentityTokenRejected)
	require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthPolicyID("other"), opcua.AuthAnonymous()), ua.StatusBadIdentityTokenRejected)
	_, _, count := seen.last()
	require.Equal(t, n, count)
	require.NoError(t, c.Impersonate(ctx, opcua.AuthAnonymous()))
}

// TestImpersonateDuringActivation: an activation that waited for a token of
// the identity the session had is made with the one it has by then, also
// during a reconnect.
func TestImpersonateDuringActivation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, "", 1)
	p, seen, ep := impersonateServer(t, proxy)
	rec := &recorder{}
	var (
		mu     sync.Mutex
		asked  chan struct{} // not nil: the source waits
		answer chan struct{}
	)
	source := func(context.Context) ([]byte, time.Time, error) {
		mu.Lock()
		a, r := asked, answer
		asked = nil
		mu.Unlock()
		if a != nil {
			close(a)
			<-r
		}
		return []byte(tokenPrefix), time.Time{}, nil
	}
	hold := func() (chan struct{}, chan struct{}) {
		mu.Lock()
		defer mu.Unlock()
		asked, answer = make(chan struct{}), make(chan struct{})
		return asked, answer
	}
	c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeIssuedToken,
		append(rec.options(), opcua.AuthIssuedTokenSource(source))...)...)
	s := c.Session()

	a, r := hold()
	done := make(chan error, 1)
	go func() { done <- c.ActivateSession(ctx, s) }()
	<-a
	require.NoError(t, c.Impersonate(ctx, opcua.AuthUsername("carol", "secret-carol")))
	close(r)
	require.NoError(t, <-done)
	got, _ := seen.until(t, is("UserTokenTypeUserName carol"))
	require.Equal(t, "UserTokenTypeUserName carol", got)

	// Both tokens have the same owner, so the server lets the session move to
	// the new channel with either.
	require.NoError(t, c.Impersonate(ctx, opcua.AuthIssuedTokenSource(source)))
	rec.reset()
	a, r = hold()
	proxy.DropAll()
	<-a
	require.NoError(t, c.Impersonate(ctx, opcua.AuthIssuedToken([]byte(tokenPrefix+"fixed"))))
	close(r)
	rec.waitRecovered(t, c)
	require.Same(t, s, c.Session())
	seen.until(t, is("UserTokenTypeIssuedToken "))
	require.False(t, c.TestingRenewToken(), "the token has no source")
}

// TestImpersonateSessionLeft: the client has left the session by the time of
// the response.
func TestImpersonateSessionLeft(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, "", 1)
	asked, answer := make(chan struct{}), make(chan struct{})
	p, seen, ep := impersonateServer(t, proxy, server.WithUsernameValidator(func(user, pass string) error {
		if user == "bob" {
			close(asked)
			<-answer
		}
		return impersonateUser(user, pass)
	}))
	c := connectCovClient(t, proxy.EndpointURL(), impersonateOptions(p, ep, ua.UserTokenTypeUserName,
		opcua.AuthUsername("alice", "secret-alice"))...)
	done := make(chan error, 1)
	go func() { done <- c.Impersonate(ctx, opcua.AuthUsername("bob", "secret-bob")) }()
	<-asked
	s, err := c.DetachSession(ctx)
	require.NoError(t, err)
	close(answer)
	require.ErrorContains(t, <-done, "left the session")
	require.Equal(t, opcua.Connected, c.State())
	require.NoError(t, c.ActivateSession(ctx, s))
	got, _ := seen.until(t, is("UserTokenTypeUserName alice"))
	require.Equal(t, "UserTokenTypeUserName alice", got)
}

// TestImpersonateEphemeralKey: an identity that needs an ephemeral key of the
// server that the client has none of (Part 6 §6.8.2) changes nothing when the
// session cannot be activated for one.
func TestImpersonateEphemeralKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := testpki.Get()
	require.NoError(t, err)
	ecc := p.ECC
	ts, seen := &tokens{}, &activations{}
	_, url := newScriptedServer(t, nil, append(ts.serverOptions(),
		server.ApplicationIdentity(ecc.Server[testpki.CurveP256].Cert, ecc.Server[testpki.CurveP256].Key),
		server.EnableSecurity("ECC_nistP256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(impersonateUser),
		server.WithSessionObserver(seen))...)
	eps, err := opcua.GetEndpoints(ctx, url)
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	for _, e := range eps {
		if e.SecurityPolicyURI == ua.SecurityPolicyURIECCNistP256 {
			ep = e
		}
	}
	require.NotNil(t, ep)
	client := ecc.Client[testpki.CurveP256]
	c := connectCovClient(t, url, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(client.Cert), opcua.PrivateKeySigner(client.Key), opcua.InsecureSkipVerify())

	require.NoError(t, c.Impersonate(ctx, opcua.AuthIssuedTokenSource(ts.source)))
	_, _, n := seen.atLeast(t, 3)
	require.Equal(t, 3, n)
	alice := func() error { return c.Impersonate(ctx, opcua.AuthUsername("alice", "secret-alice")) }
	failure := errors.New("no token")
	c.TestingDropEphemeralKey()
	ts.set(func() { ts.err = failure })
	require.ErrorIs(t, alice(), failure)
	ts.set(func() { ts.err = nil })
	// The activation for the key has a secret itself.
	require.ErrorContains(t, alice(), "no ephemeral key for the new identity")
	// An activation in progress, which brings the next key, is waited for
	// as long as the context allows.
	release := c.TestingHoldActivation()
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	require.ErrorIs(t, c.Impersonate(short, opcua.AuthUsername("alice", "secret-alice")), context.DeadlineExceeded)
	cancel()
	release()
	got, _, count := seen.last()
	require.Equal(t, "UserTokenTypeIssuedToken ", got)
	require.Equal(t, n, count)
	require.Equal(t, opcua.Connected, c.State())
	readState(t, c)
}
