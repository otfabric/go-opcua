// SPDX-License-Identifier: MIT

package opcua_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// tokens is the Authorization Service of a test: the source of the tokens of
// a client, "s3cr3t-1", "s3cr3t-2", and so on, and the validator of a server.
type tokens struct {
	mu       sync.Mutex
	n        int
	life     time.Duration // 0: does not expire
	err      error         // what the source fails with
	block    bool          // the source waits for the end of its context
	asked    int
	reject   bool     // the server refuses the tokens
	accepted []string // the tokens the server accepted
	logs     bytes.Buffer
}

const tokenPrefix = "s3cr3t-"

func (ts *tokens) source(ctx context.Context) ([]byte, time.Time, error) {
	ts.mu.Lock()
	ts.asked++
	block := ts.block
	ts.mu.Unlock()
	if block {
		<-ctx.Done()
		return nil, time.Time{}, ctx.Err()
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.err != nil {
		return nil, time.Time{}, ts.err
	}
	ts.n++
	var expires time.Time
	if ts.life > 0 {
		expires = time.Now().Add(ts.life)
	}
	return fmt.Appendf(nil, "%s%d", tokenPrefix, ts.n), expires, nil
}

func (ts *tokens) set(f func()) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	f()
}

func (ts *tokens) serverOptions() []server.Option {
	return []server.Option{
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.AllowUsernameOnNone(),
		server.WithIssuedTokenOwner(func(*ua.IssuedIdentityToken) string { return "alice" }),
		server.WithIssuedTokenValidator(func(tok *ua.IssuedIdentityToken) error {
			ts.mu.Lock()
			defer ts.mu.Unlock()
			if ts.reject {
				return ua.StatusBadIdentityTokenRejected
			}
			ts.accepted = append(ts.accepted, string(tok.TokenData))
			return nil
		}),
	}
}

func (ts *tokens) wait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		return cond()
	}, recoveryTimeout, 5*time.Millisecond, what)
}

// Write takes what the client logs.
func (ts *tokens) Write(b []byte) (int, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.logs.Write(b)
}

func (ts *tokens) logged(s string) bool { return strings.Contains(ts.logs.String(), s) }

// clientOptions are those of a client that gets its tokens from ts. Whatever
// it logs is searched for a token at the end of the test.
func (ts *tokens) clientOptions(t *testing.T, url string) []opcua.Option {
	t.Helper()
	eps, err := opcua.GetEndpoints(context.Background(), url)
	require.NoError(t, err)
	cleanup.Register(t, func() {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		if ts.logged(tokenPrefix) {
			t.Errorf("a token is in the logs of the client:\n%s", ts.logs.String())
		}
	})
	return []opcua.Option{
		opcua.SecurityFromEndpoint(eps[0], ua.UserTokenTypeIssuedToken),
		opcua.AuthIssuedTokenSource(ts.source),
		opcua.WithLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(ts, &slog.HandlerOptions{Level: slog.LevelDebug})})),
	}
}

func readState(t *testing.T, c *opcua.Client) {
	t.Helper()
	_, err := c.ReadValue(context.Background(), ua.NewNumericNodeID(0, id.ServerServerStatusState))
	require.NoError(t, err)
}

// TestIssuedTokenRenewed: a client renews its token before it expires, without
// a reconnect ("Clients should renew the token with ActivateSession before
// the expiration time", Part 4 §7.40.6).
func TestIssuedTokenRenewed(t *testing.T) {
	t.Parallel()
	ts := &tokens{life: 2 * time.Second}
	_, url := newScriptedServer(t, nil, ts.serverOptions()...)
	rec := &recorder{}
	c := connectCovClient(t, url, append(rec.options(), ts.clientOptions(t, url)...)...)
	s := c.Session()
	rec.reset()
	ts.wait(t, "two renewals", func() bool { return len(ts.accepted) >= 3 })
	require.Same(t, s, c.Session())
	readState(t, c)
	states, _ := rec.snapshot()
	require.Empty(t, states, "no reconnect")
	ts.set(func() {
		require.Equal(t, []string{tokenPrefix + "1", tokenPrefix + "2", tokenPrefix + "3"}, ts.accepted[:3])
	})
}

// TestIssuedTokenRenewalRefused: when the server refuses the new token, the
// session goes on and the client tries again.
func TestIssuedTokenRenewalRefused(t *testing.T) {
	t.Parallel()
	ts := &tokens{life: time.Hour}
	_, url := newScriptedServer(t, nil, ts.serverOptions()...)
	rec := &recorder{}
	c := connectCovClient(t, url, append(rec.options(), ts.clientOptions(t, url)...)...)
	s := c.Session()
	rec.reset()
	ts.set(func() { ts.reject = true })
	c.TestingTokenDue()
	ts.wait(t, "the refusal", func() bool { return ts.logged("ActivateSession failed") })
	readState(t, c)
	ts.set(func() { ts.reject = false })
	c.TestingTokenDue()
	ts.wait(t, "the renewal", func() bool { return slices.Equal(ts.accepted, []string{tokenPrefix + "1", tokenPrefix + "3"}) })
	require.Same(t, s, c.Session())
	states, _ := rec.snapshot()
	require.Empty(t, states, "no reconnect")
}

// TestIssuedTokenRenewalNotAnswered: without a response the client does not
// know the nonce of its next ActivateSession; it handles the connection as
// lost, as for a keep-alive.
func TestIssuedTokenRenewalNotAnswered(t *testing.T) {
	t.Parallel()
	ts := &tokens{life: time.Hour}
	proxy := testutil.NewChaosProxy(t, "", 1)
	srv := startScriptedServer(t, nil, append(ts.serverOptions(), server.EndPoint("localhost", proxy.Port()), server.ListenOn("localhost:0"))...)
	proxy.SetBackend(fmt.Sprintf("localhost:%d", srv.Port()))
	url := proxy.EndpointURL()
	rec := &recorder{}
	opts := append(rec.options(), ts.clientOptions(t, url)...)
	c := connectCovClient(t, url, append(opts, opcua.RequestTimeout(2*time.Second), opcua.SessionKeepAlive(0))...)
	rec.reset()
	proxy.SetBlackhole(testutil.ServerToClient, true)
	c.TestingTokenDue()
	ts.wait(t, "the timeout", func() bool { return ts.logged("issued token renewal failed, handling the connection as lost") })
	proxy.DropAll()
	proxy.SetBlackhole(testutil.ServerToClient, false)
	rec.waitRecovered(t, c)
	readState(t, c)
}

// TestIssuedTokenReconnect: each reconnect has a token of its own. A source
// that fails, or does not return, costs the client neither its session nor
// the reconnect.
func TestIssuedTokenReconnect(t *testing.T) {
	t.Parallel()
	ts := &tokens{life: time.Hour}
	proxy := testutil.NewChaosProxy(t, "", 1)
	srv := startScriptedServer(t, nil, append(ts.serverOptions(), server.EndPoint("localhost", proxy.Port()), server.ListenOn("localhost:0"))...)
	proxy.SetBackend(fmt.Sprintf("localhost:%d", srv.Port()))
	url := proxy.EndpointURL()
	rec := &recorder{}
	opts := append(rec.options(), ts.clientOptions(t, url)...)
	c := connectCovClient(t, url, append(opts, opcua.RequestTimeout(5*time.Second), opcua.SessionKeepAlive(0))...)
	s := c.Session()

	// The session is restored.
	rec.reset()
	var asked int
	ts.set(func() { ts.err, asked = errors.New(tokenPrefix+"in the error"), ts.asked })
	proxy.DropAll()
	ts.wait(t, "the source is asked again", func() bool { return ts.asked >= asked+3 })
	require.Equal(t, opcua.Reconnecting, c.State())
	ts.set(func() { ts.err = nil })
	rec.waitRecovered(t, c)
	require.Same(t, s, c.Session())
	require.Equal(t, tokenPrefix+"2", c.TestingSessionToken())
	readState(t, c)

	// A new session, when the server has lost it.
	rec.reset()
	ts.set(func() { ts.err, asked = errors.New(tokenPrefix+"in the error"), ts.asked })
	c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid)
	ts.wait(t, "the source is asked again", func() bool { return ts.asked >= asked+3 })
	ts.set(func() { ts.err = nil })
	rec.waitRecovered(t, c)
	require.NotSame(t, s, c.Session())
	require.Equal(t, tokenPrefix+"3", c.TestingSessionToken())
	readState(t, c)

	// Close does not wait for the source.
	rec.reset()
	ts.set(func() { ts.block, asked = true, ts.asked })
	proxy.DropAll()
	ts.wait(t, "the source is asked", func() bool { return ts.asked > asked })
	begin := time.Now()
	require.NoError(t, c.Close(context.Background()))
	require.Less(t, time.Since(begin), 4*time.Second)
}

// TestIssuedTokenClose: Close ends a renewal and a Connect that wait for the
// source.
func TestIssuedTokenClose(t *testing.T) {
	t.Parallel()
	ts := &tokens{life: time.Hour}
	_, url := newScriptedServer(t, nil, ts.serverOptions()...)
	c := connectCovClient(t, url, ts.clientOptions(t, url)...)
	ts.set(func() { ts.block = true })
	c.TestingTokenDue()
	ts.wait(t, "the source is asked", func() bool { return ts.asked == 2 })
	begin := time.Now()
	require.NoError(t, c.Close(context.Background()))
	require.Less(t, time.Since(begin), 20*time.Second)

	c = newCovClient(t, url, ts.clientOptions(t, url)...)
	done := make(chan error, 1)
	go func() { done <- c.Connect(context.Background()) }()
	ts.wait(t, "the source is asked", func() bool { return ts.asked == 3 })
	require.NoError(t, c.Close(context.Background()))
	require.ErrorIs(t, <-done, context.Canceled)
}

// TestIssuedTokenSourceFails: the error of the source fails Connect and
// ActivateSession. It is in the chain of the error, its text is not.
func TestIssuedTokenSourceFails(t *testing.T) {
	t.Parallel()
	ts := &tokens{}
	_, url := newScriptedServer(t, nil, ts.serverOptions()...)
	cause := errors.New(tokenPrefix + "in the error")
	ts.set(func() { ts.err = cause })
	c := newCovClient(t, url, ts.clientOptions(t, url)...)
	err := c.Connect(context.Background())
	require.ErrorIs(t, err, cause)
	require.NotContains(t, err.Error(), tokenPrefix)
	require.Equal(t, opcua.Closed, c.State())

	ts.set(func() { ts.err = nil })
	c = connectCovClient(t, url, ts.clientOptions(t, url)...)
	ctx := context.Background()
	require.NoError(t, c.ActivateSession(ctx, c.Session()))
	require.Equal(t, tokenPrefix+"2", c.TestingSessionToken())
	ts.set(func() { ts.err = cause })
	require.ErrorIs(t, c.ActivateSession(ctx, c.Session()), cause)
	readState(t, c)

	// A session with a configuration of the application has its token.
	s, err := c.CreateSession(ctx, &uasc.SessionConfig{
		SessionTimeout:    time.Minute,
		ClientDescription: c.TestingSessionConfig().ClientDescription,
		UserIdentityToken: &ua.IssuedIdentityToken{PolicyID: c.TestingPolicyID(), TokenData: []byte("own")},
	})
	require.NoError(t, err)
	require.NoError(t, c.ActivateSession(ctx, s))
	ts.set(func() { require.Equal(t, []string{tokenPrefix + "1", tokenPrefix + "2", "own"}, ts.accepted) })
}
