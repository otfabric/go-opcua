// SPDX-License-Identifier: MIT

package opcua

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// secretToken is a token that must not be in a log or the text of an error.
const secretToken = "s3cr3t-token"

func TestAuthIssuedTokenSourceOption(t *testing.T) {
	t.Parallel()
	source := func(context.Context) ([]byte, time.Time, error) { return []byte(secretToken), time.Time{}, nil }

	_, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), AuthIssuedTokenSource(nil))
	require.ErrorContains(t, err, "AuthIssuedTokenSource: no source")

	cfg, err := ApplyConfig(AuthPolicyID("jwt"), AuthIssuedTokenSource(source))
	require.NoError(t, err)
	require.Equal(t, &ua.IssuedIdentityToken{PolicyID: "jwt"}, cfg.session.UserIdentityToken)
	require.NotNil(t, cfg.tokenSource)

	// The last of the two options applies.
	cfg, err = ApplyConfig(AuthIssuedToken([]byte("a")), AuthIssuedTokenSource(source))
	require.NoError(t, err)
	require.Equal(t, &ua.IssuedIdentityToken{}, cfg.session.UserIdentityToken)
	require.NotNil(t, cfg.tokenSource)
	cfg, err = ApplyConfig(AuthIssuedTokenSource(source), AuthIssuedToken([]byte("a")))
	require.NoError(t, err)
	require.Equal(t, &ua.IssuedIdentityToken{TokenData: []byte("a")}, cfg.session.UserIdentityToken)
	require.Nil(t, cfg.tokenSource)

	// Another kind of token stays.
	cfg, err = ApplyConfig(AuthUsername("user", "pass"), AuthIssuedTokenSource(source))
	require.NoError(t, err)
	require.IsType(t, &ua.UserNameIdentityToken{}, cfg.session.UserIdentityToken)
	require.Nil(t, cfg.tokenSource)
}

func TestTokenSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	expires := time.Now().Add(time.Hour)
	buf := []byte("first")
	src := newTokenSource(func(context.Context) ([]byte, time.Time, error) { return buf, expires, nil })
	tok, err := src.token(ctx)
	require.NoError(t, err)
	copy(buf, "other")
	require.Equal(t, &issuedToken{data: []byte("first"), expires: expires.Round(0)}, tok, "the token is the client's own")

	// The error of the source is in the chain of the error, its text is not.
	cause := errors.New("response was: " + secretToken)
	src = newTokenSource(func(context.Context) ([]byte, time.Time, error) { return nil, time.Time{}, cause })
	_, err = src.token(ctx)
	require.ErrorIs(t, err, cause)
	require.EqualError(t, err, "opcua: the issued token source returned no token")

	src = newTokenSource(func(context.Context) ([]byte, time.Time, error) { return nil, time.Time{}, nil })
	_, err = src.token(ctx)
	require.ErrorIs(t, err, errNoIssuedToken)
}

// TestTokenSourceBlocks: a source that does not return holds up the next call
// and nobody who waits for it.
func TestTokenSourceBlocks(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	release := make(chan struct{})
	src := newTokenSource(func(context.Context) ([]byte, time.Time, error) {
		calls.Add(1)
		<-release
		return []byte("late"), time.Time{}, nil
	})
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		_, err := src.token(ctx)
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded)
	}
	require.LessOrEqual(t, calls.Load(), int32(1), "one call at a time")
	close(release)
	tok, err := src.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "late", string(tok.data))
}

func TestTokenRenewalTimes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	at := func(left time.Duration) time.Duration {
		return newTokenRenewal(&issuedToken{expires: now.Add(left)}, now).at.Sub(now)
	}
	require.True(t, newTokenRenewal(&issuedToken{}, now).at.IsZero(), "a token without an expiration is not renewed")
	require.Equal(t, 45*time.Minute, at(time.Hour))
	require.Equal(t, 3*time.Second, at(4*time.Second))
	require.Equal(t, maxTokenRetry, at(0), "expired already")
	require.Equal(t, maxTokenRetry, at(-time.Hour))

	retry := func(left time.Duration) time.Duration {
		r := &tokenRenewal{token: &issuedToken{expires: now.Add(left)}}
		return r.retry(now).at.Sub(now)
	}
	require.Equal(t, maxTokenRetry, retry(time.Hour))
	require.Equal(t, 10*time.Second, retry(40*time.Second))
	require.Equal(t, minTokenRetry, retry(time.Second))
	require.Equal(t, maxTokenRetry, retry(-time.Second))
}

// renewalClient is a Connected client without a SecureChannel whose session
// was activated with a token of source, and what it logs.
func renewalClient(t *testing.T, source IssuedTokenSource) (*Client, *bytes.Buffer) {
	t.Helper()
	logs := &bytes.Buffer{}
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), AuthIssuedTokenSource(source),
		WithLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})})))
	require.NoError(t, err)
	s := keepAliveTestSession(time.Hour)
	s.cfg, s.tokenSource = c.cfg.session, c.tokenSourceOf(c.cfg.session)
	c.setSession(s)
	c.atomicState.Store(Connected)
	tok, err := c.sessionToken(context.Background(), s.tokenSource)
	require.NoError(t, err)
	s.renewal.Store(newTokenRenewal(tok, time.Now()))
	return c, logs
}

// TestTokenRenewalClock runs the renewal on a fake clock: the client asks for
// a new token when three quarters of the lifetime are over and, after a
// failure, again and again, also after the expiration.
func TestTokenRenewalClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var mu sync.Mutex
		var all []time.Duration
		times := func() []time.Duration {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(all)
		}
		c, logs := renewalClient(t, func(context.Context) ([]byte, time.Time, error) {
			mu.Lock()
			defer mu.Unlock()
			all = append(all, time.Since(start))
			if len(all) > 1 {
				return nil, time.Time{}, errors.New(secretToken)
			}
			return []byte(secretToken), start.Add(100 * time.Second), nil
		})
		stop := c.startTokenRenewal(context.Background())
		time.Sleep(74 * time.Second)
		synctest.Wait()
		require.Len(t, times(), 1)
		time.Sleep(90 * time.Second)
		synctest.Wait()
		stop()
		synctest.Wait()
		asked := times()
		n := len(asked)
		require.Greater(t, n, 5)
		require.Equal(t, 75*time.Second, asked[1])
		require.Greater(t, asked[n-1], 100*time.Second)
		for i := 2; i < n; i++ {
			wait := asked[i] - asked[i-1]
			require.GreaterOrEqual(t, wait, minTokenRetry)
			require.LessOrEqual(t, wait, maxTokenRetry+tokenRenewalPoll)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		require.Len(t, times(), n, "stopped")
		require.Contains(t, logs.String(), "the token source failed")
		require.NotContains(t, logs.String(), secretToken)
	})
}

func TestTokenRenewalOff(t *testing.T) {
	t.Parallel()
	newNotifyTestClient(t).startTokenRenewal(context.Background())()
}

// TestTokenRenewalStep covers when a step renews a token and what it makes of
// the outcome, without a server.
func TestTokenRenewalStep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		var during func()
		token, expires := []byte(secretToken), time.Now().Add(time.Hour)
		var calls int
		c, logs := renewalClient(t, func(context.Context) ([]byte, time.Time, error) {
			calls++
			if during != nil {
				during()
			}
			return token, expires, nil
		})
		s := c.Session()
		due := func() *tokenRenewal {
			r := &tokenRenewal{token: s.renewal.Load().token, at: time.Now().Round(0)}
			s.renewal.Store(r)
			return r
		}
		step := func(wantCalls int) {
			t.Helper()
			calls = 0
			require.Equal(t, tokenRenewalPoll, c.tokenRenewalStep(ctx))
			synctest.Wait()
			require.Equal(t, wantCalls, calls)
		}

		// not due yet
		step(0)
		s.renewal.Store(&tokenRenewal{at: time.Now().Add(time.Millisecond)})
		require.Equal(t, time.Millisecond, c.tokenRenewalStep(ctx))
		s.renewal.Store(newTokenRenewal(&issuedToken{data: token, expires: expires.Round(0)}, time.Now()))

		// no session, not Connected, a session of another configuration, a
		// token that does not expire
		due()
		c.setSession(nil)
		step(0)
		c.setSession(s)
		c.atomicState.Store(Reconnecting)
		step(0)
		c.atomicState.Store(Connected)
		c.setSession(keepAliveTestSession(time.Hour))
		step(0)
		c.setSession(s)
		r := s.renewal.Load()
		s.renewal.Store(newTokenRenewal(&issuedToken{}, time.Now()))
		step(0)
		s.renewal.Store(r)

		// the same token
		r = due()
		step(1)
		require.Equal(t, r.token, s.renewal.Load().token)
		require.Equal(t, maxTokenRetry, time.Until(s.renewal.Load().at))
		require.Contains(t, logs.String(), "has no new one")

		// a new token, but ActivateSession fails
		token = []byte(secretToken + "-2")
		r = due()
		step(1)
		require.Equal(t, r.token, s.renewal.Load().token, "the session has its token still")
		require.Contains(t, logs.String(), "ActivateSession failed")

		// the client reconnects, or gets another session, while it waits
		during = func() { c.atomicState.Store(Reconnecting) }
		due()
		step(1)
		c.atomicState.Store(Connected)
		during = func() { c.setSession(nil) }
		due()
		step(1)
		c.setSession(s)

		// the session was activated with another token meanwhile
		activated := newTokenRenewal(&issuedToken{data: []byte("other"), expires: expires}, time.Now())
		during = func() { s.renewal.Store(activated) }
		due()
		step(1)
		require.Same(t, activated, s.renewal.Load())

		// stopped
		stopped, cancel := context.WithCancel(ctx)
		during = cancel
		due()
		n := logs.Len()
		c.tokenRenewalStep(stopped)
		require.Equal(t, n, logs.Len())

		synctest.Wait()
		require.NotContains(t, logs.String(), secretToken)
	})
}

// TestSessionTokenOfApplication: a session with a configuration of the
// application has the token of that.
func TestSessionTokenOfApplication(t *testing.T) {
	t.Parallel()
	c, _ := renewalClient(t, func(context.Context) ([]byte, time.Time, error) { return []byte("x"), time.Time{}, nil })
	require.Nil(t, c.tokenSourceOf(&uasc.SessionConfig{}))
	tok, err := c.backgroundToken(context.Background(), nil)
	require.NoError(t, err)
	require.Nil(t, tok)
}
