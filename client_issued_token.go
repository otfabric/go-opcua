// SPDX-License-Identifier: MIT

package opcua

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// Issued tokens that expire (AuthIssuedTokenSource).
//
// "IssuedIdentityTokens have an expiration time, and a Server shall
// invalidate the credentials of the Session within a configurable time after
// the token expires. [...] Clients should renew the token with
// ActivateSession before the expiration time to avoid communication
// interruption or other operation failures" (Part 4 §7.40.6). "Clients know
// when the Access Token will expire and should request a new Access Token
// and call ActivateSession before the old Access Token expires" (Part 6
// §6.5.2.3). Neither clause says how long before: three quarters of the
// remaining lifetime of the token, and the times of the attempts after a
// failed one, are the design of this client.

const (
	// tokenRenewalPoll is the longest the renewal waits before it looks at
	// the session and the clock again.
	tokenRenewalPoll = time.Second

	// minTokenRetry and maxTokenRetry bound the wait after a renewal that
	// failed.
	minTokenRetry = time.Second
	maxTokenRetry = 30 * time.Second
)

// IssuedTokenSource returns a token of an Authorization Service, as that
// issued it (for a JWT the bytes of its text), and the time it expires; the
// zero time for a token the client is not to renew.
//
// The client calls it from a goroutine of its own, one call at a time. ctx
// ends when the client no longer waits for the result; a source that returns
// later holds up the next call. It may return a token it returned before.
type IssuedTokenSource func(ctx context.Context) (tokenData []byte, expires time.Time, err error)

// AuthIssuedTokenSource sets the authentication mode to an externally issued
// token, as [AuthIssuedToken] does, with a source the client asks for the
// token of each ActivateSession: in [Client.Connect], for every reconnect and
// in [Client.ActivateSession] of a session of the client's configuration.
// The last of the two options applies.
//
// A connected client asks the source for a new token as well, when three
// quarters of the time to the expiration of the one it has are over, and
// activates its session with the new one (Part 4 §7.40.6). When the source
// fails, returns the same token or the server refuses the new one, the
// session goes on with the token it has and the client tries again, also
// after the expiration. A session set up with [Client.Dial],
// [Client.CreateSession] and [Client.ActivateSession] is not renewed.
//
// Connect and ActivateSession wait for the source until their context ends,
// a reconnect or a renewal for the [RequestTimeout]; a reconnect then tries
// again after the [ReconnectInterval]. Close does not wait for it. The client
// logs neither a token nor the error of the source, whose text may have
// one: the error Connect returns has it in its chain only (errors.Is,
// errors.As, errors.Unwrap).
//
// The policy ID is typically set via SecurityFromEndpoint.
// It can also be set explicitly with AuthPolicyID (in any order).
func AuthIssuedTokenSource(source IssuedTokenSource) Option {
	return func(cfg *Config) error {
		if source == nil {
			return fmt.Errorf("opcua: AuthIssuedTokenSource: no source")
		}
		t := cfg.issuedIdentityToken()
		if t == nil {
			return nil
		}
		t.TokenData = nil
		cfg.tokenSource = newTokenSource(source)
		return nil
	}
}

// issuedIdentityToken returns the issued token of the configuration, or nil
// if another kind of token is configured already.
func (cfg *Config) issuedIdentityToken() *ua.IssuedIdentityToken {
	if cfg.session.UserIdentityToken == nil {
		cfg.session.UserIdentityToken = &ua.IssuedIdentityToken{}
	}
	t, ok := cfg.session.UserIdentityToken.(*ua.IssuedIdentityToken)
	if !ok {
		cfg.logger.Warn("non-issued token authentication already configured, ignoring")
		return nil
	}
	applyPendingPolicyID(cfg)
	return t
}

// errNoIssuedToken is the error of an IssuedTokenSource that returns neither
// a token nor an error.
var errNoIssuedToken = errors.New("opcua: empty issued token")

// tokenSourceError is the failure of an IssuedTokenSource. Its text leaves
// out that of the cause, which is the application's and may have a token.
type tokenSourceError struct{ err error }

func (e *tokenSourceError) Error() string { return "opcua: the issued token source returned no token" }
func (e *tokenSourceError) Unwrap() error { return e.err }

// issuedToken is a token of an IssuedTokenSource.
type issuedToken struct {
	data    []byte
	expires time.Time
}

// tokenSource asks an IssuedTokenSource, one call at a time.
type tokenSource struct {
	source IssuedTokenSource
	busy   chan struct{} // holds an element while a call runs
}

func newTokenSource(source IssuedTokenSource) *tokenSource {
	return &tokenSource{source: source, busy: make(chan struct{}, 1)}
}

// token returns a token of the source. It returns when ctx ends, also if the
// source does not.
func (s *tokenSource) token(ctx context.Context) (*issuedToken, error) {
	select {
	case s.busy <- struct{}{}:
	case <-ctx.Done():
		return nil, &tokenSourceError{ctx.Err()}
	}
	type result struct {
		token *issuedToken
		err   error
	}
	res := make(chan result, 1)
	go func() {
		defer func() { <-s.busy }()
		data, expires, err := s.source(ctx)
		if err == nil && len(data) == 0 {
			err = errNoIssuedToken
		}
		if err != nil {
			res <- result{err: &tokenSourceError{err}}
			return
		}
		res <- result{token: &issuedToken{data: bytes.Clone(data), expires: expires.Round(0)}}
	}()
	select {
	case r := <-res:
		return r.token, r.err
	case <-ctx.Done():
		return nil, &tokenSourceError{ctx.Err()}
	}
}

// tokenSourceOf returns the source of the tokens of a session with the
// configuration cfg: nil without one and for a configuration of the
// application, which has its own token.
func (c *Client) tokenSourceOf(cfg *uasc.SessionConfig) *tokenSource {
	if cfg != c.cfg.session {
		return nil
	}
	return c.cfg.tokenSource
}

// sessionToken asks source for the token of an ActivateSession, nil without a
// source. Close ends the wait.
func (c *Client) sessionToken(ctx context.Context, source *tokenSource) (*issuedToken, error) {
	if source == nil {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(c.mctx, cancel)()
	return source.token(ctx)
}

// backgroundToken is sessionToken for a reconnect or a renewal, where no
// context of the application bounds the wait.
func (c *Client) backgroundToken(ctx context.Context, source *tokenSource) (*issuedToken, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.sechan.RequestTimeout)
	defer cancel()
	return c.sessionToken(ctx, source)
}

// tokenRenewal is the token a session was activated with and when the client
// asks for a new one.
type tokenRenewal struct {
	token *issuedToken
	at    time.Time // zero: never
}

// newTokenRenewal is the renewal of a token that a session was activated with
// at now. The times are those of the wall clock, as the expiration is: they
// pass while the system sleeps.
func newTokenRenewal(token *issuedToken, now time.Time) *tokenRenewal {
	r := &tokenRenewal{token: token}
	if token.expires.IsZero() {
		return r
	}
	now = now.Round(0)
	left := token.expires.Sub(now)
	if left <= 0 {
		return r.retry(now)
	}
	r.at = now.Add(left / 4 * 3)
	return r
}

// retry is the renewal after one that failed at now.
func (r *tokenRenewal) retry(now time.Time) *tokenRenewal {
	now = now.Round(0)
	wait := maxTokenRetry
	if left := r.token.expires.Sub(now); left > 0 {
		wait = min(max(left/4, minTokenRetry), maxTokenRetry)
	}
	return &tokenRenewal{token: r.token, at: now.Add(wait)}
}

// startTokenRenewal starts the renewal of the issued token and returns the
// function that stops it and waits until it has stopped. The connection
// monitor runs it for as long as it runs itself.
//
// Without a source of the configuration it waits for one that Impersonate
// brings.
func (c *Client) startTokenRenewal(ctx context.Context) (stop func()) {
	if c.cfg.tokenSource != nil {
		c.startRenewing()
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	started := false // set once, by the goroutines of goWorker in turn
	c.goWorker(ctx, "issued token renewal", done, func(ctx context.Context) {
		if !started {
			select {
			case <-ctx.Done():
				return
			case <-c.renewTokens:
			}
			started = true
		}
		t := time.NewTimer(c.tokenRenewalStep(ctx))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				t.Reset(c.tokenRenewalStep(ctx))
			}
		}
	})
	return func() {
		cancel()
		<-done
	}
}

// startRenewing lets the renewal of the issued token start: there is a source.
func (c *Client) startRenewing() {
	c.renewTokensOnce.Do(func() { close(c.renewTokens) })
}

// tokenRenewalStep renews the token of the session when it is time to and
// returns how long to wait before the next step.
//
// Nothing is done while the client is not Connected: a reconnect activates
// the session with a token of its own.
func (c *Client) tokenRenewalStep(ctx context.Context) time.Duration {
	s := c.Session()
	if s == nil || c.State() != Connected {
		return tokenRenewalPoll
	}
	r := s.renewal.Load()
	if r == nil || r.at.IsZero() {
		return tokenRenewalPoll
	}
	if wait := r.at.Sub(time.Now().Round(0)); wait > 0 {
		return min(wait, tokenRenewalPoll)
	}
	if !c.renewToken(ctx, s, r) {
		// Not if a reconnect or the application has activated the
		// session meanwhile.
		s.renewal.CompareAndSwap(r, r.retry(time.Now()))
	}
	return tokenRenewalPoll
}

// renewToken activates the session s, whose token is that of r, with a new
// one and reports whether it did. The session keeps its identity if not
// ("If no errors occur the Server replaces the user identity for the
// Session", Part 4 §5.7.3.1).
func (c *Client) renewToken(ctx context.Context, s *Session, r *tokenRenewal) bool {
	user := s.user.Load()
	source := s.source(user)
	if source == nil {
		return false // another identity meanwhile
	}
	token, err := c.backgroundToken(ctx, source)
	if ctx.Err() != nil {
		return false // stopped
	}
	if err != nil {
		c.cfg.logger.Warn("issued token not renewed, the token source failed", "expires", r.token.expires)
		return false
	}
	if token.expires.Equal(r.token.expires) && bytes.Equal(token.data, r.token.data) {
		c.cfg.logger.Debug("issued token not renewed, the token source has no new one", "expires", r.token.expires)
		return false
	}
	errs := c.secureChannelErrors()
	if c.Session() != s || c.State() != Connected {
		return false // the source took its time
	}
	if err := c.doActivateSession(ctx, s, activation{user: user, token: token, renewal: true}); err != nil {
		if ctx.Err() == nil && !errors.Is(err, errUserChanged) {
			c.cfg.logger.Warn("issued token not renewed, ActivateSession failed", "expires", r.token.expires, "error", err)
			// Without a response the client does not know the nonce of the
			// next ActivateSession of this session.
			if requestLost(err) {
				c.connectionLost("issued token renewal", s, errs, err)
			}
		}
		return false
	}
	c.cfg.logger.Debug("issued token renewed", "expires", token.expires)
	return true
}
