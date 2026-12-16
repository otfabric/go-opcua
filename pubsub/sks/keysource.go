// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/keysrc"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// Defaults of Config.
const (
	DefaultMinRetry = time.Second
	DefaultMaxRetry = 30 * time.Second
	DefaultTimeout  = 30 * time.Second
)

// Config configures a KeySource.
type Config struct {
	// SecurityGroupID is the SecurityGroup whose keys are pulled.
	SecurityGroupID string

	// Client is a session with the SKS, managed by the caller. It must use
	// SignAndEncrypt. Either Client or Dial must be set.
	Client *opcua.Client
	// Dial opens a session with the SKS for one GetSecurityKeys call; the
	// KeySource closes it afterwards, as open62541 does.
	Dial func(ctx context.Context) (*opcua.Client, error)

	// RequestedKeyCount is the number of future keys asked for; 0 asks for
	// as many as the SKS gives (open62541 asks for 0xFFFFFFFF). Use
	// NoFutureKeys to ask for the current key only.
	RequestedKeyCount uint32
	// NoFutureKeys asks for the current key only.
	NoFutureKeys bool

	// MinRetry and MaxRetry bound the exponential backoff after a failed
	// fetch (defaults DefaultMinRetry, DefaultMaxRetry). MinRetry is also the
	// least time between two fetches of the background refresh.
	MinRetry, MaxRetry time.Duration
	// Timeout bounds one fetch (default DefaultTimeout).
	Timeout time.Duration
	// MaxPastKeys is the number of past keys kept for in-flight messages
	// (default security.DefaultMaxPastKeys; negative: none).
	MaxPastKeys int
	// OnError, if set, is called with the error of every failed fetch of
	// the background refresh.
	OnError func(error)
	// OnUpdate, if set, is called after every successful fetch.
	//
	// OnError and OnUpdate are called in order on a goroutine of the
	// KeySource, not on its refresh: one that blocks holds back the later
	// calls only, which are dropped when too many wait.
	OnUpdate func(*Result)
	// ReportTo, if set, is the runtime whose SecurityObserver is told about
	// every GetSecurityKeys call of the KeySource
	// (pubsub.SecurityKeysReceived, pubsub.SecurityKeysRefused), without
	// the keys. Nil reports nothing and builds no event: set it only to have
	// the calls reported. The Puller sets its runtime when that runtime has a
	// SecurityObserver.
	ReportTo *pubsub.PubSub

	// retry, if positive, is the time between a failed fetch and the next
	// one in place of the backoff (the SksPullRetryInterval of the Puller).
	retry time.Duration
}

// KeySource is a security.KeySource for one SecurityGroup that pulls the
// keys from an SKS with GetSecurityKeys. It fetches the keys once in
// NewKeySource and then in the background, always with StartingTokenId 0 and
// half a KeyLifetime after the fetch before: "Publishers using a central SKS
// shall call GetSecurityKeys always with StartingTokenId set to 0 and shall call
// the Method at a period of half the KeyLifetime" (Part 14 §8.3.2). A
// Subscriber may do the same, and a KeySource does not know which of the two it
// serves. Where the SKS hands out fewer than two future keys it also fetches
// right after a key change. A received message with a token just after
// the last one the source holds (the peer fetched
// first), or one with the "Force key reset" flag (Part 14 §7.2.4.4.2
// Table 154), triggers a fetch too, at most once per MinRetry. Failed fetches
// are retried with exponential backoff; a source without new keys gives its
// last one for two KeyLifetimes after that expired (security.KeyRing). Close
// stops it.
//
// A fetch returns the current key and the future keys, not the past ones:
// a subscriber whose first fetch comes just after a key change does not
// hold the previous key, and rejects the messages that a publisher which
// has not changed keys yet still secures with it (at most the publisher's
// response delay). Where a publisher and a subscriber start together,
// create the subscriber's KeySource first.
type KeySource struct {
	cfg  Config
	ring *security.KeyRing

	refresh chan struct{}
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
	// closeErr is the result of the first Close, for the later ones.
	closeErr error
	// obs calls OnUpdate and OnError, in order, off the refresh (§4.3).
	obs *callback.Lane[func()]

	mu          sync.Mutex
	lastErr     error
	lastRequest time.Time // last Refresh of RequestKeys

	fetched time.Time // the last successful fetch; of the background loop
	// backoff is the delay of the next fetch after a failed one, 0 after a
	// success; of the background loop.
	backoff time.Duration
}

// missWindow is how far after the last token held an unknown token may be
// to trigger a fetch: a peer that fetched first, also one that did so after
// the SKS invalidated all keys up to the last future one (Part 14 §8.4.2),
// is a few keys ahead at most, anything further is not worth asking the SKS
// about.
const missWindow = 8

var (
	_ security.KeySource    = (*KeySource)(nil)
	_ security.KeyRequester = (*KeySource)(nil)
)

// NewKeySource fetches the keys of cfg.SecurityGroupID from the SKS and
// starts refreshing them in the background. It fails if the first fetch
// fails.
func NewKeySource(ctx context.Context, cfg Config) (*KeySource, error) {
	if cfg.Client == nil && cfg.Dial == nil {
		return nil, errors.New("pubsub/sks: KeySource needs a Client or Dial")
	}
	if cfg.MinRetry <= 0 {
		cfg.MinRetry = DefaultMinRetry
	}
	if cfg.MaxRetry < cfg.MinRetry {
		cfg.MaxRetry = max(DefaultMaxRetry, cfg.MinRetry)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxPastKeys == 0 {
		cfg.MaxPastKeys = security.DefaultMaxPastKeys
	}
	s := &KeySource{
		cfg:     cfg,
		refresh: make(chan struct{}, 1),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		obs:     callback.NewLane(observerQueue, 0, func(f func()) { f() }),
	}
	started := false
	defer func() {
		if !started {
			_ = s.obs.Close(context.Background())
		}
	}()
	r, received, err := s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	policy, err := security.PolicyByURI(r.SecurityPolicyURI)
	if err != nil {
		return nil, fmt.Errorf("pubsub/sks: %w", err)
	}
	s.ring = security.NewKeyRing(cfg.SecurityGroupID, policy, security.WithMaxPastKeys(cfg.MaxPastKeys))
	if err := s.install(r, received); err != nil {
		return nil, err
	}
	started = true
	go s.run()
	return s, nil
}

// Policy is the security policy of the SecurityGroup.
func (s *KeySource) Policy() security.Policy { return s.ring.Policy() }

// CurrentKeys returns the keys to secure outgoing messages with.
func (s *KeySource) CurrentKeys() (*security.Keys, error) { return s.ring.CurrentKeys() }

// KeysForToken returns the keys of a received message's token.
func (s *KeySource) KeysForToken(tokenID uint32) (*security.Keys, error) {
	k, err := s.ring.KeysForToken(tokenID)
	if errors.Is(err, security.ErrNoKeys) && s.ahead(tokenID) {
		s.RequestKeys()
	}
	return k, err
}

// RequestKeys asks the background loop to fetch the keys now, at most once
// per MinRetry: the subscriptions of the runtime call it for a message with
// the "Force key reset" flag (security.KeyRequester).
func (s *KeySource) RequestKeys() {
	s.mu.Lock()
	now := time.Now()
	due := now.Sub(s.lastRequest) >= s.cfg.MinRetry
	if due {
		s.lastRequest = now
	}
	s.mu.Unlock()
	if due {
		s.Refresh()
	}
}

// ahead reports whether tokenID is one of the missWindow tokens after the
// last one held (token ids wrap around from 0xFFFFFFFF to 1).
func (s *KeySource) ahead(tokenID uint32) bool {
	held := s.ring.TokenIDs()
	if len(held) == 0 || tokenID == 0 {
		return false
	}
	last := held[len(held)-1]
	for range missWindow {
		last = security.NextTokenID(last)
		if last == tokenID {
			return true
		}
	}
	return false
}

// Ring is the KeyRing the keys are kept in.
func (s *KeySource) Ring() *security.KeyRing { return s.ring }

// Err is the error of the last fetch, nil if it succeeded.
func (s *KeySource) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// Refresh asks the background loop to fetch the keys now.
func (s *KeySource) Refresh() {
	select {
	case s.refresh <- struct{}{}:
	default:
	}
}

// Close stops the background refresh and waits for it to end, for at most
// the shutdown bound (10 s): a Dial of the application that ignores the
// cancellation makes Close return ErrCloseTimeout, and the refresh ends
// when Dial returns. The OnUpdate and OnError calls still queued are made
// within the same bound; one that does not return makes Close return
// ErrCloseTimeout too. The keys held stay usable until they expire. Later
// calls return what the first returned. OnUpdate and OnError must not call
// Close: it would wait for them the whole bound.
func (s *KeySource) Close() error {
	s.once.Do(func() {
		close(s.stop)
		ctx, cancel := context.WithTimeout(context.Background(), closeBound)
		defer cancel()
		done := waitDone(s.done, closeBound)
		if s.obs.Close(ctx) != nil || !done {
			s.closeErr = ErrCloseTimeout
		}
	})
	return s.closeErr
}

// Dropped returns the number of OnUpdate and OnError calls dropped because
// too many waited for one that did not return.
func (s *KeySource) Dropped() uint64 { return s.obs.Dropped() }

// ObserverPanics returns the number of OnUpdate and OnError calls that
// panicked or ended their goroutine; the KeySource goes on.
func (s *KeySource) ObserverPanics() uint64 { return observerPanics(s.obs) }

// observerPanics is the number of calls of obs that panicked or ended their
// goroutine.
func observerPanics(obs *callback.Lane[func()]) uint64 {
	st := obs.Stats()
	return st.Panics + st.Exits
}

// observerQueue is the number of OnUpdate and OnError calls a KeySource or
// Puller holds.
const observerQueue = 64

// closeBound is how long Close waits for the goroutines of a KeySource or
// Puller.
var closeBound = callback.DefaultShutdownBound

// ErrCloseTimeout is returned by Close when application code (a Dial, or
// the DefaultSecurityKeyServices of a Puller) had not returned within the
// shutdown bound after the cancellation. Its goroutine ends when it
// returns; nothing waits for it.
var ErrCloseTimeout = errors.New("pubsub/sks: application code did not return within the shutdown bound")

// fetch gets the keys and returns when the response arrived: closing a
// session dialed for the fetch comes after that and must not delay the
// key changes.
func (s *KeySource) fetch(ctx context.Context) (*Result, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	c := s.cfg.Client
	if c == nil {
		var err error
		if protect(func() { c, err = s.cfg.Dial(ctx) }) {
			c, err = nil, errDialPanicked
		}
		if err != nil {
			s.report(nil, pubsub.DropUnreachable, err)
			return nil, time.Time{}, fmt.Errorf("pubsub/sks: dial SKS: %w", err)
		}
		defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	}
	count := s.cfg.RequestedKeyCount
	switch {
	case s.cfg.NoFutureKeys:
		count = 0
	case count == 0:
		count = math.MaxUint32
	}
	r, err := GetSecurityKeys(ctx, c, s.cfg.SecurityGroupID, 0, count)
	reason := pubsub.DropRefused
	if errors.Is(err, ErrBadResponse) {
		reason = pubsub.DropDecode
	}
	s.report(r, reason, err)
	return r, time.Now(), err
}

// report tells the SecurityObserver of ReportTo, if set, about a
// GetSecurityKeys call that gave r or failed with err for reason.
func (s *KeySource) report(r *Result, reason pubsub.DropReason, err error) {
	if s.cfg.ReportTo == nil {
		return
	}
	e := pubsub.SecurityEvent{Keys: pubsub.SecurityKeys{SecurityGroupID: s.cfg.SecurityGroupID}}
	if err != nil {
		e.Kind, e.Reason, e.Status = pubsub.SecurityKeysRefused, reason, ua.StatusBad
		var st ua.StatusCode
		if errors.As(err, &st) {
			e.Status = st
		}
	} else {
		e.Kind, e.Status = pubsub.SecurityKeysReceived, ua.StatusOK
		e.Count, e.FirstTokenID, e.SecurityPolicyURI = uint64(len(r.Keys)), r.FirstTokenID, r.SecurityPolicyURI
	}
	s.cfg.ReportTo.ReportSecurityEvent(e)
}

// install sets the keys of r, received at received. TimeToNextKey counts
// from the SKS's response, so the time since then is taken off: a ring
// that changed keys later than the SKS would have a publisher secure
// messages with a key its subscribers may already have given up.
func (s *KeySource) install(r *Result, received time.Time) error {
	ttnk := r.TimeToNextKey
	if ttnk > 0 {
		// At least 1 ns: SetKeys reads 0 as a whole key lifetime.
		ttnk = max(ttnk-time.Since(received), time.Nanosecond)
	}
	if err := s.ring.SetKeys(r.SecurityPolicyURI, r.FirstTokenID, r.Keys, ttnk, r.KeyLifetime); err != nil {
		return fmt.Errorf("pubsub/sks: %w", err)
	}
	s.fetched = received
	if f := s.cfg.OnUpdate; f != nil {
		s.obs.Push(func() { f(r) }, 0)
	}
	return nil
}

// nextFetch is the delay until the next fetch: half the KeyLifetime after the
// last one (Part 14 §8.3.2), or just after the next key change if that is
// earlier and leaves the ring with at most one future key, when the SKS has the
// next one. It is at least MinRetry after the last one, whatever the KeyLifetime the
// SKS gives. Zero means no rotation: no scheduled fetch.
func (s *KeySource) nextFetch() time.Duration {
	life := s.ring.KeyLifetime()
	if life <= 0 {
		return 0
	}
	// TimeToNextKey before FutureKeyCount: a key change between the two
	// reads makes the fetch early, never late.
	ttnk := s.ring.TimeToNextKey()
	d := time.Until(s.fetched.Add(max(life/2, time.Millisecond)))
	if s.ring.FutureKeyCount() <= 2 {
		guard := min(max(life/20, time.Millisecond), 2*time.Second)
		d = min(d-guard, ttnk) + guard
	}
	return max(d, time.Until(s.fetched.Add(s.cfg.MinRetry)), 1)
}

// nextRetry is the delay after a failed fetch that followed one tried after
// retry, 0 for the first failure.
func (s *KeySource) nextRetry(retry time.Duration) time.Duration {
	if s.cfg.retry > 0 {
		return s.cfg.retry
	}
	return min(max(retry*2, s.cfg.MinRetry), s.cfg.MaxRetry)
}

// run refreshes the keys until Close. The application code it calls does
// not end the refresh: a panic of Dial fails the fetch, one of OnUpdate or
// OnError is ignored, and when one of them ends the goroutine
// (runtime.Goexit) the refresh goes on in a new one, after the backoff of a
// failed fetch.
func (s *KeySource) run() {
	returned := false
	defer func() {
		if returned {
			close(s.done)
		} else {
			go s.run()
		}
	}()
	for closed := false; !closed; {
		closed = s.refreshOnce()
	}
	returned = true
}

// refreshOnce waits for the next fetch and makes it. It reports whether the
// source was closed.
func (s *KeySource) refreshOnce() (closed bool) {
	var (
		wait  <-chan time.Time
		timer *time.Timer
	)
	delay := s.nextFetch()
	if s.backoff > 0 {
		delay = s.backoff
	}
	if delay > 0 {
		timer = time.NewTimer(delay)
		wait = timer.C
	}
	select {
	case <-s.stop:
	case <-s.refresh:
	case <-wait:
	}
	if timer != nil {
		timer.Stop()
	}
	select {
	case <-s.stop:
		return true
	default:
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	// The backoff of a failure, unless the fetch succeeds: also when the
	// application code it calls ends the goroutine.
	last := s.backoff
	s.backoff = s.nextRetry(last)
	r, received, err := s.fetch(ctx)
	if err == nil {
		err = s.install(r, received)
	}
	cancel()
	s.mu.Lock()
	s.lastErr = err
	s.mu.Unlock()
	if err != nil {
		if f := s.cfg.OnError; f != nil {
			s.obs.Push(func() { f(err) }, 0)
		}
		return false
	}
	s.backoff = 0
	return false
}

// protect calls f, application code, and ignores a panic of it. It reports
// whether f panicked.
func protect(f func()) (panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	f()
	return false
}

// errDialPanicked is the error of a fetch whose Dial panicked.
var errDialPanicked = errors.New("pubsub/sks: Dial panicked")

// A KeySource runs only library code on the workers of a runtime: its
// keys come from its own KeyRing; the SKS is asked on its refresh, and
// OnUpdate and OnError on its lane.
func init() { keysrc.Register(func(*KeySource) bool { return true }) }
