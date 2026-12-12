// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// unactivatedBroker is a broker that records the sessions it reports
// removed, and whether each was activated then.
type unactivatedBroker struct {
	*sessionBroker
	mu        sync.Mutex
	removed   []*session
	activated []bool
	reasons   []SessionCloseReason
}

func newUnactivatedBroker() *unactivatedBroker {
	b := &unactivatedBroker{sessionBroker: newSessionBroker(callback.NewLogger(slog.New(slog.DiscardHandler)))}
	b.sessionBroker.removed = func(s *session, r SessionCloseReason) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.removed = append(b.removed, s)
		b.activated = append(b.activated, s.activated.Load())
		b.reasons = append(b.reasons, r)
	}
	return b
}

func (b *unactivatedBroker) removedSessions() []*session {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]*session(nil), b.removed...)
}

func allOpen(uint32) bool { return true }

// admit creates a session on sc with the SecureChannelId id.
func (b *unactivatedBroker) admit(t *testing.T, limit, perChannel int, sc *uasc.SecureChannel, id uint32) (*session, *session) {
	t.Helper()
	return b.newSessionWithin(sessionAdmission{
		limit: limit, unactivatedPerChannel: perChannel, channelOpen: allOpen, sc: sc, channelID: id,
	})
}

func (b *unactivatedBroker) mustActivate(t *testing.T, s *session) {
	t.Helper()
	reactivated, ok := b.activate(s)
	require.True(t, ok)
	require.False(t, reactivated)
}

// TestUnactivatedSessionsPerChannel_Option: the default of
// WithMaxUnactivatedSessionsPerChannel is 4, also for zero and a negative
// value.
func TestUnactivatedSessionsPerChannel_Option(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts []Option
		want int
	}{
		{"default", nil, 4},
		{"zero", []Option{WithMaxUnactivatedSessionsPerChannel(0)}, 4},
		{"negative", []Option{WithMaxUnactivatedSessionsPerChannel(-1)}, 4},
		{"configured", []Option{WithMaxUnactivatedSessionsPerChannel(2)}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := New(append([]Option{InsecureNoSecurity()}, tc.opts...)...)
			require.NoError(t, err)
			require.Equal(t, tc.want, srv.cfg.unactivatedSessionsPerChannelLimit())
		})
	}
}

// TestSessionBroker_UnactivatedPerChannel: a channel with as many sessions
// that are not activated as it may have loses the one created first to a
// new one, also when that one was used last. Its activated sessions and the
// sessions of other channels stay.
func TestSessionBroker_UnactivatedPerChannel(t *testing.T) {
	b := newUnactivatedBroker()
	sc1, sc2 := scNone(), scNone()
	a1, r := b.admit(t, 100, 2, sc1, 1)
	require.Nil(t, r)
	a2, r := b.admit(t, 100, 2, sc1, 1)
	require.Nil(t, r)
	b1, r := b.admit(t, 100, 2, sc2, 2)
	require.Nil(t, r)
	require.Same(t, sc1, a1.channel.Load(), "the channel is set before the session is kept")
	require.Equal(t, uint32(1), a1.channelID.Load())

	// a1 was used last; it is still the oldest.
	a1.touchAt(time.Now().Add(time.Minute))
	a3, r := b.admit(t, 100, 2, sc1, 1)
	require.NotNil(t, a3)
	require.Same(t, a1, r)
	require.Equal(t, []*session{a1}, b.removedSessions())
	require.Equal(t, []SessionCloseReason{SessionClosedByServer}, b.reasons)
	require.Nil(t, b.peek(a1.AuthTokenID))
	require.NotNil(t, b.peek(b1.AuthTokenID), "another channel keeps its sessions")

	// An activated session neither counts nor goes.
	b.mustActivate(t, a2)
	a4, r := b.admit(t, 100, 2, sc1, 1)
	require.Nil(t, r, "one session of the channel is not activated")
	a5, r := b.admit(t, 100, 2, sc1, 1)
	require.Same(t, a3, r)
	require.NotNil(t, b.peek(a2.AuthTokenID))

	// All of the channel activated: new ones are admitted.
	b.mustActivate(t, a4)
	b.mustActivate(t, a5)
	_, r = b.admit(t, 100, 2, sc1, 1)
	require.Nil(t, r)
	_, r = b.admit(t, 100, 2, sc1, 1)
	require.Nil(t, r)
	require.Equal(t, 6, b.count())
	require.Equal(t, []bool{false, false}, b.activated, "no activated session went")

	// The limit 0 is none.
	for range 5 {
		_, r = b.admit(t, 100, 0, sc2, 2)
		require.Nil(t, r)
	}
}

// TestSessionBroker_UnactivatedVirtualChannel: the clients of a virtual
// channel (SecureChannelId 0) share it, so the limit per channel does not
// apply there, nor to a session without a channel.
func TestSessionBroker_UnactivatedVirtualChannel(t *testing.T) {
	b := newUnactivatedBroker()
	vc := scNone()
	for range 5 {
		s, r := b.admit(t, 100, 2, vc, 0)
		require.NotNil(t, s)
		require.Nil(t, r)
		s, r = b.admit(t, 100, 2, nil, 7)
		require.NotNil(t, s)
		require.Nil(t, r)
	}
	require.Equal(t, 10, b.count())
}

// TestSessionBroker_OldestUnactivatedAtLimit: "the Server shall close the
// oldest Session that is not activated before reaching the maximum number
// of supported Sessions" (Part 4 §5.7.2): a full broker closes the session
// created first of those that are not activated, of any channel, before a
// session of a closed channel. With every session activated and every
// channel open it admits none.
func TestSessionBroker_OldestUnactivatedAtLimit(t *testing.T) {
	b := newUnactivatedBroker()
	sc1, sc2, sc3 := scNone(), scNone(), scNone()
	p1, _ := b.admit(t, 3, 4, sc1, 1)
	x, _ := b.admit(t, 3, 4, sc2, 2)
	b.mustActivate(t, x)
	p2, _ := b.admit(t, 3, 4, sc2, 2)
	p2.touchAt(time.Now().Add(-time.Hour)) // used least recently, but newer

	n1, r := b.admit(t, 3, 4, sc3, 3)
	require.NotNil(t, n1)
	require.Same(t, p1, r, "the oldest one that is not activated, of another channel")
	n2, r := b.admit(t, 3, 4, sc3, 3)
	require.NotNil(t, n2)
	require.Same(t, p2, r)

	// The activated session of a closed channel stays while one is not
	// activated.
	open := map[uint32]bool{3: true}
	n3, r := b.newSessionWithin(sessionAdmission{limit: 3, unactivatedPerChannel: 4, channelOpen: func(id uint32) bool { return open[id] }, sc: sc3, channelID: 3})
	require.NotNil(t, n3)
	require.Same(t, n1, r)
	require.NotNil(t, b.peek(x.AuthTokenID))

	// Every session activated, every channel open: full.
	b.mustActivate(t, n2)
	b.mustActivate(t, n3)
	s, r := b.admit(t, 3, 4, sc1, 1)
	require.Nil(t, s)
	require.Nil(t, r)

	// The session of a closed channel goes then.
	s, r = b.newSessionWithin(sessionAdmission{limit: 3, unactivatedPerChannel: 4, channelOpen: func(id uint32) bool { return open[id] }, sc: sc1, channelID: 1})
	require.NotNil(t, s)
	require.Same(t, x, r)
	require.Equal(t, []bool{false, false, false, true}, b.activated, "only the abandoned session was activated")
}

// TestSessionBroker_Activate: a session the broker no longer keeps is not
// activated; one it keeps is, and a second time is a reactivation.
func TestSessionBroker_Activate(t *testing.T) {
	b := newUnactivatedBroker()
	s, _ := b.admit(t, 1, 1, scNone(), 1)
	reactivated, ok := b.activate(s)
	require.True(t, ok)
	require.False(t, reactivated)
	reactivated, ok = b.activate(s)
	require.True(t, ok)
	require.True(t, reactivated)

	gone, _ := b.admit(t, 2, 1, scNone(), 2)
	_, r := b.admit(t, 2, 1, gone.channel.Load(), 2)
	require.Same(t, gone, r)
	_, ok = b.activate(gone)
	require.False(t, ok)
	require.False(t, gone.activated.Load())
}

// TestSessionBroker_UnactivatedConcurrent: sessions created and activated
// at the same time on one channel. No activated session is ever closed for
// a new one, and the channel never keeps more sessions that are not
// activated than it may.
func TestSessionBroker_UnactivatedConcurrent(t *testing.T) {
	b := newUnactivatedBroker()
	sc := scNone()
	const workers, each, perChannel, limit = 8, 50, 3, 40
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				s, _ := b.admit(t, limit, perChannel, sc, 1)
				if s != nil && (w+i)%2 == 0 {
					b.activate(s)
				}
			}
		})
	}
	wg.Wait()
	b.mu.Lock()
	for i, a := range b.activated {
		require.False(t, a, "removed session %d was activated", i)
	}
	b.mu.Unlock()
	pending := 0
	for _, s := range b.all() {
		if !s.activated.Load() {
			pending++
		}
	}
	require.LessOrEqual(t, pending, perChannel)
	require.LessOrEqual(t, b.count(), limit)
}

// createOnChannel creates a session on sc, whose SecureChannelId is id.
func createOnChannel(t *testing.T, svc *SessionService, sc *uasc.SecureChannel, id uint32) *ua.NodeID {
	t.Helper()
	ctx := context.WithValue(context.Background(), secureChannelIDKey{}, id)
	resp, err := svc.CreateSession(ctx, sc, &ua.CreateSessionRequest{
		RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 60000, ClientNonce: make([]byte, 32),
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.CreateSessionResponse).AuthenticationToken
}

// TestCreateSession_UnactivatedPerChannel: the fifth CreateSession on a
// channel without an ActivateSession closes the first session; its
// ActivateSession then fails with Bad_SessionIdInvalid. The sessions of
// another channel and the activated ones stay.
func TestCreateSession_UnactivatedPerChannel(t *testing.T) {
	srv, svc := guardServer()
	sc, other := scNone(), scNone()
	act := createOnChannel(t, svc, sc, 9)
	require.NoError(t, guardActivate(svc, sc, act, "secret"))
	otherTok := createOnChannel(t, svc, other, 10)
	var tokens []*ua.NodeID
	for range 4 {
		tokens = append(tokens, createOnChannel(t, svc, sc, 9))
	}
	require.Equal(t, 6, srv.sb.count())

	fifth := createOnChannel(t, svc, sc, 9)
	require.Nil(t, srv.sb.peek(tokens[0]), "the first one that is not activated went")
	require.Equal(t, uint64(1), srv.ResourceUsage().Rejected[LimitPendingSessionEvicted], "the closed session is counted")
	require.Zero(t, srv.ResourceUsage().Rejected[LimitSessionReclaimed])
	require.ErrorIs(t, guardActivate(svc, sc, tokens[0], "secret"), ua.StatusBadSessionIDInvalid)
	for _, tok := range append(tokens[1:], fifth, act, otherTok) {
		require.NotNil(t, srv.sb.peek(tok))
	}
	require.NoError(t, guardActivate(svc, sc, fifth, "secret"))
}

// TestActivateSession_ClosedMeanwhile: a session that is closed while its
// ActivateSession is handled is not activated; the request fails with
// Bad_SessionIdInvalid.
func TestActivateSession_ClosedMeanwhile(t *testing.T) {
	srv, svc := guardServer()
	sc := scNone()
	tok := createOnChannel(t, svc, sc, 9)
	sess := srv.sb.peek(tok)
	srv.cfg.usernameValidator = func(string, string) error {
		_ = srv.sb.Close(tok)
		return nil
	}
	require.ErrorIs(t, guardActivate(svc, sc, tok, "secret"), ua.StatusBadSessionIDInvalid)
	require.False(t, sess.activated.Load())
}
