// SPDX-License-Identifier: MIT

package security

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

var pushStart = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// pushRec is a SetSecurityKeys call a fakePushNet got.
type pushRec struct {
	target, group string
	keys          SecurityKeys
	at            time.Time
}

// fakePushNet is the Dial of a KeyPusher without a network.
type fakePushNet struct {
	clk *fakeclock.Clock

	mu      sync.Mutex
	recs    []pushRec
	seen    [][][]byte // the buffers of the calls, as they are now
	open    int
	dials   int
	dialErr map[string]error                // by target
	setErr  map[string]error                // by target/group
	onDial  func(ctx context.Context) error // before a session is opened
	onSet   func(ctx context.Context) error
}

func (n *fakePushNet) dial(ctx context.Context, t PushTarget) (PushSession, error) {
	n.mu.Lock()
	n.dials++
	err, hook := n.dialErr[t.ApplicationURI], n.onDial
	n.mu.Unlock()
	if hook != nil {
		if herr := hook(ctx); herr != nil {
			return nil, herr
		}
	}
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.open++
	n.mu.Unlock()
	return &fakePushSession{n, t.ApplicationURI}, nil
}

type fakePushSession struct {
	n      *fakePushNet
	target string
}

func (s *fakePushSession) SetSecurityKeys(ctx context.Context, group string, keys *SecurityKeys) error {
	s.n.mu.Lock()
	err, hook := s.n.setErr[s.target+"/"+group], s.n.onSet
	s.n.mu.Unlock()
	if hook != nil {
		if herr := hook(ctx); herr != nil {
			return herr
		}
	}
	if err != nil {
		return err
	}
	k := *keys
	k.Keys = nil
	for _, b := range keys.Keys {
		k.Keys = append(k.Keys, slices.Clone(b))
	}
	s.n.mu.Lock()
	defer s.n.mu.Unlock()
	s.n.recs = append(s.n.recs, pushRec{s.target, group, k, s.n.clk.Now()})
	s.n.seen = append(s.n.seen, keys.Keys)
	return nil
}

func (s *fakePushSession) Close(context.Context) error {
	s.n.mu.Lock()
	defer s.n.mu.Unlock()
	s.n.open--
	return nil
}

func (n *fakePushNet) pushes() []pushRec {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.recs)
}

func (n *fakePushNet) fail(m *map[string]error, key string, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if *m == nil {
		*m = map[string]error{}
	}
	(*m)[key] = err
}

// pushRig is a KeyPusher on a fake clock and a fake network, with the
// SecurityGroups "sg" and "other" of a KeyLifetime of 10 minutes.
type pushRig struct {
	t   *testing.T
	clk *fakeclock.Clock
	ks  *KeyService
	net *fakePushNet
	p   *KeyPusher

	mu   sync.Mutex
	errs []string
}

func newPushRig(t *testing.T, future uint32) *pushRig {
	t.Helper()
	r := &pushRig{t: t, clk: fakeclock.New(pushStart)}
	r.net = &fakePushNet{clk: r.clk}
	r.ks = NewKeyService(WithClock(r.clk.Now))
	for _, g := range []string{"sg", "other"} {
		require.NoError(t, r.ks.AddSecurityGroup(SecurityGroupConfig{
			SecurityGroupID: g, SecurityPolicyURI: PolicyURIAes128CTR, KeyLifetime: 10 * time.Minute, MaxFutureKeyCount: future, MaxPastKeyCount: 1,
		}))
	}
	var err error
	r.p, err = NewKeyPusher(r.ks, KeyPusherConfig{
		Dial:           r.net.dial,
		UserTokenTypes: []ua.UserTokenType{ua.UserTokenTypeUserName},
		OnError: func(uri, g string, err error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.errs = append(r.errs, uri+"/"+g+": "+err.Error())
		},
	})
	require.NoError(t, err)
	r.p.after = r.clk.AfterFunc
	cleanup.Register(t, func() { _ = r.p.Close() })
	return r
}

func (r *pushRig) errors() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.errs)
}

func pushTestTarget(uri string) PushTarget {
	return PushTarget{
		ApplicationURI: uri, EndpointURL: "opc.tcp://" + strings.ReplaceAll(uri, ":", "-") + ":4840",
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, RequestedKeyCount: 3, RetryInterval: time.Minute,
	}
}

// add adds the target urn:<name>.
func (r *pushRig) add(name string) string {
	r.t.Helper()
	uri := "urn:" + name
	require.NoError(r.t, r.p.AddPushTarget(pushTestTarget(uri)))
	return uri
}

func (r *pushRig) connect(uri, group string) {
	r.t.Helper()
	replaced, err := r.p.ConnectSecurityGroup(uri, group)
	require.NoError(r.t, err)
	require.False(r.t, replaced)
}

// await waits until cond holds.
func (r *pushRig) await(what string, cond func() bool) {
	r.t.Helper()
	for end := time.Now().Add(20 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		require.False(r.t, time.Now().After(end), "timeout: %s", what)
	}
}

// awaitPushes waits for n pushes in all and for timers armed timers (the
// targets wait for their next push), and returns the pushes.
func (r *pushRig) awaitPushes(n, timers int) []pushRec {
	r.t.Helper()
	r.await("pushes", func() bool { return len(r.net.pushes()) >= n && r.clk.Pending() == timers })
	got := r.net.pushes()
	require.Len(r.t, got, n)
	return got
}

// TestKeyPusher_Schedule: OPC 10000-14 §8.6.2: a push when the group is
// connected, then in a period of half the KeyLifetime, at the key change
// and half a KeyLifetime after it, with the current and the future keys.
func TestKeyPusher_Schedule(t *testing.T) {
	r := newPushRig(t, 4)
	uri := r.add("a")
	r.clk.Advance(2 * time.Minute) // into the first key
	r.connect(uri, "sg")
	first := r.awaitPushes(1, 1)[0]
	require.Equal(t, uri, first.target)
	require.Equal(t, "sg", first.group)
	require.Equal(t, PolicyURIAes128CTR, first.keys.SecurityPolicyURI)
	require.Equal(t, uint32(1), first.keys.FirstTokenID)
	require.Len(t, first.keys.Keys, 3, "RequestedKeyCount: the current and two future keys")
	require.Equal(t, 8*time.Minute, first.keys.TimeToNextKey)
	require.Equal(t, 10*time.Minute, first.keys.KeyLifetime)
	want, err := r.ks.GetSecurityKeys("sg", 1, 2)
	require.NoError(t, err)
	require.Equal(t, want.Keys, first.keys.Keys)

	st, ok := r.p.PushTarget(uri)
	require.True(t, ok)
	require.Equal(t, []string{"sg"}, st.SecurityGroups)
	require.Equal(t, r.clk.Now(), st.LastPushExecutionTime)
	require.Zero(t, st.LastPushErrorTime)
	require.Equal(t, ua.UserTokenTypeAnonymous, st.UserTokenType.TokenType)

	for i, at := range []time.Duration{5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 20 * time.Minute} {
		r.clk.Advance(pushStart.Add(at).Sub(r.clk.Now()) - time.Second)
		require.Len(t, r.net.pushes(), i+1, "not before its time")
		r.clk.Advance(time.Second)
		got := r.awaitPushes(i+2, 1)[i+1]
		require.Equal(t, pushStart.Add(at), got.at)
		require.Equal(t, uint32(at/(10*time.Minute))+1, got.keys.FirstTokenID)
	}
	require.Empty(t, r.errors())

	// The keys are cleared after the call, and those of the SKS are not.
	r.net.mu.Lock()
	defer r.net.mu.Unlock()
	require.Zero(t, r.net.open, "every session is closed")
	require.Equal(t, 5, r.net.dials, "a session per round")
	for _, bufs := range r.net.seen {
		for _, b := range bufs {
			require.Equal(t, make([]byte, len(b)), b)
		}
	}
	now, err := r.ks.GetSecurityKeys("sg", 0, 0)
	require.NoError(t, err)
	require.False(t, bytes.Equal(now.Keys[0], make([]byte, len(now.Keys[0]))))
}

// TestKeyPusher_FewFutureKeys: a group without future keys is pushed the
// current key only, at once after every change.
func TestKeyPusher_FewFutureKeys(t *testing.T) {
	r := newPushRig(t, 0)
	uri := r.add("a")
	r.connect(uri, "sg")
	require.Len(t, r.awaitPushes(1, 1)[0].keys.Keys, 1)
	r.clk.Advance(5 * time.Minute)
	require.Equal(t, uint32(1), r.awaitPushes(2, 1)[1].keys.FirstTokenID)
	r.clk.Advance(5 * time.Minute)
	require.Equal(t, uint32(2), r.awaitPushes(3, 1)[2].keys.FirstTokenID)
}

// TestKeyPusher_Retry: a failed push is tried again every RetryInterval
// (§8.6.2), each group on its own, and a target that cannot be reached
// does not delay another.
func TestKeyPusher_Retry(t *testing.T) {
	r := newPushRig(t, 2)
	a, b := r.add("a"), r.add("b")
	r.net.fail(&r.net.dialErr, a, errors.New("unreachable"))
	r.net.fail(&r.net.setErr, b+"/other", ua.StatusBadNotFound)
	r.connect(a, "sg")
	r.connect(b, "other")
	r.await("first errors", func() bool { return len(r.errors()) == 2 && r.clk.Pending() == 2 })
	r.connect(b, "sg")
	got := r.awaitPushes(1, 2)
	require.Equal(t, b, got[0].target)
	require.ElementsMatch(t, []string{a + "/: unreachable", b + "/other: " + ua.StatusBadNotFound.Error()}, r.errors())
	sa, _ := r.p.PushTarget(a)
	require.Equal(t, pushStart, sa.LastPushErrorTime)
	require.Zero(t, sa.LastPushExecutionTime)
	sb, _ := r.p.PushTarget(b)
	require.Equal(t, pushStart, sb.LastPushErrorTime)
	require.Equal(t, pushStart, sb.LastPushExecutionTime)

	r.clk.Advance(time.Minute)
	r.await("retries", func() bool { return len(r.errors()) == 4 && r.clk.Pending() == 2 })
	r.net.fail(&r.net.dialErr, a, nil)
	r.net.fail(&r.net.setErr, b+"/other", nil)
	r.clk.Advance(time.Minute)
	got = r.awaitPushes(3, 2)
	require.ElementsMatch(t, []string{a + "/sg", b + "/other"}, []string{got[1].target + "/" + got[1].group, got[2].target + "/" + got[2].group})
	require.Equal(t, pushStart.Add(2*time.Minute), got[2].at)
	sa, _ = r.p.PushTarget(a)
	require.Equal(t, pushStart.Add(time.Minute), sa.LastPushErrorTime)
	require.Equal(t, pushStart.Add(2*time.Minute), sa.LastPushExecutionTime)
}

// TestKeyPusher_RetryBoundedBySchedule: a RetryInterval beyond the next
// scheduled push does not put it off (§5.4.5.3: the key exchange is retried
// "at a faster rate than the key lifetime").
func TestKeyPusher_RetryBoundedBySchedule(t *testing.T) {
	r := newPushRig(t, 2)
	tg := pushTestTarget("urn:a")
	tg.RetryInterval = 24 * time.Hour
	require.NoError(t, r.p.AddPushTarget(tg))
	r.net.fail(&r.net.dialErr, tg.ApplicationURI, errors.New("unreachable"))
	r.connect(tg.ApplicationURI, "sg")
	r.await("error", func() bool { return len(r.errors()) == 1 && r.clk.Pending() == 1 })
	r.net.fail(&r.net.dialErr, tg.ApplicationURI, nil)
	r.clk.Advance(5 * time.Minute)
	r.awaitPushes(1, 1)
}

// TestKeyPusher_UnreachableDoesNotDelay: a target whose connection hangs
// does not delay the push to another, and Close ends it.
func TestKeyPusher_UnreachableDoesNotDelay(t *testing.T) {
	r := newPushRig(t, 2)
	hanging := make(chan struct{})
	r.net.onDial = func(ctx context.Context) error {
		r.net.mu.Lock()
		first := r.net.dials == 1
		r.net.mu.Unlock()
		if !first {
			return nil
		}
		close(hanging)
		<-ctx.Done()
		return ctx.Err()
	}
	a, b := r.add("a"), r.add("b")
	r.connect(a, "sg")
	<-hanging
	r.connect(b, "sg")
	require.Equal(t, b, r.awaitPushes(1, 1)[0].target)
	require.NoError(t, r.p.Close())
	require.Empty(t, r.errors(), "a cancelled push is not a failed one")
	st, _ := r.p.PushTarget(a)
	require.Zero(t, st.LastPushErrorTime)
}

// TestKeyPusher_Timeout: Timeout bounds a SetSecurityKeys call that does
// not return; the next group of the round is pushed.
func TestKeyPusher_Timeout(t *testing.T) {
	r := newPushRig(t, 2)
	r.p.cfg.Timeout = 20 * time.Millisecond
	calls := 0
	r.net.onSet = func(ctx context.Context) error {
		if calls++; calls > 1 {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}
	gate := make(chan struct{})
	r.net.onDial = func(context.Context) error { <-gate; return nil }
	a := r.add("a")
	r.connect(a, "other")
	r.connect(a, "sg")
	close(gate)
	r.await("the push of both groups", func() bool { return len(r.net.pushes()) >= 1 && len(r.errors()) == 1 })
	require.Contains(t, r.errors()[0], context.DeadlineExceeded.Error())
}

// TestKeyPusher_CloseInFlight: Close ends a SetSecurityKeys call in
// progress, joins and closes its session.
func TestKeyPusher_CloseInFlight(t *testing.T) {
	r := newPushRig(t, 2)
	in := make(chan struct{})
	r.net.onSet = func(ctx context.Context) error {
		close(in)
		<-ctx.Done()
		return ctx.Err()
	}
	a := r.add("a")
	_, err := r.p.ConnectSecurityGroup(a, "other")
	require.NoError(t, err)
	<-in
	r.connect(a, "sg")
	require.NoError(t, r.p.Close())
	require.Zero(t, r.net.open)
	require.Zero(t, r.clk.Pending())
	require.Empty(t, r.errors())
	require.NoError(t, r.p.Close(), "idempotent")

	require.ErrorIs(t, r.p.AddPushTarget(pushTestTarget("urn:z")), ErrPusherClosed)
	require.ErrorIs(t, r.p.RemovePushTarget(a), ErrPusherClosed)
	require.ErrorIs(t, r.p.AddFolder("f"), ErrPusherClosed)
	require.ErrorIs(t, r.p.RemoveFolder("f"), ErrPusherClosed)
	require.ErrorIs(t, r.p.TriggerKeyUpdate(a), ErrPusherClosed)
	require.ErrorIs(t, r.p.DisconnectSecurityGroup(a, "sg"), ErrPusherClosed)
	_, err = r.p.ConnectSecurityGroup(a, "sg")
	require.ErrorIs(t, err, ErrPusherClosed)
	require.Equal(t, ua.StatusBadInvalidState, StatusCode(err))
}

// TestKeyPusher_DisconnectInRound: a group disconnected while the round is
// connecting is not pushed; one connected again in the round is pushed
// once more after it.
func TestKeyPusher_DisconnectInRound(t *testing.T) {
	r := newPushRig(t, 2)
	in, gate := make(chan struct{}, 4), make(chan struct{})
	r.net.onDial = func(context.Context) error { in <- struct{}{}; <-gate; return nil }
	a := r.add("a")
	r.connect(a, "sg")
	<-in
	require.NoError(t, r.p.DisconnectSecurityGroup(a, "sg"))
	r.connect(a, "other")
	close(gate)
	got := r.awaitPushes(1, 1)
	require.Equal(t, "other", got[0].group)

	inSet, gateSet := make(chan struct{}, 4), make(chan struct{})
	r.net.mu.Lock()
	r.net.onSet = func(context.Context) error { inSet <- struct{}{}; <-gateSet; return nil }
	r.net.mu.Unlock()
	require.NoError(t, r.p.TriggerKeyUpdate(a))
	<-inSet
	replaced, err := r.p.ConnectSecurityGroup(a, "other")
	require.NoError(t, err)
	require.True(t, replaced, "Good_EntryReplaced: the push is triggered again")
	close(gateSet)
	r.awaitPushes(3, 1)
}

// TestKeyPusher_DisconnectBeforeKeyRead: keys made after a group was
// disconnected are not pushed, also when the round reads them then.
func TestKeyPusher_DisconnectBeforeKeyRead(t *testing.T) {
	clk := fakeclock.New(pushStart)
	var armed atomic.Bool
	reached, gate := make(chan struct{}), make(chan struct{})
	ks := NewKeyService(WithClock(func() time.Time {
		if armed.CompareAndSwap(true, false) {
			reached <- struct{}{}
			<-gate
		}
		return clk.Now()
	}))
	require.NoError(t, ks.AddSecurityGroup(storeGroup("sg", 2)))
	require.NoError(t, ks.AddSecurityGroup(storeGroup("other", 2)))
	net := &fakePushNet{clk: clk, onDial: func(context.Context) error { armed.Store(true); return nil }}
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	require.NoError(t, p.AddPushTarget(pushTestTarget("urn:t")))
	_, err = p.ConnectSecurityGroup("urn:t", "sg")
	require.NoError(t, err)
	<-reached
	net.mu.Lock()
	net.onDial = nil
	net.mu.Unlock()
	require.NoError(t, p.DisconnectSecurityGroup("urn:t", "sg"))
	require.NoError(t, ks.InvalidateKeys("sg"))
	close(gate)
	_, err = p.ConnectSecurityGroup("urn:t", "other")
	require.NoError(t, err)
	for end := time.Now().Add(20 * time.Second); len(net.pushes()) == 0; time.Sleep(time.Millisecond) {
		require.False(t, time.Now().After(end), "a push")
	}
	got := net.pushes()
	require.Len(t, got, 1)
	require.Equal(t, "other", got[0].group)
}

// TestKeyPusher_Trigger: TriggerKeyUpdate pushes all groups of the target
// "even if not currently scheduled" (§8.6.5).
func TestKeyPusher_Trigger(t *testing.T) {
	r := newPushRig(t, 2)
	a, b := r.add("a"), r.add("b")
	r.connect(a, "sg")
	r.awaitPushes(1, 1)
	r.connect(a, "other")
	r.awaitPushes(2, 1)
	r.connect(b, "sg")
	r.awaitPushes(3, 2)
	require.NoError(t, r.p.TriggerKeyUpdate(a))
	got := r.awaitPushes(5, 2)
	require.Equal(t, []string{a + "/other", a + "/sg"}, []string{got[3].target + "/" + got[3].group, got[4].target + "/" + got[4].group})
	require.ErrorIs(t, r.p.TriggerKeyUpdate("urn:none"), ua.StatusBadNotFound)
}

// TestKeyPusher_Rekey: after InvalidateKeys and ForceKeyRotation "the SKS
// shall push" the keys to all push targets of the group (§8.4.2, §8.4.3), and
// the schedule follows the new key.
func TestKeyPusher_Rekey(t *testing.T) {
	r := newPushRig(t, 2)
	a, b := r.add("a"), r.add("b")
	r.connect(a, "sg")
	r.awaitPushes(1, 1)
	r.connect(b, "other")
	r.awaitPushes(2, 2)
	r.clk.Advance(2 * time.Minute)
	require.NoError(t, r.ks.ForceKeyRotation("sg"))
	got := r.awaitPushes(3, 2)[2]
	require.Equal(t, a, got.target)
	require.Equal(t, uint32(2), got.keys.FirstTokenID)
	require.Len(t, got.keys.Keys, 3)
	require.Equal(t, 10*time.Minute, got.keys.TimeToNextKey)
	r.clk.Advance(3 * time.Minute) // half the KeyLifetime of the first key of other
	require.Equal(t, b, r.awaitPushes(4, 2)[3].target)
	r.clk.Advance(2 * time.Minute) // and of the key sg rotated to
	got = r.awaitPushes(5, 2)[4]
	require.Equal(t, a, got.target)
	require.Equal(t, uint32(2), got.keys.FirstTokenID)
	require.NoError(t, r.ks.InvalidateKeys("sg"))
	got = r.awaitPushes(6, 2)[5]
	require.Equal(t, a, got.target)
	require.Equal(t, uint32(5), got.keys.FirstTokenID)

	require.NoError(t, r.p.Close())
	require.NoError(t, r.ks.InvalidateKeys("sg"))
	require.Len(t, r.net.pushes(), 6)
	require.Empty(t, r.ks.rekeyed)
}

// TestKeyPusher_Remove: a removed target gets no push any more; a removed
// SecurityGroup is disconnected.
func TestKeyPusher_Remove(t *testing.T) {
	r := newPushRig(t, 2)
	var mu sync.Mutex
	var changes []string
	cancel := r.p.OnChange(func(uri string) {
		mu.Lock()
		defer mu.Unlock()
		changes = append(changes, uri)
	})
	a, b := r.add("a"), r.add("b")
	r.connect(a, "sg")
	r.connect(b, "sg")
	r.awaitPushes(2, 2)
	require.NoError(t, r.p.RemovePushTarget(a))
	require.ErrorIs(t, r.p.RemovePushTarget(a), ua.StatusBadNotFound)
	_, ok := r.p.PushTarget(a)
	require.False(t, ok)
	r.await("the timer of a", func() bool { return r.clk.Pending() == 1 })
	require.NoError(t, r.ks.RemoveSecurityGroup("sg"))
	st, _ := r.p.PushTarget(b)
	require.Empty(t, st.SecurityGroups)
	r.clk.Advance(time.Hour)
	r.await("no timer", func() bool { return r.clk.Pending() == 0 })
	require.Len(t, r.net.pushes(), 2)
	r.await("the changes of a and b", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(changes) >= 2 && slices.Contains(changes, a) && slices.Contains(changes, b)
	})
	cancel()
	// The functions are called in order: once a function registered later
	// is told about the folder, a cancelled one would have been told too.
	marker := make(chan struct{}, 1)
	stop := r.p.OnChange(func(uri string) {
		if uri == "" {
			select {
			case marker <- struct{}{}:
			default:
			}
		}
	})
	defer stop()
	require.NoError(t, r.p.AddFolder("f"))
	<-marker
	mu.Lock()
	require.NotContains(t, changes, "", "a cancelled function is not called")
	mu.Unlock()

	_, err := r.p.ConnectSecurityGroup(b, "sg")
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	_, err = r.p.ConnectSecurityGroup(a, "other")
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	require.ErrorIs(t, r.p.DisconnectSecurityGroup(a, "other"), ua.StatusBadNotFound)
	require.NoError(t, r.p.DisconnectSecurityGroup(b, "other"), "not connected")
}

// TestKeyPusher_KeysFail: an SKS that cannot give the keys is a failed push.
func TestKeyPusher_KeysFail(t *testing.T) {
	r := newPushRig(t, 2)
	gate := make(chan struct{})
	r.net.onDial = func(context.Context) error { <-gate; return nil }
	a := r.add("a")
	r.connect(a, "sg")
	// The group is gone, but for the target: as between the removal and
	// its event.
	r.ks.mu.Lock()
	delete(r.ks.groups, "sg")
	r.ks.mu.Unlock()
	close(gate)
	r.await("error", func() bool { return len(r.errors()) == 1 && r.clk.Pending() == 1 })
	require.Contains(t, r.errors()[0], ua.StatusBadNotFound.Error())
	_, wait := r.p.schedule(r.p.targets[a])
	require.Equal(t, time.Minute, wait, "RetryInterval")
}

// TestKeyPusher_Folders: §8.7.4, §8.7.5.
func TestKeyPusher_Folders(t *testing.T) {
	r := newPushRig(t, 2)
	require.NoError(t, r.p.AddFolder("line", "cell"))
	require.Equal(t, [][]string{{"line"}, {"line", "cell"}}, r.p.Folders())
	require.ErrorIs(t, r.p.AddFolder("line"), ua.StatusBadBrowseNameDuplicated)
	require.ErrorIs(t, r.p.AddFolder(), ua.StatusBadInvalidArgument)
	require.ErrorIs(t, r.p.AddFolder("line", ""), ua.StatusBadInvalidArgument)
	require.ErrorIs(t, r.p.AddFolder("\xff"), ua.StatusBadInvalidArgument)
	require.ErrorIs(t, r.p.AddFolder(strings.Repeat("x", 513)), ua.StatusBadInvalidArgument)
	tg := pushTestTarget("urn:a")
	tg.Folder = []string{"line", "other"}
	require.NoError(t, r.p.AddPushTarget(tg))
	r.add("b")
	require.Equal(t, [][]string{{"line"}, {"line", "cell"}, {"line", "other"}}, r.p.Folders())
	require.Len(t, r.p.PushTargets(), 2)
	require.ErrorIs(t, r.p.RemoveFolder("cell"), ua.StatusBadNotFound)
	require.NoError(t, r.p.RemoveFolder("line"))
	require.Empty(t, r.p.Folders())
	left := r.p.PushTargets()
	require.Len(t, left, 1)
	require.Equal(t, "urn:b", left[0].ApplicationURI)
}

// TestKeyPusher_AddPushTarget: the arguments AddPushTarget refuses.
func TestKeyPusher_AddPushTarget(t *testing.T) {
	r := newPushRig(t, 2)
	user := &ua.UserTokenPolicy{PolicyID: "u", TokenType: ua.UserTokenTypeUserName}
	ok := pushTestTarget("urn:ok")
	ok.UserTokenType = user
	require.NoError(t, r.p.AddPushTarget(ok))
	user.PolicyID = "changed"
	st, _ := r.p.PushTarget("urn:ok")
	require.Equal(t, "u", st.UserTokenType.PolicyID, "the configuration is a copy")
	require.ErrorIs(t, r.p.AddPushTarget(ok), ua.StatusBadNodeIDExists)

	for name, c := range map[string]struct {
		change func(*PushTarget)
		bad    []string
	}{
		"no ApplicationUri":    {func(x *PushTarget) { x.ApplicationURI = "" }, []string{"ApplicationUri"}},
		"no EndpointUrl":       {func(x *PushTarget) { x.EndpointURL = "" }, []string{"EndpointUrl"}},
		"EndpointUrl":          {func(x *PushTarget) { x.EndpointURL = "://" }, []string{"EndpointUrl"}},
		"EndpointUrl scheme":   {func(x *PushTarget) { x.EndpointURL = "file://host/x" }, []string{"EndpointUrl"}},
		"EndpointUrl user":     {func(x *PushTarget) { x.EndpointURL = "opc.tcp://u:p@host" }, []string{"EndpointUrl"}},
		"policy None":          {func(x *PushTarget) { x.SecurityPolicyURI = ua.SecurityPolicyURINone }, []string{"SecurityPolicyUri"}},
		"unknown policy":       {func(x *PushTarget) { x.SecurityPolicyURI = "urn:policy" }, []string{"SecurityPolicyUri"}},
		"no identity for type": {func(x *PushTarget) { x.UserTokenType = &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeCertificate} }, []string{"UserTokenType"}},
		"too few keys":         {func(x *PushTarget) { x.RequestedKeyCount = 2 }, []string{"RequestedKeyCount"}},
		"RetryInterval":        {func(x *PushTarget) { x.RetryInterval = 99 * time.Millisecond }, []string{"RetryInterval"}},
		"several":              {func(x *PushTarget) { x.ApplicationURI, x.RetryInterval = "", -1 }, []string{"ApplicationUri", "RetryInterval"}},
		"folder":               {func(x *PushTarget) { x.Folder = []string{""} }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			x := pushTestTarget("urn:x")
			c.change(&x)
			err := r.p.AddPushTarget(x)
			require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
			var bad *PushTargetError
			if c.bad == nil {
				require.False(t, errors.As(err, &bad))
				return
			}
			require.ErrorAs(t, err, &bad)
			require.Equal(t, c.bad, bad.Arguments)
			require.Contains(t, err.Error(), strings.Join(c.bad, ", "))
		})
	}
	require.Len(t, r.p.PushTargets(), 1)
}

func TestNewKeyPusher(t *testing.T) {
	_, err := NewKeyPusher(nil, KeyPusherConfig{Dial: (&fakePushNet{}).dial})
	require.Error(t, err)
	_, err = NewKeyPusher(NewKeyService(), KeyPusherConfig{})
	require.Error(t, err)
	ks := NewKeyService()
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: (&fakePushNet{}).dial})
	require.NoError(t, err)
	require.Same(t, ks, p.KeyService())
	require.Equal(t, DefaultPushTimeout, p.cfg.Timeout)
	require.NoError(t, p.Close())
}

// TestKeyPusher_SystemClock: with the system clock, a short KeyLifetime
// rotates on the target as on the SKS.
func TestKeyPusher_SystemClock(t *testing.T) {
	ks := NewKeyService()
	require.NoError(t, ks.AddSecurityGroup(SecurityGroupConfig{
		SecurityGroupID: "sg", SecurityPolicyURI: PolicyURIAes128CTR, KeyLifetime: 200 * time.Millisecond, MaxFutureKeyCount: 2,
	}))
	net := &fakePushNet{clk: fakeclock.New(pushStart)}
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	require.NoError(t, p.AddPushTarget(pushTestTarget("urn:a")))
	_, err = p.ConnectSecurityGroup("urn:a", "sg")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		recs := net.pushes()
		return len(recs) > 0 && recs[len(recs)-1].keys.FirstTokenID >= 3
	}, 20*time.Second, 5*time.Millisecond)
}

// TestAuthorize_PushTargets: the operations on push targets need "at least
// a signed communication channel" (§8.6.3 to §8.7.3), the others an
// encrypted one.
func TestAuthorize_PushTargets(t *testing.T) {
	ctx := context.Background()
	for _, op := range []Operation{OpConfigurePushTargets, OpConnectSecurityGroup, OpDisconnectSecurityGroup} {
		require.NotContains(t, op.String(), "?")
		require.NoError(t, Authorize(ctx, AllowAll, &Caller{SecurityMode: ua.MessageSecurityModeSign}, op, ""))
		require.NoError(t, Authorize(ctx, AllowAll, &Caller{SecurityMode: ua.MessageSecurityModeSignAndEncrypt}, op, ""))
		require.ErrorIs(t, Authorize(ctx, AllowAll, &Caller{SecurityMode: ua.MessageSecurityModeNone}, op, ""), ua.StatusBadSecurityModeInsufficient)
		require.ErrorIs(t, Authorize(ctx, AllowAll, nil, op, ""), ua.StatusBadSecurityModeInsufficient)
		require.ErrorIs(t, Authorize(ctx, nil, &Caller{SecurityMode: ua.MessageSecurityModeSign}, op, ""), ua.StatusBadUserAccessDenied)
	}
	require.ErrorIs(t, Authorize(ctx, AllowAll, &Caller{SecurityMode: ua.MessageSecurityModeSign}, OpGetSecurityKeys, ""), ua.StatusBadSecurityModeInsufficient)
}
