// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// TestRequestNoncesPerSecurityGroup: the ActionRequests of a runtime are
// numbered per SecurityGroup and token.
func TestRequestNoncesPerSecurityGroup(t *testing.T) {
	t.Parallel()
	ks := regressKeys(t, "a", "b")
	require.NoError(t, ks.ForceKeyRotation("b")) // another token than that of a
	src := map[string]security.KeySource{"a": regressSource(t, ks, "a"), "b": regressSource(t, ks, "b")}
	p, err := New(NewConfiguration(nil), WithKeySource("a", src["a"]), WithKeySource("b", src["b"]))
	require.NoError(t, err)
	var got []uint32
	for _, g := range []string{"a", "b", "a", "b", "a"} {
		parts, err := p.encodeAction(&actionSend{ctx: context.Background(), enc: encUADP, mode: ua.MessageSecurityModeSign, groupID: g,
			nm: &message.NetworkMessage{
				Type: message.NetworkMessageDataSet, PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1),
				UADPMask: ua.UADPNetworkMessageContentMaskPublisherID | ua.UADPNetworkMessageContentMaskPayloadHeader,
				Messages: []*message.DataSetMessage{{DataSetWriterID: 100, Type: message.DataSetMessageActionRequest, Valid: true, ActionTargetID: 1}},
				Action:   &message.ActionHeader{Type: message.ActionRequest, CorrelationData: []byte{1}},
			}}, 0)
		require.NoError(t, err)
		nm, err := uadp.Decode(parts[0], &uadp.DecodeOptions{Security: func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
			return ua.MessageSecurityModeSign, src[g], nil
		}})
		require.NoError(t, err)
		got = append(got, binary.LittleEndian.Uint32(nm.Security.MessageNonce[4:]))
	}
	require.Equal(t, []uint32{1, 1, 2, 2, 3}, got)
}

// TestNonceRecordsPerGroupAndKind: the bound of the records is that of a
// SecurityGroup and kind.
func TestNonceRecordsPerGroupAndKind(t *testing.T) {
	t.Parallel()
	ks := regressKeys(t, "A", "B")
	a, b := regressSource(t, ks, "A"), regressSource(t, ks, "B")
	tr, now := newNonceTracker(nil), time.Unix(1000, 0)
	kb := nonceKey{kind: nonceActionRequest, sender: "req", token: 1, group: "B"}
	kd := nonceKey{kind: nonceDataSet, sender: "req", token: 1, group: "A"}
	require.True(t, tr.accept(kb, b, 7, 0, now))
	require.True(t, tr.accept(kd, a, 7, 0, now))
	for i := range maxNonceRecords + 1 {
		require.Equal(t, i < maxNonceRecords, tr.accept(nonceKey{kind: nonceActionRequest, sender: strconv.Itoa(i), token: 1, group: "A"}, a, 1, 0, now.Add(time.Millisecond)))
	}
	require.Equal(t, maxNonceRecords+2, tr.len())
	require.False(t, tr.accept(kb, b, 7, 0, now.Add(2*time.Millisecond)))
	require.False(t, tr.accept(kd, a, 7, 0, now.Add(2*time.Millisecond)))
	require.True(t, tr.accept(kb, b, 8, 0, now.Add(2*time.Millisecond)))
}

// TestNonceRecordOfAnEarlierToken: the record of a token stays while its sender
// goes on under another token; it is discarded with the others once the sender
// is silent (Part 14 §7.2.3).
func TestNonceRecordOfAnEarlierToken(t *testing.T) {
	t.Parallel()
	ks := regressKeys(t, "sg")
	src := regressSource(t, ks, "sg")
	tr, now := newNonceTracker(nil), time.Unix(1000, 0)
	k1 := nonceKey{kind: nonceDataSet, sender: "8", token: 1, group: "sg"}
	k2 := k1
	k2.token = 2
	const expiry = 2 * time.Second
	require.True(t, tr.accept(k1, src, 5, expiry, now))
	for i := range uint32(10) {
		now = now.Add(time.Second)
		require.True(t, tr.accept(k2, src, i+1, expiry, now))
		require.False(t, tr.accept(k1, src, 5, expiry, now))
	}
	require.True(t, tr.accept(k1, src, 6, expiry, now), "a newer one of the earlier token")
	// Of another sender.
	other := k1
	other.sender = "9"
	require.True(t, tr.accept(other, src, 1, 0, now))
	now = now.Add(expiry)
	require.True(t, tr.accept(k2, src, 1, expiry, now), "a publisher that restarted after a silence")
	require.Equal(t, 2, tr.len(), "the records of a silent sender are dropped")
	require.False(t, tr.accept(other, src, 1, 0, now))
}

// TestNonceRecordOfOtherKeys: a token that gets other keys starts its sequence
// again; the record of the keys it had stays while the token is held.
func TestNonceRecordOfOtherKeys(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := security.Aes128CTR()
	key := func() []byte {
		k, err := security.GenerateKey(p, nil)
		require.NoError(t, err)
		return k
	}
	k1, k2 := key(), key()
	src, ring := security.NewKeyRing("sg", p), security.NewKeyRing("sg", p)
	require.NoError(t, src.SetKeys(p.URI(), 1, [][]byte{k1}, 0, 0))
	require.NoError(t, ring.SetKeys(p.URI(), 1, [][]byte{k1}, 0, 0))
	sub, cid, _, rec := signedSubscriber(t, url, 0, WithKeySource("sg", ring))
	s := &signedSender{t: t, keys: src, nonce: 100}
	first := s.encode(1, 1)
	bus.inject(url, "", first)
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 1 }, 3*time.Second, time.Millisecond)
	// The SKS lost its state: token 1 has other keys.
	require.NoError(t, src.SetKeys(p.URI(), 1, [][]byte{k2}, 0, 0))
	require.NoError(t, ring.SetKeys(p.URI(), 1, [][]byte{k2}, 0, 0))
	s.nonce = 0
	bus.inject(url, "", s.encode(2, 2))
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 2 }, 3*time.Second, time.Millisecond)
	require.Zero(t, nonceDiscards(t, sub, cid))
	// And the earlier ones again.
	require.NoError(t, ring.SetKeys(p.URI(), 1, [][]byte{k1}, 0, 0))
	bus.inject(url, "", first)
	require.Eventually(t, func() bool { return nonceDiscards(t, sub, cid) == 1 }, 3*time.Second, time.Millisecond)

	// A message that was decoded without keys is not checked.
	c := sub.conns[0]
	require.True(t, sub.freshNonce(c, c.gen, &message.NetworkMessage{Security: &message.SecurityHeader{}}, nil, 0, time.Now()))
}

// hookedSource calls hook once it gave the keys of a received message.
type hookedSource struct {
	security.KeySource
	hook atomic.Pointer[func()]
}

func (s *hookedSource) KeysForToken(tokenID uint32) (*security.Keys, error) {
	k, err := s.KeySource.KeysForToken(tokenID)
	if h := s.hook.Swap(nil); h != nil {
		(*h)()
	}
	return k, err
}

// TestNonceOfTheKeySourceUsed: a message is checked with the KeySource it was
// verified with, also when the SecurityGroup has another one, or none, right after.
func TestNonceOfTheKeySourceUsed(t *testing.T) {
	t.Parallel()
	ks := regressKeys(t, "sg", "other")
	for name, next := range map[string]security.KeySource{"none": nil, "another": regressSource(t, ks, "other")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			src := &hookedSource{KeySource: regressSource(t, ks, "sg")}
			sub, cid, _, rec := signedSubscriber(t, url, 0, WithKeySource("sg", src))
			first := (&signedSender{t: t, keys: src}).encode(1, 1)
			hook := func() { sub.SetKeySource("sg", next) }
			src.hook.Store(&hook)
			bus.inject(url, "", first)
			require.Eventually(t, func() bool { return len(rec.dataSets()) == 1 }, 3*time.Second, time.Millisecond)
			sub.SetKeySource("sg", src)
			bus.inject(url, "", first)
			require.Eventually(t, func() bool { return nonceDiscards(t, sub, cid) == 1 }, 3*time.Second, time.Millisecond)
			require.Len(t, rec.dataSets(), 1)

			// Whether a token is held is asked without the restart gate.
			require.Equal(t, safeSource{p: sub, ks: sub.isolated(src, "sg")}, sub.keysFor("sg").ungated())
			sub.GateSecurityGroup("sg")
			require.Equal(t, safeSource{p: sub, ks: sub.isolated(src, "sg")}, sub.keysFor("sg").ungated())
			require.Nil(t, sub.keysFor("none"))
		})
	}
}

// TestNonceOfTooManySenders: a message of one sender more than a connection has
// records for is ignored, and so stay the copies of those of the others.
func TestNonceOfTooManySenders(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg")
	src := regressSource(t, ks, "sg")
	sub, cid, _, rec := signedSubscriber(t, url, 0, WithKeySource("sg", src))
	s := &signedSender{t: t, keys: src}
	first := s.encode(1, 1)
	bus.inject(url, "", first)
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 1 }, 3*time.Second, time.Millisecond)
	// Other senders: their writer groups are not those of the reader, but a
	// reader without a filter would hear them.
	c := sub.conns[0]
	for i := range maxNonceRecords - 1 {
		require.True(t, c.nonces.accept(nonceKey{kind: nonceDataSet, sender: strconv.Itoa(i), token: 1, group: "sg"}, src, 1, 0, time.Now()))
	}
	require.False(t, c.nonces.accept(nonceKey{kind: nonceDataSet, sender: "new", token: 1, group: "sg"}, src, 1, 0, time.Now()))
	bus.inject(url, "", first)
	require.Eventually(t, func() bool { return nonceDiscards(t, sub, cid) == 1 }, 3*time.Second, time.Millisecond)
	bus.inject(url, "", s.encode(2, 2))
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 2 }, 3*time.Second, time.Millisecond)

	// ActionRequests without RequestorId, each a sender, have a table of their own.
	tr := newNonceTracker(nil)
	require.True(t, tr.accept(nonceKey{kind: nonceActionRequest, sender: "r", token: 1, group: "sg"}, src, 1, 0, time.Now()))
	for i := range maxSingleRecords + 1 {
		require.Equal(t, i < maxSingleRecords, tr.accept(nonceKey{kind: nonceActionRequest, corr: strconv.Itoa(i), single: true, token: 1, group: "sg"}, src, 1, 0, time.Now()))
	}
	require.True(t, tr.accept(nonceKey{kind: nonceActionRequest, sender: "s", token: 1, group: "sg"}, src, 1, 0, time.Now()))
}

// TestNonceOldTokenAfterKeyChange: copies of messages under a past key are
// ignored while their publisher goes on under the next one.
func TestNonceOldTokenAfterKeyChange(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := security.Aes128CTR()
	var keys [][]byte
	for range 2 {
		k, err := security.GenerateKey(p, nil)
		require.NoError(t, err)
		keys = append(keys, k)
	}
	ring := security.NewKeyRing("sg", p)
	require.NoError(t, ring.SetKeys(p.URI(), 1, keys, 0, 0))
	sub, cid, _, rec := signedSubscriber(t, url, 100, WithKeySource("sg", ring))
	s := &signedSender{t: t, keys: ring}
	var old [][]byte
	for i := range uint16(5) {
		old = append(old, s.encode(i+1, int32(i)))
		bus.inject(url, "", old[i])
	}
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 5 }, 3*time.Second, time.Millisecond)
	require.NoError(t, ring.SetKeys(p.URI(), 2, keys[1:], 0, 0)) // token 1 is a past key
	s.nonce = 0
	n := 5
	for end, seq := time.Now().Add(400*time.Millisecond), uint16(0); time.Now().Before(end); n++ {
		seq += 9000 // beyond the window of the earlier messages
		bus.inject(url, "", s.encode(seq, 100))
		time.Sleep(10 * time.Millisecond)
	}
	require.Eventually(t, func() bool { return len(rec.dataSets()) == n }, 3*time.Second, time.Millisecond)
	for _, b := range old {
		bus.inject(url, "", b)
	}
	require.Eventually(t, func() bool { return nonceDiscards(t, sub, cid) == 5 }, 3*time.Second, time.Millisecond)
	require.Len(t, rec.dataSets(), n)
}

// TestNonceSweepAsksTheSourceOfTheGroup: whether a token is still held is asked
// of the KeySource the group has now, without its gate.
func TestNonceSweepAsksTheSourceOfTheGroup(t *testing.T) {
	t.Parallel()
	var clock atomic.Int64
	clock.Store(time.Unix(1000, 0).UnixNano())
	ring := rotatingRing(t, &clock, time.Minute)
	p, err := New(NewConfiguration(nil), WithKeySource("sg", ring))
	require.NoError(t, err)
	p.GateSecurityGroup("sg")
	tr, now := newNonceTracker(p.ungatedSource), time.Unix(1000, 0)
	k := nonceKey{kind: nonceActionRequest, sender: "r", token: 2, group: "sg"}
	require.True(t, tr.accept(k, p.ungatedSource("sg"), 7, 0, now))
	p.SetKeySource("sg", ring)
	sweep := func() {
		now = now.Add(2 * time.Minute)
		tr.accept(nonceKey{kind: nonceDataSet, sender: now.String(), group: "x"}, ring, 1, 0, now)
	}
	sweep()
	require.False(t, tr.accept(k, p.ungatedSource("sg"), 7, 0, now), "the KeySource was set again")
	p.SetKeySource("sg", nil)
	sweep()
	require.False(t, tr.accept(k, ring, 7, 0, now), "the group has no KeySource at the moment")
	// The next source does not have the token.
	p.SetKeySource("sg", security.NewKeyRing("sg", security.Aes128CTR()))
	sweep()
	require.True(t, tr.accept(k, ring, 7, 0, now))
}

// TestActionRequestsAfterConnectionIsAddedAgain: a Responder ignores the copy of
// an ActionRequest it executed also after its connection was removed and added,
// and executes the next ones.
func TestActionRequestsAfterConnectionIsAddedAgain(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg")
	src := regressSource(t, ks, "sg")
	var runs atomic.Int32
	cfg := responderConfig(url, 50*time.Millisecond, ua.MessageSecurityModeSign)
	resp := startReal(t, cfg, WithActionHandler("Calc", 1, func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		runs.Add(1)
		return addHandler(ctx, in)
	}), WithKeySource("sg", src))
	req := startReal(t, requestorConfig(url), WithKeySource("sg", src))
	waitRunning(t, resp, "Responder")
	waitRunning(t, req, "Requestor")
	waitResponder(t, resp)
	tg := calcTarget()
	tg.SecurityMode, tg.SecurityGroupID = ua.MessageSecurityModeSign, "sg"
	call := func() {
		_, err := req.CallAction(context.Background(), tg, int32s(2, 3))
		require.NoError(t, err)
	}
	call()
	var captured []byte
	for _, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, &uadp.DecodeOptions{Security: func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
			return ua.MessageSecurityModeSign, src, nil
		}})
		if err == nil && nm.Action != nil && nm.Action.Type == message.ActionRequest {
			captured = s.Payload
			break
		}
	}
	require.NotNil(t, captured)
	for i := range int32(2) {
		require.NoError(t, resp.RemoveConnection(mustID(t, resp, KindConnection, Root, "Responder")))
		_, err := resp.AddConnection(cfg.Connections[0])
		require.NoError(t, err)
		waitRunning(t, resp, "Responder")
		waitResponder(t, resp)
		bus.inject(url, "", captured)
		cid := mustID(t, resp, KindConnection, Root, "Responder")
		require.Eventually(t, func() bool { return nonceDiscards(t, resp, cid) > 0 }, 3*time.Second, time.Millisecond)
		require.Equal(t, i+1, runs.Load())
		call()
		require.Equal(t, i+2, runs.Load())
	}
}

// TestActionRequestsAfterAddressChange: a Responder that has another address
// ignores the copy of an ActionRequest it executed at the first one, and the copy
// of one it executed at the second one when it is back.
func TestActionRequestsAfterAddressChange(t *testing.T) {
	t.Parallel()
	url, moved := memURL(t), memURL(t)+"-moved"
	src := regressSource(t, regressKeys(t, "sg"), "sg")
	var runs atomic.Int32
	cfg := responderConfig(url, 50*time.Millisecond, ua.MessageSecurityModeSign)
	resp := startReal(t, cfg, WithActionHandler("Calc", 1, func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		runs.Add(1)
		return addHandler(ctx, in)
	}), WithKeySource("sg", src))
	req := startReal(t, requestorConfig(url), WithKeySource("sg", src))
	waitRunning(t, resp, "Responder")
	waitRunning(t, req, "Requestor")
	waitResponder(t, resp)
	tg := calcTarget()
	tg.SecurityMode, tg.SecurityGroupID = ua.MessageSecurityModeSign, "sg"
	// captured is the request of the call at url after the first n messages,
	// before its acknowledgement.
	captured := func(url string, n int) []byte {
		for _, s := range bus.sentTo(url)[n:] {
			nm, err := uadp.Decode(s.Payload, &uadp.DecodeOptions{Security: func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
				return ua.MessageSecurityModeSign, src, nil
			}})
			if err == nil && nm.Action != nil && nm.Action.Type == message.ActionRequest && nm.Messages[0].ActionState == ua.ActionStateExecuting {
				return s.Payload
			}
		}
		require.FailNow(t, "no request")
		return nil
	}
	at := url
	for i := range int32(4) {
		n := len(bus.sentTo(at))
		_, err := req.CallAction(context.Background(), tg, int32s(2, 3))
		require.NoError(t, err)
		require.Equal(t, i+1, runs.Load())
		copied := captured(at, n)
		at = []string{moved, url}[i%2]
		for p, name := range map[*PubSub]string{resp: "Responder", req: "Requestor"} {
			id := mustID(t, p, KindConnection, Root, name)
			cc, err := p.ConnectionConfig(id)
			require.NoError(t, err)
			cc.Address = ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: at})
			require.NoError(t, p.RemoveConnection(id))
			_, err = p.AddConnection(cc)
			require.NoError(t, err)
			waitRunning(t, p, name)
		}
		waitResponder(t, resp)
		cid := mustID(t, resp, KindConnection, Root, "Responder")
		require.Eventually(t, func() bool {
			bus.inject(at, "", copied)
			return nonceDiscards(t, resp, cid) > 0
		}, 3*time.Second, 5*time.Millisecond)
		w := mustID(t, resp, KindDataSetWriter, mustID(t, resp, KindWriterGroup, cid, "Actions"), "CalcWriter")
		require.Zero(t, actCounters(resp, w).ActionRequestsReceived)
		require.Equal(t, i+1, runs.Load())
	}
}

// requestConnection is a connection with records of ActionRequests.
func requestConnection(name, url string, pub uint64) *connection {
	return &connection{base: base{name: name}, url: url, hasPub: pub != 0, pubID: message.NewPublisherID(message.PublisherIDUInt16, pub),
		requests: newNonceTracker(nil)}
}

// TestRequestRecordsOfRemovedConnections: which records a connection starts with.
func TestRequestRecordsOfRemovedConnections(t *testing.T) {
	t.Parallel()
	conn := requestConnection
	ks := newFakeKeys(1)
	key := func(sender string) nonceKey {
		return nonceKey{kind: nonceActionRequest, sender: sender, token: 1, group: "sg"}
	}
	accept := func(c *connection, sender string, seq uint32) bool {
		return c.requests.accept(key(sender), ks, seq, 0, time.Unix(1000, 0))
	}
	var s requestRecords
	var live []*connection
	add := func(name, url string, pub uint64) *connection {
		c := conn(name, url, pub)
		c.requests = s.take(c, live, nil)
		live = append(live, c)
		return c
	}
	remove := func(c *connection) {
		live = slices.DeleteFunc(live, func(x *connection) bool { return x == c })
		s.keep(c)
	}
	a, b, sub, other := add("a", "u", 1), add("b", "v", 1), add("s", "u", 0), add("o", "u", 2)
	require.NotSame(t, a.requests, b.requests, "connections at the same time")
	require.True(t, accept(a, "r", 10))
	require.True(t, accept(b, "r", 5))
	for _, c := range []*connection{a, b, sub, other} {
		remove(c)
	}
	require.Len(t, s, 3)
	otherType := conn("a", "u", 1)
	otherType.pubID = message.NewPublisherID(message.PublisherIDUInt32, 1)
	for _, c := range []*connection{conn("a", "u", 3), otherType} {
		require.Zero(t, s.take(c, nil, nil).len(), "another PublisherId")
	}

	// Both again: each has its own.
	a2, b2 := add("a", "u", 1), add("b", "v", 1)
	require.Same(t, a.requests, a2.requests)
	require.Same(t, b.requests, b2.requests)
	remove(a2)
	require.Len(t, s, 3)

	// Another address, then another name.
	a3 := add("a", "w", 1)
	require.Same(t, a.requests, a3.requests)
	remove(a3)
	a4 := add("renamed", "w", 1)
	require.Same(t, a.requests, a4.requests)
	// One at the first address meanwhile has those so far.
	a5 := add("a", "u", 1)
	require.NotSame(t, a.requests, a5.requests)
	require.False(t, accept(a5, "r", 10))
	require.True(t, accept(a5, "r", 11))
	require.True(t, accept(a4, "r", 11), "not those of the other connection")
	remove(a5)
	remove(a4)
	remove(b2)

	// Another address and name: those of all.
	require.True(t, accept(b2, "q", 3))
	c := add("c", "x", 1)
	require.False(t, accept(c, "r", 11))
	require.False(t, accept(c, "q", 3))
	require.True(t, accept(c, "r", 12))
	remove(c)
	// It is what there is at each address.
	require.False(t, accept(add("a", "u", 1), "r", 12))

	s = nil
	for i := range maxRequestRecords + 1 {
		s.keep(conn(fmt.Sprint(i), "u", 1))
	}
	require.Len(t, s, maxRequestRecords)
	require.Equal(t, "1", s[0].name)
}

// TestMergedNonces: the newest numbers of several trackers, the records that took
// a message last.
func TestMergedNonces(t *testing.T) {
	t.Parallel()
	ks := newFakeKeys(1)
	key := func(sender string) nonceKey { return nonceKey{kind: nonceActionRequest, sender: sender, group: "sg"} }
	a, b := newNonceTracker(nil), newNonceTracker(nil)
	now := time.Unix(1000, 0)
	for sender, seqs := range map[string][2]uint32{"older": {7, 5}, "newer": {5, 7}, "wrapped": {5, 1<<32 - 1}} {
		require.True(t, a.accept(key(sender), ks, seqs[0], 0, now))
		require.True(t, b.accept(key(sender), ks, seqs[1], 0, now.Add(time.Second)))
	}
	// Numbers that are no sequence at one of them, or both.
	for _, x := range []struct {
		tr     *nonceTracker
		sender string
	}{{a, "one"}, {a, "both"}, {b, "both"}} {
		require.True(t, x.tr.accept(key(x.sender), ks, 1, 0, now))
		require.True(t, x.tr.accept(key(x.sender), ks, 1<<31, 0, now))
	}
	require.True(t, b.accept(key("one"), ks, 1<<31+5, 0, now))
	m := mergedNonces(nil, []*nonceTracker{a, b})
	for _, sender := range []string{"older", "newer"} {
		require.False(t, m.accept(key(sender), ks, 7, 0, now), sender)
		require.True(t, m.accept(key(sender), ks, 8, 0, now), sender)
	}
	require.False(t, m.accept(key("wrapped"), ks, 5, 0, now))
	require.True(t, m.accept(key("wrapped"), ks, 6, 0, now))
	require.False(t, m.accept(key("one"), ks, 1<<31+5, 0, now))
	require.True(t, m.accept(key("both"), ks, 1, 0, now))

	// All are kept, also more than the limit.
	a, b = newNonceTracker(nil), newNonceTracker(nil)
	for i := range maxNonceRecords {
		require.True(t, a.accept(key(fmt.Sprint("a", i)), ks, 1, 0, now.Add(time.Duration(i))))
	}
	require.True(t, b.accept(key("b"), ks, 1, 0, now.Add(time.Hour)))
	m = mergedNonces(nil, []*nonceTracker{b, a})
	require.Equal(t, maxNonceRecords+1, m.len())
	for _, sender := range []string{"b", "a0", "a1"} {
		require.False(t, m.accept(key(sender), ks, 1, 0, now))
	}
	require.False(t, m.accept(key("new"), ks, 1, 0, now))
	require.True(t, m.accept(key("a0"), ks, 2, 0, now))
}
