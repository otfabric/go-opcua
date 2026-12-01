// SPDX-License-Identifier: MIT

package pubsub

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// expiringRing is rotatingRing with a KeyLifetime of an hour, and the time at
// which its last key may not be used any more.
func expiringRing(t *testing.T, now *atomic.Int64) (*security.KeyRing, int64) {
	t.Helper()
	start := time.Unix(1000, 0)
	now.Store(start.UnixNano())
	return rotatingRing(t, now, time.Hour), start.Add(5 * time.Hour).UnixNano()
}

// renew gives a ring two new keys after the last one it has.
func renew(t *testing.T, r *security.KeyRing) {
	t.Helper()
	p := r.Policy()
	last := r.CurrentTokenID()
	cur, err := security.GenerateKey(p, nil)
	require.NoError(t, err)
	require.NoError(t, r.SetKeys(p.URI(), security.NextTokenID(last), [][]byte{cur}, time.Hour, time.Hour))
}

// TestPublisherKeysExpired: a WriterGroup whose last key expired two
// KeyLifetimes ago is in Error and sends nothing, until there are new keys
// (Part 14 §6.2.12.2 Table 89, §5.4.5.3); one that never had keys is
// PreOperational (§5.4.5.3).
func TestPublisherKeysExpired(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	var clock atomic.Int64
	ring, end := expiringRing(t, &clock)
	pub := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")},
		AttachWriterGroups(memConnection("c", url, uint16(1)),
			Secure(WriterGroup("wg", 1, 5*time.Millisecond, DataSetWriter("w", 1, "pds")), ua.MessageSecurityModeSign, "sg"),
			Secure(WriterGroup("none", 2, 5*time.Millisecond, DataSetWriter("w2", 2, "pds")), ua.MessageSecurityModeSign, "empty"))),
		WithDataSource(NewMemoryDataSource()), WithKeySource("sg", ring),
		WithKeySource("empty", security.NewKeyRing("empty", security.Aes128CTR())))
	cid := mustID(t, pub, KindConnection, Root, "c")
	wg := mustID(t, pub, KindWriterGroup, cid, "wg")
	none := mustID(t, pub, KindWriterGroup, cid, "none")
	w := mustID(t, pub, KindDataSetWriter, wg, "w")
	waitState(t, pub, w, ua.PubSubStateOperational)
	waitState(t, pub, none, ua.PubSubStatePreOperational)

	// Expired, but not for two KeyLifetimes: the group goes on.
	clock.Store(end - 1)
	sent := len(bus.sentTo(url))
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > sent+2 }, 5*time.Second, time.Millisecond)
	require.True(t, ring.Stale())
	s, err := pub.State(wg)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStateOperational, s)

	clock.Store(end)
	waitState(t, pub, wg, ua.PubSubStateError)
	waitState(t, pub, w, ua.PubSubStatePaused)
	st, err := pub.Status(wg)
	require.NoError(t, err)
	require.ErrorIs(t, st.LastError, security.ErrKeyExpired)
	s, err = pub.State(none)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStatePreOperational, s)
	sent = len(bus.sentTo(url))
	time.Sleep(50 * time.Millisecond)
	require.Len(t, bus.sentTo(url), sent, "nothing is sent with the expired key")

	renew(t, ring)
	waitState(t, pub, w, ua.PubSubStateOperational)
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > sent }, 5*time.Second, time.Millisecond)
	require.Equal(t, uint32(4), decodeSent(t, bus.sentTo(url)[sent].Payload).Token)
}

// TestReaderKeysExpired: a DataSetReader does not process messages of a key
// that expired two KeyLifetimes ago and is in Error (Part 14 §6.2.12.2
// Table 89, §5.4.5.3); with new keys it is PreOperational until the first
// message (§6.2.1 Table 2).
func TestReaderKeysExpired(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	var clock atomic.Int64
	ring, end := expiringRing(t, &clock)
	sub, cid, rid, rec := signedSubscriber(t, url, 0, WithKeySource("sg", ring))
	s := &signedSender{t: t, keys: ring}
	clock.Store(end - 1)
	last := s.encode(1, 1)
	bus.inject(url, "", last)
	waitState(t, sub, rid, ua.PubSubStateOperational)

	next := s.encode(2, 2)
	clock.Store(end)
	// The check runs every keyCheckInterval.
	waitState(t, sub, rid, ua.PubSubStateError)
	st, err := sub.Status(rid)
	require.NoError(t, err)
	require.ErrorIs(t, st.LastError, security.ErrKeyExpired)
	bus.inject(url, "", next)
	require.Eventually(t, func() bool {
		st, err := sub.Status(cid)
		return err == nil && st.Counters.DecodeErrors == 1
	}, 5*time.Second, time.Millisecond)
	require.Len(t, rec.dataSets(), 1)

	renew(t, ring)
	waitState(t, sub, rid, ua.PubSubStatePreOperational)
	s.nonce = 0
	bus.inject(url, "", s.encode(3, 3))
	waitState(t, sub, rid, ua.PubSubStateOperational)
	require.Equal(t, uint32(4), ring.CurrentTokenID())

	// Expired again, this time the message comes before the check.
	clock.Store(time.Unix(0, end).Add(3 * time.Hour).UnixNano())
	waitState(t, sub, rid, ua.PubSubStateError)
	renew(t, ring)
	s.nonce = 0
	c := sub.conns[0]
	sub.lock()
	gen := c.gen
	sub.processDSM(c.rgs[0].readers[0], &message.NetworkMessage{Type: message.NetworkMessageDataSet},
		&message.DataSetMessage{DataSetWriterID: 1, Type: message.DataSetMessageKeepAlive, Valid: true}, encUADP, time.Now(), new(maxAbsentFields))
	st2 := c.rgs[0].readers[0].state
	sub.unlock()
	require.Equal(t, ua.PubSubStateOperational, st2)
	sub.checkReaderKeys(c, gen)
	state, err := sub.State(rid)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStateOperational, state)
	sub.lock()
	require.False(t, c.rgs[0].readers[0].keysExpired)
	sub.unlock()

	// Of a connection that stopped or whose key source is gone.
	sub.checkReaderKeys(c, gen+1)
	sub.SetKeySource("sg", nil)
	sub.checkReaderKeys(c, gen)
	sub.SetKeySource("sg", stoppingSource{KeySource: ring, stop: func() {
		sub.lock()
		c.gen++
		sub.unlock()
	}})
	sub.checkReaderKeys(c, gen)
	sub.lock()
	c.gen = gen
	sub.unlock()
	state, err = sub.State(rid)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStateOperational, state)
}

// stoppingSource calls stop when it is asked for its keys.
type stoppingSource struct {
	security.KeySource
	stop func()
}

func (s stoppingSource) CurrentKeys() (*security.Keys, error) {
	s.stop()
	return nil, security.ErrKeyExpired
}

// TestNonceTrackerKeepsExpiredToken: the record of an expired token that the
// ring still holds stays: SetKeys may make the token valid again, and what
// was received before must not be taken again.
func TestNonceTrackerKeepsExpiredToken(t *testing.T) {
	t.Parallel()
	var clock atomic.Int64
	ring, end := expiringRing(t, &clock)
	tr := newNonceTracker(nil)
	key := nonceKey{kind: nonceDataSet, token: 3}
	now := time.Unix(1000, 0)
	require.True(t, tr.accept(key, ring, 5, 0, now))
	clock.Store(end)
	now = now.Add(time.Hour)
	require.True(t, tr.accept(nonceKey{kind: nonceDataSet, token: 9}, ring, 1, 0, now)) // sweeps
	require.False(t, tr.accept(key, ring, 5, 0, now))
}

// requestingSource counts the calls of RequestKeys.
type requestingSource struct {
	security.KeySource
	n     atomic.Int32
	panic bool
}

func (s *requestingSource) RequestKeys() {
	s.n.Add(1)
	if s.panic {
		panic("boom")
	}
}

// resign changes a signed message, with the security header at h, and signs
// it again.
func resign(t *testing.T, b []byte, keys *security.Keys, change func(h []byte)) []byte {
	t.Helper()
	b = bytes.Clone(b)
	p := security.Aes128CTR()
	hdr := binary.LittleEndian.AppendUint32([]byte{0x01}, keys.TokenID)
	i := bytes.Index(b, append(hdr, security.MessageNonceLength))
	require.Positive(t, i)
	change(b[i:])
	b = b[:len(b)-p.SignatureLength()]
	sig, err := p.Sign(keys, b)
	require.NoError(t, err)
	return append(b, sig...)
}

// forceKeyReset sets the Force key reset flag (Part 14 §7.2.4.4.2 Table 154).
func forceKeyReset(h []byte) { h[0] |= 0x08 }

// TestForceKeyReset: a message with the Force key reset flag makes the
// Subscriber fetch the keys of its SecurityGroup (Part 14 §7.2.4.4.2 Table
// 154), once the message is authenticated and not a copy; it is processed as
// any other.
func TestForceKeyReset(t *testing.T) {
	t.Parallel()
	for name, gate := range map[string]bool{"plain": false, "panic": false, "gated": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			var clock atomic.Int64
			ring, _ := expiringRing(t, &clock)
			src := &requestingSource{KeySource: ring, panic: name == "panic"}
			sub, cid, _, rec := signedSubscriber(t, url, 0, WithKeySource("sg", src))
			if gate {
				// Token 1 is seen current, 2 coming: 2 is fresh.
				sub.GateSecurityGroup("sg")
				_, _ = sub.SecurityGroupGate("sg")
				clock.Add(int64(time.Hour))
				_, open := sub.SecurityGroupGate("sg")
				require.True(t, open)
			}
			s := &signedSender{t: t, keys: ring}
			keys, err := ring.CurrentKeys()
			require.NoError(t, err)

			bus.inject(url, "", s.encode(1, 1))
			require.Eventually(t, func() bool { return len(rec.dataSets()) == 1 }, 5*time.Second, time.Millisecond)
			require.Zero(t, src.n.Load())

			// Not authenticated: no request.
			forged := resign(t, s.encode(2, 2), keys, forceKeyReset)
			forged[len(forged)-1] ^= 1
			bus.inject(url, "", forged)
			require.Eventually(t, func() bool {
				st, err := sub.Status(cid)
				return err == nil && st.Counters.DecodeErrors == 1
			}, 5*time.Second, time.Millisecond)
			require.Zero(t, src.n.Load())

			reset := resign(t, s.encode(3, 3), keys, forceKeyReset)
			bus.inject(url, "", reset)
			require.Eventually(t, func() bool { return len(rec.dataSets()) == 2 }, 5*time.Second, time.Millisecond)
			require.Equal(t, int32(1), src.n.Load())

			// A copy: no request.
			bus.inject(url, "", reset)
			require.Eventually(t, func() bool { return nonceDiscards(t, sub, cid) == 1 }, 5*time.Second, time.Millisecond)
			require.Equal(t, int32(1), src.n.Load())

			// A source that cannot fetch.
			sub.SetKeySource("sg", ring)
			if !gate {
				bus.inject(url, "", resign(t, s.encode(4, 4), keys, forceKeyReset))
				require.Eventually(t, func() bool { return len(rec.dataSets()) == 3 }, 5*time.Second, time.Millisecond)
			}
			ks, ok := sub.source("sg").(safeSource)
			require.True(t, ok)
			ks.RequestKeys()
			require.Equal(t, int32(1), src.n.Load())
			sub.SetKeySource("sg", nil)
			sub.requestKeys(&message.NetworkMessage{Security: &message.SecurityHeader{Signed: true, ForceKeyReset: true}}, "sg")
		})
	}
}

// TestForceKeyResetAction: the same with an ActionRequest at the Responder.
func TestForceKeyResetAction(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg")
	src := &requestingSource{KeySource: regressSource(t, ks, "sg")}
	resp := startReal(t, responderConfig(url, 50*time.Millisecond, ua.MessageSecurityModeSign),
		WithActionHandler("Calc", 1, addHandler), WithKeySource("sg", src))
	req := startReal(t, requestorConfig(url), WithKeySource("sg", regressSource(t, ks, "sg")))
	waitRunning(t, resp, "Responder")
	waitRunning(t, req, "Requestor")
	waitResponder(t, resp)
	tg := calcTarget()
	tg.SecurityMode, tg.SecurityGroupID = ua.MessageSecurityModeSign, "sg"
	_, err := req.CallAction(context.Background(), tg, int32s(2, 3))
	require.NoError(t, err)
	require.Zero(t, src.n.Load())

	dopts := &uadp.DecodeOptions{Security: func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
		return ua.MessageSecurityModeSign, src, nil
	}}
	keys, err := src.CurrentKeys()
	require.NoError(t, err)
	for _, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, dopts)
		if err == nil && nm.Action != nil && nm.Action.Type == message.ActionRequest {
			bus.inject(url, "", resign(t, s.Payload, keys, func(h []byte) {
				forceKeyReset(h)
				binary.LittleEndian.PutUint32(h[10:], 1000) // the SequenceNumber of the MessageNonce
			}))
			require.Eventually(t, func() bool { return src.n.Load() == 1 }, 5*time.Second, time.Millisecond)
			return
		}
	}
	t.Fatal("no ActionRequest sent")
}

// TestReaderKeysExpiredOnly: expired keys concern the secured readers of
// their SecurityGroup, not an unsecured reader that names it.
func TestReaderKeysExpiredOnly(t *testing.T) {
	t.Parallel()
	var clock atomic.Int64
	ring, end := expiringRing(t, &clock)
	md := MetaData("pds", Field{Name: "a", Type: ua.TypeIDInt32})
	group := func(name string, mode ua.MessageSecurityMode) *ua.ReaderGroupDataType {
		return Secure(ReaderGroup(name, DataSetReader("r", uint16(8), 1, 1, md)), mode, "sg")
	}
	sub := start(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", memURL(t), nil),
		group("plain", ua.MessageSecurityModeNone), group("signed", ua.MessageSecurityModeSign))),
		WithKeySource("sg", ring))
	cid := mustID(t, sub, KindConnection, Root, "sub")
	plain := mustID(t, sub, KindDataSetReader, mustID(t, sub, KindReaderGroup, cid, "plain"), "r")
	signed := mustID(t, sub, KindDataSetReader, mustID(t, sub, KindReaderGroup, cid, "signed"), "r")
	waitState(t, sub, plain, ua.PubSubStatePreOperational)
	waitState(t, sub, signed, ua.PubSubStatePreOperational)
	clock.Store(end)
	waitState(t, sub, signed, ua.PubSubStateError)
	s, err := sub.State(plain)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStatePreOperational, s)
}
