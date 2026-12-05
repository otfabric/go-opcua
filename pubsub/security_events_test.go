// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// secRecorder records the security events of a runtime.
type secRecorder struct {
	mu     sync.Mutex
	events []SecurityEvent
}

func (r *secRecorder) ObserveSecurity(e SecurityEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// find returns the events of kind for which match holds.
func (r *secRecorder) find(kind SecurityEventKind, match func(SecurityEvent) bool) []SecurityEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []SecurityEvent
	for _, e := range r.events {
		if e.Kind == kind && (match == nil || match(e)) {
			out = append(out, e)
		}
	}
	return out
}

// wait waits for an event of kind with reason, and returns the first one.
func (r *secRecorder) wait(t *testing.T, kind SecurityEventKind, reason DropReason) SecurityEvent {
	t.Helper()
	match := func(e SecurityEvent) bool { return e.Reason == reason }
	require.Eventually(t, func() bool { return len(r.find(kind, match)) > 0 }, 5*time.Second, time.Millisecond,
		"no %s event for %s", kind, reason)
	return r.find(kind, match)[0]
}

// fastObserver reports the counts every few milliseconds.
func fastObserver(r *secRecorder) Option {
	return WithSecurityObserver(r, SecurityObserverOptions{FlushInterval: 5 * time.Millisecond})
}

func pub16(v uint64) message.PublisherID { return message.NewPublisherID(message.PublisherIDUInt16, v) }

// TestSecurityObserverSignedDrops: messages a secured reader drops are
// counted by reason with the ids they claim and the SecurityGroup; the
// events carry no key material.
func TestSecurityObserverSignedDrops(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg")
	src := regressSource(t, ks, "sg")
	rec := &secRecorder{}
	sub, cid, _, data := signedSubscriber(t, url, 0, WithKeySource("sg", src), fastObserver(rec))
	s := &signedSender{t: t, keys: src}

	first := s.encode(1, 1)
	bus.inject(url, "", first)
	require.Eventually(t, func() bool { return len(data.dataSets()) == 1 }, 3*time.Second, time.Millisecond)

	// The same message again.
	bus.inject(url, "", first)
	e := rec.wait(t, SecurityMessagesDropped, DropReplay)
	require.Equal(t, SecurityKeys{Connection: cid, PublisherID: pub16(8), HasPublisherID: true, WriterGroupID: 1, SecurityGroupID: "sg"}, e.Keys)
	require.Equal(t, uint64(1), e.Count)
	require.False(t, e.Since.IsZero())
	require.True(t, e.Since.Before(e.Time) || e.Since.Equal(e.Time))

	// Signed with other keys of the same SecurityGroup.
	other := &signedSender{t: t, keys: regressSource(t, regressKeys(t, "sg"), "sg")}
	bus.inject(url, "", other.encode(2, 2))
	e = rec.wait(t, SecurityMessagesDropped, DropSecurity)
	require.Equal(t, "sg", e.Keys.SecurityGroupID)
	require.Equal(t, pub16(8), e.Keys.PublisherID)

	// A token the reader has no key for.
	p := security.Aes128CTR()
	ring := security.NewKeyRing("sg", p)
	k, err := security.GenerateKey(p, nil)
	require.NoError(t, err)
	require.NoError(t, ring.SetKeys(p.URI(), 50, [][]byte{k}, time.Hour, time.Hour))
	ahead := &signedSender{t: t, keys: ring}
	bus.inject(url, "", ahead.encode(3, 3))
	e = rec.wait(t, SecurityMessagesDropped, DropUnknownKey)
	require.Equal(t, "sg", e.Keys.SecurityGroupID)

	// A copy of the DataSetMessage in a new NetworkMessage: the reader
	// drops it, for the group it requires.
	bus.inject(url, "", s.encode(1, 1))
	e = rec.wait(t, SecurityMessagesDropped, DropSequence)
	require.Equal(t, "sg", e.Keys.SecurityGroupID)
	require.NotZero(t, e.Keys.Reader)
	require.Equal(t, cid, e.Keys.Connection)

	// Not secured at all.
	b, err := uadp.Encode(&message.NetworkMessage{
		Type: message.NetworkMessageDataSet, UADPMask: DefaultUADPNetworkMessageContentMask,
		PublisherID: pub16(8), GroupHeader: message.GroupHeader{WriterGroupID: 1},
		Messages: []*message.DataSetMessage{{DataSetWriterID: 1, Type: message.DataSetMessageKeyFrame, Valid: true,
			Fields: []*message.Field{{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(4))}}}}},
	}, nil)
	require.NoError(t, err)
	bus.inject(url, "", b)
	e = rec.wait(t, SecurityMessagesDropped, DropSecurityMode)
	require.Equal(t, "sg", e.Keys.SecurityGroupID, "the group the reader requires")

	// Not a message.
	bus.inject(url, "", []byte{0xff, 0xff, 0xff})
	e = rec.wait(t, SecurityMessagesDropped, DropDecode)
	require.Equal(t, cid, e.Keys.Connection)
	require.Len(t, data.dataSets(), 1)
	require.Zero(t, sub.SecurityEventsDropped())
}

// TestSecurityObserverReaderDrops: the drops of a reader are counted with
// the reader and the DataSetWriterId.
func TestSecurityObserverReaderDrops(t *testing.T) {
	t.Parallel()
	rec := &secRecorder{}
	f := subscriberOnly(t, nil, fastObserver(rec))
	f.send(msg(message.DataSetMessageKeyFrame, 5, 1, 2, 3))
	f.send(msg(message.DataSetMessageKeyFrame, 5, 1, 2, 3))
	e := rec.wait(t, SecurityMessagesDropped, DropSequence)
	require.Equal(t, f.rid, e.Keys.Reader)
	require.NotZero(t, e.Keys.Connection)
	require.Equal(t, uint16(20), e.Keys.DataSetWriterID)
	require.Equal(t, uint16(10), e.Keys.WriterGroupID)
	require.Equal(t, pub16(7), e.Keys.PublisherID)

	old := msg(message.DataSetMessageKeyFrame, 4, 1, 2, 3)
	f.send(old)
	require.Eventually(t, func() bool {
		n := uint64(0)
		for _, e := range rec.find(SecurityMessagesDropped, func(e SecurityEvent) bool { return e.Reason == DropSequence }) {
			n += e.Count
		}
		return n == 2
	}, 5*time.Second, time.Millisecond)
}

// TestSecurityObserverVersionDrops: a DataSetMessage of a MetaData version
// the reader does not have is counted for the reader.
func TestSecurityObserverVersionDrops(t *testing.T) {
	t.Parallel()
	rec := &secRecorder{}
	f := subscriberOnly(t, func(r *ua.DataSetReaderDataType) {
		r.DataSetMetaData.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: 1, MinorVersion: 1}
	}, fastObserver(rec))
	nm := msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3)
	nm.Messages[0].MetaDataVersion = ua.ConfigurationVersionDataType{MajorVersion: 2, MinorVersion: 2}
	nm.Messages[0].UADPMask |= ua.UADPDataSetMessageContentMaskMajorVersion | ua.UADPDataSetMessageContentMaskMinorVersion
	f.send(nm)
	e := rec.wait(t, SecurityMessagesDropped, DropVersion)
	require.Equal(t, f.rid, e.Keys.Reader)
	require.Equal(t, uint16(20), e.Keys.DataSetWriterID)
}

// TestSecurityObserverActions: refused ActionRequests are counted by reason
// with the Requestor; an admitted one is reported with its ids.
func TestSecurityObserverActions(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	rec := &secRecorder{}
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeNone), WithActionHandler("Calc", 1, addHandler),
		fastObserver(rec), WithActionOptions(ActionOptions{Rate: 0.001, Burst: 1}))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	cid := mustID(t, resp, KindConnection, Root, "Responder")

	// An Action target the writer does not have.
	bus.inject(url, "", rawRequest(t, 1, 9, 1, ua.ActionStateExecuting, "c1", 2, 3))
	e := rec.wait(t, SecurityActionRefused, DropUnknownTarget)
	require.Equal(t, cid, e.Keys.Connection)
	require.NotZero(t, e.Keys.Writer)
	require.Equal(t, uint16(9), e.Keys.ActionTargetID)
	require.Equal(t, pub16(7), e.Keys.RequestorID)
	require.True(t, e.Keys.HasRequestorID)

	// Admitted.
	bus.inject(url, "", rawRequest(t, 1, 1, 2, ua.ActionStateExecuting, "c2", 2, 3))
	require.Eventually(t, func() bool { return len(rec.find(SecurityActionAdmitted, nil)) == 1 }, 5*time.Second, time.Millisecond)
	a := rec.find(SecurityActionAdmitted, nil)[0]
	require.Equal(t, ua.StatusOK, a.Status)
	require.Equal(t, uint16(2), a.Keys.RequestID)
	require.Equal(t, uint16(1), a.Keys.ActionTargetID)
	require.Equal(t, uint16(100), a.Keys.DataSetWriterID)
	require.Equal(t, pub16(1), a.Keys.PublisherID)
	require.Equal(t, uint64(1), a.Count)

	// Beyond the rate.
	bus.inject(url, "", rawRequest(t, 1, 1, 3, ua.ActionStateExecuting, "c3", 2, 3))
	rec.wait(t, SecurityActionRefused, DropRate)

	// Of an unknown Action writer of this publisher.
	nm, err := uadp.Decode(rawRequest(t, 1, 1, 4, ua.ActionStateExecuting, "c4", 2, 3), nil)
	require.NoError(t, err)
	nm.Messages[0].DataSetWriterID = 101
	b, err := uadp.Encode(nm, nil)
	require.NoError(t, err)
	bus.inject(url, "", b)
	require.Eventually(t, func() bool {
		return len(rec.find(SecurityActionRefused, func(e SecurityEvent) bool {
			return e.Reason == DropUnknownTarget && e.Keys.Writer == 0
		})) > 0
	}, 5*time.Second, time.Millisecond)
}

// TestSecurityObserverAdmittedStatus: an admitted request without a handler
// is reported with the status it is answered with.
func TestSecurityObserverAdmittedStatus(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	rec := &secRecorder{}
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeNone), fastObserver(rec))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	bus.inject(url, "", rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "c1", 2, 3))
	require.Eventually(t, func() bool { return len(rec.find(SecurityActionAdmitted, nil)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, ua.StatusBadNotImplemented, rec.find(SecurityActionAdmitted, nil)[0].Status)

	// Inputs that do not match the RequestDataSetMetaData.
	bus.inject(url, "", rawRequest(t, 1, 1, 2, ua.ActionStateExecuting, "c2"))
	require.Eventually(t, func() bool { return len(rec.find(SecurityActionAdmitted, nil)) == 2 }, 5*time.Second, time.Millisecond)
	require.NotEqual(t, ua.StatusOK, rec.find(SecurityActionAdmitted, nil)[1].Status)
}

// TestSecurityObserverActionConcurrency: a request beyond MaxConcurrent is
// refused.
func TestSecurityObserverActionConcurrency(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	rec := &secRecorder{}
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeNone), fastObserver(rec),
		WithActionOptions(ActionOptions{MaxConcurrent: 1}))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	bus.inject(url, "", rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "c1", 2, 3))
	bus.inject(url, "", rawRequest(t, 1, 1, 2, ua.ActionStateExecuting, "c2", 2, 3))
	e := rec.wait(t, SecurityActionRefused, DropConcurrency)
	require.Equal(t, uint16(2), e.Keys.RequestID)
}

// TestSecurityObserverActionReplay: a secured ActionRequest whose nonce was
// seen is refused as a replay; one without the security of the writer is
// dropped.
func TestSecurityObserverActionReplay(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg")
	rec := &secRecorder{}
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeSign), WithActionHandler("Calc", 1, addHandler),
		WithKeySource("sg", regressSource(t, ks, "sg")), fastObserver(rec))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)

	src := regressSource(t, ks, "sg")
	nm, err := uadp.Decode(rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "c1", 2, 3), nil)
	require.NoError(t, err)
	b, err := uadp.Encode(nm, &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSign, Keys: src, NonceSequence: 1})
	require.NoError(t, err)
	bus.inject(url, "", b)
	require.Eventually(t, func() bool { return len(rec.find(SecurityActionAdmitted, nil)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, "sg", rec.find(SecurityActionAdmitted, nil)[0].Keys.SecurityGroupID)
	bus.inject(url, "", b)
	e := rec.wait(t, SecurityActionRefused, DropReplay)
	require.Equal(t, "sg", e.Keys.SecurityGroupID)

	bus.inject(url, "", rawRequest(t, 1, 1, 2, ua.ActionStateExecuting, "c2", 2, 3))
	rec.wait(t, SecurityMessagesDropped, DropSecurityMode)
}

// TestSecurityObserverActionWriterSecurity: an ActionRequest NetworkMessage
// for two writers of the Responder, signed, which the writer of a Sign group
// accepts, is refused for the writer of a SignAndEncrypt group with
// DropSecurityMode and counted as a rejected ActionRequest, while the other
// writer admits its request.
func TestSecurityObserverActionWriterSecurity(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg")
	strict := WriterGroup("Actions", 10, 0, DataSetWriter("CalcWriter", 100, "Calc"))
	Secure(strict, ua.MessageSecurityModeSignAndEncrypt, "sg")
	signed := WriterGroup("Signed", 11, 0, DataSetWriter("SignedWriter", 200, "Calc"))
	Secure(signed, ua.MessageSecurityModeSign, "sg")
	cfg := NewConfiguration([]*ua.PublishedDataSetDataType{actionPDS()},
		AttachWriterGroups(memConnection("Responder", url, uint16(1)), strict, signed))
	rec := &secRecorder{}
	resp := startReal(t, cfg, WithActionHandler("Calc", 1, addHandler),
		WithKeySource("sg", regressSource(t, ks, "sg")), fastObserver(rec))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	cid := mustID(t, resp, KindConnection, Root, "Responder")

	nm, err := uadp.Decode(rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "c1", 2, 3), nil)
	require.NoError(t, err)
	other := *nm.Messages[0]
	other.DataSetWriterID, other.RequestID = 200, 2
	nm.Messages = append(nm.Messages, &other)
	b, err := uadp.Encode(nm, &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSign, Keys: regressSource(t, ks, "sg"), NonceSequence: 1})
	require.NoError(t, err)
	bus.inject(url, "", b)
	e := rec.wait(t, SecurityActionRefused, DropSecurityMode)
	require.Equal(t, cid, e.Keys.Connection)
	require.NotZero(t, e.Keys.Writer)
	require.Equal(t, uint16(100), e.Keys.DataSetWriterID)
	require.Equal(t, uint16(1), e.Keys.RequestID)
	require.Equal(t, "sg", e.Keys.SecurityGroupID)
	require.Eventually(t, func() bool { return len(rec.find(SecurityActionAdmitted, nil)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, uint16(200), rec.find(SecurityActionAdmitted, nil)[0].Keys.DataSetWriterID)
	require.Equal(t, uint64(1), actCounters(resp, cid).ActionRequestsRejected)
}

// TestSecurityObserverMetaDataTooLarge: a DataSetMetaData announced in a
// discovery response with more than a subscriber accepts is dropped as
// undecodable, counted as a decode error and reported with the ids the
// message claims. It describes more namespaces than are accepted: one over
// maxNetworkMetaDataFields fields takes megabytes and seconds to encode and
// decode, under the race detector beyond the deadline of the event on a
// loaded runner (TestNetworkMetaDataFieldCountIsBounded bounds the fields).
func TestSecurityObserverMetaDataTooLarge(t *testing.T) {
	t.Parallel()
	rec := &secRecorder{}
	f := subscriberOnly(t, nil, fastObserver(rec))
	before := counters(t, f.p).DecodeErrors
	md := &ua.DataSetMetaDataType{Name: "big", Namespaces: make([]string, maxNetworkMetaDataNamespaces+1),
		Fields: []*ua.FieldMetaData{{Name: "f", BuiltInType: uint8(ua.TypeIDInt32), ValueRank: -1}}}
	for i := range md.Namespaces {
		md.Namespaces[i] = fmt.Sprint("urn:", i)
	}
	require.ErrorIs(t, checkNetworkMetaData(md), errMetaDataTooLarge)
	f.send(&message.NetworkMessage{
		Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: pub16(7),
		Discovery:   &message.Discovery{Type: message.DiscoveryDataSetMetaData, DataSetWriterID: 20, MetaData: md, StatusCode: ua.StatusGood},
	})
	// The subscriber counts the drop for the observer before the decode
	// error: from then on the next report has it.
	require.Eventually(t, func() bool { return counters(t, f.p).DecodeErrors == before+1 }, 5*time.Second, time.Millisecond,
		"the announcement is not a decode error")
	e := rec.wait(t, SecurityMessagesDropped, DropDecode)
	require.Equal(t, pub16(7), e.Keys.PublisherID)
	require.True(t, e.Keys.HasPublisherID)
	require.NotZero(t, e.Keys.Connection)
	require.Equal(t, uint64(1), e.Count)
	require.Equal(t, before+1, counters(t, f.p).DecodeErrors)
}

// failingObserver panics on the first event and ends its goroutine on the
// second; it records the others.
type failingObserver struct {
	secRecorder
	n int
}

func (o *failingObserver) ObserveSecurity(e SecurityEvent) {
	o.n++
	switch o.n {
	case 1:
		panic("observer")
	case 2:
		runtime.Goexit()
	}
	o.secRecorder.ObserveSecurity(e)
}

// TestSecurityObserverContract: an observer that panics or ends its
// goroutine misses nothing after it and changes nothing; events that do not
// fit the queue are counted; Close reports the counts of the last interval.
func TestSecurityObserverContract(t *testing.T) {
	t.Parallel()
	o := &failingObserver{}
	p, err := New(nil, WithSecurityObserver(o, SecurityObserverOptions{FlushInterval: time.Hour}))
	require.NoError(t, err)
	for i := range 3 {
		p.ReportSecurityEvent(SecurityEvent{Count: uint64(i)})
	}
	p.dropped(DropDecode, nil, nil, nil, 0, "")
	require.NoError(t, p.Close())
	got := o.find(SecurityApplication, nil)
	require.Len(t, got, 1)
	require.Equal(t, uint64(2), got[0].Count)
	require.False(t, got[0].Time.IsZero())
	require.Len(t, o.find(SecurityMessagesDropped, nil), 1, "reported by Close")

	p.ReportSecurityEvent(SecurityEvent{})
	require.Equal(t, uint64(1), p.SecurityEventsDropped(), "after Close")
	require.NoError(t, p.Close())
}

// TestSecurityObserverQueue: the runtime never waits for the observer.
func TestSecurityObserverQueue(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	p, err := New(nil, WithSecurityObserver(SecurityObserverFunc(func(SecurityEvent) { <-release }),
		SecurityObserverOptions{QueueSize: 1, FlushInterval: time.Hour, MaxKeys: 1}))
	require.NoError(t, err)
	for range 10 {
		p.ReportSecurityEvent(SecurityEvent{Kind: SecurityApplication})
	}
	require.GreaterOrEqual(t, p.SecurityEventsDropped(), uint64(8))
	close(release)
	require.NoError(t, p.Close())
}

// TestSecurityObserverUnkeyed: beyond MaxKeys keys the counts are reported
// without reason and keys.
func TestSecurityObserverUnkeyed(t *testing.T) {
	t.Parallel()
	rec := &secRecorder{}
	p, err := New(nil, WithSecurityObserver(rec, SecurityObserverOptions{FlushInterval: time.Hour, MaxKeys: 1}))
	require.NoError(t, err)
	p.dropped(DropDecode, nil, nil, nil, 1, "")
	p.dropped(DropDecode, nil, nil, nil, 2, "")
	p.dropped(DropDecode, nil, nil, nil, 3, "")
	require.NoError(t, p.Close())
	require.Len(t, rec.find(SecurityMessagesDropped, func(e SecurityEvent) bool { return e.Reason == DropDecode }), 1)
	u := rec.find(SecurityMessagesDropped, func(e SecurityEvent) bool { return e.Reason == DropUnkeyed })
	require.Len(t, u, 1)
	require.Equal(t, uint64(2), u[0].Count)
}

// TestSecurityObserverDefaults: the default interval reports at Close.
func TestSecurityObserverDefaults(t *testing.T) {
	t.Parallel()
	rec := &secRecorder{}
	p, err := New(nil, WithSecurityObserver(rec, SecurityObserverOptions{}))
	require.NoError(t, err)
	p.refusedAction(DropRate, nil, nil, nil, nil, "")
	require.NoError(t, p.Close())
	require.Len(t, rec.find(SecurityActionRefused, nil), 1)
}

// TestSecurityObserverNone: without an observer nothing is counted or
// reported.
func TestSecurityObserverNone(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	p.ReportSecurityEvent(SecurityEvent{})
	p.dropped(DropDecode, nil, nil, nil, 0, "")
	p.refusedAction(DropRate, nil, nil, nil, nil, "")
	p.admittedAction(nil, nil, nil, nil, "", ua.StatusOK)
	require.Zero(t, p.SecurityEventsDropped())
	require.Nil(t, p.sec)
	require.Nil(t, p.tally)
}

// TestDropReason: the reasons of the codec errors.
func TestDropReason(t *testing.T) {
	t.Parallel()
	require.Equal(t, DropSecurityMode, dropReason(uadp.ErrSecurityMode))
	require.Equal(t, DropUnknownKey, dropReason(security.ErrNoKeys))
	require.Equal(t, DropSecurity, dropReason(security.ErrSignature))
	require.Equal(t, DropDecode, dropReason(uadp.ErrMalformed))
	require.Equal(t, "g", expectedGroup("g", nil))
	require.Empty(t, expectedGroup("", []*readerSnap{{mode: ua.MessageSecurityModeNone, groupID: "x"}}))
}

// receiveAllocsV150 is the allocations of a received UADP key frame with one
// reader and no DataSetHandler at v1.50.0 (TestReceiveGuardAllocs).
const receiveAllocsV150 = 47

// TestSecurityObserverReceiveAllocs: without an observer the receive path
// allocates no more than at v1.50.0; the race detector changes the counts,
// so they are compared without it only.
func TestSecurityObserverReceiveAllocs(t *testing.T) {
	url := memURL(t)
	md, _ := clone(testMD)
	sub := startReal(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("r", uint16(7), 10, 20, md)))))
	waitRunning(t, sub, "sub")
	sub.lock()
	c := sub.conns[0]
	gen := c.gen
	sub.unlock()
	payloads := make([][]byte, 0, 2001)
	for i := range 2001 {
		b, err := uadp.Encode(msg(message.DataSetMessageKeyFrame, uint32(i+10), 1, 2, 3), nil)
		require.NoError(t, err)
		payloads = append(payloads, b)
	}
	i := 0
	allocs := testing.AllocsPerRun(2000, func() {
		sub.receive(c, gen, &transport.Message{Payload: payloads[i], Received: time.Now()})
		i++
	})
	t.Logf("allocations per received message: %.1f (v1.50.0: %d)", allocs, receiveAllocsV150)
	if !raceEnabled {
		require.LessOrEqual(t, allocs, float64(receiveAllocsV150))
	}
	require.Zero(t, counters(t, sub).DecodeErrors)
}

// TestPubSubHasObserver: the hook that pubsub/sks asks tells a runtime with
// a SecurityObserver from one without.
func TestPubSubHasObserver(t *testing.T) {
	plain, err := New(nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = plain.Close() })
	observed, err := New(nil, WithSecurityObserver(&secRecorder{}, SecurityObserverOptions{FlushInterval: time.Hour}))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = observed.Close() })

	require.False(t, secobs.PubSubObserved(plain))
	require.True(t, secobs.PubSubObserved(observed))
	require.False(t, secobs.PubSubObserved((*PubSub)(nil)))
	require.False(t, secobs.PubSubObserved("not a runtime"))
}
