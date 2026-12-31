// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// panicSource is a KeySource whose methods panic while it is broken: all of
// them, or Policy only.
type panicSource struct {
	security.KeySource
	broken, policy atomic.Bool
}

func (s *panicSource) Policy() security.Policy {
	if s.policy.Load() {
		panic("key source bug")
	}
	return s.KeySource.Policy()
}

func (s *panicSource) CurrentKeys() (*security.Keys, error) {
	if s.broken.Load() {
		panic("key source bug")
	}
	return s.KeySource.CurrentKeys()
}

func (s *panicSource) KeysForToken(id uint32) (*security.Keys, error) {
	if s.broken.Load() {
		panic("key source bug")
	}
	return s.KeySource.KeysForToken(id)
}

func newPanicSource(t *testing.T) *panicSource {
	t.Helper()
	return &panicSource{KeySource: testRing(t)}
}

// A KeySource that panics is one without keys: a writer group waits for them,
// a reader refuses the message, and the program goes on.
func TestRecoversKeySourcePanic(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	pubKeys, subKeys := newPanicSource(t), newPanicSource(t)
	subKeys.KeySource = pubKeys.KeySource
	rec := &recorder{}
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		Secure(ReaderGroup("rg", DataSetReader("r", uint16(5), 7, 1, pds.DataSetMetaData)), ua.MessageSecurityModeSignAndEncrypt, "sg"))),
		WithKeySource("sg", subKeys), WithDataSetHandler(rec.handler))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	pubKeys.broken.Store(true)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)),
		Secure(WriterGroup("wg", 7, 5*time.Millisecond, DataSetWriter("w", 1, "pds")), ua.MessageSecurityModeSignAndEncrypt, "sg"))),
		WithKeySource("sg", pubKeys), WithDataSource(ds))
	waitState(t, p, wgID(t, p), ua.PubSubStatePreOperational)
	require.Eventually(t, func() bool { return counters(t, p).Panics > 2 }, 5*time.Second, time.Millisecond)
	_, err := p.Diagnostics(wgID(t, p))
	require.NoError(t, err)

	// The encoder and its Policy.
	pubKeys.broken.Store(false)
	pubKeys.policy.Store(true)
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)
	require.Eventually(t, func() bool { return counters(t, p).EncodeErrors > 0 }, 5*time.Second, time.Millisecond)
	require.Empty(t, bus.sentTo(url))

	// The decoder.
	subKeys.broken.Store(true)
	pubKeys.policy.Store(false)
	require.Eventually(t, func() bool { return counters(t, sub).DecodeErrors > 0 && counters(t, sub).Panics > 0 }, 5*time.Second, time.Millisecond)
	require.Empty(t, rec.dataSets())
	subKeys.broken.Store(false)
	require.Eventually(t, func() bool { return len(rec.dataSets()) > 0 }, 5*time.Second, time.Millisecond)

	// The gate of a SecurityGroup.
	pubKeys.broken.Store(true)
	p.GateSecurityGroup("sg")
	gated, open := p.SecurityGroupGate("sg")
	require.True(t, gated)
	require.False(t, open)
}

// A KeySourceLookup that panics knows no keys, the next one is asked.
func TestRecoversKeySourceLookupPanic(t *testing.T) {
	t.Parallel()
	keys := newPanicSource(t)
	p, err := New(NewConfiguration(nil),
		WithKeySourceLookup(func(string) security.KeySource { panic("lookup bug") }),
		WithKeySourceLookup(func(string) security.KeySource { return keys }))
	require.NoError(t, err)
	// An application gets its KeySource, not the one the runtime uses.
	require.Same(t, keys, p.KeySource("sg"))
	require.Equal(t, uint64(1), rootCounters(t, p).Panics)
}

// DiscoveryOptions.Endpoints is called while a probe is answered.
func TestRecoversEndpointsPanic(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")},
		AttachWriterGroups(memConnection("pub", url, uint16(5)), WriterGroup("wg", 7, time.Hour, DataSetWriter("w", 1, "pds")))),
		WithDiscovery(DiscoveryOptions{Endpoints: func() []*ua.EndpointDescription { panic("endpoints bug") }}))
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	b, err := uadp.Encode(&message.NetworkMessage{
		Type:    message.NetworkMessageDiscoveryRequest,
		Request: &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPublisherEndpoints},
	}, nil)
	require.NoError(t, err)
	bus.inject(url, "", b)
	require.Eventually(t, func() bool { return len(announced(t, url, message.DiscoveryPublisherEndpoints)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, ua.StatusBadInternalError, announced(t, url, message.DiscoveryPublisherEndpoints)[0].StatusCode)
	require.Equal(t, uint64(1), rootCounters(t, p).Panics)
}

// panicConn is a transport whose methods panic, as far as fail has their bit.
type panicConn struct {
	transport.Connection
	fail *atomic.Uint32
}

const (
	panicOpen = 1 << iota
	panicSend
	panicSubscribe
	panicCancel
	panicClose
	panicSize
)

func (c panicConn) check(bit uint32) {
	if c.fail.Load()&bit != 0 {
		panic("transport bug")
	}
}

func (c panicConn) Send(ctx context.Context, b []byte, o transport.PublishOptions) error {
	c.check(panicSend)
	return c.Connection.Send(ctx, b, o)
}

func (c panicConn) Subscribe(ctx context.Context, topic string, qos byte, h transport.Handler) (func() error, error) {
	c.check(panicSubscribe)
	cancel, err := c.Connection.Subscribe(ctx, topic, qos, h)
	return func() error {
		c.check(panicCancel)
		return cancel()
	}, err
}

func (c panicConn) MaxMessageSize() int {
	c.check(panicSize)
	return c.Connection.MaxMessageSize()
}

func (c panicConn) Close() error {
	_ = c.Connection.Close()
	c.check(panicClose)
	return nil
}

// panicFail are the bits by URL of the scheme "panic".
var panicFail sync.Map

func init() {
	transport.Register("panic", func(_ context.Context, cfg transport.Config) (transport.Connection, error) {
		fail, _ := panicFail.Load(cfg.URL)
		c := panicConn{Connection: &memConn{url: cfg.URL, cfg: cfg}, fail: fail.(*atomic.Uint32)}
		c.check(panicOpen)
		return c, nil
	})
}

// A transport that panics fails.
func TestRecoversTransportPanic(t *testing.T) {
	t.Parallel()
	base := strings.Replace(memURL(t), "mem:", "panic:", 1)
	pubURL, subURL := base+"-pub", base+"-sub"
	fail := new(atomic.Uint32)
	panicFail.Store(pubURL, fail)
	ds, pds := e2eData(t)
	fail.Store(panicOpen)
	p := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("pub", pubURL, uint16(5)), WriterGroup("wg", 7, 5*time.Millisecond, DataSetWriter("w", 1, "pds")))), WithDataSource(ds))
	conn := mustID(t, p, KindConnection, Root, "pub")
	waitState(t, p, conn, ua.PubSubStateError)
	fail.Store(panicSend | panicSize)
	waitState(t, p, conn, ua.PubSubStateOperational)
	require.Eventually(t, func() bool { return counters(t, p).SendErrors > 0 }, 5*time.Second, time.Millisecond)
	require.Empty(t, bus.sentTo(pubURL))
	fail.Store(panicClose)
	require.Eventually(t, func() bool { return len(bus.sentTo(pubURL)) > 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, p.Close())

	fail = new(atomic.Uint32)
	panicFail.Store(subURL, fail)
	fail.Store(panicSubscribe)
	s := start(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", subURL, nil),
		ReaderGroup("rg", DataSetReader("r", uint16(5), 7, 1, pds.DataSetMetaData)))))
	require.Eventually(t, func() bool { return counters(t, s).Panics > 1 }, 5*time.Second, time.Millisecond)
	fail.Store(panicCancel)
	require.Eventually(t, func() bool { return bus.subscribers(subURL) > 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, s.Close())
	require.Positive(t, rootCounters(t, s).Panics)
}

// brokenCodec panics, in words: a nil pointer that is recovered can end the
// process on Windows (golang/go#81238).
type brokenCodec struct{}

func (brokenCodec) Encode(*message.NetworkMessage, *uadp.EncodeOptions) ([]byte, error) {
	panic("Encode")
}
func (brokenCodec) Decode([]byte, *decodeOptions) (*message.NetworkMessage, error) { panic("Decode") }
func (brokenCodec) EncodeChunks(*message.NetworkMessage, *uadp.EncodeOptions, int) ([][]byte, error) {
	panic("EncodeChunks")
}
func (brokenCodec) DecodeReassembled(*message.NetworkMessage, []byte, *decodeOptions) (*message.NetworkMessage, error) {
	panic("DecodeReassembled")
}
func (brokenCodec) MessageSize(*message.NetworkMessage, *message.DataSetMessage, *uadp.EncodeOptions) (int, error) {
	panic("MessageSize")
}
func (brokenCodec) Overhead(*message.NetworkMessage, *uadp.EncodeOptions) (int, int, error) {
	panic("Overhead")
}
func (brokenCodec) EncodeMetaData(*jsonmsg.MetaDataMessage) ([]byte, error) { panic("EncodeMetaData") }
func (brokenCodec) DecodeMetaData([]byte, *decodeOptions) (*jsonmsg.MetaDataMessage, error) {
	panic("DecodeMetaData")
}

// The codecs of the runtime return the panics as errors.
func TestRecoversCodecPanic(t *testing.T) {
	t.Parallel()
	p, err := New(NewConfiguration(nil), func(o *options) { o.codecs = func(encoding) codec { return brokenCodec{} } })
	require.NoError(t, err)
	c := p.codecs(encUADP)
	_, err = c.Encode(nil, nil)
	require.ErrorIs(t, err, errEncodePanic)
	_, err = c.EncodeChunks(nil, nil, 0)
	require.ErrorIs(t, err, errEncodePanic)
	_, err = c.MessageSize(nil, nil, nil)
	require.ErrorIs(t, err, errEncodePanic)
	_, _, err = c.Overhead(nil, nil)
	require.ErrorIs(t, err, errEncodePanic)
	_, err = c.EncodeMetaData(&jsonmsg.MetaDataMessage{})
	require.ErrorIs(t, err, errEncodePanic)
	_, err = c.Decode(nil, nil)
	require.ErrorIs(t, err, errDecodePanic)
	_, err = c.DecodeReassembled(nil, nil, nil)
	require.ErrorIs(t, err, errDecodePanic)
	_, err = c.DecodeMetaData(nil, nil)
	require.ErrorIs(t, err, errDecodePanic)
	require.Equal(t, uint64(8), rootCounters(t, p).Panics)
}
