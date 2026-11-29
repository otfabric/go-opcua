// SPDX-License-Identifier: MIT

package pubsub

import (
	"encoding/binary"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// The header layout for periodic data with fixed layout,
// http://opcfoundation.org/UA/PubSub-Layouts/UADP-Periodic-Fixed (Part 14
// Annex A.2.1).

// fixedGroup returns a WriterGroup with the parameters of Tables A.2 and A.6
// and one DataSetWriter per id.
func fixedGroup(interval time.Duration, ids ...uint16) *ua.WriterGroupDataType {
	var ws []*ua.DataSetWriterDataType
	for _, id := range ids {
		w := DataSetWriter(fmt.Sprintf("w%d", id), id, "pds")
		w.KeyFrameCount = 1
		w.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
		w.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{DataSetMessageContentMask: 0x24})
		ws = append(ws, w)
	}
	wg := WriterGroup("wg", 0x0102, interval, ws...)
	wg.HeaderLayoutURI = "http://opcfoundation.org/UA/PubSub-Layouts/UADP-Periodic-Fixed"
	s := wg.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType)
	s.GroupVersion = 0x11223344
	s.NetworkMessageContentMask = 0x3f
	s.DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterIDSingle
	return wg
}

func fixedData(t *testing.T) (*MemoryDataSource, *ua.PublishedDataSetDataType) {
	t.Helper()
	ds := NewMemoryDataSource()
	require.NoError(t, ds.Set(nodeA, int32(0x01020304)))
	require.NoError(t, ds.Set(nodeB, uint16(0x0506)))
	return ds, PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32), Var("b", nodeB, ua.TypeIDUint16))
}

// fixedVariants are the PublisherId types and the security variants of the
// layout.
func fixedVariants(t *testing.T, f func(t *testing.T, pub any, mode ua.MessageSecurityMode)) {
	for _, pub := range []any{uint16(0x0908), uint64(0x0908070605040302)} {
		for _, mode := range []ua.MessageSecurityMode{ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt} {
			t.Run(fmt.Sprintf("%T/%s", pub, mode), func(t *testing.T) {
				t.Parallel()
				f(t, pub, mode)
			})
		}
	}
}

// TestFixedLayoutPublisher: the NetworkMessages carry the fields of Tables
// A.1, A.3, A.4 and A.5, and no other.
func TestFixedLayoutPublisher(t *testing.T) {
	t.Parallel()
	fixedVariants(t, func(t *testing.T, pub any, mode ua.MessageSecurityMode) {
		url := memURL(t)
		ds, pds := fixedData(t)
		// Declared out of order: AscendingWriterIdSingle sorts them.
		wg := fixedGroup(time.Hour, 2, 1)
		if mode > ua.MessageSecurityModeNone {
			Secure(wg, mode, "sg")
		}
		ring := testRing(t)
		newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, pub), wg)),
			WithDataSource(ds), WithKeySource("sg", ring))
		require.Eventually(t, func() bool { return len(bus.sentTo(url)) >= 2 }, 5*time.Second, time.Millisecond)

		var first uint16
		for i, s := range bus.sentTo(url)[:2] {
			b := s.Payload
			take := func(n int) []byte {
				require.GreaterOrEqual(t, len(b), n)
				out := b[:n]
				b = b[n:]
				return out
			}
			u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }

			// Version 1, PublisherId, GroupHeader, no PayloadHeader,
			// ExtendedFlags1.
			require.Equal(t, byte(0xb1), take(1)[0])
			ext1 := byte(0x01)
			if _, ok := pub.(uint64); ok {
				ext1 = 0x03
			}
			if mode > ua.MessageSecurityModeNone {
				ext1 |= 0x10
			}
			require.Equal(t, ext1, take(1)[0])
			if id, ok := pub.(uint16); ok {
				require.Equal(t, id, u16())
			} else {
				require.Equal(t, pub, binary.LittleEndian.Uint64(take(8)))
			}
			require.Equal(t, byte(0x0f), take(1)[0])
			require.Equal(t, uint16(0x0102), u16())
			require.Equal(t, uint32(0x11223344), binary.LittleEndian.Uint32(take(4)))
			require.Equal(t, uint16(i+1), u16(), "NetworkMessageNumber")
			seq := u16()
			if i == 0 {
				first = seq
			}
			require.Equal(t, first+uint16(i), seq, "SequenceNumber")

			if mode > ua.MessageSecurityModeNone {
				flags := byte(0x01)
				if mode == ua.MessageSecurityModeSignAndEncrypt {
					flags = 0x03
				}
				require.Equal(t, flags, take(1)[0])
				require.Equal(t, uint32(1), binary.LittleEndian.Uint32(take(4)), "SecurityTokenId")
				require.Equal(t, byte(8), take(1)[0], "NonceLength")
				take(8)
				// The signature of the PubSub-Aes256-CTR policy.
				require.Greater(t, len(b), 32)
				b = b[:len(b)-32]
			}
			// DataSetFlags1, SequenceNumber, Status and the RawData of
			// the two fields.
			require.Len(t, b, 1+2+2+4+2)
			if mode == ua.MessageSecurityModeSignAndEncrypt {
				require.NotEqual(t, []byte{0x04, 0x03, 0x02, 0x01, 0x06, 0x05}, b[5:])
				continue
			}
			require.Equal(t, byte(0x1b), take(1)[0])
			u16()
			require.Equal(t, uint16(0), u16(), "Status")
			require.Equal(t, []byte{0x04, 0x03, 0x02, 0x01, 0x06, 0x05}, b)
		}
	})
}

// TestFixedLayoutSubscriber: a reader takes the DataSetMessage of a
// WriterGroup with one DataSetWriter, and refuses a tampered message.
func TestFixedLayoutSubscriber(t *testing.T) {
	t.Parallel()
	fixedVariants(t, func(t *testing.T, pub any, mode ua.MessageSecurityMode) {
		url := memURL(t)
		ds, pds := fixedData(t)
		wg := fixedGroup(10*time.Millisecond, 1)
		r := DataSetReader("r", pub, 0x0102, 1, DataSetMetaDataOf(pds))
		r.HeaderLayoutURI = wg.HeaderLayoutURI
		r.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
		rg := ReaderGroup("rg", r)
		if mode > ua.MessageSecurityModeNone {
			Secure(wg, mode, "sg")
			Secure(rg, mode, "sg")
		}
		ring := testRing(t)
		rec := &recorder{}
		sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), rg)),
			WithDataSetHandler(rec.handler), WithKeySource("sg", ring), WithDiscovery(DiscoveryOptions{Disabled: true}))
		p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, pub), wg)),
			WithDataSource(ds), WithKeySource("sg", ring))
		require.Eventually(t, func() bool { return len(rec.dataSets()) > 2 }, 5*time.Second, time.Millisecond)
		for _, d := range rec.dataSets() {
			require.True(t, d.Complete)
			require.Equal(t, int32(0x01020304), d.Field("a").Value.Value())
			require.Equal(t, uint16(0x0506), d.Field("b").Value.Value())
			id, err := message.PublisherIDFromVariant(ua.MustVariant(pub))
			require.NoError(t, err)
			require.Equal(t, id, d.PublisherID)
		}
		require.Zero(t, counters(t, sub).DecodeErrors, errString(sub))
		if mode == ua.MessageSecurityModeNone {
			return
		}
		require.NoError(t, p.Close())
		msg := append([]byte(nil), bus.sentTo(url)[0].Payload...)
		msg[len(msg)-1] ^= 1
		bus.inject(url, "", msg)
		require.Eventually(t, func() bool { return counters(t, sub).DecodeErrors == 1 }, 5*time.Second, time.Millisecond)
	})
}

// TestCapacities asserts the limits of docs/pubsub.md, "Capacities", that
// have no test of their own.
func TestCapacities(t *testing.T) {
	t.Parallel()
	kf := func(id uint16, n int) *message.DataSetMessage {
		return &message.DataSetMessage{Type: message.DataSetMessageKeyFrame, Valid: true, DataSetWriterID: id,
			Fields: []*message.Field{{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(make([]byte, n))}}}}
	}
	encode := func(msgs ...*message.DataSetMessage) ([]byte, error) {
		return uadp.Encode(&message.NetworkMessage{UADPMask: ua.UADPNetworkMessageContentMaskPayloadHeader, Messages: msgs}, nil)
	}
	// 255 DataSetMessages of a NetworkMessage.
	var msgs []*message.DataSetMessage
	for i := range 256 {
		msgs = append(msgs, kf(uint16(i+1), 1))
	}
	b, err := encode(msgs[:255]...)
	require.NoError(t, err)
	nm, err := uadp.Decode(b, nil)
	require.NoError(t, err)
	require.Len(t, nm.Messages, 255)
	_, err = encode(msgs...)
	require.ErrorIs(t, err, uadp.ErrMalformed)

	// 65535 bytes of a DataSetMessage that shares its NetworkMessage, not
	// of one that is alone: 8 bytes are DataSetFlags1, the field count and
	// the Variant around the ByteString.
	_, err = encode(kf(1, math.MaxUint16-8), kf(2, 1))
	require.NoError(t, err)
	_, err = encode(kf(1, math.MaxUint16-7), kf(2, 1))
	require.ErrorIs(t, err, uadp.ErrMalformed)
	_, err = encode(kf(1, math.MaxUint16+1))
	require.NoError(t, err)

	// 65535 fields of a DataSetMessage.
	fields := make([]*message.Field, math.MaxUint16+1)
	for i := range fields {
		fields[i] = &message.Field{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(true)}}
	}
	m := kf(1, 0)
	m.Fields = fields[:math.MaxUint16]
	_, err = encode(m)
	require.NoError(t, err)
	m.Fields = fields
	_, err = encode(m)
	require.ErrorIs(t, err, uadp.ErrMalformed)

	// PublishingIntervals from 1 ns, fractions of a millisecond included.
	ds, pds := fixedData(t)
	for _, ms := range []float64{0.5, 1, 3600000} {
		wg := WriterGroup("wg", 1, time.Second, DataSetWriter("w", 1, "pds"))
		wg.PublishingInterval = ms
		cfg := NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", memURL(t)+fmt.Sprint(ms), uint16(1)), wg))
		require.NoError(t, Validate(cfg))
		p := newRuntime(t, cfg, WithDataSource(ds))
		waitState(t, p, mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "pub"), "wg"), ua.PubSubStateOperational)
	}
	for _, ms := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		wg := WriterGroup("wg", 1, time.Second, DataSetWriter("w", 1, "pds"))
		wg.PublishingInterval = ms
		require.Error(t, Validate(NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", "mem://x", uint16(1)), wg))), "%v", ms)
	}
}
