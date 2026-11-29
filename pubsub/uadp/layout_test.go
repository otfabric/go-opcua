// SPDX-License-Identifier: MIT

package uadp

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// int32Frame is a key frame of 8 bytes: DataSetFlags1, the field count and an
// Int32 in a Variant.
func int32Frame(v int32) *message.DataSetMessage {
	return keyFrame(message.FieldEncodingVariant, vf(0, v))
}

func placed(m *message.DataSetMessage, size, offset uint16) *message.DataSetMessage {
	m.ConfiguredSize, m.DataSetOffset = size, offset
	return m
}

func dataSet(mask ua.UADPNetworkMessageContentMask, msgs ...*message.DataSetMessage) *message.NetworkMessage {
	return &message.NetworkMessage{UADPMask: mask, Messages: msgs}
}

func at(ps ...MessagePosition) func(*message.NetworkMessage) []MessagePosition {
	return func(*message.NetworkMessage) []MessagePosition { return ps }
}

func fieldsOf(m *message.DataSetMessage) []any {
	var out []any
	for _, f := range m.Fields {
		out = append(out, f.Value.Value.Value())
	}
	return out
}

// Without PayloadHeader the DataSetMessages follow each other, and a receiver
// takes those whose place it knows (Part 14 §7.2.4.4.2 Table 154).
func TestLayoutWithoutPayloadHeader(t *testing.T) {
	b, err := Encode(dataSet(0, int32Frame(1), int32Frame(2), int32Frame(3)), nil)
	require.NoError(t, err)
	require.Equal(t, h(t, "01 01 0100 06 01000000 01 0100 06 02000000 01 0100 06 03000000"), b)

	var asked []uint16
	opts := &DecodeOptions{
		MetaData: func(_ message.PublisherID, _, w uint16) *ua.DataSetMetaDataType {
			asked = append(asked, w)
			return nil
		},
		Layout: at(MessagePosition{DataSetOffset: 17, DataSetWriterID: 3}, MessagePosition{}, MessagePosition{DataSetOffset: 9, DataSetWriterID: 2, MetaData: &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Name: "x"}}}}),
	}
	nm, err := Decode(b, opts)
	require.NoError(t, err)
	require.Len(t, nm.Messages, 3)
	require.Equal(t, []any{int32(3)}, fieldsOf(nm.Messages[0]))
	require.Equal(t, uint16(3), nm.Messages[0].DataSetWriterID)
	require.Equal(t, uint16(17), nm.Messages[0].DataSetOffset)
	require.Equal(t, []any{int32(1)}, fieldsOf(nm.Messages[1]))
	require.Equal(t, uint16(0), nm.Messages[1].DataSetWriterID)
	require.Equal(t, []any{int32(2)}, fieldsOf(nm.Messages[2]))
	require.Equal(t, "x", nm.Messages[2].Fields[0].Name)
	require.Equal(t, []uint16{3, 0}, asked)

	// What was decoded encodes to the same bytes, in its order.
	nm.Messages[0], nm.Messages[1], nm.Messages[2] = nm.Messages[1], nm.Messages[2], nm.Messages[0]
	again, err := Encode(nm, nil)
	require.NoError(t, err)
	require.Equal(t, b, again)

	// A receiver that knows no place takes the first one; one that knows
	// that there is none takes none.
	for _, l := range []func(*message.NetworkMessage) []MessagePosition{nil, at()} {
		nm, err = Decode(b, &DecodeOptions{Layout: l})
		require.NoError(t, err)
		require.Len(t, nm.Messages, 1)
		require.Equal(t, []any{int32(1)}, fieldsOf(nm.Messages[0]))
	}
	nm, err = Decode(b, &DecodeOptions{Layout: at([]MessagePosition{}...)})
	require.NoError(t, err)
	require.Empty(t, nm.Messages)

	// The PayloadHeader says what is where: Layout is not asked.
	b, err = Encode(dataSet(ua.UADPNetworkMessageContentMaskPayloadHeader, int32Frame(1), int32Frame(2)), nil)
	require.NoError(t, err)
	nm, err = Decode(b, &DecodeOptions{Layout: func(*message.NetworkMessage) []MessagePosition { panic("layout") }})
	require.NoError(t, err)
	require.Len(t, nm.Messages, 2)
}

// The DataSetOffset counts from the beginning of the NetworkMessage, security
// header included, and is the same if the message is encrypted.
func TestLayoutSecured(t *testing.T) {
	ks := zeroKeys(testPolicy{})
	for _, mode := range []ua.MessageSecurityMode{ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt} {
		o := &EncodeOptions{SecurityMode: mode, Keys: ks}
		nm := dataSet(0, int32Frame(1), int32Frame(2))
		header, trailer, err := Overhead(nm, o)
		require.NoError(t, err)
		require.Equal(t, 2+14, header)
		require.Equal(t, 32, trailer)
		nm.Messages[1].DataSetOffset = uint16(header + 8)
		b, err := Encode(nm, o)
		require.NoError(t, err)
		require.Len(t, b, header+16+trailer)
		nm, err = Decode(b, &DecodeOptions{Security: requireSecurity(mode, ks), Layout: at(MessagePosition{DataSetOffset: uint16(header + 8)})})
		require.NoError(t, err)
		require.Equal(t, []any{int32(2)}, fieldsOf(nm.Messages[0]))
	}
}

// §6.3.1.3.3 and §6.3.1.3.5: a DataSetMessage is padded to its ConfiguredSize
// and to the DataSetOffset of the next one; one that is larger is not valid.
func TestConfiguredSize(t *testing.T) {
	ph := ua.UADPNetworkMessageContentMaskPayloadHeader
	for name, tc := range map[string]struct {
		nm    *message.NetworkMessage
		hex   string
		valid bool
	}{
		"padded":                 {dataSet(0, placed(int32Frame(1), 10, 1)), "01 01 0100 06 01000000 0000", true},
		"exact":                  {dataSet(0, placed(int32Frame(1), 8, 0)), "01 01 0100 06 01000000", true},
		"too large":              {dataSet(0, placed(int32Frame(1), 4, 0)), "01 00 000000", false},
		"too large for a byte":   {dataSet(0, placed(int32Frame(1), 1, 0)), "01 00", false},
		"one byte, two flags":    {dataSet(0, placed(&message.DataSetMessage{Valid: true, Type: message.DataSetMessageDeltaFrame}, 1, 0)), "01 80", false},
		"flags kept":             {dataSet(0, placed(&message.DataSetMessage{Valid: true, Type: message.DataSetMessageDeltaFrame, Fields: []*message.Field{vf(1, int32(1))}}, 3, 0)), "01 80 01 00", false},
		"padded in front":        {dataSet(0, int32Frame(1), placed(int32Frame(2), 0, 11)), "01 01 0100 06 01000000 0000 01 0100 06 02000000", true},
		"too large in front":     {dataSet(0, int32Frame(1), placed(int32Frame(2), 0, 3)), "01 00 00 01 0100 06 02000000", false},
		"sized and padded":       {dataSet(0, placed(int32Frame(1), 9, 1), placed(int32Frame(2), 0, 11)), "01 01 0100 06 01000000 00 00 01 0100 06 02000000", true},
		"not valid":              {dataSet(0, placed(&message.DataSetMessage{}, 3, 1), placed(int32Frame(2), 0, 4)), "01 00 0000 01 0100 06 02000000", false},
		"with the PayloadHeader": {dataSet(ph, placed(int32Frame(1), 10, 10), placed(int32Frame(2), 0, 20)), "41 02 0000 0000 0a00 0800 01 0100 06 01000000 0000 01 0100 06 02000000", true},
	} {
		b, err := Encode(tc.nm, nil)
		require.NoError(t, err, name)
		require.Equal(t, h(t, tc.hex), b, name)
		nm, err := Decode(b, nil)
		require.NoError(t, err, name)
		require.Equal(t, tc.valid, nm.Messages[0].Valid, name)
	}

	// A chunked DataSetMessage has its ConfiguredSize too.
	chunks, err := EncodeChunks(dataSet(ph, placed(int32Frame(1), 40, 0)), nil, 24)
	require.NoError(t, err)
	var payload []byte
	var last *message.NetworkMessage
	for _, c := range chunks {
		last, err = Decode(c, nil)
		require.NoError(t, err)
		payload = append(payload, last.Chunk.Data...)
	}
	require.Len(t, payload, 40)
	nm, err := DecodeReassembled(last, payload, nil)
	require.NoError(t, err)
	require.Equal(t, []any{int32(1)}, fieldsOf(nm.Messages[0]))

	for name, nm := range map[string]*message.NetworkMessage{
		"not at its offset":        dataSet(0, placed(int32Frame(1), 0, 2)),
		"offset of the next one":   dataSet(0, int32Frame(1), placed(int32Frame(2), 0, 1)),
		"size beyond the next one": dataSet(0, placed(int32Frame(1), 9, 0), placed(int32Frame(2), 0, 9)),
		"nil next":                 dataSet(0, int32Frame(1), nil),
	} {
		_, err := Encode(nm, nil)
		require.ErrorIs(t, err, ErrMalformed, name)
	}
}

func TestLayoutErrors(t *testing.T) {
	b, err := Encode(dataSet(0, int32Frame(1), int32Frame(2)), nil)
	require.NoError(t, err)
	for name, off := range map[string]uint16{"at the end": 17, "beyond": 0xffff} {
		_, err := Decode(b, &DecodeOptions{Layout: at(MessagePosition{DataSetOffset: off})})
		require.ErrorIs(t, err, ErrMalformed, name)
	}
	secured, err := Encode(&message.NetworkMessage{UADPMask: ua.UADPNetworkMessageContentMaskPublisherID, PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1), Messages: []*message.DataSetMessage{int32Frame(1)}}, nil)
	require.NoError(t, err)
	_, err = Decode(secured, &DecodeOptions{Layout: at(MessagePosition{DataSetOffset: 1})})
	require.ErrorIs(t, err, ErrMalformed, "in the header")
	_, err = Decode(b[:1], &DecodeOptions{Layout: at(MessagePosition{})})
	require.ErrorIs(t, err, ErrMalformed, "no payload")

	// An action message is not taken without its ActionHeader.
	_, err = Decode(append([]byte{1, 0x81, byte(message.DataSetMessageActionRequest)}, make([]byte, 32)...), &DecodeOptions{Layout: at(MessagePosition{})})
	require.ErrorContains(t, err, "without ActionHeader")
	require.ErrorIs(t, err, ErrMalformed, "action")

	// With MessageError the others are decoded.
	failed := map[int]error{}
	nm, err := Decode(b, &DecodeOptions{
		Layout:       at(MessagePosition{DataSetOffset: 40}, MessagePosition{DataSetOffset: 9}),
		MessageError: func(i int, _ uint16, err error) { failed[i] = err },
	})
	require.NoError(t, err)
	require.Nil(t, nm.Messages[0])
	require.Equal(t, []any{int32(2)}, fieldsOf(nm.Messages[1]))
	require.Len(t, failed, 1)
	require.ErrorIs(t, failed[0], ErrMalformed)
}

// A DataSetMessage that is not valid may end within its header.
func TestInvalidTruncated(t *testing.T) {
	nm, err := Decode(h(t, "01 08"), nil)
	require.NoError(t, err)
	require.False(t, nm.Messages[0].Valid)
	_, err = Decode(h(t, "01 09"), nil)
	require.ErrorIs(t, err, ErrMalformed)
}

func TestMessageSizeAndOverhead(t *testing.T) {
	for _, mask := range []ua.UADPNetworkMessageContentMask{0, ua.UADPNetworkMessageContentMaskPayloadHeader, 0x7ff &^ ua.UADPNetworkMessageContentMaskPromotedFields} {
		for n := 1; n <= 3; n++ {
			nm, _ := fullNetworkMessage(mask, message.NewPublisherID(message.PublisherIDUInt32, 7), nil)
			size := 0
			for i := range n {
				nm.Messages = append(nm.Messages, int32Frame(int32(i)))
			}
			one := *nm
			one.Messages = nm.Messages[:1]
			header, trailer, err := Overhead(&one, nil)
			require.NoError(t, err)
			require.Zero(t, trailer)
			for _, m := range nm.Messages {
				s, err := MessageSize(nm, m, nil)
				require.NoError(t, err)
				require.Equal(t, 8, s)
				size += s
			}
			if mask&ua.UADPNetworkMessageContentMaskPayloadHeader != 0 && n > 1 {
				header += 2 * (n - 1)
				size += 2 * n
			}
			b, err := Encode(nm, nil)
			require.NoError(t, err)
			require.Len(t, b, header+size)
		}
	}
	// The ConfiguredSize is not counted.
	s, err := MessageSize(dataSet(0), placed(int32Frame(1), 4, 0), &EncodeOptions{})
	require.NoError(t, err)
	require.Equal(t, 8, s)

	_, err = MessageSize(nil, int32Frame(1), nil)
	require.ErrorIs(t, err, ErrMalformed)
	_, err = MessageSize(dataSet(0), &message.DataSetMessage{Type: 4}, nil)
	require.ErrorIs(t, err, ErrMalformed)
	_, _, err = Overhead(nil, nil)
	require.ErrorIs(t, err, ErrMalformed)
	_, _, err = Overhead(dataSet(0), &EncodeOptions{SecurityMode: ua.MessageSecurityModeSign})
	require.ErrorIs(t, err, ErrSecurityChecksFailed)
	_, _, err = Overhead(&message.NetworkMessage{UADPMask: ua.UADPNetworkMessageContentMaskPublisherID, PublisherID: message.PublisherID{Type: 9}}, nil)
	require.ErrorIs(t, err, ErrMalformed)
	require.Equal(t, 255, MaxMessages)
	require.Equal(t, 65535, MaxPayloadSize)
}

// A DataSetMessage whose encoding fails is not sent truncated beside others.
func TestUnencodableMessage(t *testing.T) {
	v := ua.MustVariant(int32(1))
	for range ua.MaxBinaryNestingDepth + 1 {
		v = ua.MustVariant([]*ua.Variant{v})
	}
	// Nor is a chunked announcement.
	_, err := EncodeChunks(discoveryNM(&message.Discovery{Type: message.DiscoveryDataSetMetaData, MetaData: &ua.DataSetMetaDataType{
		Fields: []*ua.FieldMetaData{{Properties: []*ua.KeyValuePair{{Key: &ua.QualifiedName{}, Value: v}}}},
	}}), nil, 512)
	require.ErrorIs(t, err, ErrMalformed)

	bad := keyFrame(message.FieldEncodingVariant, &message.Field{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: v}})
	_, err = Encode(dataSet(ua.UADPNetworkMessageContentMaskPayloadHeader, bad, int32Frame(2)), nil)
	require.ErrorIs(t, err, ErrMalformed)
	_, err = Encode(dataSet(ua.UADPNetworkMessageContentMaskPayloadHeader, bad), nil)
	require.ErrorIs(t, err, ErrMalformed)
}
