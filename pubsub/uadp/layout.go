// SPDX-License-Identifier: MIT

package uadp

import (
	"fmt"
	"math"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// MaxPayloadSize is the largest payload of a NetworkMessage with several
// DataSetMessages, the Sizes included: "If the payload size exceeds 65535,
// the DataSetMessages shall be allocated to separate NetworkMessages"
// (Part 14 §7.2.4.5.3 Table 161).
const MaxPayloadSize = math.MaxUint16

// MaxMessages is the largest number of DataSetMessages of a NetworkMessage
// with PayloadHeader, whose Count is a Byte (Part 14 §7.2.4.5.2 Table 160).
const MaxMessages = maxMessages

// MessagePosition is the place of a DataSetMessage in a NetworkMessage
// without PayloadHeader, where "the Subscriber must know the number and size
// of DataSetMessages from the DataSetReader configuration" (Part 14
// §7.2.4.4.2 Table 154).
type MessagePosition struct {
	// DataSetOffset is the position of the DataSetMessage in bytes from
	// the beginning of the NetworkMessage (§6.3.1.4.3); 0 is the beginning
	// of the payload, where the first DataSetMessage is.
	DataSetOffset uint16
	// DataSetWriterID is reported in the decoded DataSetMessage and asked
	// for with [DecodeOptions.MetaData].
	DataSetWriterID uint16
	// MetaData, if set, is the DataSetMetaData of the DataSetMessage.
	MetaData *ua.DataSetMetaDataType
}

// MessageSize returns the bytes m takes in nm, without the padding to its
// ConfiguredSize.
func MessageSize(nm *message.NetworkMessage, m *message.DataSetMessage, opts *EncodeOptions) (int, error) {
	if nm == nil {
		return 0, fmt.Errorf("%w: nil NetworkMessage", ErrMalformed)
	}
	if opts == nil {
		opts = &EncodeOptions{}
	}
	e := &encoder{nm: nm, opts: opts}
	b, err := e.messageBytes(m)
	return len(b), err
}

// Overhead returns the bytes of nm in front of its payload, the PayloadHeader
// of its Messages and the security header included, and those behind it (the
// signature). It takes no nonce sequence number. Every further DataSetMessage
// adds 2 bytes of PayloadHeader, and 2 bytes of Sizes to the payload of a
// NetworkMessage with PayloadHeader and more than one.
func Overhead(nm *message.NetworkMessage, opts *EncodeOptions) (header, trailer int, err error) {
	if nm == nil {
		return 0, 0, fmt.Errorf("%w: nil NetworkMessage", ErrMalformed)
	}
	if opts == nil {
		opts = &EncodeOptions{}
	}
	sec, err := securityOverhead(opts)
	if err != nil {
		return 0, 0, err
	}
	e := &encoder{nm: nm, opts: opts}
	b := ua.NewBuffer(nil)
	ph := nm.Type == message.NetworkMessageDataSet && e.has(ua.UADPNetworkMessageContentMaskPayloadHeader)
	if err := e.writeHeader(b, ph, sec > 0); err != nil {
		return 0, 0, err
	}
	if sec > 0 {
		trailer = opts.Keys.Policy().SignatureLength()
	}
	return b.Len() + sec - trailer, trailer, nil
}

// messageBytes returns the encoding of m without padding.
func (e *encoder) messageBytes(m *message.DataSetMessage) ([]byte, error) {
	b := ua.NewBuffer(nil)
	if err := e.encodeDataSetMessage(b, m); err != nil {
		return nil, err
	}
	if b.Error() != nil {
		return nil, malformed("DataSetMessage: %v", b.Error())
	}
	return b.Bytes(), nil
}

// sizedMessage returns the encoding of m, padded to its ConfiguredSize with
// zero bytes or, if it is larger, as a DataSetMessage of that size that is not
// valid (Part 14 §6.3.1.3.3).
func (e *encoder) sizedMessage(m *message.DataSetMessage) ([]byte, error) {
	b, err := e.messageBytes(m)
	if err != nil || m.ConfiguredSize == 0 {
		return b, err
	}
	return fitMessage(b, int(m.ConfiguredSize)), nil
}

// fitMessage brings an encoded DataSetMessage to n bytes: padded with zero
// bytes or, if it is larger, its flags with the valid bit cleared and zero
// bytes.
func fitMessage(b []byte, n int) []byte {
	if len(b) <= n {
		return append(b, make([]byte, n-len(b))...)
	}
	out := make([]byte, n)
	out[0] = b[0] &^ dsf1Valid
	if out[0]&dsf1Flags2 != 0 && n > 1 {
		out[1] = b[1]
	}
	return out
}

// layOut returns the encoded DataSetMessages of a payload that begins at pos
// of the NetworkMessage, each at its DataSetOffset if it has one: "the offset
// in bytes inside a NetworkMessage at which the DataSetMessage is located,
// relative to the beginning of the NetworkMessage" (Part 14 §6.3.1.3.5). The
// room between a DataSetMessage and the DataSetOffset of the next one belongs
// to the first, see fitMessage.
func (e *encoder) layOut(pos int) ([][]byte, error) {
	msgs := e.nm.Messages
	bodies := make([][]byte, len(msgs))
	for i, m := range msgs {
		b, err := e.sizedMessage(m)
		if err != nil {
			return nil, err
		}
		if m.DataSetOffset != 0 && int(m.DataSetOffset) != pos {
			return nil, malformed("DataSetMessage %d is at byte %d of the NetworkMessage, its DataSetOffset is %d", i, pos, m.DataSetOffset)
		}
		if i+1 < len(msgs) && msgs[i+1] != nil && msgs[i+1].DataSetOffset != 0 {
			room := int(msgs[i+1].DataSetOffset) - pos
			if room < 1 || room < int(m.ConfiguredSize) {
				return nil, malformed("DataSetMessage %d at byte %d with ConfiguredSize %d reaches beyond the DataSetOffset %d of the next one", i, pos, m.ConfiguredSize, msgs[i+1].DataSetOffset)
			}
			b = fitMessage(b, room)
		}
		bodies[i] = b
		pos += len(b)
	}
	return bodies, nil
}

// decodePositions decodes the DataSetMessages of a NetworkMessage without
// PayloadHeader at the positions the receiver knows; the payload begins at
// byte hdrEnd of the NetworkMessage.
func (d *decoder) decodePositions(nm *message.NetworkMessage, payload []byte, hdrEnd int, ps []MessagePosition) error {
	nm.Messages = make([]*message.DataSetMessage, len(ps))
	for i := range ps {
		m, err := d.decodePosition(nm, payload, hdrEnd, &ps[i])
		if err == nil {
			nm.Messages[i] = m
			continue
		}
		err = wrapIndex(i, err)
		if d.opts.MessageError == nil {
			return err
		}
		d.opts.MessageError(i, ps[i].DataSetWriterID, err)
	}
	return nil
}

func (d *decoder) decodePosition(nm *message.NetworkMessage, payload []byte, hdrEnd int, p *MessagePosition) (*message.DataSetMessage, error) {
	start := 0
	if p.DataSetOffset != 0 {
		start = int(p.DataSetOffset) - hdrEnd
	}
	if start < 0 || start >= len(payload) {
		return nil, malformed("DataSetOffset %d outside of the payload of %d bytes at %d", p.DataSetOffset, len(payload), hdrEnd)
	}
	m := &message.DataSetMessage{DataSetWriterID: p.DataSetWriterID, DataSetOffset: p.DataSetOffset}
	d.pos = p
	if err := d.decodeDataSetMessage(nm, m, payload[start:]); err != nil {
		return nil, err
	}
	if m.Type == message.DataSetMessageActionRequest || m.Type == message.DataSetMessageActionResponse {
		return nil, malformed("an %v without ActionHeader", m.Type)
	}
	return m, nil
}
