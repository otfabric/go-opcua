// SPDX-License-Identifier: MIT

package uasc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"sync"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
)

type MessageHeader struct {
	*Header
	*AsymmetricSecurityHeader
	*SymmetricSecurityHeader
	*SequenceHeader
}

func (m *MessageHeader) Decode(b []byte) (int, error) {
	buf := ua.NewBuffer(b)

	*m = MessageHeader{Header: new(Header)} // only one of the security headers is set
	buf.ReadStruct(m.Header)

	switch m.MessageType {
	case "OPN":
		m.AsymmetricSecurityHeader = new(AsymmetricSecurityHeader)
		buf.ReadStruct(m.AsymmetricSecurityHeader)

	case "MSG", "CLO":
		m.SymmetricSecurityHeader = new(SymmetricSecurityHeader)
		buf.ReadStruct(m.SymmetricSecurityHeader)

	default:
		return buf.Pos(), fmt.Errorf("%w: %q", errors.ErrInvalidMessageType, m.MessageType)
	}

	// Sequence header could be encrypted, defer decoding until after decryption
	m.SequenceHeader = new(SequenceHeader)
	//buf.ReadStruct(m.SequenceHeader)

	return buf.Pos(), buf.Error()
}

type MessageChunk struct {
	*MessageHeader
	Data []byte
}

func (m *MessageChunk) Decode(b []byte) (int, error) {
	m.MessageHeader = new(MessageHeader)
	n, err := m.MessageHeader.Decode(b)
	if err != nil {
		return n, err
	}
	m.Data = b[n:]
	return len(b), nil
}

// MessageAbort represents a non-terminal OPC UA Secure Channel error.
//
// Specification: Part6, 7.3.
type MessageAbort struct {
	ErrorCode uint32
	Reason    string
}

func (m *MessageAbort) Decode(b []byte) (int, error) {
	buf := ua.NewBuffer(b)
	m.ErrorCode = buf.ReadUint32()
	m.Reason = buf.ReadString()
	return buf.Pos(), buf.Error()
}

func (m *MessageAbort) Encode() ([]byte, error) {
	buf := ua.NewBuffer(nil)
	buf.WriteUint32(m.ErrorCode)
	buf.WriteString(m.Reason)
	return buf.Bytes(), buf.Error()
}

func (m *MessageAbort) MessageAbort() string {
	return ua.StatusCode(m.ErrorCode).Error()
}

// encodeAbort returns the abort chunk of m (Part 6 §6.7.3): a final chunk of
// type 'A' that tells the receiver to discard the message, with code and
// reason as its body. m keeps its headers and sequence number.
func (m *Message) encodeAbort(code ua.StatusCode, reason string) ([]byte, error) {
	body, err := (&MessageAbort{ErrorCode: uint32(code), Reason: reason}).Encode()
	if err != nil {
		return nil, err
	}
	size, err := messageSize(symmetricChunkHeaderSize, len(body))
	if err != nil {
		return nil, err
	}
	m.MessageSize = size
	m.ChunkType = ChunkTypeError
	chunk := ua.NewBuffer(nil)
	chunk.WriteStruct(m.Header)
	chunk.WriteStruct(m.SymmetricSecurityHeader)
	chunk.WriteStruct(m.SequenceHeader)
	chunk.Write(body)
	return chunk.Bytes(), chunk.Error()
}

// Message represents a OPC UA Secure Conversation message.
type Message struct {
	*MessageHeader
	TypeID  *ua.ExpandedNodeID
	Service interface{}
}

func (m *Message) Decode(b []byte) (int, error) {
	m.MessageHeader = new(MessageHeader)
	var pos int
	n, err := m.MessageHeader.Decode(b)
	if err != nil {
		return n, err
	}
	pos += n

	m.SequenceHeader = new(SequenceHeader)
	n, err = m.SequenceHeader.Decode(b[pos:])
	if err != nil {
		return n, err
	}
	pos += n

	m.TypeID, m.Service, err = ua.DecodeService(b[pos:])
	return len(b), err
}

func (m *Message) Encode() ([]byte, error) {
	chunks, err := m.EncodeChunks(math.MaxUint32)
	if err != nil {
		return nil, err
	}
	return chunks[0], nil
}

// symmetricChunkHeaderSize is the size of the message header, the symmetric
// security header and the sequence header of a MSG or CLO chunk (Part 6
// §6.7.2.2 to §6.7.2.4).
const symmetricChunkHeaderSize = 24

// messageSize returns the MessageSize of a chunk with headerSize bytes of
// headers and bodySize bytes of body. The MessageSize field is a UInt32
// (Part 6 §6.7.2.2): a chunk that does not fit in it cannot be sent.
func messageSize(headerSize, bodySize int) (uint32, error) {
	if headerSize < 0 || bodySize < 0 || uint64(headerSize)+uint64(bodySize) > math.MaxUint32 {
		return 0, fmt.Errorf("%w: %d bytes of body", errors.ErrMessageTooLarge, bodySize)
	}
	return uint32(headerSize + bodySize), nil
}

// checkPeerLimits returns ErrMessageTooLarge if a message body of bodySize
// bytes in chunks chunks exceeds the MaxMessageSize or MaxChunkCount the
// peer announced (Part 6 §7.1.2.3, §7.1.2.4). The size is that of the
// unencrypted body; zero means no limit.
func checkPeerLimits(bodySize int, chunks, maxMessageSize, maxChunkCount uint32) error {
	if maxMessageSize > 0 && int64(bodySize) > int64(maxMessageSize) {
		return fmt.Errorf("%w: %d bytes > %d the peer accepts", errors.ErrMessageTooLarge, bodySize, maxMessageSize)
	}
	if maxChunkCount > 0 && chunks > maxChunkCount {
		return fmt.Errorf("%w: %d chunks > %d the peer accepts", errors.ErrMessageTooLarge, chunks, maxChunkCount)
	}
	return nil
}

func (m *Message) EncodeChunks(maxBodySize uint32) ([][]byte, error) {
	o, err := m.encode(maxBodySize, 0, 0)
	if err != nil {
		return nil, err
	}
	defer o.release()
	chunks := make([][]byte, o.count)
	for i := range chunks {
		chunks[i] = bytes.Clone(o.chunk(i))
	}
	return chunks, nil
}

// outgoing is an encoded message that is sent in chunks. A chunk is made when
// it is sent, in a buffer that has room for its padding and its signature and
// is used again for the next one.
type outgoing struct {
	m *Message
	// count is the number of chunks.
	count int
	// maxBody is the length of the body of each chunk but the last.
	maxBody int
	// buf has the body of the message after room for the headers of a chunk:
	// it is the chunk if there is one only.
	buf *[]byte
	// next is the chunk that is sent, if there are more.
	next *[]byte
}

// chunkTail is the room for the padding and the signature of a symmetric chunk:
// a block, and the longest signature.
const chunkTail = 16 + 2 + 64

// chunkBuffers has the buffers of the messages that are sent. They are cleared:
// a message may have a secret.
var chunkBuffers = sync.Pool{New: func() any { return new([]byte) }}

// maxChunkBuffer is the largest buffer that is kept.
const maxChunkBuffer = 1 << 20

func putChunkBuffer(p *[]byte) {
	if p == nil || cap(*p) > maxChunkBuffer {
		return
	}
	clear(*p)
	*p = (*p)[:0]
	chunkBuffers.Put(p)
}

// release ends the use of o and of its chunks.
func (o *outgoing) release() {
	putChunkBuffer(o.buf)
	putChunkBuffer(o.next)
	o.buf, o.next = nil, nil
}

// encode encodes the message for a peer that accepts messages of at most
// maxMessageSize bytes in at most maxChunkCount chunks; zero means no limit.
// The limits apply to MSG and CLO messages: an OPN is a single chunk. The
// caller releases the message once it is sent.
func (m *Message) encode(maxBodySize, maxMessageSize, maxChunkCount uint32) (*outgoing, error) {
	o := &outgoing{m: m, count: 1, buf: chunkBuffers.Get().(*[]byte)}
	if err := o.encode(maxBodySize, maxMessageSize, maxChunkCount); err != nil {
		o.release()
		return nil, err
	}
	return o, nil
}

func (o *outgoing) encode(maxBodySize, maxMessageSize, maxChunkCount uint32) error {
	m := o.m
	headers := symmetricChunkHeaderSize
	data := ua.NewBuffer(append((*o.buf)[:0], make([]byte, symmetricChunkHeaderSize)...))
	if m.MessageType == MessageTypeOpenSecureChannel {
		data = ua.NewBuffer((*o.buf)[:0])
		data.WriteStruct(m.Header)
		data.WriteStruct(m.AsymmetricSecurityHeader)
		data.WriteStruct(m.SequenceHeader)
		headers = data.Len()
	}
	data.WriteStruct(m.TypeID)
	data.WriteStruct(m.Service)
	err := data.Error()
	var body int
	var size uint32
	if err == nil {
		// The final chunk carries the 24 bytes of the message, symmetric
		// security and sequence headers, or those of an OPN.
		*o.buf = data.Bytes()
		body = len(*o.buf) - headers
		size, err = messageSize(headers, body)
	}
	if err != nil {
		return err
	}

	// maxBodySize can be 0 if the channel instance is not yet fully negotiated
	// (e.g. during OPN exchange). Default to 4096 to avoid division by zero.
	if maxBodySize == 0 {
		callback.DefaultLogger().Warn("maxBodySize == 0, defaulting to 4096")
		maxBodySize = 1 << 12
	}

	switch m.MessageType {
	case MessageTypeOpenSecureChannel:
		m.MessageSize = size
		binary.LittleEndian.PutUint32((*o.buf)[4:], size)
		return nil

	case MessageTypeCloseSecureChannel, MessageTypeMessage:
		chunks := uint32(body)/maxBodySize + 1
		if err := checkPeerLimits(body, chunks, maxMessageSize, maxChunkCount); err != nil {
			return err
		}
		o.count = int(chunks)
		o.maxBody = int(min(maxBodySize, math.MaxInt32))
		if o.count > 1 {
			o.next = chunkBuffers.Get().(*[]byte)
		}
		return nil

	default:
		return fmt.Errorf("%w: %q", errors.ErrInvalidMessageType, m.MessageType)
	}
}

// chunk returns the chunk i, with the sequence number of m. It is valid until the
// next call and until release; the caller may write in it and append to it.
func (o *outgoing) chunk(i int) []byte {
	m := o.m
	if m.MessageType == MessageTypeOpenSecureChannel {
		return *o.buf
	}
	chunk := *o.buf
	m.ChunkType = ChunkTypeFinal
	if o.count > 1 {
		body := chunk[symmetricChunkHeaderSize:][i*o.maxBody:]
		if i < o.count-1 {
			body = body[:o.maxBody]
			m.ChunkType = ChunkTypeIntermediate
		}
		chunk = slices.Grow((*o.next)[:0], symmetricChunkHeaderSize+len(body)+chunkTail)
		chunk = append(chunk[:symmetricChunkHeaderSize], body...)
		if len(chunk) > len(*o.next) { // all that release has to clear
			*o.next = chunk
		}
	} else {
		chunk = slices.Grow(chunk, chunkTail)
		*o.buf = chunk
	}
	m.MessageSize = uint32(len(chunk)) // no more than that of the message, which is checked
	copy(chunk, m.MessageType)
	chunk[3] = m.ChunkType
	binary.LittleEndian.PutUint32(chunk[4:], m.MessageSize)
	binary.LittleEndian.PutUint32(chunk[8:], m.SecureChannelID)
	binary.LittleEndian.PutUint32(chunk[12:], m.TokenID)
	binary.LittleEndian.PutUint32(chunk[16:], m.SequenceNumber)
	binary.LittleEndian.PutUint32(chunk[20:], m.RequestID)
	return chunk
}
