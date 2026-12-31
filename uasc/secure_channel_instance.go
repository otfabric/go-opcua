// SPDX-License-Identifier: MIT

package uasc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

type instanceState int

const (
	channelOpening instanceState = iota
	channelActive
)

type channelInstance struct {
	sync.Mutex
	sc              *SecureChannel
	state           instanceState
	createdAt       time.Time
	revisedLifetime time.Duration
	secureChannelID uint32
	securityTokenID uint32
	sequenceNumber  uint32
	algo            *uapolicy.EncryptionAlgorithm

	// zeroBasedSeq selects the sequence number rules of the security
	// policies without LegacySequenceNumbers (ECC): the first number is 0 and
	// the numbers wrap to 0 after UInt32.MaxValue (Part 6 §6.7.2.4).
	// seqStarted records that the first number has been handed out.
	zeroBasedSeq bool
	seqStarted   bool
	maxBodySize  uint32

	// openBytes is the length of the encrypted OpenSecureChannel chunks that
	// were received in the exchange. Only the receiver uses it.
	openBytes int

	// expiry retires the token; expired is set once a client token has
	// outlived its grace period. Both are guarded by
	// SecureChannel.instancesMu.
	expiry  *time.Timer
	expired bool

	// requestedAt is when a client sent the OpenSecureChannel request that
	// issued the token, on the local monotonic clock. The server creates
	// the token after that, so the lifetime of the token is over no earlier
	// than requestedAt plus its lifetime.
	requestedAt time.Time

	bytesSent atomic.Uint64 // 64-bit aligned on 32-bit systems too, where a plain uint64 field is not and sync/atomic panics
	// bytesReceived    uint64
	messagesSent uint32 // atomic.Load/Store
	// messagesReceived uint32
}

func newChannelInstance(sc *SecureChannel) *channelInstance {
	return &channelInstance{
		sc:    sc,
		state: channelOpening,
	}
}

func (c *channelInstance) nextSequenceNumber() uint32 {
	// lock must be held
	if c.zeroBasedSeq {
		if !c.seqStarted {
			c.seqStarted = true
			c.sequenceNumber = 0
			return 0
		}
		c.sequenceNumber++ // wraps to 0 after UInt32.MaxValue
		return c.sequenceNumber
	}

	c.sequenceNumber++
	if c.sequenceNumber > math.MaxUint32-1023 {
		c.sequenceNumber = 1
	}

	return c.sequenceNumber
}

func (c *channelInstance) newRequestMessage(req ua.Request, reqID uint32, authToken *ua.NodeID, timeout time.Duration) (*Message, error) {
	typeID, err := c.sc.setRequestHeader(req, reqID, authToken, timeout)
	if err != nil {
		return nil, err
	}

	// encode the message
	return c.newMessage(req, typeID, reqID), nil
}

// setRequestHeader gives req the RequestHeader for request reqID and returns
// the type id of the request. It calls the methods of req, so no lock of
// the channel is held (§11.2 of the callback-isolation design).
func (s *SecureChannel) setRequestHeader(req ua.Request, reqID uint32, authToken *ua.NodeID, timeout time.Duration) (uint16, error) {
	typeID := ua.ServiceTypeID(req)
	if typeID == 0 {
		return 0, fmt.Errorf("%w: %T", errors.ErrUnknownService, req)
	}
	req.SetHeader(s.requestHeader(reqID, authToken, timeout, req.Header()))
	return typeID, nil
}

// requestHeader returns the RequestHeader for request reqID. prev is the
// header the caller set, if any: it may hold fields that belong to the
// request rather than to the channel, the ReturnDiagnostics mask and the
// AuditEntryId (Part 4 §7.32), and the AdditionalHeader CreateSession and
// ActivateSession use to ask for the ephemeral key of an ECC security
// policy.
func (s *SecureChannel) requestHeader(reqID uint32, authToken *ua.NodeID, timeout time.Duration, prev *ua.RequestHeader) *ua.RequestHeader {
	if authToken == nil {
		authToken = ua.NewTwoByteNodeID(0)
	}
	reqHdr := &ua.RequestHeader{
		AuthenticationToken: authToken,
		Timestamp:           s.timeNow(),
		RequestHandle:       reqID, // client-assigned; reusing reqID for simple correlation
	}
	if prev != nil {
		reqHdr.ReturnDiagnostics = prev.ReturnDiagnostics
		reqHdr.AuditEntryID = prev.AuditEntryID
		reqHdr.AdditionalHeader = prev.AdditionalHeader
	}
	if timeout > 0 && timeout < s.cfg.RequestTimeout {
		timeout = s.cfg.RequestTimeout
	}
	reqHdr.TimeoutHint = timeoutHint(timeout)
	return reqHdr
}

// timeoutHint returns the TimeoutHint of a RequestHeader, a UInt32 of
// milliseconds (Part 4 §7.32): a negative timeout is sent as 0, no timeout,
// and one longer than about 49.7 days as the largest value.
func timeoutHint(timeout time.Duration) uint32 {
	switch ms := timeout / time.Millisecond; {
	case ms < 0:
		return 0
	case ms > math.MaxUint32:
		return math.MaxUint32
	default:
		return uint32(ms)
	}
}

func (c *channelInstance) newMessage(srv interface{}, typeID uint16, requestID uint32) *Message {
	sequenceNumber := c.nextSequenceNumber()
	if c.sc.debug() {
		c.sc.log.Debug("got sequence number", "sequence_number", sequenceNumber)
	}

	switch typeID {
	case id.OpenSecureChannelRequestEncodingDefaultBinary, id.OpenSecureChannelResponseEncodingDefaultBinary:
		// Do not send the thumbprint for security mode None
		// even if we have a certificate.
		//
		// See https://github.com/otfabric/go-opcua/issues/259
		// A client's is that of the certificate the channel was made with: its
		// configuration can name another one by now, for the next channel.
		thumbprint := c.sc.serverThumbprint
		if c.sc.kind != client {
			thumbprint = c.sc.cfg.Thumbprint
		}
		if c.sc.cfg.SecurityMode == ua.MessageSecurityModeNone {
			thumbprint = nil
		}

		return &Message{
			MessageHeader: &MessageHeader{
				Header:                   NewHeader(MessageTypeOpenSecureChannel, ChunkTypeFinal, c.secureChannelID),
				AsymmetricSecurityHeader: NewAsymmetricSecurityHeader(c.sc.cfg.SecurityPolicyURI, c.senderCertificate(typeID, srv, thumbprint), thumbprint),
				SequenceHeader:           NewSequenceHeader(sequenceNumber, requestID),
			},
			TypeID:  ua.NewFourByteExpandedNodeID(0, typeID),
			Service: srv,
		}

	case id.CloseSecureChannelRequestEncodingDefaultBinary, id.CloseSecureChannelResponseEncodingDefaultBinary:
		return &Message{
			MessageHeader: &MessageHeader{
				Header:                  NewHeader(MessageTypeCloseSecureChannel, ChunkTypeFinal, c.secureChannelID),
				SymmetricSecurityHeader: NewSymmetricSecurityHeader(c.securityTokenID),
				SequenceHeader:          NewSequenceHeader(sequenceNumber, requestID),
			},
			TypeID:  ua.NewFourByteExpandedNodeID(0, typeID),
			Service: srv,
		}

	default:
		return &Message{
			MessageHeader: &MessageHeader{
				Header:                  NewHeader(MessageTypeMessage, ChunkTypeFinal, c.secureChannelID),
				SymmetricSecurityHeader: NewSymmetricSecurityHeader(c.securityTokenID),
				SequenceHeader:          NewSequenceHeader(sequenceNumber, requestID),
			},
			TypeID:  ua.NewFourByteExpandedNodeID(0, typeID),
			Service: srv,
		}
	}
}

func (c *channelInstance) SetMaximumBodySize(chunkSize int) {
	sequenceHeaderSize := 8
	headerSize := 12
	symmetricAlgorithmHeader := 4

	// What follows the headers is encrypted in whole cipher blocks, so only
	// as many blocks as fit the chunk can be used. They hold the sequence
	// header, the body, the padding and the signature. signAndEncrypt pads
	// with at least one byte besides the padding size (two size bytes for
	// keys above 2048 bits), so reserve those: a body that left room for the
	// padding size only would be padded by a whole block and the chunk would
	// no longer fit the send buffer of the connection.
	//
	// The formula used before (from node-opcua) took the signature and one
	// padding byte off before rounding down to whole blocks. Whenever the
	// signature length is a multiple of the block size, which it is for all
	// policies, that leaves the padding out of the calculation: with a send
	// buffer of 65535 bytes every full chunk was 65536 bytes long.
	padding := 2
	if c.algo.RemoteSignatureLength() > 256 {
		padding = 3
	}
	blocks := (chunkSize - headerSize - symmetricAlgorithmHeader) / c.algo.BlockSize()
	maxBodySize := c.algo.PlaintextBlockSize()*blocks - sequenceHeaderSize - c.algo.SignatureLength() - padding
	if maxBodySize < 0 {
		maxBodySize = 0
	}
	c.maxBodySize = uint32(maxBodySize)
}

// signAndEncrypt encrypts the message bytes stored in b and returns the
// data signed and encrypted per the security policy information from the
// secure channel, in b itself if it has the room.
func (c *channelInstance) signAndEncrypt(m *Message, b []byte) ([]byte, error) {
	// Nothing to do
	if c.sc.cfg.SecurityMode == ua.MessageSecurityModeNone {
		return b, nil
	}

	isAsymmetric := m.AsymmetricSecurityHeader != nil

	var headerLength int

	if isAsymmetric {
		headerLength = 12 + m.AsymmetricSecurityHeader.Len()
	} else {
		headerLength = 12 + m.SymmetricSecurityHeader.Len()
	}

	// Authenticated encryption has a chunk layout of its own.
	if !isAsymmetric && c.algo.AEAD() {
		return c.sealChunk(m, b, headerLength)
	}

	// OpenSecureChannel messages are encrypted whatever the security mode,
	// unless the policy has no asymmetric encryption (ECC): then they are
	// signed only and carry no padding.
	encrypted := c.sc.cfg.SecurityMode == ua.MessageSecurityModeSignAndEncrypt || isAsymmetric
	if isAsymmetric && c.algo.SignOnly() {
		encrypted = false
	}

	var encryptedLength int
	if encrypted {
		plaintextBlockSize := c.algo.PlaintextBlockSize()
		extraPadding := c.algo.RemoteSignatureLength() > 256
		paddingBytes := 1
		if extraPadding {
			paddingBytes = 2
		}
		paddingLength := plaintextBlockSize - ((len(b[headerLength:]) + c.algo.SignatureLength() + paddingBytes) % plaintextBlockSize)

		for i := 0; i <= paddingLength; i++ {
			b = append(b, byte(paddingLength))
		}
		if extraPadding {
			b = append(b, byte(paddingLength>>8))
		}
		encryptedLength = ((len(b[headerLength:]) + c.algo.SignatureLength()) / plaintextBlockSize) * c.algo.BlockSize()
	} else { // MessageSecurityModeSign
		encryptedLength = len(b[headerLength:]) + c.algo.SignatureLength()
	}

	// "The Stack shall close the channel and report an error to the
	// application if the SenderCertificate is too large for the buffer size
	// supported by the transport layer" (Part 6 §6.7.2.3).
	if isAsymmetric && c.sc.c != nil && int64(headerLength)+int64(encryptedLength) > int64(c.sc.c.SendBufSize()) {
		return nil, fmt.Errorf("%w: an OpenSecureChannel message of %d bytes for chunks of %d, its SenderCertificate has %d",
			errors.ErrMessageTooLarge, headerLength+encryptedLength, c.sc.c.SendBufSize(), len(m.SenderCertificate))
	}

	// Fix header size to account for signing / encryption. The MessageSize
	// is a UInt32 (Part 6 §6.7.2.2).
	if uint64(headerLength)+uint64(encryptedLength) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: %d bytes", errors.ErrMessageTooLarge, headerLength+encryptedLength)
	}
	binary.LittleEndian.PutUint32(b[4:], uint32(headerLength+encryptedLength))
	m.MessageSize = uint32(headerLength + encryptedLength)

	var signature []byte
	var err error
	if isAsymmetric {
		signature, err = c.sc.signAsymmetric(c.algo, c.sc.binding.signedData(c.sc, b))
	} else {
		signature, err = c.algo.Signature(b)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ua.StatusBadSecurityChecksFailed, err)
	}
	if isAsymmetric {
		c.sc.binding.sent(c.sc, signature)
	}

	b = append(b, signature...)
	p := b[headerLength:]
	if encrypted {
		p, err = c.algo.EncryptInPlace(p)
		if err != nil {
			return nil, ua.StatusBadSecurityChecksFailed
		}
	}
	return join(b, headerLength, p), nil
}

// join returns the first n bytes of b followed by p, which may be the next ones
// of b.
func join(b []byte, n int, p []byte) []byte {
	if len(p) > 0 && len(b) >= n+len(p) && &p[0] == &b[n] {
		return b[:n+len(p)]
	}
	return append(b[:n], p...)
}

// maxOpenBlocks is the number of blocks of an encrypted OpenSecureChannel
// chunk. A block is as long as the signature of the key that decrypts it.
// A message has some six: its body, and a signature of up to 512 bytes.
const maxOpenBlocks = 32

// maxOpenMessageBlocks is the number of blocks of all the encrypted chunks of
// an OpenSecureChannel exchange, whatever message they say they are of: 16
// chunks that are filled by the SenderCertificate have some four each.
const maxOpenMessageBlocks = 64

// verifyAndDecrypt returns what the chunk r, whose headers m has, says.
func (c *channelInstance) verifyAndDecrypt(m *MessageChunk, r []byte) ([]byte, error) {
	return c.openMessage(m, r, false)
}

// openMessage is verifyAndDecrypt that writes in r if own is set, also when it
// fails.
func (c *channelInstance) openMessage(m *MessageChunk, r []byte, own bool) ([]byte, error) {
	// OPC UA Part 6 §6.7.4: OPN messages (isAsymmetric) are always encrypted and
	// signed even in Sign mode, to protect the client nonce. The SecurityMode field
	// starts as None on the server until the first OPN is fully processed, so we
	// cannot use SecurityMode alone for the early-return decision.
	//
	// Use the algo instead: nil means no algo configured (None pre-OPN),
	// remoteSignatureLength == 0 means the None security policy is active.
	// Both cases require no crypto.
	if c.algo == nil || (c.algo.RemoteSignatureLength() == 0 && !c.algo.SignOnly()) {
		return m.Data, nil
	}

	isAsymmetric := m.AsymmetricSecurityHeader != nil

	// See signAndEncrypt: ECC OpenSecureChannel messages are signed only.
	encrypted := c.sc.cfg.SecurityMode == ua.MessageSecurityModeSignAndEncrypt || isAsymmetric
	if isAsymmetric && c.algo.SignOnly() {
		encrypted = false
	}

	headerLength := 12

	if isAsymmetric {
		headerLength += m.AsymmetricSecurityHeader.Len()
	} else {
		headerLength += m.SymmetricSecurityHeader.Len()
	}

	if !isAsymmetric && c.algo.AEAD() {
		return c.openChunk(m, r, headerLength)
	}

	b := r
	if !own {
		b = bytes.Clone(r)
	}

	if encrypted {
		// Anybody can encrypt an OpenSecureChannel request to the
		// certificate: what one costs is bounded before it is decrypted.
		if isAsymmetric {
			n := len(b) - headerLength
			c.openBytes += n
			if n > maxOpenBlocks*c.algo.SignatureLength() || c.openBytes > maxOpenMessageBlocks*c.algo.SignatureLength() {
				return nil, ua.StatusBadSecurityChecksFailed
			}
		}
		p, err := c.algo.DecryptInPlace(b[headerLength:])
		if err != nil {
			return nil, ua.StatusBadSecurityChecksFailed
		}
		b = join(b, headerLength, p)
	}

	// A signature is required. Without a key to verify it with there is
	// nothing to trust, and a chunk too short to hold one is malformed.
	sigLen := c.algo.RemoteSignatureLength()
	if sigLen == 0 || len(b) < headerLength+sigLen {
		return nil, ua.StatusBadSecurityChecksFailed
	}

	signature := b[len(b)-sigLen:]
	messageToVerify := b[:len(b)-sigLen]

	verified := messageToVerify
	if isAsymmetric {
		verified = c.sc.binding.verifiedData(c.sc, messageToVerify)
	}
	if err := c.algo.VerifySignature(verified, signature); err != nil {
		return nil, ua.StatusBadSecurityChecksFailed
	}
	if isAsymmetric {
		c.sc.binding.received(c.sc, signature)
	}

	// PaddingSize and ExtraPaddingSize (Part 6 §6.7.2.5) come from the
	// plaintext and must fit in it: the padding, its size bytes and the
	// header cannot be longer than the chunk.
	body := len(messageToVerify) - headerLength
	var paddingLength int
	if encrypted {
		if body < 1 {
			return nil, ua.StatusBadSecurityChecksFailed
		}
		paddingLength = int(messageToVerify[len(messageToVerify)-1])
		if c.algo.SignatureLength() > 256 {
			if body < 2 {
				return nil, ua.StatusBadSecurityChecksFailed
			}
			paddingLength <<= 8
			paddingLength += int(messageToVerify[len(messageToVerify)-2])
			paddingLength += 1
		}
		paddingLength += 1
		if paddingLength > body {
			return nil, ua.StatusBadSecurityChecksFailed
		}
	}

	b = messageToVerify[headerLength : len(messageToVerify)-paddingLength]

	return b, nil
}

// sealChunk secures a symmetric chunk of a security policy with authenticated
// encryption (Part 6 §6.7.2): no padding, and a tag in place of the signature.
// The nonce is made from the TokenId and the sequence number of the chunk
// sent before this one; see uapolicy.EncryptionAlgorithm.SealChunk.
func (c *channelInstance) sealChunk(m *Message, b []byte, headerLength int) ([]byte, error) {
	if len(b) < headerLength+8 {
		return nil, ua.StatusBadSecurityChecksFailed
	}
	if uint64(len(b))+uint64(c.algo.SignatureLength()) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: %d bytes", errors.ErrMessageTooLarge, len(b)+c.algo.SignatureLength())
	}
	size := uint32(len(b) + c.algo.SignatureLength())
	binary.LittleEndian.PutUint32(b[4:], size)
	m.MessageSize = size

	tokenID := binary.LittleEndian.Uint32(b[headerLength-4:])
	// Sequence numbers of these policies are contiguous and wrap at
	// UInt32.MaxValue, so the previous number is always one less.
	lastSequenceNumber := binary.LittleEndian.Uint32(b[headerLength:]) - 1

	encrypt := c.sc.cfg.SecurityMode == ua.MessageSecurityModeSignAndEncrypt
	out, err := c.algo.SealChunk(b, headerLength, tokenID, lastSequenceNumber, encrypt)
	if err != nil {
		c.sc.log.Warn("cannot secure message chunk", "error", err)
		return nil, ua.StatusBadSecurityChecksFailed
	}
	return out, nil
}

// openChunk is the reverse of sealChunk. The nonce needs the sequence number
// of the chunk received before this one, which the channel keeps: the number
// of the chunk itself is encrypted.
func (c *channelInstance) openChunk(m *MessageChunk, r []byte, headerLength int) ([]byte, error) {
	encrypted := c.sc.cfg.SecurityMode == ua.MessageSecurityModeSignAndEncrypt
	out, err := c.algo.OpenChunk(r, headerLength, m.TokenID, c.sc.lastReceivedSequenceNumber.Load(), encrypted)
	if err != nil {
		return nil, ua.StatusBadSecurityChecksFailed
	}
	return out[headerLength:], nil
}
