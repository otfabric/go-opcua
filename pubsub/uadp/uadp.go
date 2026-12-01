// SPDX-License-Identifier: MIT

// Package uadp implements the UADP message mapping of OPC UA PubSub
// (Part 14 §7.2.2 in 1.04, §7.2.4 in 1.05): the binary encoding of
// NetworkMessages and DataSetMessages, including the message security of the
// security header.
//
// # Wire layout
//
// A NetworkMessage is laid out as
//
//	UADPFlags | ExtendedFlags1 | ExtendedFlags2 | PublisherId | DataSetClassId
//	GroupHeader | PayloadHeader | Timestamp | PicoSeconds | PromotedFields
//	SecurityHeader | Payload | SecurityFooter | Signature
//
// Which optional parts are present follows [message.NetworkMessage.UADPMask]
// and [message.DataSetMessage.UADPMask] on encode; Decode reports what it found
// in the same masks. ExtendedFlags1 and ExtendedFlags2 are only written when
// one of their bits is needed, exactly as open62541 does.
//
// # Security
//
// With SecurityMode Sign the signature covers the whole message from the
// UADPFlags up to and including the SecurityFooter. With SignAndEncrypt the
// Payload and the SecurityFooter are encrypted first (in place, AES-CTR keeps
// the length) with the MessageNonce of the security header, and the signature
// is then computed over the encrypted message. This is the layout of open62541
// (src/pubsub/ua_pubsub_writergroup.c, encryptAndSign; readergroup.c,
// verifyAndDecryptNetworkMessage). The codec is independent of the policy: it
// only calls the [security.Policy] methods.
//
// # Chunks
//
// A DataSetMessage or a discovery announcement too large for one
// NetworkMessage is sent as chunk NetworkMessages (Part 14 §7.2.4.4.4 in
// 1.05, ExtendedFlags2 bit 0): [EncodeChunks] splits it, every chunk secured
// on its own. Decode returns a chunk with [message.NetworkMessage.Chunk] set,
// after its security was checked; a [Reassembler] collects the chunks within
// bounded memory and [DecodeReassembled] decodes the complete message. The
// layout is that of the OPC Foundation .NET stack 2.x (UadpChunker,
// UadpReassembler); open62541 1.5.9 neither sends nor accepts chunks.
//
// # Discovery
//
// Discovery probes (NetworkMessage type 1, [message.DiscoveryRequest]) and
// announcements (type 2, [message.Discovery]) of Part 14 §7.2.4.6 in 1.05
// are encoded and decoded in the layout of the spec or of the .NET stack 2.x
// ([message.DiscoveryLayout]); Decode recognises both. The ActionResponder
// and ActionMetaData announcements of PubSub Actions are not supported.
//
// # Actions
//
// The ActionRequest and ActionResponse NetworkMessages of PubSub Actions
// (Part 14 §6.2.11.2 and Tables 154, 166 and 167 in 1.05) are DataSet
// NetworkMessages with [message.NetworkMessage.Action] set: the ActionHeader
// (bit 5 of ExtendedFlags2) follows the security header and is secured with
// the payload, the DataSetMessages are of type ActionRequest or
// ActionResponse. [PeekAction] recognises them without decoding.
package uadp

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// Errors returned by Encode and Decode. They are wrapped with details; test
// with errors.Is.
var (
	// ErrFiltered is returned by Decode when the Accept callback rejected
	// the message after its header was decoded.
	ErrFiltered = errors.New("pubsub/uadp: message filtered")
	// ErrMalformed is returned for a message that does not follow the
	// UADP encoding, and by Encode for a NetworkMessage that cannot be
	// encoded.
	ErrMalformed = errors.New("pubsub/uadp: malformed message")
	// ErrUnsupported is returned for valid UADP features this package does
	// not implement (discovery messages of PubSub Actions, reserved
	// DataSetMessage types).
	ErrUnsupported = errors.New("pubsub/uadp: unsupported")
	// ErrSecurityMode is returned by Decode when the security of a message
	// is weaker than required, or when a secured message arrives and no
	// keys are available to verify it.
	ErrSecurityMode = errors.New("pubsub/uadp: security mode rejected")
	// ErrSecurityChecksFailed is returned by Decode for an invalid security
	// header, a bad signature or a failed decryption, and by Encode when
	// signing or encryption fails.
	ErrSecurityChecksFailed = errors.New("pubsub/uadp: security checks failed")
	// ErrNoMetaData is returned by Decode for a RawData DataSetMessage
	// whose DataSetMetaData the MetaData callback does not supply: RawData
	// fields carry no type information.
	ErrNoMetaData = errors.New("pubsub/uadp: RawData needs the DataSetMetaData")
)

// Limits of the decoder. Every count and length read from the wire is
// bounded by them and by the bytes that are actually left.
const (
	// MaxNonceLength is the largest MessageNonce accepted (open62541:
	// UA_NETWORKMESSAGE_MAX_NONCE_LENGTH).
	MaxNonceLength = 16
	// maxMessages is the largest number of DataSetMessages of one
	// NetworkMessage: the count is a Byte.
	maxMessages = 0xff
)

// EncodeOptions control Encode.
type EncodeOptions struct {
	// SecurityMode is None (or Invalid) for an unsecured message, Sign or
	// SignAndEncrypt. Keys must be set for the latter two.
	SecurityMode ua.MessageSecurityMode
	Keys         security.KeySource
	// NonceSequence is the sender's message counter used to build unique
	// MessageNonces; the caller increments it for every secured message.
	NonceSequence uint32
	// NextNonceSequence, if set, replaces NonceSequence: it is called for
	// every secured NetworkMessage Encode and EncodeChunks build (each
	// chunk is secured on its own) and returns a new counter value.
	NextNonceSequence func() uint32
	// NextNonceSequenceForToken, if set, replaces NextNonceSequence: it
	// is called like it with the SecurityTokenId of the keys the message
	// is secured with, so that the sender can start its counter at 1
	// again for a new token (Part 14 §7.2.4.4.3.2 Table 156).
	NextNonceSequenceForToken func(tokenID uint32) uint32
	// MetaData supplies the DataSetMetaData of RawData DataSetMessages:
	// the MaxStringLength padding of String and ByteString fields, the
	// number of array dimensions and their upper bounds. Without it,
	// RawData fields are written as their values are typed and sized.
	// With a NamespaceArray it supplies the Namespaces too.
	MetaData message.MetaDataLookup
	// NamespaceArray has the namespaces of the NamespaceIndexes of the
	// fields, the OPC UA namespace first. If it is set, the indexes are
	// mapped to the Namespaces of the DataSetMetaData of the DataSetMessage,
	// if it has any (Part 14 §6.2.3.2.2), and a field with a namespace they
	// lack is sent as Bad_EncodingError. The fields are not modified.
	NamespaceArray []string
}

// DecodeOptions control Decode.
type DecodeOptions struct {
	// Accept, if set, is called with the decoded NetworkMessage header
	// (publisher id, group header, payload header, security header)
	// before the payload is verified, decrypted and decoded. Returning
	// false stops decoding with ErrFiltered. The DataSetMessages of the
	// header carry only their DataSetWriterID; the Action of an action
	// message is set but still empty (the ActionHeader follows the
	// security header).
	Accept func(header *message.NetworkMessage) bool
	// Security returns the security mode the receiver requires for a
	// message and the keys to verify and decrypt it. It is called after
	// Accept. Nil, or a nil KeySource, accepts only unsecured messages.
	Security func(header *message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error)
	// MetaData supplies the DataSetMetaData needed to decode RawData
	// fields and to name fields. Without a PayloadHeader the
	// DataSetWriterId is unknown and passed as 0.
	MetaData message.MetaDataLookup
	// NamespaceArray has the namespaces of the receiver, the OPC UA
	// namespace first. If it is set, the NamespaceIndexes of the fields are
	// mapped from the Namespaces of the DataSetMetaData of the
	// DataSetMessage, if it has any, to it (Part 14 §6.2.3.2.2), and the
	// bodies of ExtensionObjects are decoded by the types registered for
	// the mapped TypeId; one without a registered type keeps its body and
	// the indexes in it. A NodeId of a namespace the array does not have is
	// a String NodeId with the text "nsu=<uri>;<identifier>", a
	// QualifiedName has that text, as in the JSON mapping (Part 6 §5.4.2.10,
	// §5.4.2.14), and an ExpandedNodeId its NamespaceUri. Library
	// interpretation: an index the Namespaces do not have is a text too,
	// "ns=<index>;<identifier>" or "<index>:<name>".
	NamespaceArray []string
	// Layout, if set, is called for a NetworkMessage of DataSetMessages
	// without PayloadHeader, once its security is checked, and returns
	// where in it the DataSetMessages are that the receiver knows (Part 14
	// §6.3.1.4, Annex A.2.1): Messages of the decoded NetworkMessage are
	// those, in the same order, each with its DataSetOffset. It is not
	// called for a chunk or an action message. Without Layout, or if it
	// returns nil, the first DataSetMessage is decoded.
	Layout func(header *message.NetworkMessage) []MessagePosition
	// MessageError, if set, is called with the error of the i-th
	// DataSetMessage of a NetworkMessage with several of them, or of the
	// i-th position of Layout, and its DataSetWriterId. Its element of
	// Messages is nil then; the others are decoded. Without it, and for
	// the only DataSetMessage of a NetworkMessage and for action messages,
	// Decode fails.
	MessageError func(i int, dataSetWriterID uint16, err error)
	// RawDataTypes, if set, keeps what the DataTypes of the DataSetMetaData
	// of MetaData and Layout are resolved to for the next calls, which must
	// not change them then. Without it they are resolved for each
	// NetworkMessage.
	RawDataTypes *RawDataTypes
}

// Encode encodes a NetworkMessage.
//
// A NetworkMessage of type NetworkMessageDataSet needs at least one
// DataSetMessage. Without PayloadHeader the DataSetMessages follow each other
// and only their configuration tells a receiver where they are (Part 14
// §6.3.1.3, Annex A.2.1): the ConfiguredSize and DataSetOffset of a
// DataSetMessage are applied with and without PayloadHeader. A DataSetOffset
// other than the position the DataSetMessage has is an error, except that the
// DataSetMessage in front of it is padded up to it, or written as not valid if
// it is larger. A NetworkMessage of type NetworkMessageDiscoveryResponse carries
// nm.Discovery, one of type NetworkMessageDiscoveryRequest nm.Request; the
// PayloadHeader bit of the mask is ignored for them. With nm.Chunk set Encode
// writes that one chunk: the PayloadHeader is then the DataSetWriterId of the
// single DataSetMessage of nm. The WriterGroupId,
// GroupVersion, NetworkMessageNumber and SequenceNumber bits only take effect
// together with the GroupHeader bit. nm.Security is ignored: the security
// header follows from opts. Encode does not modify nm.
//
// For a secured message the caller increments opts.NonceSequence for every
// message; MessageNonces must never repeat for the same keys, since AES-CTR
// with a repeated counter block reveals the plaintext.
func Encode(nm *message.NetworkMessage, opts *EncodeOptions) ([]byte, error) {
	if nm == nil {
		return nil, fmt.Errorf("%w: nil NetworkMessage", ErrMalformed)
	}
	if opts == nil {
		opts = &EncodeOptions{}
	}
	sec, err := newEncodeSecurity(opts)
	if err != nil {
		return nil, err
	}
	e := &encoder{nm: nm, opts: opts, sec: sec}
	return e.encode()
}

// Decode decodes a NetworkMessage. It never modifies b; the returned message
// does not reference b. A chunk is returned with nm.Chunk set and, for a
// DataSetMessage chunk, nm.Messages holding the DataSetWriterId of its
// PayloadHeader; pass it to a [Reassembler].
func Decode(b []byte, opts *DecodeOptions) (*message.NetworkMessage, error) {
	if opts == nil {
		opts = &DecodeOptions{}
	}
	d := &decoder{b: bytes.Clone(b), opts: opts}
	return d.decode()
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMalformed}, args...)...)
}

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUnsupported}, args...)...)
}
