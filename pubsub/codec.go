// SPDX-License-Identifier: MIT

package pubsub

import (
	"bytes"
	"errors"
	"strings"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// encoding is a message mapping.
type encoding uint8

const (
	encUADP encoding = iota
	encJSON
)

func (e encoding) String() string {
	if e == encJSON {
		return "JSON"
	}
	return "UADP"
}

// codec is the message mapping as the runtime uses it. The UADP and JSON
// implementations call package uadp and package jsonmsg; the options of the
// UADP codec carry the security and filter hooks for both (JSON has no
// message security).
type codec interface {
	// Encode encodes a NetworkMessage: data or, for UADP, a discovery
	// announcement of DataSetMetaData.
	Encode(nm *message.NetworkMessage, opts *uadp.EncodeOptions) ([]byte, error)
	// Decode decodes a NetworkMessage. It returns uadp.ErrFiltered if
	// opts.Accept rejected the message.
	Decode(b []byte, opts *decodeOptions) (*message.NetworkMessage, error)
	// EncodeChunks encodes a NetworkMessage of one DataSetMessage (or an
	// announcement) as UADP chunks of at most maxSize bytes;
	// DecodeReassembled decodes the message reassembled from the chunks
	// of header. The JSON mapping has no chunks.
	EncodeChunks(nm *message.NetworkMessage, opts *uadp.EncodeOptions, maxSize int) ([][]byte, error)
	DecodeReassembled(header *message.NetworkMessage, payload []byte, opts *decodeOptions) (*message.NetworkMessage, error)
	// MessageSize and Overhead return the sizes of a UADP DataSetMessage
	// and of the headers and the signature of its NetworkMessage, for the
	// distribution over NetworkMessages. The JSON mapping has none.
	MessageSize(nm *message.NetworkMessage, m *message.DataSetMessage, opts *uadp.EncodeOptions) (int, error)
	Overhead(nm *message.NetworkMessage, opts *uadp.EncodeOptions) (header, trailer int, err error)
	// EncodeMetaData and DecodeMetaData handle the "ua-metadata" messages
	// of the JSON mapping.
	EncodeMetaData(m *jsonmsg.MetaDataMessage) ([]byte, error)
	DecodeMetaData(b []byte, opts *decodeOptions) (*jsonmsg.MetaDataMessage, error)
}

// decodeOptions are the options of the UADP decoder plus the fallbacks the
// JSON decoder uses for messages without DataSetWriterId or PublisherId.
type decodeOptions struct {
	uadp.DecodeOptions
	DataSetWriterID uint16
	PublisherID     *message.PublisherID
	// Indexes are those of the DataSetMetaData for the JSON decoder.
	Indexes *jsonmsg.MetaDataIndexes
}

func (o *decodeOptions) json(c jsonCodec) *jsonmsg.DecodeOptions {
	if o == nil {
		return &jsonmsg.DecodeOptions{NamespaceArray: c.namespaces, Encodings: c.encodings}
	}
	return &jsonmsg.DecodeOptions{MetaData: o.MetaData, NamespaceArray: c.namespaces, Encodings: c.encodings, DataSetWriterID: o.DataSetWriterID, PublisherID: o.PublisherID, Indexes: o.Indexes}
}

var errNoJSONMetaData = errors.New("pubsub: the UADP mapping announces DataSetMetaData with discovery messages")

// uadpCodec has the NamespaceArray of the runtime, which the NamespaceIndexes
// of the DataSetMessages are mapped from and to (Part 14 §6.2.3.2.2).
type uadpCodec struct {
	namespaces []string
}

func (c uadpCodec) encodeOptions(opts *uadp.EncodeOptions) *uadp.EncodeOptions {
	o := uadp.EncodeOptions{}
	if opts != nil {
		o = *opts
	}
	o.NamespaceArray = c.namespaces
	return &o
}

func (c uadpCodec) decodeOptions(opts *decodeOptions) *uadp.DecodeOptions {
	o := uadp.DecodeOptions{}
	if opts != nil {
		o = opts.DecodeOptions
	}
	o.NamespaceArray = c.namespaces
	return &o
}

func (c uadpCodec) Encode(nm *message.NetworkMessage, opts *uadp.EncodeOptions) ([]byte, error) {
	return uadp.Encode(nm, c.encodeOptions(opts))
}

func (c uadpCodec) Decode(b []byte, opts *decodeOptions) (*message.NetworkMessage, error) {
	return uadp.Decode(b, c.decodeOptions(opts))
}

func (c uadpCodec) EncodeChunks(nm *message.NetworkMessage, opts *uadp.EncodeOptions, maxSize int) ([][]byte, error) {
	return uadp.EncodeChunks(nm, c.encodeOptions(opts), maxSize)
}

func (c uadpCodec) DecodeReassembled(header *message.NetworkMessage, payload []byte, opts *decodeOptions) (*message.NetworkMessage, error) {
	return uadp.DecodeReassembled(header, payload, c.decodeOptions(opts))
}

func (c uadpCodec) MessageSize(nm *message.NetworkMessage, m *message.DataSetMessage, opts *uadp.EncodeOptions) (int, error) {
	return uadp.MessageSize(nm, m, c.encodeOptions(opts))
}

func (c uadpCodec) Overhead(nm *message.NetworkMessage, opts *uadp.EncodeOptions) (header, trailer int, err error) {
	return uadp.Overhead(nm, c.encodeOptions(opts))
}

func (uadpCodec) EncodeMetaData(*jsonmsg.MetaDataMessage) ([]byte, error) {
	return nil, errNoJSONMetaData
}

func (uadpCodec) DecodeMetaData([]byte, *decodeOptions) (*jsonmsg.MetaDataMessage, error) {
	return nil, errNoJSONMetaData
}

// jsonCodec has the NamespaceArray of the NodeIds and QualifiedNames of the
// runtime, whose JSON form has the namespace URIs (Part 6 §5.4.2.10, §5.4.2.14),
// and the encodings of its DataTypes (§5.4.2.16).
type jsonCodec struct {
	namespaces []string
	encodings  ua.DataTypeEncodings
}

func (c jsonCodec) Encode(nm *message.NetworkMessage, opts *uadp.EncodeOptions) ([]byte, error) {
	o := &jsonmsg.EncodeOptions{NamespaceArray: c.namespaces, Encodings: c.encodings}
	if opts != nil {
		o.MetaData = opts.MetaData
	}
	return jsonmsg.Encode(nm, o)
}

func (c jsonCodec) Decode(b []byte, opts *decodeOptions) (*message.NetworkMessage, error) {
	nm, err := jsonmsg.Decode(b, opts.json(c))
	if err != nil {
		return nil, err
	}
	if opts != nil && opts.Accept != nil && !opts.Accept(nm) {
		return nil, uadp.ErrFiltered
	}
	return nm, nil
}

var errNoJSONChunks = errors.New("pubsub: the JSON mapping has no chunks")

func (jsonCodec) EncodeChunks(*message.NetworkMessage, *uadp.EncodeOptions, int) ([][]byte, error) {
	return nil, errNoJSONChunks
}

func (jsonCodec) DecodeReassembled(*message.NetworkMessage, []byte, *decodeOptions) (*message.NetworkMessage, error) {
	return nil, errNoJSONChunks
}

func (jsonCodec) MessageSize(*message.NetworkMessage, *message.DataSetMessage, *uadp.EncodeOptions) (int, error) {
	return 0, errNoJSONChunks
}

func (jsonCodec) Overhead(*message.NetworkMessage, *uadp.EncodeOptions) (header, trailer int, err error) {
	return 0, 0, errNoJSONChunks
}

func (c jsonCodec) EncodeMetaData(m *jsonmsg.MetaDataMessage) ([]byte, error) {
	return jsonmsg.EncodeMetaData(m, &jsonmsg.EncodeOptions{NamespaceArray: c.namespaces, Encodings: c.encodings})
}

func (c jsonCodec) DecodeMetaData(b []byte, opts *decodeOptions) (*jsonmsg.MetaDataMessage, error) {
	return jsonmsg.DecodeMetaData(b, opts.json(c))
}

// defaultCodecs returns the codecs of the message mappings.
func (p *PubSub) defaultCodecs(e encoding) codec {
	if e == encJSON {
		return jsonCodec{namespaces: p.namespaceArray(), encodings: p.dataTypeEncodings()}
	}
	return uadpCodec{namespaces: p.namespaceArray()}
}

// messageEncoding returns the encoding of a received message: the one its
// MQTT 5.0 Content Type names (Part 14 §7.3.4.9), else what the payload
// looks like.
func messageEncoding(m *transport.Message) (encoding, error) {
	switch ct, _, _ := strings.Cut(m.ContentType, ";"); strings.ToLower(strings.TrimSpace(ct)) {
	case transport.ContentTypeJSON:
		return encJSON, nil
	case transport.ContentTypeUADP:
		return encUADP, nil
	}
	return payloadEncoding(m.Payload), nil
}

// contentType is the MIME type of the NetworkMessages of an encoding.
func (e encoding) contentType() string {
	if e == encJSON {
		return transport.ContentTypeJSON
	}
	return transport.ContentTypeUADP
}

// payloadEncoding guesses the mapping of a received payload: JSON messages
// are objects or arrays, a UADP NetworkMessage starts with its version and
// flags byte.
func payloadEncoding(b []byte) encoding {
	b = bytes.TrimLeft(b, " \t\r\n")
	if len(b) > 0 && (b[0] == '{' || b[0] == '[') {
		return encJSON
	}
	return encUADP
}

// isJSONMetaData reports whether a JSON payload is a "ua-metadata" message.
func isJSONMetaData(b []byte) bool {
	if len(b) > 512 {
		b = b[:512]
	}
	return bytes.Contains(b, []byte(`"ua-metadata"`))
}
