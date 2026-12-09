// SPDX-License-Identifier: MIT

package uasc

import (
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
)

// The UA JSON mappings of HTTPS and WebSockets (transport profiles
// https-uajson and wss-uajson) have no secure conversation either. A service
// request or response is a JSON message: "Messages are encoded as
// ExtensionObjects" (Part 6 §5.4.9), which in the JSON encoding of OPC UA
// 1.05 is a JSON object with the UaTypeId of the DataType of the message
// followed by the fields of the structure (Part 6 §5.4.2.16). The messages
// are written in the compact form (Part 6 §7.4.2, Table 80: application/json
// is "OPC UA JSON Compact"); the verbose form and the 1.04 form are accepted
// as well. Over HTTPS each message is the body of an HTTP POST or response
// with the Content-Type application/json (Part 6 §7.4.5). Over a WebSocket
// with the sub-protocol opcua+uajson each message is one WebSocket message
// (Part 6 §7.5.2).
//
// Without a secure conversation the security policy can only matter for the
// session signatures. HTTPS names it in the OPCUA-SecurityPolicy header; a
// WebSocket has no such header, so wss-uajson endpoints use the policy None
// and TLS alone protects the messages.
const (
	// HTTPSJSONContentType is the Content-Type of JSON messages over HTTPS
	// (Part 6 §7.4.5).
	HTTPSJSONContentType = "application/json"

	// HTTPSJSONContentTypeLegacy is the Content-Type of JSON messages over
	// HTTPS that UA-.NETStandard uses. A server accepts it next to
	// HTTPSJSONContentType and answers with the Content-Type of the request.
	HTTPSJSONContentTypeLegacy = "application/opcua+uajson"

	// MaxWebSocketJSONMessageSize is the size limit of a JSON message a
	// client receives over a WebSocket; a larger one ends the connection
	// with status 1009 (Part 6 §7.5.2).
	MaxWebSocketJSONMessageSize = MaxHTTPSMessageSize

	// maxWebSocketRequests is the number of requests of a wss-uajson
	// channel that may wait for their responses at the same time, the ones
	// given up whose responses have not come yet included. A request waits
	// for a free slot before it is sent.
	maxWebSocketRequests = 64

	// webSocketWriteTimeout bounds the write of a request that has neither a
	// timeout nor a deadline. A write that does not complete in time ends the
	// WebSocket: part of the message may have been sent.
	webSocketWriteTimeout = 30 * time.Second
)

// JSONCodec encodes and decodes JSON messages (Part 6 §5.4.9).
type JSONCodec struct {
	// Namespaces is the NamespaceArray of the server: NodeIds of namespaces other
	// than 0 have their namespace URI (Part 6 §5.4.2.10).
	Namespaces []string
	// Encodings maps the DataTypes and encodings of the ExtensionObjects without
	// a Go type (see [ua.WithDataTypeEncodings]); nil: those of Go types only.
	Encodings ua.DataTypeEncodings

	types func(*ua.NodeID) *ua.DynamicTypes
}

// EncodeServiceMessageJSON encodes a message as [JSONCodec.Encode] does.
func EncodeServiceMessageJSON(v any, namespaces []string) ([]byte, error) {
	return (&JSONCodec{Namespaces: namespaces}).Encode(v)
}

// Encode encodes a service request or response as a JSON message (Part 6
// §5.4.9) in the compact form.
func (c *JSONCodec) Encode(v any) ([]byte, error) {
	if ua.ServiceTypeID(v) == 0 {
		return nil, fmt.Errorf("%w: %T", errors.ErrUnknownService, v)
	}
	return ua.EncodeJSON(ua.NewExtensionObject(v), ua.WithNamespaceArray(c.Namespaces), ua.WithDataTypeEncodings(c.Encodings))
}

// DecodeServiceMessageJSON decodes a message as [JSONCodec.Decode] does.
func DecodeServiceMessageJSON(b []byte, namespaces []string) (any, error) {
	return (&JSONCodec{Namespaces: namespaces}).Decode(b)
}

// Decode decodes a JSON message (Part 6 §5.4.9) into the
// service request or response it holds. It accepts the compact and verbose
// forms of OPC UA 1.05 and the form of 1.04. namespaces is the NamespaceArray
// the namespace URIs of NodeIds are looked up in. The errors wrap
// ua.StatusBadDecodingError, or ua.StatusBadServiceUnsupported for a message
// that is not a service request or response.
//
// The compact form leaves out the fields that have their default value, and
// a decoded message has no value for them: a structure or a NodeId that was
// left out is nil. The message is therefore completed the way the UA Binary
// decoder fills in every field, by passing it through UA Binary, so that the
// services see the same message whatever the encoding.
func (c *JSONCodec) Decode(b []byte) (any, error) {
	var x *ua.ExtensionObject
	if err := ua.DecodeJSON(b, &x, ua.WithNamespaceArray(c.Namespaces), ua.WithDataTypeEncodings(c.Encodings), ua.WithDynamicTypes(c.types)); err != nil {
		return nil, err
	}
	if x == nil || x.Value == nil {
		return nil, fmt.Errorf("%w: the message is not a service message", ua.StatusBadDecodingError)
	}
	if ua.ServiceTypeID(x.Value) == 0 {
		return nil, fmt.Errorf("%w: %T is not a service message", ua.StatusBadServiceUnsupported, x.Value)
	}
	name := fmt.Sprintf("%T", x.Value)
	bin, err := EncodeServiceMessage(x.Value)
	x = nil // not needed next to the completed message
	var v any
	if err == nil {
		_, v, err = ua.DecodeService(bin)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ua.StatusBadDecodingError, name, err)
	}
	return v, nil
}
