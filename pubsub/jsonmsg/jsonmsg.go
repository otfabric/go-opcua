// SPDX-License-Identifier: MIT

// Package jsonmsg implements the JSON message mapping of OPC UA PubSub
// (Part 14 §7.2.5): NetworkMessages and DataSetMessages ("ua-data"),
// DataSetMetaData messages ("ua-metadata"), status messages ("ua-status")
// and the messages of PubSub Actions ("ua-action-request",
// "ua-action-response", "ua-action-metadata", "ua-action-responder").
//
// # Wire shapes
//
// A NetworkMessage with the NetworkMessageHeader bit of its
// [ua.JSONNetworkMessageContentMask] is an object
//
//	{"MessageId":"..","MessageType":"ua-data","PublisherId":"..",
//	 "WriterGroupName":"..","DataSetClassId":"..","Messages":[..]}
//
// whose Messages member is an array of DataSetMessages, or a single
// DataSetMessage object with the SingleDataSetMessage bit. Without the
// NetworkMessageHeader bit the message is just the content of Messages. A
// DataSetMessage with the DataSetMessageHeader bit is an object
//
//	{"DataSetWriterId":1,"DataSetWriterName":"..","PublisherId":"..",
//	 "WriterGroupName":"..","SequenceNumber":1,"MetaDataVersion":{..},
//	 "MinorVersion":1,"Timestamp":"..","Status":{..},
//	 "MessageType":"ua-keyframe","Payload":{"Field":..}}
//
// with the members its [ua.JSONDataSetMessageContentMask] selects; without
// the bit it is the Payload object alone, {} for a keep-alive. The PublisherId
// and the WriterGroupName are in the DataSetMessages when the NetworkMessage
// has no header with them (§7.2.5.4.1 Table 185).
//
// The fields of the Payload are written as the [ua.DataSetFieldContentMask]
// of the DataSetMessage asks: as a Variant ({"UaType":7,"Value":27}) when no
// bit is set, as a DataValue ({"UaType":7,"Value":27,"Status":..,
// "SourceTimestamp":..}) when one of the StatusCode, timestamp or picoseconds
// bits is set. With the RawData bit the UaType is left out (27, or
// {"Value":27,"Status":..}; OPC 10000-14 §6.2.4.2 Table 35). The values
// use the Compact JSON encoding of OPC UA 1.05.04 (see [ua.EncodeJSON]),
// or the Verbose encoding when the FieldEncoding2 bit of the DataSetMessage
// content mask is set and the FieldEncoding1 bit is not. With FieldEncoding1
// the RawData bit is ignored (§6.3.2.3.1 Table 112).
//
// In the Verbose encoding the DataSetMetaData of the writer
// ([EncodeOptions.MetaData]) has the types: a field of a concrete DataType has no
// UaType, a Structure no UaTypeId, and a Variant is its Value, with RawData and
// without (§7.2.5.4.2, §7.2.5.4.3 Table 186). Without RawData, fields of the
// abstract DataTypes and of the ValueRanks Any and OneOrMoreDimensions are whole
// Variants; enumerations are "name_value" (OPC 10000-6 §5.4.4.2). Decode needs
// the same DataSetMetaData for the types of these fields. A writer without
// DataSetMetaData sends the UaType.
//
// # Actions
//
// A NetworkMessage with [message.NetworkMessage.Action] set is a message of
// PubSub Actions (Part 14 §7.2.5.6 in 1.05), always an object with header,
//
//	{"MessageId":"..","MessageType":"ua-action-request","PublisherId":"..",
//	 "Timestamp":"..","ResponseAddress":"..","CorrelationData":"..",
//	 "RequestorId":"..","TimeoutHint":1500,"Messages":[..]}
//
// whose PublisherId is the one of the Responder, and whose Messages are
// ActionRequest or ActionResponse DataSetMessages with header,
//
//	{"DataSetWriterId":1,"ActionTargetId":2,"DataSetWriterName":"..",
//	 "WriterGroupName":"..","MetaDataVersion":{..},"Timestamp":"..",
//	 "Status":{..},"MessageType":"ua-action-response","RequestId":7,
//	 "ActionState":2,"Payload":{"Out":..}}
//
// DataSetWriterId, ActionTargetId, RequestId, ActionState and Payload are
// always written, Status in responses; the other DataSetMessage members
// follow the JSONMask of the DataSetMessage. The fields of the Payload are
// Variants, or bare values with the RawData bit of the FieldContentMask
// (DataValue fields are not allowed, §7.2.5.6.2). The ActionState is the
// number of the Compact encoding; Decode also accepts the Verbose form
// ("Executing_1") and the bare name.
//
// # PublisherId
//
// Part 14 (1.05) encodes the PublisherId as a JSON string whatever its type,
// and so does open62541. Encode writes numeric PublisherIds as strings
// ("65535") unless [EncodeOptions.NumericPublisherID] is set. Decode accepts
// a string or a number; a string of decimal digits is decoded as a UInt64
// PublisherId (as open62541 does), any other string as a String PublisherId.
// Compare decoded PublisherIds with the configured one by their String form.
//
// # Interoperability with open62541 1.5
//
// open62541 always writes the network message header with MessageId (null
// when it has none), MessageType and PublisherId (as a string), always writes
// Messages as an array and always writes DataSetWriterId and MessageType
// "ua-keyframe" in its DataSetMessages, whatever the content masks say.
// It reads only key frames, and it rejects a SequenceNumber or a Status above
// 65535 because it keeps both in 16 bits. Decode accepts everything it writes
// (including the null MessageId and Status as a bare number).
package jsonmsg

import (
	"errors"
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// Message types of the JSON mapping (Part 14 §7.2.5).
const (
	MessageTypeData        = "ua-data"
	MessageTypeMetaData    = "ua-metadata"
	MessageTypeStatus      = "ua-status"
	MessageTypeApplication = "ua-application"
	MessageTypeEndpoints   = "ua-endpoints"
	MessageTypeConnection  = "ua-connection"

	// The NetworkMessages of PubSub Actions (Part 14 §7.2.5.6 in 1.05);
	// their DataSetMessages carry the same MessageType.
	MessageTypeActionRequest  = "ua-action-request"
	MessageTypeActionResponse = "ua-action-response"
	// The discovery messages of PubSub Actions (§7.2.5.5.7, §7.2.5.5.8).
	MessageTypeActionMetaData  = "ua-action-metadata"
	MessageTypeActionResponder = "ua-action-responder"

	MessageTypeKeyFrame   = "ua-keyframe"
	MessageTypeDeltaFrame = "ua-deltaframe"
	MessageTypeEvent      = "ua-event"
	MessageTypeKeepAlive  = "ua-keepalive"
)

// Default limits of the decoder.
const (
	// DefaultMaxMessageSize is the largest message Decode accepts.
	DefaultMaxMessageSize = 16 << 20
	// DefaultMaxDataSetMessages is the largest number of DataSetMessages in
	// one NetworkMessage.
	DefaultMaxDataSetMessages = 4096
	// DefaultMaxFields is the largest number of fields of one
	// DataSetMessage.
	DefaultMaxFields = 65535
)

// ErrDecode is wrapped by all errors about malformed input.
var ErrDecode = errors.New("pubsub/jsonmsg: malformed message")

// UnsupportedMessageTypeError is returned for a well-formed message of a
// type this package does not decode (ua-application, ua-endpoints,
// ua-connection, ...), or of a type the called function does not
// handle (a "ua-metadata" message passed to Decode).
type UnsupportedMessageTypeError struct {
	MessageType string
}

func (e *UnsupportedMessageTypeError) Error() string {
	return fmt.Sprintf("pubsub/jsonmsg: unsupported message type %q", e.MessageType)
}

// EncodeOptions control the encoders.
type EncodeOptions struct {
	// NamespaceArray is the array the NamespaceIndexes of the values are
	// of: their NodeIds and QualifiedNames have the namespace URIs (OPC
	// 10000-6 §5.4.2.10). If it is empty, the indexes are those of the
	// Namespaces of the DataSetMetaData, if it has any. The indexes in a
	// DataSetMetaData with Namespaces are always of these.
	NamespaceArray []string
	// Encodings maps the DataTypes and encodings of the ExtensionObjects
	// without a Go type (see [ua.WithDataTypeEncodings]), after the
	// StructureDescriptions of the DataSetMetaData. It is used with a
	// NamespaceArray, whose NamespaceIndexes its NodeIds have.
	Encodings ua.DataTypeEncodings
	// MetaData, if set, supplies the field names of fields whose Name is
	// empty (by their Index) and the types of the Verbose encoding.
	MetaData message.MetaDataLookup
	// NumericPublisherID writes numeric PublisherIds as JSON numbers, as
	// some 1.04 implementations expect, instead of the strings of Part 14
	// 1.05 that open62541 writes and expects.
	NumericPublisherID bool
}

// DecodeOptions control the decoders.
type DecodeOptions struct {
	// MetaData supplies the DataSetMetaData of a writer, needed to order
	// fields and to type RawData fields.
	MetaData message.MetaDataLookup
	// NamespaceArray is the array the NamespaceIndexes of the decoded
	// values are of, as in [EncodeOptions].
	NamespaceArray []string
	// Encodings is that of [EncodeOptions].
	Encodings ua.DataTypeEncodings

	// DataSetWriterID is used for DataSetMessages that carry no
	// DataSetWriterId (the subscriber knows the writer from the topic).
	DataSetWriterID uint16
	// PublisherID is used for messages that carry no PublisherId.
	PublisherID *message.PublisherID

	// Limits; zero selects the defaults.
	MaxMessageSize     int
	MaxDataSetMessages int
	// MaxFields is capped at DefaultMaxFields (65535), the most a UInt16
	// field index can number.
	MaxFields int
}

func (o *DecodeOptions) maxMessageSize() int {
	if o != nil && o.MaxMessageSize > 0 {
		return o.MaxMessageSize
	}
	return DefaultMaxMessageSize
}

func (o *DecodeOptions) maxDataSetMessages() int {
	if o != nil && o.MaxDataSetMessages > 0 {
		return o.MaxDataSetMessages
	}
	return DefaultMaxDataSetMessages
}

// maxFields is at most DefaultMaxFields: the Index of a message.Field is a
// UInt16.
func (o *DecodeOptions) maxFields() int {
	if o != nil && o.MaxFields > 0 {
		return min(o.MaxFields, DefaultMaxFields)
	}
	return DefaultMaxFields
}

func (o *DecodeOptions) codecOptions() []ua.CodecOption {
	if o == nil {
		return nil
	}
	return valueOptions(o.NamespaceArray, o.Encodings, nil)
}

// valueOptions are the namespaces and encodings of the values of a DataSetMessage:
// those of the application, or of its DataSetMetaData without a NamespaceArray. "The
// Subscriber must map namespace indices in received messages if the data is
// processed in the context of an OPC UA Server information model" (Part 14
// §6.2.3.2.2).
func valueOptions(array []string, enc ua.DataTypeEncodings, md *ua.DataSetMetaDataType) []ua.CodecOption {
	co := ownNamespaces(md)
	if len(array) > 0 {
		co = []ua.CodecOption{ua.WithNamespaceArray(array)}
	}
	if len(array) == 0 {
		enc = nil
	}
	if md != nil && len(md.StructureDataTypes) > 0 {
		e := &encodings{types: md.StructureDataTypes, next: enc}
		if len(array) > 0 && len(md.Namespaces) > 0 {
			e.ns = nsindex.New(nsindex.Table(md.Namespaces), array)
		}
		enc = e
	}
	return append(co, ua.WithDataTypeEncodings(enc))
}

// encodings are the Default Binary encodings in the StructureDescriptions of a
// DataSetMetaData ("shall be the Default Binary encoding", OPC 10000-3 §8.48), for
// the UaTypeIds of the Structures without a Go type (OPC 10000-6 §5.4.2.16).
type encodings struct {
	types []*ua.StructureDescription
	// ns maps the NamespaceIndexes of types to those of the values, nil if they
	// are the same.
	ns *nsindex.Map
	// next are those of the types that are not in types, nil without any.
	next ua.DataTypeEncodings
}

// find returns the NodeId to of the type with the NodeId from.
func (e *encodings) find(n *ua.NodeID, from, to func(*ua.StructureDescription) *ua.NodeID) *ua.NodeID {
	local := func(n *ua.NodeID) *ua.NodeID {
		if e.ns == nil {
			return n
		}
		return e.ns.NodeID(n)
	}
	for _, d := range e.types {
		if d == nil || d.StructureDefinition == nil || !n.Equal(local(from(d))) {
			continue
		}
		if x := to(d); x != nil && !x.Equal(ua.NewTwoByteNodeID(0)) {
			return local(x)
		}
	}
	return nil
}

func dataTypeIDOf(d *ua.StructureDescription) *ua.NodeID { return d.DataTypeID }
func encodingIDOf(d *ua.StructureDescription) *ua.NodeID {
	return d.StructureDefinition.DefaultEncodingID
}

// DataTypeOf is [ua.DataTypeEncodings].
func (e *encodings) DataTypeOf(encodingID *ua.NodeID) *ua.NodeID {
	n := e.find(encodingID, encodingIDOf, dataTypeIDOf)
	if n == nil && e.next != nil {
		n = e.next.DataTypeOf(encodingID)
	}
	return n
}

// EncodingOf is [ua.DataTypeEncodings].
func (e *encodings) EncodingOf(dataTypeID *ua.NodeID, encodingMask byte) *ua.NodeID {
	var n *ua.NodeID
	if encodingMask == ua.ExtensionObjectBinary {
		n = e.find(dataTypeID, dataTypeIDOf, encodingIDOf)
	}
	if n == nil && e.next != nil {
		n = e.next.EncodingOf(dataTypeID, encodingMask)
	}
	return n
}

// ownNamespaces are the namespaces of a DataSetMetaData: "The first entry in
// this array maps to NamespaceIndex 1" (OPC 10000-5 §12.31). Without any, its
// indexes are those of the application.
func ownNamespaces(md *ua.DataSetMetaDataType) []ua.CodecOption {
	if md == nil || len(md.Namespaces) == 0 {
		return nil
	}
	return []ua.CodecOption{ua.WithNamespaceArray(append([]string{opcuaNamespace}, md.Namespaces...))}
}

// MetaDataMessage is a "ua-metadata" message (Part 14 §7.2.5.5.2).
type MetaDataMessage struct {
	// MessageID is generated by EncodeMetaData when empty.
	MessageID         string
	PublisherID       message.PublisherID
	DataSetWriterID   uint16
	WriterGroupName   string
	DataSetWriterName string
	// Timestamp is omitted when zero.
	Timestamp time.Time
	MetaData  *ua.DataSetMetaDataType
}

// ActionMetaDataMessage is a "ua-action-metadata" message (Part 14
// §7.2.5.5.7 in 1.05): the ActionMetaData of an Action writer of a
// Responder.
type ActionMetaDataMessage struct {
	// MessageID is generated by EncodeActionMetaData when empty.
	MessageID         string
	PublisherID       message.PublisherID
	DataSetWriterID   uint16
	DataSetWriterName string
	Timestamp         time.Time
	ActionTargets     []*ua.ActionTargetDataType
	Request           *ua.DataSetMetaDataType
	Response          *ua.DataSetMetaDataType
	// ActionMethods, if set, are the Methods of the targets, one per
	// target in the same order.
	ActionMethods []*ua.ActionMethodDataType
}

// ActionResponderMessage is a "ua-action-responder" message (Part 14
// §7.2.5.5.8 in 1.05): the PubSubConnection of a Responder with only its
// Action writer groups and writers.
type ActionResponderMessage struct {
	// MessageID is generated by EncodeActionResponder when empty.
	MessageID   string
	PublisherID message.PublisherID
	Timestamp   time.Time
	Connection  *ua.PubSubConnectionDataType
}

// StatusMessage is a "ua-status" message (Part 14 §7.2.5.5.6): the state of a
// publisher.
type StatusMessage struct {
	// MessageID is generated by EncodeStatus when empty.
	MessageID   string
	PublisherID message.PublisherID
	// Timestamp is omitted when zero.
	Timestamp time.Time
	IsCyclic  bool
	Status    ua.PubSubState
	// NextReportTime is omitted when zero.
	NextReportTime time.Time
}
