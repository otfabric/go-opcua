// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"

	"github.com/otfabric/go-opcua/internal/appcall"
)

// The UaTypeId of an ExtensionObject in JSON "is the NodeId of a DataType Node" (OPC
// 10000-6 §5.4.2.16 Table 40), also next to a UA Binary or UA XML body; in UA Binary
// (§5.2.2.15) and XML (§5.3.1.16) the TypeId is that of the DataTypeEncoding Node, and
// so is the TypeID of an [ExtensionObject].

// DataTypeEncodings are the HasEncoding References of an address space (OPC
// 10000-3 §5.8.3), from a DataType to its DataTypeEncoding Nodes. The NodeIds
// are those of the values that are encoded or decoded.
type DataTypeEncodings interface {
	// DataTypeOf returns the DataType of a DataTypeEncoding Node, nil if it
	// is none that is known.
	DataTypeOf(encodingID *NodeID) *NodeID
	// EncodingOf returns the "Default Binary" DataTypeEncoding Node of a
	// DataType, or its "Default XML" one for [ExtensionObjectXML]; nil if it
	// is none that is known.
	EncodingOf(dataTypeID *NodeID, encodingMask byte) *NodeID
}

// WithDataTypeEncodings lets [EncodeJSON] and [DecodeJSON] map the TypeID of an
// ExtensionObject to the DataType that is its UaTypeId in JSON, and back, for
// the types no Go type with a DataTypeID is registered for (see
// [RegisterDataTypeInfo]). A TypeID that e does not know stays what it is.
func WithDataTypeEncodings(e DataTypeEncodings) CodecOption {
	return func(o *codecOptions) { o.encodings = isolatedEncodingsOf(e) }
}

// isolatedEncodingsOf returns e for the codecs, which run under the locks of
// their callers: e itself if it is of this module, otherwise e called with
// a deadline on a goroutine of its own (callback isolation §5). A call that
// panics, ends its goroutine or does not return in time knows no type.
func isolatedEncodingsOf(e DataTypeEncodings) DataTypeEncodings {
	if e == nil || appcall.Library(e) {
		return e
	}
	return isolatedEncodings{e}
}

type isolatedEncodings struct{ app DataTypeEncodings }

func (e isolatedEncodings) DataTypeOf(encodingID *NodeID) *NodeID {
	n, _ := appcall.Call(func() (*NodeID, error) { return e.app.DataTypeOf(encodingID), nil })
	return n
}

func (e isolatedEncodings) EncodingOf(dataTypeID *NodeID, encodingMask byte) *NodeID {
	n, _ := appcall.Call(func() (*NodeID, error) { return e.app.EncodingOf(dataTypeID, encodingMask), nil })
	return n
}

// registeredStruct returns the description of the structure registered with the
// NodeId of its DataType or an encoding, nil without one.
func registeredStruct(n *NodeID) *structInfo {
	v := codecTypes.newByTypeID(n)
	if v == nil || kindOf(reflect.TypeOf(v)) != kindStructPtr {
		return nil
	}
	return codecTypes.structInfo(reflect.TypeOf(v).Elem())
}

// dataTypeOf returns the UaTypeId of the TypeID x, which is x if its DataType is
// not known.
func (o *codecOptions) dataTypeOf(x *ExpandedNodeID) *ExpandedNodeID {
	if x.NodeID == nil {
		return x
	}
	n := x.localID()
	if n == nil {
		return x
	}
	if info := registeredStruct(n); info != nil && info.dataTypeID != nil {
		return info.expandedTypeID(info.dataTypeID)
	}
	if o.encodings != nil {
		if dt := o.encodings.DataTypeOf(n); !nullNodeID(dt) {
			return &ExpandedNodeID{NodeID: dt}
		}
	}
	return x
}

// encodingOf returns the TypeID of the UaTypeId n of a body in UA Binary or UA XML,
// which is n if it is not a DataType with a known encoding: releases before v1.43.0
// wrote the encoding, which is never a DataType too.
func (d *jsonDecoder) encodingOf(n *NodeID, mask byte) *NodeID {
	if info := registeredStruct(n); info != nil {
		if mask == ExtensionObjectXML && info.xmlID != nil && n.Equal(info.dataTypeID) {
			return info.xmlID
		}
		return n // a UA Binary body is decoded
	}
	if d.o.encodings != nil {
		if enc := d.o.encodings.EncodingOf(n, mask); !nullNodeID(enc) {
			return enc
		}
	}
	if mask == ExtensionObjectBinary {
		if _, t := d.dynamicType(n); t != nil {
			return t.structure().DefaultEncodingID
		}
	}
	return n
}

// newByUaTypeID returns a new value of the Go type of a DataType, also of one that
// is registered with its encoding only; nil without one.
func (d *jsonDecoder) newByUaTypeID(n *NodeID) interface{} {
	if v := codecTypes.newByTypeID(n); v != nil {
		return v
	}
	if enc := d.encodingOf(n, ExtensionObjectBinary); !enc.Equal(n) {
		return codecTypes.newByTypeID(enc)
	}
	return nil
}
