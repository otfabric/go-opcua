// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"math"
	"reflect"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/typereg"
)

// eotypes contains all known extension objects.
var eotypes = NewTypeRegistry()

// RegisterExtensionObject registers a new extension object type.
// It panics if the type or the id is already registered.
func RegisterExtensionObject(typeID *NodeID, v interface{}) {
	if err := eotypes.Register(typeID, v); err != nil {
		panic("Extension object " + err.Error())
	}
	codecTypes.extensionObjectRegistered(reflect.TypeOf(v))
	typereg.Generation.Add(1)
}

// These flags define the value type of an ExtensionObject.
// They cannot be combined.
const (
	ExtensionObjectEmpty  = 0
	ExtensionObjectBinary = 1
	ExtensionObjectXML    = 2
)

// ExtensionObject is encoded as sequence of bytes prefixed by the NodeId of its DataTypeEncoding
// and the number of bytes encoded.
//
// An object whose body Decode does not decode is opaque: it keeps its
// TypeID, its EncodingMask and its body, and Encode writes them back as
// they were read. The states Decode distinguishes are
//
//   - no body: EncodingMask is ExtensionObjectEmpty, Value and RawBody are
//     nil;
//   - the null length (-1): EncodingMask says which body it is, Value and
//     RawBody are nil;
//   - a binary body of a type that is registered: Value is a pointer to the
//     structure;
//   - a binary body of any other type, and one of length zero that is no
//     body of its registered type: Value is nil and RawBody holds it;
//   - an XML body, of any type: Value is an *[XMLElement] that holds the
//     UTF-8 text, which is not parsed.
//
// The bytes that follow the structure in the body of a registered type are
// not kept.
//
// Specification: Part 6, 5.2.2.15.
type ExtensionObject struct {
	EncodingMask uint8
	TypeID       *ExpandedNodeID
	Value        interface{}

	// RawBody is the body of a binary ExtensionObject that Decode read but
	// could not decode because its type is not registered: Value is nil
	// then. It lets a user decode a type whose encoding NodeId depends on
	// the namespace table of the peer (a type of a companion
	// specification such as the ApplicationRecordDataType of Part 12),
	// which cannot be registered once for every peer.
	//
	// RawBody is a copy: it does not alias the input of Decode. When Value
	// is nil, Encode, EncodeJSON and EncodeXML write it back unchanged; a
	// Value that is set takes precedence over it. It is empty but not nil
	// for a body of length zero, and nil for a body with the null length.
	RawBody []byte
}

func NewExtensionObject(value interface{}) *ExtensionObject {
	e := &ExtensionObject{
		TypeID: ExtensionObjectTypeID(value),
		Value:  value,
	}
	e.UpdateMask()
	return e
}

func (e *ExtensionObject) Decode(b []byte) (int, error) {
	return e.decodeDepth(b, 0, decodeBudget(len(b)))
}

func (e *ExtensionObject) decodeDepth(b []byte, depth int, left *int) (int, error) {
	buf, err := decodeBuffer(b, depth, left, extensionObjectMemory)
	if err != nil {
		return 0, err
	}
	e.TypeID = new(ExpandedNodeID)
	e.Value, e.RawBody = nil, nil
	buf.ReadStruct(e.TypeID)

	e.EncodingMask = buf.ReadUint8()
	switch {
	case buf.Error() != nil:
		return buf.Pos(), buf.Error()
	case e.EncodingMask == ExtensionObjectEmpty:
		return buf.Pos(), nil
	case e.EncodingMask != ExtensionObjectBinary && e.EncodingMask != ExtensionObjectXML:
		// Part 6 §5.2.2.15 defines no body, a ByteString and an
		// XmlElement; any other encoding byte is malformed.
		return buf.Pos(), fmt.Errorf("%w: extension object encoding 0x%02x", StatusBadDecodingError, e.EncodingMask)
	}

	length := buf.ReadUint32()
	if length == null || buf.Error() != nil {
		return buf.Pos(), buf.Error()
	}
	raw := buf.readLen(length)
	if buf.Error() != nil {
		return buf.Pos(), buf.Error()
	}

	if e.EncodingMask == ExtensionObjectXML {
		// The Length is that of the text: "For XmlElement bodies this
		// field contains the XML encoded as a UTF-8 string without any
		// null terminator" (Part 6 §5.2.2.15 Table 25).
		v := XMLElement(raw)
		e.Value = &v
		return buf.Pos(), nil
	}

	if buf.depth&keepForeign != 0 && e.TypeID.foreign() {
		e.RawBody = append([]byte{}, raw...)
		return buf.Pos(), nil
	}
	v := eotypes.New(e.TypeID.localID())
	if v == nil {
		callback.DefaultLogger().Debug("unknown extension object", "type_id", e.TypeID.NodeID)
		e.RawBody = append([]byte{}, raw...)
		return buf.Pos(), nil
	}

	if err := takeMemory(left, 1, decodedSize(reflect.TypeOf(v))); err != nil {
		return buf.Pos(), err
	}
	body := NewBuffer(raw)
	body.depth, body.left = buf.depth, left
	body.ReadStruct(v)
	switch {
	case body.Error() == nil:
		e.Value = v
	case length == 0:
		// Not a body of the type, which has fields: an object without
		// a value, as a body of the null length is.
		e.RawBody = []byte{}
	default:
		e.Value = v
		return buf.Pos(), body.Error()
	}
	return buf.Pos(), nil
}

func (e *ExtensionObject) Encode() ([]byte, error) {
	return e.encodeDepth(0)
}

func (e *ExtensionObject) encodeDepth(depth int) ([]byte, error) {
	buf, err := nestedBuffer(nil, depth)
	if err != nil {
		return nil, err
	}
	if e.isZero() {
		e = &ExtensionObject{TypeID: NewTwoByteExpandedNodeID(0), EncodingMask: ExtensionObjectEmpty}
	}
	if e.TypeID == nil {
		// A body needs the type that tells what it is (Part 6 §5.2.2.15).
		return nil, fmt.Errorf("%w: ExtensionObject without TypeID", errors.ErrInvalidNodeID)
	}
	buf.WriteStruct(e.TypeID)
	if e.EncodingMask == ExtensionObjectEmpty {
		_ = buf.WriteByte(ExtensionObjectEmpty)
		return buf.Bytes(), buf.Error()
	}
	if raw, _, ok := e.opaqueBody(); ok {
		// The body as Decode, or the JSON or XML decoder, kept it. It is
		// a ByteString (Part 6 §5.2.2.15): nil is the null length.
		_ = buf.WriteByte(e.EncodingMask)
		buf.WriteByteString(raw)
		return buf.Bytes(), buf.Error()
	}
	if e.Value == nil {
		// An encoding Part 6 does not define, and no Value.
		_ = buf.WriteByte(ExtensionObjectEmpty)
		return buf.Bytes(), buf.Error()
	}
	_ = buf.WriteByte(e.EncodingMask)

	body := NewBuffer(nil)
	body.depth = buf.depth
	body.WriteStruct(e.Value)
	if body.Error() != nil {
		return nil, body.Error()
	}
	// The body is a ByteString (Part 6 §5.2.2.15), whose length is an Int32.
	if body.Len() > math.MaxInt32 {
		return nil, fmt.Errorf("%w: extension object body of %d bytes", errors.ErrArrayTooLarge, body.Len())
	}
	buf.WriteUint32(uint32(body.Len()))
	buf.Write(body.Bytes())
	return buf.Bytes(), buf.Error()
}

// isZero reports whether e is nil or the zero ExtensionObject, which encode
// as the null ExtensionObject: "A null value for an ExtensionObject is
// encoded with a TypeId set to 'i=0' and the Encoding set to 0" (Part 6
// §5.2.2.15).
func (e *ExtensionObject) isZero() bool {
	return e == nil || e.TypeID == nil && e.EncodingMask == ExtensionObjectEmpty && e.Value == nil && e.RawBody == nil
}

// opaqueBody returns the body of an object that has no structure as its
// Value, and whether it is XML: the text of an XMLElement, a []byte Value,
// or without a Value the RawBody. ok is false when there is no such body.
// The body is nil for the null length.
func (e *ExtensionObject) opaqueBody() (body []byte, isXML, ok bool) {
	isXML = e.EncodingMask == ExtensionObjectXML
	switch v := e.Value.(type) {
	case nil:
		return e.RawBody, isXML, isXML || e.EncodingMask == ExtensionObjectBinary
	case []byte:
		if v == nil {
			v = []byte{} // a Value, of length zero
		}
		return v, isXML, true
	case XMLElement:
		return []byte(v), true, true
	case *XMLElement:
		if v == nil {
			return nil, true, true
		}
		return []byte(*v), true, true
	}
	return nil, false, false
}

func (e *ExtensionObject) UpdateMask() {
	switch e.Value.(type) {
	case nil:
		e.EncodingMask = ExtensionObjectEmpty
	case *XMLElement, XMLElement:
		e.EncodingMask = ExtensionObjectXML
	default:
		e.EncodingMask = ExtensionObjectBinary
	}
}

func ExtensionObjectTypeID(v interface{}) *ExpandedNodeID {
	switch v := v.(type) {
	case *AnonymousIdentityToken:
		return NewFourByteExpandedNodeID(0, id.AnonymousIdentityTokenEncodingDefaultBinary)
	case *UserNameIdentityToken:
		return NewFourByteExpandedNodeID(0, id.UserNameIdentityTokenEncodingDefaultBinary)
	case *X509IdentityToken:
		return NewFourByteExpandedNodeID(0, id.X509IdentityTokenEncodingDefaultBinary)
	case *IssuedIdentityToken:
		return NewFourByteExpandedNodeID(0, id.IssuedIdentityTokenEncodingDefaultBinary)
	case *ServerStatusDataType:
		return NewFourByteExpandedNodeID(0, id.ServerStatusDataTypeEncodingDefaultBinary)
	case *DynamicStructure:
		// The Default Binary encoding of its DataType, on the namespace
		// table of the set it belongs to.
		return v.encodingID()
	default:
		if id := eotypes.Lookup(v); id != nil {
			return &ExpandedNodeID{NodeID: id}
		}
		return NewTwoByteExpandedNodeID(0)
	}
}
