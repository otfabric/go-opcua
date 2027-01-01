// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/binary"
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

func (e *ExtensionObject) Decode(b []byte) (int, error) { return decodeAll(e, b) }

func (e *ExtensionObject) reset() { *e = ExtensionObject{} }

func (e *ExtensionObject) decodeDepth(b []byte, depth int, left *int) (int, error) {
	return decodeNested(e, b, depth, left)
}

func (e *ExtensionObject) readBinary(b *Buffer) {
	if !b.enter(extensionObjectMemory) {
		return
	}
	e.readFields(b)
	b.leave()
}

func (e *ExtensionObject) readFields(b *Buffer) {
	typeID, nodeID := newExpandedNodeID()
	e.TypeID = typeID
	e.Value, e.RawBody = nil, nil
	pos := b.pos
	if typeID.readInto(b, nodeID); b.err != nil {
		b.pos = pos
	}

	e.EncodingMask = b.ReadUint8()
	switch {
	case b.err != nil:
		return
	case e.EncodingMask == ExtensionObjectEmpty:
		return
	case e.EncodingMask != ExtensionObjectBinary && e.EncodingMask != ExtensionObjectXML:
		// Part 6 §5.2.2.15 defines no body, a ByteString and an
		// XmlElement; any other encoding byte is malformed.
		b.err = fmt.Errorf("%w: extension object encoding 0x%02x", StatusBadDecodingError, e.EncodingMask)
		return
	}

	length := b.ReadUint32()
	if length == null || b.err != nil {
		return
	}
	raw := b.readLen(length)
	if b.err != nil {
		return
	}

	if e.EncodingMask == ExtensionObjectXML {
		// The Length is that of the text: "For XmlElement bodies this
		// field contains the XML encoded as a UTF-8 string without any
		// null terminator" (Part 6 §5.2.2.15 Table 25).
		v := XMLElement(raw)
		e.Value = &v
		return
	}

	if b.depth&keepForeign != 0 && e.TypeID.foreign() {
		e.RawBody = append([]byte{}, raw...)
		return
	}
	v := eotypes.New(e.TypeID.localID())
	if v == nil {
		if b.depth&traceCodec != 0 {
			callback.DefaultLogger().Debug("unknown extension object", "type_id", e.TypeID.NodeID)
		}
		e.RawBody = append([]byte{}, raw...)
		return
	}

	if b.err = takeMemory(b.budget(), 1, decodedSize(reflect.TypeOf(v))); b.err != nil {
		return
	}
	// The body is read as a message that ends with it.
	msg, end := b.buf, b.pos
	b.buf, b.pos = msg[:end], end-len(raw)
	b.readStruct(v)
	b.buf, b.pos = msg, end
	if b.err != nil && length == 0 {
		// Not a body of the type, which has fields: an object without
		// a value, as a body of the null length is.
		b.err = nil
		e.RawBody = []byte{}
		return
	}
	e.Value = v
}

func (e *ExtensionObject) Encode() ([]byte, error) { return e.encodeDepth(0) }

func (e *ExtensionObject) encodeDepth(depth int) ([]byte, error) { return encodeNested(e, depth) }

func (e *ExtensionObject) appendBinary(b []byte, depth int) ([]byte, error) {
	depth, err := nested(depth)
	if err != nil {
		return b, err
	}
	if e.isZero() {
		return append(b, 0, 0, ExtensionObjectEmpty), nil
	}
	if e.TypeID == nil {
		// A body needs the type that tells what it is (Part 6 §5.2.2.15).
		return b, fmt.Errorf("%w: ExtensionObject without TypeID", errors.ErrInvalidNodeID)
	}
	if b, err = e.TypeID.appendBinary(b, depth); err != nil {
		return b, err
	}
	if e.EncodingMask == ExtensionObjectEmpty {
		return append(b, ExtensionObjectEmpty), nil
	}
	if raw, _, ok := e.opaqueBody(); ok {
		// The body as Decode, or the JSON or XML decoder, kept it. It is
		// a ByteString (Part 6 §5.2.2.15): nil is the null length.
		return appendByteString(append(b, e.EncodingMask), raw)
	}
	if e.Value == nil {
		// An encoding Part 6 does not define, and no Value.
		return append(b, ExtensionObjectEmpty), nil
	}
	b = appendUint32(append(b, e.EncodingMask), 0) // the length, below
	start := len(b)
	if b, err = appendStruct(b, e.Value, depth); err != nil {
		return b, err
	}
	return b, setLength(b, start)
}

// setLength sets the length of the body of an ExtensionObject, which is all of b
// from start on. The body is a ByteString (Part 6 §5.2.2.15), whose length is an
// Int32.
func setLength(b []byte, start int) error {
	n := len(b) - start
	if n > math.MaxInt32 {
		return fmt.Errorf("%w: extension object body of %d bytes", errors.ErrArrayTooLarge, n)
	}
	binary.LittleEndian.PutUint32(b[start-4:], uint32(n))
	return nil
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
