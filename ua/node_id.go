// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"math"
	"strconv"

	"github.com/otfabric/go-opcua/errors"
)

// NodeID is an identifier for a node in the address space of an OPC UA Server.
// The NodeID object encodes all different node id types.
type NodeID struct {
	// mask stores the encoding type (bits 0-3) and optional flags:
	// bit 7 = NamespaceURI present, bit 6 = ServerIndex present.
	mask NodeIDType
	ns   uint16
	nid  uint32
	bid  []byte
	gid  *GUID
}

// NewTwoByteNodeID returns a new two byte node id.
func NewTwoByteNodeID(id uint8) *NodeID {
	return &NodeID{
		mask: NodeIDTypeTwoByte,
		nid:  uint32(id),
	}
}

// NewFourByteNodeID returns a new four byte node id.
func NewFourByteNodeID(ns uint8, id uint16) *NodeID {
	return &NodeID{
		mask: NodeIDTypeFourByte,
		ns:   uint16(ns),
		nid:  uint32(id),
	}
}

// NewNumericNodeID returns a new numeric node id.
func NewNumericNodeID(ns uint16, id uint32) *NodeID {
	return &NodeID{
		mask: NodeIDTypeNumeric,
		ns:   ns,
		nid:  id,
	}
}

// NewStringNodeID returns a new string node id.
func NewStringNodeID(ns uint16, id string) *NodeID {
	return &NodeID{
		mask: NodeIDTypeString,
		ns:   ns,
		bid:  []byte(id),
	}
}

// NewGUIDNodeID returns a new GUID node id.
func NewGUIDNodeID(ns uint16, id string) *NodeID {
	return &NodeID{
		mask: NodeIDTypeGUID,
		ns:   ns,
		gid:  NewGUID(id),
	}
}

// NewByteStringNodeID returns a new byte string node id.
func NewByteStringNodeID(ns uint16, id []byte) *NodeID {
	return &NodeID{
		mask: NodeIDTypeByteString,
		ns:   ns,
		bid:  id,
	}
}

// NewNodeIDFromExpandedNodeID returns a new NodeID derived from ExpandedNodeID.
func NewNodeIDFromExpandedNodeID(id *ExpandedNodeID) *NodeID {
	bid := make([]byte, len(id.NodeID.bid))
	copy(bid, id.NodeID.bid)
	if len(bid) == 0 {
		bid = nil
	}
	var gid *GUID
	if egid := id.NodeID.gid; egid != nil {
		var ngid GUID
		ngid.Data1 = egid.Data1
		ngid.Data2 = egid.Data2
		ngid.Data3 = egid.Data3
		ngid.Data4 = make([]byte, len(egid.Data4))
		copy(ngid.Data4, egid.Data4)
		if len(ngid.Data4) == 0 {
			ngid.Data4 = nil
		}
		gid = &ngid
	}
	return &NodeID{
		mask: id.NodeID.mask & 0b00111111, // expanded flag NamespaceURI and ServerIndex need to be unset
		ns:   id.NodeID.ns,
		nid:  id.NodeID.nid,
		bid:  bid,
		gid:  gid,
	}
}

// MustParseNodeID returns a node id from a string definition
// if it is parseable by ParseNodeID. Otherwise, the function
// panics.
func MustParseNodeID(s string) *NodeID {
	id, err := ParseNodeID(s)
	if err != nil {
		panic(err.Error())
	}
	return id
}

// ParseNodeID returns a node id from a string definition of the format
// 'ns=<namespace>;{s,i,b,g}=<identifier>'.
//
// The 's=' prefix can be omitted for string node ids in namespace 0.
//
// For numeric ids the smallest possible type which can store the namespace
// and id value is returned.
//
// Namespace URIs are not supported since NodeID cannot store them. If you need
// to support namespace URIs use ParseExpandedNodeID.
func ParseNodeID(s string) (*NodeID, error) {
	id, err := ParseExpandedNodeID(s, nil)
	if err != nil {
		return nil, err
	}
	if id.HasNamespaceURI() {
		return nil, fmt.Errorf("%w: namespace uris not supported, use ParseExpandedNodeID", errors.ErrInvalidNodeID)
	}
	if id.HasServerIndex() {
		return nil, fmt.Errorf("%w: server index not supported, use ParseExpandedNodeID", errors.ErrInvalidNodeID)
	}
	return id.NodeID, nil
}

// EncodingMask returns the encoding mask field including the
// type information and additional flags.
func (n *NodeID) EncodingMask() NodeIDType {
	return n.mask
}

// Type returns the node id type in EncodingMask.
func (n *NodeID) Type() NodeIDType {
	return n.mask & NodeIDType(0xf)
}

// URIFlag returns whether the URI flag is set in EncodingMask.
func (n *NodeID) URIFlag() bool {
	return n.mask&0x80 == 0x80
}

// SetURIFlag sets NamespaceURI flag in EncodingMask.
func (n *NodeID) SetURIFlag() {
	n.mask |= 0x80
}

// IndexFlag returns whether the Index flag is set in EncodingMask.
func (n *NodeID) IndexFlag() bool {
	return n.mask&0x40 == 0x40
}

// SetIndexFlag sets NamespaceURI flag in EncodingMask.
func (n *NodeID) SetIndexFlag() {
	n.mask |= 0x40
}

// Namespace returns the namespace id. For two byte node ids
// this will always be zero.
func (n *NodeID) Namespace() uint16 {
	return n.ns
}

// SetNamespace sets the namespace id. It returns an error
// if the id is not within the range of the node id type.
func (n *NodeID) SetNamespace(v uint16) error {
	switch n.Type() {
	case NodeIDTypeTwoByte:
		if v != 0 {
			return fmt.Errorf("%w: out of range [0..0]: %d", errors.ErrInvalidNodeID, v)
		}
		return nil

	case NodeIDTypeFourByte:
		if max := uint16(math.MaxUint8); v > max {
			return fmt.Errorf("%w: out of range [0..%d]: %d", errors.ErrInvalidNodeID, max, v)
		}
		n.ns = uint16(v)
		return nil

	default:
		if max := uint16(math.MaxUint16); v > max {
			return fmt.Errorf("%w: out of range [0..%d]: %d", errors.ErrInvalidNodeID, max, v)
		}
		n.ns = uint16(v)
		return nil
	}
}

// IntID returns the identifier value if the type is
// TwoByte, FourByte or Numeric. For all other types IntID
// returns 0.
func (n *NodeID) IntID() uint32 {
	return n.nid
}

// SetIntID sets the identifier value for two byte, four byte and
// numeric node ids. It returns an error for other types.
func (n *NodeID) SetIntID(v uint32) error {
	switch n.Type() {
	case NodeIDTypeTwoByte:
		if max := uint32(math.MaxUint8); v > max {
			return fmt.Errorf("%w: out of range [0..%d]: %d", errors.ErrInvalidNodeID, max, v)
		}
		n.nid = uint32(v)
		return nil

	case NodeIDTypeFourByte:
		if max := uint32(math.MaxUint16); v > max {
			return fmt.Errorf("%w: out of range [0..%d]: %d", errors.ErrInvalidNodeID, max, v)
		}
		n.nid = uint32(v)
		return nil

	case NodeIDTypeNumeric:
		if max := uint32(math.MaxUint32); v > max {
			return fmt.Errorf("%w: out of range [0..%d]: %d", errors.ErrInvalidNodeID, max, v)
		}
		n.nid = uint32(v)
		return nil

	default:
		return fmt.Errorf("%w: incompatible node id type", errors.ErrInvalidNodeID)
	}
}

// StringID returns the string value of the identifier
// for String and GUID NodeIDs, and the base64 encoded
// value for Opaque types. For all other types StringID
// returns an empty string.
func (n *NodeID) StringID() string {
	switch n.Type() {
	case NodeIDTypeGUID:
		if n.gid == nil {
			return ""
		}
		return n.gid.String()
	case NodeIDTypeString:
		return string(n.bid)
	case NodeIDTypeByteString:
		return base64.StdEncoding.EncodeToString(n.bid)
	default:
		return ""
	}
}

// SetStringID sets the identifier value for string, guid and opaque
// node ids. It returns an error for other types.
func (n *NodeID) SetStringID(v string) error {
	switch n.Type() {
	case NodeIDTypeGUID:
		n.gid = NewGUID(v)
		return nil

	case NodeIDTypeString:
		n.bid = []byte(v)
		return nil

	case NodeIDTypeByteString:
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return err
		}
		n.bid = b
		return nil

	default:
		return fmt.Errorf("%w: incompatible node id type", errors.ErrInvalidNodeID)
	}
}

// String returns the canonical string representation of the NodeID:
// i=<id>, s=<id>, g=<id>, or b=<id> for namespace 0; ns=<n>;i=<id> (or s/g/b) for ns != 0.
// Namespace 0 is omitted so that round-trip with ParseNodeID is consistent (e.g. "i=85" not "ns=0;i=85").
func (n *NodeID) String() string {
	if n == nil {
		return ""
	}

	// The string is the key of every node lookup of the server: it is put
	// together without fmt.
	var kind byte
	var id string
	switch n.Type() {
	case NodeIDTypeTwoByte, NodeIDTypeFourByte, NodeIDTypeNumeric:
		kind, id = 'i', strconv.FormatUint(uint64(n.nid), 10)
	case NodeIDTypeString:
		kind, id = 's', n.StringID()
	case NodeIDTypeGUID:
		kind, id = 'g', n.StringID()
	case NodeIDTypeByteString:
		kind, id = 'b', n.StringID()
	default:
		panic(fmt.Sprintf("invalid node id type: %d", n.Type()))
	}
	if n.ns == 0 {
		return string(kind) + "=" + id
	}
	return "ns=" + strconv.FormatUint(uint64(n.ns), 10) + ";" + string(kind) + "=" + id
}

// nodeIDFlags are the NamespaceUri and the ServerIndex flag of the first byte of
// an ExpandedNodeId (Part 6 §5.2.2.9 Table 17, §5.2.2.10).
const nodeIDFlags = 0xC0

// Decode reads a NodeId. One with a flag of an ExpandedNodeId, or with a format
// that Part 6 §5.2.2.9 Table 17 does not have, is an error.
func (n *NodeID) Decode(b []byte) (int, error) { return decodeAll(n, b) }

func (n *NodeID) readBinary(b *Buffer) { n.read(b, 0) }

// read is Decode of a NodeId that may have flags.
func (n *NodeID) read(b *Buffer, flags NodeIDType) {
	n.mask = NodeIDType(b.ReadUint8())
	switch typ := n.mask &^ flags; typ {
	case NodeIDTypeTwoByte:
		n.nid = uint32(b.ReadUint8())

	case NodeIDTypeFourByte:
		n.ns = uint16(b.ReadUint8())
		n.nid = uint32(b.ReadUint16())

	case NodeIDTypeNumeric:
		n.ns = b.ReadUint16()
		n.nid = b.ReadUint32()

	case NodeIDTypeGUID:
		n.ns = b.ReadUint16()
		n.gid = &GUID{}
		readValue(b, n.gid)

	case NodeIDTypeByteString, NodeIDTypeString:
		n.ns = b.ReadUint16()
		n.bid = b.ReadBytes()

	default:
		b.pos-- // the format
		b.err = fmt.Errorf("%w: type=%v", errors.ErrInvalidNodeID, typ)
	}
}

// Encode writes a NodeId, without the flags of an ExpandedNodeId that n may have.
func (n *NodeID) Encode() ([]byte, error) { return n.appendBinary(nil, 0) }

func (n *NodeID) appendBinary(b []byte, _ int) ([]byte, error) {
	if n == nil {
		// OPC UA null NodeID: two-byte form id=0. Preserves wire layout for optional fields.
		return append(b, byte(NodeIDTypeTwoByte), 0), nil
	}
	return n.append(b, n.ns, 0)
}

// append is Encode with the namespace ns and the flags of an ExpandedNodeId.
func (n *NodeID) append(b []byte, ns uint16, flags NodeIDType) ([]byte, error) {
	b = append(b, byte(n.Type()|flags))
	switch n.Type() {
	case NodeIDTypeTwoByte:
		return append(b, byte(n.nid)), nil
	case NodeIDTypeFourByte:
		return appendUint16(append(b, byte(ns)), uint16(n.nid)), nil
	case NodeIDTypeNumeric:
		return appendUint32(appendUint16(b, ns), n.nid), nil
	case NodeIDTypeGUID:
		return n.gid.appendBinary(appendUint16(b, ns), 0)
	case NodeIDTypeByteString, NodeIDTypeString:
		return appendByteString(appendUint16(b, ns), n.bid)
	default:
		return b, fmt.Errorf("%w: type=%v", errors.ErrInvalidNodeID, n.Type())
	}
}

// isNumeric reports whether the identifier of n is a number.
func (n *NodeID) isNumeric() bool { return n.Type() <= NodeIDTypeNumeric }

// Equal reports whether n and o have the same String form: the same
// namespace and identifier, a numeric one in any of its encodings. It
// compares the fields, without building the strings: the server compares
// NodeIds for every reference it removes.
func (n *NodeID) Equal(o *NodeID) bool {
	if n == nil || o == nil {
		return n == nil && o == nil
	}
	if n.ns != o.ns {
		return false
	}
	numeric := func(t NodeIDType) bool {
		return t == NodeIDTypeTwoByte || t == NodeIDTypeFourByte || t == NodeIDTypeNumeric
	}
	nt, ot := n.Type(), o.Type()
	switch {
	case numeric(nt) && numeric(ot):
		return n.nid == o.nid
	case nt != ot:
		if numeric(nt) || numeric(ot) || !nodeIDTypeKnown(nt) || !nodeIDTypeKnown(ot) {
			return n.String() == o.String() // panics for an invalid type, as String does
		}
		return false
	case nt == NodeIDTypeString || nt == NodeIDTypeByteString:
		return bytes.Equal(n.bid, o.bid)
	case nt == NodeIDTypeGUID:
		a, b := n.gid, o.gid
		if a == nil || b == nil {
			return a == nil && b == nil
		}
		if len(a.Data4) != 8 || len(b.Data4) != 8 {
			return n.String() == o.String()
		}
		return a.Data1 == b.Data1 && a.Data2 == b.Data2 && a.Data3 == b.Data3 && bytes.Equal(a.Data4, b.Data4)
	}
	return n.String() == o.String()
}

// nodeIDTypeKnown reports whether String accepts a NodeId of type t.
func nodeIDTypeKnown(t NodeIDType) bool {
	switch t {
	case NodeIDTypeTwoByte, NodeIDTypeFourByte, NodeIDTypeNumeric, NodeIDTypeString, NodeIDTypeGUID, NodeIDTypeByteString:
		return true
	}
	return false
}

func (n *NodeID) MarshalJSON() ([]byte, error) {
	if n == nil {
		return []byte(`null`), nil
	}
	return json.Marshal(n.String())
}

func (n *NodeID) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	nid, err := ParseNodeID(s)
	if err != nil {
		return err
	}
	*n = *nid
	return nil
}

// UnmarshalXML decodes a NodeID from the canonical OPC-UA XML format (Part 6 §5.2.2.10).
func (n *NodeID) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var s string
	if err := d.DecodeElement(&s, &start); err != nil {
		return err
	}
	id, err := ParseNodeID(s)
	if err != nil {
		return err
	}
	*n = *id
	return nil
}
