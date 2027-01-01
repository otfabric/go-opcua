// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/otfabric/go-opcua/errors"
)

// ExpandedNodeID extends the NodeID structure by allowing the NamespaceURI to be
// explicitly specified instead of using the NamespaceIndex. The NamespaceURI is optional.
// If it is specified, then the NamespaceIndex inside the NodeID shall be ignored.
//
// Specification: Part 6, 5.2.2.10.
type ExpandedNodeID struct {
	NodeID       *NodeID
	NamespaceURI string
	ServerIndex  uint32
}

// String returns the string form of Part 6 §5.1.12, that of the NodeID with the
// ServerIndex, if it is not 0, in front ("svr=1;i=5") and the NamespaceURI, if it
// has one, in place of the NamespaceIndex ("nsu=urn:x;i=5").
func (e ExpandedNodeID) String() string {
	if e.ServerIndex == 0 && e.NamespaceURI == "" {
		return e.NodeID.String()
	}
	return (&codecOptions{}).formatExpandedNodeID(&e)
}

// NewExpandedNodeID creates a new ExpandedNodeID. It does not change nodeID:
// with a namespace URI or a server index, whose flags are part of the encoding
// of the NodeId (OPC 10000-6 §5.2.2.10), the ExpandedNodeID has a copy.
func NewExpandedNodeID(nodeID *NodeID, uri string, idx uint32) *ExpandedNodeID {
	if uri != "" || idx > 0 {
		n := *nodeID
		nodeID = &n
	}
	e := &ExpandedNodeID{
		NodeID:      nodeID,
		ServerIndex: idx,
	}

	if uri != "" {
		e.NodeID.SetURIFlag()
		e.NamespaceURI = uri
	}

	if idx > 0 {
		e.NodeID.SetIndexFlag()
	}

	return e
}

// NewTwoByteExpandedNodeID creates a two byte numeric expanded node id.
func NewTwoByteExpandedNodeID(id uint8) *ExpandedNodeID {
	return &ExpandedNodeID{
		NodeID: NewTwoByteNodeID(id),
	}
}

// NewFourByteExpandedNodeID creates a four byte numeric expanded node id.
func NewFourByteExpandedNodeID(ns uint8, id uint16) *ExpandedNodeID {
	return &ExpandedNodeID{
		NodeID: NewFourByteNodeID(ns, id),
	}
}

// NewNumericExpandedNodeID creates a numeric expanded node id.
func NewNumericExpandedNodeID(ns uint16, id uint32) *ExpandedNodeID {
	return &ExpandedNodeID{
		NodeID: NewNumericNodeID(ns, id),
	}
}

// NewStringExpandedNodeID creates a string expanded node id.
func NewStringExpandedNodeID(ns uint16, id string) *ExpandedNodeID {
	return &ExpandedNodeID{
		NodeID: NewStringNodeID(ns, id),
	}
}

// NewGUIDExpandedNodeID creates a GUID expanded node id.
func NewGUIDExpandedNodeID(ns uint16, id string) *ExpandedNodeID {
	return &ExpandedNodeID{
		NodeID: NewGUIDNodeID(ns, id),
	}
}

// NewByteStringExpandedNodeID creates a byte string expanded node id.
func NewByteStringExpandedNodeID(ns uint16, id []byte) *ExpandedNodeID {
	return &ExpandedNodeID{
		NodeID: NewByteStringNodeID(ns, id),
	}
}

func (e *ExpandedNodeID) Decode(b []byte) (int, error) { return decodeAll(e, b) }

func (e *ExpandedNodeID) reset() { *e = ExpandedNodeID{} }

func (e *ExpandedNodeID) readBinary(b *Buffer) { e.readInto(b, new(NodeID)) }

// readInto is readBinary with n as the NodeID of e.
func (e *ExpandedNodeID) readInto(b *Buffer, n *NodeID) {
	e.NodeID = n
	if n.read(b, nodeIDFlags); b.err != nil {
		return
	}
	if e.HasNamespaceURI() {
		e.NamespaceURI = b.ReadString()
	}
	if e.HasServerIndex() {
		e.ServerIndex = b.ReadUint32()
	}
}

// newExpandedNodeID returns an ExpandedNodeID that is allocated together with
// the NodeID to read it with.
func newExpandedNodeID() (*ExpandedNodeID, *NodeID) {
	x := new(struct {
		e ExpandedNodeID
		n NodeID
	})
	return &x.e, &x.n
}

// Encode writes the NamespaceURI and the ServerIndex when they are there: the
// first is "Not present if null or empty", the second "Not present if 0" (Part
// 6 §5.2.2.10 Table 21), whatever the flags of the NodeID say. "If the
// NamespaceUri is present, then the encoder shall encode the NamespaceIndex as
// 0 in the stream".
func (e *ExpandedNodeID) Encode() ([]byte, error) { return e.appendBinary(nil, 0) }

func (e *ExpandedNodeID) appendBinary(b []byte, _ int) ([]byte, error) {
	if e == nil || e.NodeID == nil {
		// The null ExpandedNodeId is i=0 (Part 6 §5.1.2 Table 1).
		return append(b, 0, 0), nil
	}
	ns, flags := e.NodeID.ns, NodeIDType(0)
	if e.NamespaceURI != "" {
		flags |= 0x80
		ns = 0
	}
	if e.ServerIndex != 0 {
		flags |= 0x40
	}
	b, err := e.NodeID.append(b, ns, flags)
	if err != nil {
		return b, err
	}
	if e.NamespaceURI != "" {
		if b, err = appendString(b, e.NamespaceURI); err != nil {
			return b, err
		}
	}
	if e.ServerIndex != 0 {
		b = appendUint32(b, e.ServerIndex)
	}
	return b, nil
}

// HasNamespaceURI checks if an ExpandedNodeID has NamespaceURI Flag.
func (e *ExpandedNodeID) HasNamespaceURI() bool {
	return e.NodeID.EncodingMask()>>7&0x1 == 1
}

// HasServerIndex checks if an ExpandedNodeID has ServerIndex Flag.
func (e *ExpandedNodeID) HasServerIndex() bool {
	return e.NodeID.EncodingMask()>>6&0x1 == 1
}

// namespaceUA is the URI of namespace 0.
const namespaceUA = "http://opcfoundation.org/UA/"

// localID returns the NodeId by which e names a node of the server that sent
// it, the key for the types registered by NodeId: its NodeID or, with the
// NamespaceURI of namespace 0, that of namespace 0, because "the NamespaceIndex
// inside the NodeId shall be ignored" then (Part 6 §5.2.2.10). It returns nil
// for a node of another server or of another NamespaceURI.
func (e *ExpandedNodeID) localID() *NodeID {
	switch {
	case e.ServerIndex != 0:
		return nil
	case e.NamespaceURI == "":
		return e.NodeID
	case e.NamespaceURI != namespaceUA:
		return nil
	}
	n := *e.NodeID
	n.ns = 0
	return &n
}

// ParseExpandedNodeID returns a node id from a string definition of the format
// '{ns,nsu}=<namespace>;{s,i,b,g}=<identifier>'.
//
// The 's=' prefix can be omitted for string node ids in namespace 0.
//
// For numeric ids the smallest possible type which can store the namespace
// and id value is returned.
//
// Namespace URIs are resolved to ids from the provided list of namespaces.
func ParseExpandedNodeID(s string, ns []string) (*ExpandedNodeID, error) {
	if s == "" {
		return NewTwoByteExpandedNodeID(0), nil
	}

	// The text of a String identifier is what follows "s=", whatever it has
	// in it (Part 6 §5.1.12, Table 5), and namespace 0 has no prefix.
	nsval, idval := "ns=0", s
	if before, after, found := strings.Cut(s, ";"); found && !strings.HasPrefix(s, "s=") {
		nsval, idval = before, after
	}

	// parse namespace
	var nsid uint16
	var nsu string
	switch {
	case strings.HasPrefix(nsval, "nsu="):
		if ns == nil {
			return nil, fmt.Errorf("%w: namespace urls require a server NamespaceArray", errors.ErrInvalidNamespace)
		}

		nsuval := unescapeURI(strings.TrimPrefix(nsval, "nsu="))
		ok := false
		for id, uri := range ns {
			if uri == nsuval {
				nsid, nsu = uint16(id), uri
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("%w: namespace uri %s not found in %#v", errors.ErrNamespaceNotFound, nsval, ns)
		}

	case strings.HasPrefix(nsval, "ns="):
		n, err := strconv.Atoi(nsval[3:])
		if err != nil {
			return nil, fmt.Errorf("%w: %s", errors.ErrInvalidNamespace, s)
		}
		if n < 0 || n > math.MaxUint16 {
			return nil, fmt.Errorf("%w: out of range (0..65535): %s", errors.ErrInvalidNamespace, s)
		}
		nsid = uint16(n)

	default:
		return nil, fmt.Errorf("%w: %s", errors.ErrInvalidNodeID, s)
	}

	// parse identifier
	switch {
	case strings.HasPrefix(idval, "i="):
		id, err := strconv.ParseUint(idval[2:], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid numeric id: %s", errors.ErrInvalidNodeID, s)
		}
		switch {
		case nsid == 0 && id < 256:
			return NewExpandedNodeID(NewTwoByteNodeID(byte(id)), "", 0), nil
		case nsid < 256 && id < math.MaxUint16:
			return NewExpandedNodeID(NewFourByteNodeID(byte(nsid), uint16(id)), nsu, 0), nil
		case id <= math.MaxUint32:
			return NewExpandedNodeID(NewNumericNodeID(nsid, uint32(id)), nsu, 0), nil
		default:
			return nil, fmt.Errorf("%w: numeric id out of range (0..2^32-1): %s", errors.ErrInvalidNodeID, s)
		}

	case strings.HasPrefix(idval, "s="):
		return NewExpandedNodeID(NewStringNodeID(nsid, idval[2:]), nsu, 0), nil

	case strings.HasPrefix(idval, "g="):
		n := NewGUIDNodeID(nsid, idval[2:])
		if n == nil || n.StringID() == "" {
			return nil, fmt.Errorf("%w: invalid guid: %s", errors.ErrInvalidNodeID, s)
		}
		return NewExpandedNodeID(n, nsu, 0), nil

	case strings.HasPrefix(idval, "b="):
		b, err := base64.StdEncoding.DecodeString(idval[2:])
		if err != nil {
			return nil, fmt.Errorf("%w: invalid opaque id: %s", errors.ErrInvalidNodeID, s)
		}
		return NewExpandedNodeID(NewByteStringNodeID(nsid, b), nsu, 0), nil

	case strings.HasPrefix(idval, "ns="):
		return nil, fmt.Errorf("%w: %s", errors.ErrInvalidNodeID, s)

	default:
		return NewExpandedNodeID(NewStringNodeID(nsid, idval), nsu, 0), nil
	}
}
