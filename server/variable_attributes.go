// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
)

// AccessLevel, UserAccessLevel and Historizing are Mandatory Attributes of
// every Variable, and AccessLevelEx "is made mandatory in Profiles starting
// with version 1.04" (OPC 10000-3 §5.6.2, Table 13). A Variable made with
// NewVariableNode, or by code that builds the attribute map itself, need
// not store them; a Read of a Variable of a NodeNameSpace reports them all
// the same (variableAttribute), with the values the server applies to it.

// defaultVariableAccessLevel is the AccessLevel of a Variable that stores
// none: the server lets every client read and write its Value
// (Node.access, which grants what no AccessLevel restricts). The history
// bits are not set: the server does not keep the history of a Variable (a
// HistoryProvider of the application does), and the Status and Timestamp
// bits are not set because the server answers Bad_WriteNotSupported to a
// written StatusCode or timestamp of a Value it stores (Part 4 §5.11.4).
const defaultVariableAccessLevel = byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)

// servedAccessLevelExBits are the bits of AccessLevelExType above the
// AccessLevel (OPC 10000-3 §8.58, Table 42) a stored AccessLevelEx
// Attribute sets in the AccessLevelEx a Read reports:
//
//   - NonatomicRead and NonatomicWrite (bits 8 and 9), "0 means that
//     atomicity is assured". The Value a Variable stores is read and
//     replaced as one: a Write, also of an IndexRange, builds the new value
//     and swaps it in under the lock of the Node, and a Read gets the old or
//     the new value whole. A Value of a ValueFunc or a ValueWriter is the
//     application's, which sets the bits when it cannot ensure that;
//   - WriteFullArrayOnly (bit 10), "0 means Write of IndexRange is
//     supported": the Write service refuses an IndexRange on a Variable that
//     sets it (writeFullArrayOnly);
//   - NoSubDataTypes (bit 11): the Write service refuses a value of a subtype
//     of the DataType (refusesSubtype);
//   - NonVolatile (bit 12): the application or the NodeSet states that "the
//     Value of the Variable is persisted over a restart". The server does
//     not persist the Value of a Variable itself;
//   - Constant (bit 13): each change of the Value changes the
//     ConfigurationVersion of the namespace (configuration_version.go).
//
// The reserved bits 14 to 31 "Shall always be zero".
const servedAccessLevelExBits = uint32(ua.AccessLevelExTypeNonatomicRead | ua.AccessLevelExTypeNonatomicWrite | ua.AccessLevelExTypeWriteFullArrayOnly |
	ua.AccessLevelExTypeNoSubDataTypes | ua.AccessLevelExTypeNonVolatile | ua.AccessLevelExTypeConstant)

// variableAttribute returns the value a Read reports for an AccessLevel,
// UserAccessLevel, Historizing or AccessLevelEx Attribute of the Variable n,
// and false for any other Attribute or Node:
//
//   - AccessLevel: the stored one, else defaultVariableAccessLevel;
//   - UserAccessLevel: the stored one, else the AccessLevel, which alone
//     restricts the session then (Node.access): "If the OPC UA Server does
//     not have the ability to get any user access rights related
//     information from the underlying system then it should use the same
//     bit mask as used in the AccessLevel Attribute" (OPC 10000-3 §5.6.2);
//   - Historizing: the stored one, else false, "the Server is not actively
//     collecting data" (the Historizing default of §5.6.2 is FALSE);
//   - AccessLevelEx: "the 8 bits of the AccessLevel attribute as the first 8
//     bits" (§8.58), with servedAccessLevelExBits of the stored one.
func variableAttribute(n *Node, attr ua.AttributeID) (*ua.DataValue, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.NodeClass() != ua.NodeClassVariable {
		return nil, false
	}
	switch attr {
	case ua.AttributeIDAccessLevel:
		return DataValueFromValue(n.accessLevelLocked()), true
	case ua.AttributeIDUserAccessLevel:
		if dv := n.getAttr(ua.AttributeIDUserAccessLevel); dv != nil {
			return dv, true
		}
		return DataValueFromValue(n.accessLevelLocked()), true
	case ua.AttributeIDHistorizing:
		if dv := n.getAttr(ua.AttributeIDHistorizing); dv != nil {
			return dv, true
		}
		return DataValueFromValue(false), true
	case ua.AttributeIDAccessLevelEx:
		return DataValueFromValue(uint32(n.accessLevelLocked()) | n.accessLevelEx()&servedAccessLevelExBits), true
	default:
		return nil, false
	}
}

// accessLevelLocked returns the AccessLevel of a Variable: the stored Byte,
// 0 for a stored value of another type (Node.access then grants nothing),
// defaultVariableAccessLevel when there is none. Caller holds n.mu.
func (n *Node) accessLevelLocked() byte {
	dv := n.getAttr(ua.AttributeIDAccessLevel)
	if dv == nil {
		return defaultVariableAccessLevel
	}
	if dv.Value == nil {
		return 0
	}
	b, _ := dv.Value.Value().(byte)
	return b
}

// accessLevelEx returns the stored AccessLevelEx Attribute, 0 when there is
// none or it is not a UInt32.
func (n *Node) accessLevelEx() uint32 {
	dv := n.getAttr(ua.AttributeIDAccessLevelEx)
	if dv == nil || dv.Value == nil {
		return 0
	}
	v, _ := dv.Value.Value().(uint32)
	return v
}

// writeFullArrayOnly reports whether the Variable n sets the
// WriteFullArrayOnly bit of its AccessLevelEx: "Indicates if Write of
// IndexRange is supported" (OPC 10000-3 §8.58), and "A Server shall return
// a Bad_WriteNotSupported error if an indexRange is provided and writing of
// indexRange is not possible for the Node" (OPC 10000-4 §5.11.4.2).
func (n *Node) writeFullArrayOnly() bool {
	return n.accessLevelEx()&uint32(ua.AccessLevelExTypeWriteFullArrayOnly) != 0
}

// mergeRange returns the Value of the Variable nodeID, which value returns,
// with v written into the IndexRange rng, or why that cannot be written, for
// the Write service and for the target variables of PubSub.
func mergeRange(ns NameSpace, nodeID *ua.NodeID, attr ua.AttributeID, rng string, v *ua.Variant, value func() *ua.DataValue) (*ua.Variant, ua.StatusCode) {
	// "Bad_IndexRangeInvalid is only used for invalid syntax of the NumericRange.
	// All other invalid requests with a valid syntax shall result in
	// Bad_IndexRangeNoData" (Part 4 §7.27).
	if _, err := ua.ParseNumericRanges(rng); err != nil {
		return nil, ua.StatusBadIndexRangeInvalid
	}
	// WriteFullArrayOnly (Part 3 §8.58): "A Server shall return a
	// Bad_WriteNotSupported error if an indexRange is provided and writing of
	// indexRange is not possible for the Node" (Part 4 §5.11.4.2).
	if n := ns.Node(nodeID); attr != ua.AttributeIDValue || n != nil && n.writeFullArrayOnly() {
		return nil, ua.StatusBadWriteNotSupported
	}
	if v == nil {
		return nil, ua.StatusBadTypeMismatch
	}
	// The range is merged into the current value, so there has to be one. A value
	// of Uncertain quality is a value: only a Bad status means there is nothing to
	// merge into.
	cur := value()
	switch {
	case cur != nil && cur.Status == ua.StatusBadNodeIDUnknown:
		return nil, cur.Status
	case cur == nil || cur.Value == nil || isBad(cur.Status):
		return nil, ua.StatusBadIndexRangeNoData
	}
	return ua.MergeVariantWrite(cur.Value, rng, v)
}

// dataTypeOfValue reports whether the type check of a write of the Value of
// n may need the Value: with NoSubDataTypes, the DataType of a Variable that
// has none of its own follows from it (refusesSubtype).
func (n *Node) dataTypeOfValue() bool {
	return n.accessLevelEx()&uint32(ua.AccessLevelExTypeNoSubDataTypes) != 0
}

// refusesSubtype reports whether the Variable n sets the NoSubDataTypes bit
// of its AccessLevelEx, "a Variable restricts the DataType to only what is
// defined, that is no subtypes are allowed" (OPC 10000-3 §8.58), and v is of
// a subtype of its DataType. A simple type, which is a supertype on the wire,
// is taken as the DataType: "The Server shall assume that by receiving the
// correct wire representation for a simple DataType the correct type was
// chosen" (OPC 10000-4 §5.11.4.2).
func (s *Server) refusesSubtype(n *Node, v *ua.Variant, before func() *ua.DataValue) bool {
	if n.accessLevelEx()&uint32(ua.AccessLevelExTypeNoSubDataTypes) == 0 || v == nil || v.Value() == nil {
		return false
	}
	var def *ua.NodeID
	if dv := n.getAttr(ua.AttributeIDDataType); dv != nil && dv.Value != nil {
		switch t := dv.Value.Value().(type) {
		case *ua.NodeID:
			def = t
		case *ua.ExpandedNodeID:
			def = variableDataTypeOf(n, dv, before)
		}
	}
	if def == nil {
		return false
	}
	refused := func(t *ua.NodeID) bool { return !t.Equal(def) && s.isSubtypeOf(t, def) }
	if v.Type() == ua.TypeIDExtensionObject {
		return !everyElement(v, func(eo *ua.ExtensionObject) bool { return !refused(s.structureDataType(eo)) })
	}
	return refused(variantDataType(v))
}

// structureDataType returns the DataType of the structure in eo: the node
// whose encoding the TypeId is (the inverse HasEncoding reference) or, when
// it is not in the address space, as extensionObjectDataType.
func (s *Server) structureDataType(eo *ua.ExtensionObject) *ua.NodeID {
	if eo != nil && eo.TypeID != nil {
		if enc := s.Node(eo.TypeID.NodeID); enc != nil {
			if enc.NodeClass() == ua.NodeClassDataType {
				return enc.ID() // as the JSON encoding has it (Part 6 §5.4.2.16)
			}
			if t := encodedDataType(enc); t != nil {
				return t
			}
		}
	}
	return extensionObjectDataType(eo)
}
