// SPDX-License-Identifier: MIT

package server

import (
	"reflect"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// writableValue returns the value to write to the Variable n for the value v
// a client writes, and false for one of another type: "A Server shall return a
// Bad_TypeMismatch error if the data type of the written value is not the
// same type or subtype of the Attribute's DataType ... For the Value
// Attribute the DataType is defined through the DataType Attribute" (Part 4
// §5.11.4.2), and no subtype with NoSubDataTypes (Part 3 §8.58).
//
// before is the Value of n, from which the DataType of a Variable that has
// none of its own follows (variableDataType); the Write service passes one
// that calls no value function of the application.
func (s *Server) writableValue(n *Node, v *ua.Variant, before valueOf) (*ua.Variant, bool) {
	def := n.ownDataType()
	if b, ok := n.byteArrayOf(def, v); ok {
		v = b
	}
	if takes, known := s.takesType(def, v); known && !takes || s.refusesSubtype(n, v, before) || s.untrimmed(def, v) {
		return nil, false
	}
	return v, true
}

// untrimmed reports whether v, written to a Variable or passed as an input
// argument of the DataType def, is a TrimmedString with leading or trailing
// whitespace: "the Server shall return a Bad_TypeMismatch error or shall trim
// the TrimmedString internally before processing it" (Part 5 §12.43). The
// server returns Bad_TypeMismatch, so it never keeps a value the client did
// not send. Whitespace is Unicode White_Space ("WSpace=Y"), what
// strings.TrimSpace removes; each element of an array is checked.
func (s *Server) untrimmed(def *ua.NodeID, v *ua.Variant) bool {
	if def == nil || v == nil || !s.isSubtypeOf(def, ua.NewNumericNodeID(0, id.TrimmedString)) {
		return false
	}
	return untrimmedString(reflect.ValueOf(v.Value()))
}

// untrimmedString reports whether x is a string, or a (nested) slice with a
// string, that has leading or trailing whitespace.
func untrimmedString(x reflect.Value) bool {
	if x.Kind() == reflect.String {
		return x.String() != strings.TrimSpace(x.String())
	}
	if x.Kind() != reflect.Slice {
		return false
	}
	for i := range x.Len() {
		if untrimmedString(x.Index(i)) {
			return true
		}
	}
	return false
}

// writeOf is the write n of the value v.
func writeOf(n *ua.WriteValue, v *ua.Variant) *ua.WriteValue {
	if n.Value.Value == v {
		return n
	}
	w, dv := *n, *n.Value
	dv.Value = v
	w.Value = &dv
	return &w
}

// ownDataType returns the DataType Attribute of n, nil for a node without one:
// that of a Variable made with a value function follows from its value
// (variableDataType).
func (n *Node) ownDataType() *ua.NodeID {
	dv := n.getAttr(ua.AttributeIDDataType)
	if dv == nil || dv.Value == nil {
		return nil
	}
	var def *ua.NodeID
	switch t := dv.Value.Value().(type) {
	case *ua.NodeID:
		def = t
	case *ua.ExpandedNodeID:
		if t != nil {
			def = t.NodeID
		}
	}
	switch {
	case def == nil:
		return nil
	case standardID(def) == id.VariableNode, def.Equal(ua.NewTwoByteNodeID(0)):
		return nil
	}
	return def
}

// byteArrayOf returns the array of Byte that v is for a Variable n of the
// DataType Byte that takes an array of one dimension: "A ByteString is
// structurally the same as a one dimensional array of Byte. A Server shall
// accept a ByteString if an array of Byte is expected" (Part 4 §5.11.4.2).
func (n *Node) byteArrayOf(def *ua.NodeID, v *ua.Variant) (*ua.Variant, bool) {
	if v == nil || v.Type() != ua.TypeIDByteString || v.IsArray() {
		return nil, false
	}
	want, ok := argumentBuiltinType(n.server(), def)
	if !ok || want != ua.TypeIDByte || !n.takesRank(1) {
		return nil, false
	}
	b, _ := v.Value().([]byte)
	return ua.MustVariant(ua.ByteArray(b)), true
}

// takesRank reports whether the ValueRank of n allows a value with dims
// dimensions, 0 for a scalar (Part 3 §5.6.2).
func (n *Node) takesRank(dims int) bool {
	dv := n.getAttr(ua.AttributeIDValueRank)
	if dv == nil || dv.Value == nil {
		return false
	}
	rank, ok := dv.Value.Value().(int32)
	return ok && rankTakes(rank, dims)
}

// rankTakes is takesRank of the ValueRank rank.
func rankTakes(rank int32, dims int) bool {
	switch {
	case rank == valueRankAny:
		return true
	case rank == valueRankScalar:
		return dims == 0
	case rank == 0: // OneOrMoreDimensions
		return dims > 0
	case rank < 0: // ScalarOrOneDimension
		return rank == -3 && dims <= 1
	}
	return dims == int(rank)
}

// takesOtherValue reports whether n takes the value v, which has another type
// or shape than its current one.
func (n *Node) takesOtherValue(v *ua.Variant) bool {
	s := n.server()
	if s == nil {
		return false
	}
	takes, known := s.takesType(n.ownDataType(), v)
	return known && takes && n.takesRank(dimensionsOf(v))
}

// dimensionsOf returns the number of dimensions of v, 0 for a scalar.
func dimensionsOf(v *ua.Variant) int {
	if !v.IsArray() {
		return 0
	}
	return max(1, len(v.ArrayDimensions()))
}

// takesType reports whether a Variable of the DataType def takes v, and false
// for known when the address space does not tell. Types are the same when
// they have the same representation: "The Server shall assume that by
// receiving the correct wire representation for a simple DataType the correct
// type was chosen" (Part 4 §5.11.4.2). A null value has no type.
func (s *Server) takesType(def *ua.NodeID, v *ua.Variant) (takes, known bool) {
	switch {
	case def == nil:
		return false, false
	case v == nil, v.Value() == nil, standardID(def) == id.BaseDataType:
		return true, true
	}
	if want, ok := argumentBuiltinType(s, def); ok {
		if v.Type() != want {
			return false, true
		}
		return want != ua.TypeIDExtensionObject || s.takesStructures(def, v), true
	}
	if s.Node(def) == nil {
		return false, false
	}
	// An abstract DataType, or an Enumeration.
	switch v.Type() {
	case ua.TypeIDExtensionObject:
		return s.takesStructures(def, v), true
	case ua.TypeIDVariant:
		takes = everyElement(v, func(x *ua.Variant) bool {
			var ok bool
			ok, known = s.takesType(def, x)
			return ok
		})
		return takes, takes || known
	case ua.TypeIDInt32:
		if s.derivesFrom(def, ua.NewNumericNodeID(0, id.Enumeration)) {
			return true, true
		}
	default:
	}
	return slices.ContainsFunc(getSubRefs(s, def), func(sub *ua.NodeID) bool {
		b, ok := argumentBuiltinType(s, sub)
		return ok && b == v.Type()
	}), true
}

// takesStructures reports whether the structures of v are of the DataType def
// or a subtype.
func (s *Server) takesStructures(def *ua.NodeID, v *ua.Variant) bool {
	if standardID(def) == id.Structure {
		return true
	}
	return everyElement(v, func(eo *ua.ExtensionObject) bool { return s.takesStructure(def, eo) })
}

// everyElement reports whether f holds for v, which is a T, or for every
// element of v, which is an array or matrix of them.
func everyElement[T any](v *ua.Variant, f func(T) bool) bool {
	var every func(reflect.Value) bool
	every = func(x reflect.Value) bool {
		if e, ok := x.Interface().(T); ok {
			return f(e)
		}
		for i := range x.Len() {
			if !every(x.Index(i)) {
				return false
			}
		}
		return true
	}
	return every(reflect.ValueOf(v.Value()))
}

// takesStructure is takesStructures of one of them. A null structure has no
// type, and that of an encoding the address space does not have is not known
// if it has none of def either.
func (s *Server) takesStructure(def *ua.NodeID, eo *ua.ExtensionObject) bool {
	if eo == nil || eo.TypeID == nil || eo.TypeID.NodeID == nil || eo.TypeID.NodeID.Equal(ua.NewTwoByteNodeID(0)) {
		return true
	}
	t := s.structureDataType(eo)
	if s.derivesFrom(t, def) {
		return true
	}
	has := false
	for _, sub := range append(getSubRefs(s, def), def) {
		encs := s.encodingsOf(sub)
		if slices.ContainsFunc(encs, eo.TypeID.NodeID.Equal) {
			return true
		}
		has = has || len(encs) > 0
	}
	return !has && standardID(t) == id.Structure && s.derivesFrom(def, t)
}

// encodingsOf returns the encodings of the DataType dt.
func (s *Server) encodingsOf(dt *ua.NodeID) []*ua.NodeID {
	n := s.Node(dt)
	if n == nil {
		return nil
	}
	var out []*ua.NodeID
	for _, r := range n.refsSnapshot() {
		if r != nil && r.IsForward && standardID(r.ReferenceTypeID) == id.HasEncoding && r.NodeID != nil && r.NodeID.NodeID != nil {
			out = append(out, r.NodeID.NodeID)
		}
	}
	return out
}

// derivesFrom reports whether t is def or a subtype, by the HasSubtype
// References of either node.
func (s *Server) derivesFrom(t, def *ua.NodeID) bool {
	if s.isSubtypeOf(t, def) {
		return true
	}
	for range maxTypeDepth {
		if t = s.superType(t); t == nil || t.Equal(def) {
			break
		}
	}
	return t != nil && t.Equal(def)
}
