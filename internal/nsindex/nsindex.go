// SPDX-License-Identifier: MIT

// Package nsindex maps the NamespaceIndexes of values between two namespace
// tables, those of a PubSub DataSetMetaData and of an application ("The
// Subscriber must map namespace indices in received messages", OPC 10000-14
// §6.2.3.2.2).
package nsindex

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// ErrNamespace is the error of a value with a NamespaceIndex that has no
// counterpart.
var ErrNamespace = errors.New("a namespace that is not in the namespace table")

// uaURI is the namespace of index 0.
const uaURI = "http://opcfoundation.org/UA/"

// Table returns the namespace table of a DataTypeSchemaHeader: "NamespaceIndex
// 0 is reserved for the OPC UA namespace and it is not included in this array"
// (OPC 10000-5 §12.31).
func Table(namespaces []string) []string {
	return append([]string{uaURI}, namespaces...)
}

// Map maps the indexes of the table from to those of the table to.
type Map struct {
	from  []string
	table []string
	to    map[string]uint16
	// identity is set if every index of from is the same in to.
	identity bool
}

// New returns the Map of two tables with the OPC UA namespace at index 0.
func New(from, to []string) *Map {
	m := &Map{from: from, table: to, to: map[string]uint16{uaURI: 0}, identity: len(from) <= len(to) && slices.Equal(from, to[:min(len(from), len(to))])}
	for i, u := range to {
		if _, ok := m.to[u]; !ok && u != "" && i <= math.MaxUint16 {
			m.to[u] = uint16(i)
		}
	}
	return m
}

// Identity reports whether every index of the source table is the same in the
// other.
func (m *Map) Identity() bool { return m.identity }

// uri returns the namespace of an index of the source table.
func (m *Map) uri(ns uint16) string {
	if int(ns) < len(m.from) {
		return m.from[ns]
	}
	return ""
}

// index returns the index ns is mapped to.
func (m *Map) index(ns uint16) (uint16, bool) {
	if ns == 0 {
		return 0, true
	}
	u := m.uri(ns)
	to, ok := m.to[u]
	return to, ok && u != ""
}

// withIndex returns n with the index ns.
func withIndex(n *ua.NodeID, ns uint16) *ua.NodeID {
	cp := *n
	if cp.SetNamespace(ns) != nil {
		// A TwoByte or FourByte NodeId that has no place for it.
		return ua.NewNumericNodeID(ns, n.IntID())
	}
	return &cp
}

// NodeID returns the mapped NodeId, nil if its namespace has no counterpart.
func (m *Map) NodeID(n *ua.NodeID) *ua.NodeID {
	if n == nil {
		return nil
	}
	to, ok := m.index(n.Namespace())
	if !ok {
		return nil
	}
	return withIndex(n, to)
}

// TypeID returns the TypeId e of a type here, of the target table, for a value
// that is yet to be mapped: with the URI of its namespace, if it is in the
// table.
func (m *Map) TypeID(e *ua.ExpandedNodeID) *ua.ExpandedNodeID {
	ns := e.NodeID.Namespace()
	if ns == 0 || int(ns) >= len(m.table) {
		return e
	}
	return ua.NewExpandedNodeID(withIndex(e.NodeID, 0), m.table[ns], e.ServerIndex)
}

// text returns the string form of a NodeId or QualifiedName with the URI of
// its namespace, or its index if the source table does not have it.
func (m *Map) text(v any) string {
	var s string
	if b, err := ua.EncodeJSON(v, ua.WithNamespaceArray(m.from)); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// Received maps, in place, the indexes of a received value, with the source
// table that of its Publisher. The value is one that was read with
// [ua.Buffer.KeepForeignTypes]; the bodies of ExtensionObjects are decoded by
// the types registered here. A body of a type that is not registered keeps its
// indexes: what they are in is not known.
//
// A namespace that is not here is treated as by the JSON mapping (OPC 10000-6
// §5.4.2.10, §5.4.2.14): the NodeId is a String NodeId of namespace 0 with the
// text "nsu=<uri>;<identifier>", the QualifiedName is the text in namespace 0;
// an ExpandedNodeId has its NamespaceUri. Library interpretation: so is an
// index that the table of the Publisher does not have, with the text
// "ns=<index>;<identifier>" or "<index>:<name>".
func (m *Map) Received(v *ua.DataValue) error {
	w := walk{Map: m, received: true}
	return w.value(reflect.ValueOf(v), 0)
}

// Sent returns a copy of v for a Subscriber that has the target table. It
// fails with ErrNamespace for an index without counterpart: there is no other
// form of a namespace in the binary encoding of a NodeId or QualifiedName. An
// ExpandedNodeId gets the NamespaceUri. A body of a type that
// is not registered keeps its indexes. A value without indexes is returned as
// it is.
func (m *Map) Sent(v *ua.DataValue) (*ua.DataValue, error) {
	if v == nil || !indexed(v.Value) {
		return v, nil
	}
	b, err := ua.Encode(v)
	if err != nil {
		return nil, err
	}
	cp := new(ua.DataValue)
	if _, err := cp.Decode(b); err != nil {
		return nil, err
	}
	w := walk{Map: m}
	if err := w.value(reflect.ValueOf(cp), 0); err != nil {
		return nil, err
	}
	return cp, nil
}

// indexed reports whether a value of the type of v can have a NamespaceIndex.
func indexed(v *ua.Variant) bool {
	if v == nil {
		return false
	}
	switch v.Type() {
	case ua.TypeIDNodeID, ua.TypeIDExpandedNodeID, ua.TypeIDQualifiedName, ua.TypeIDExtensionObject,
		ua.TypeIDDataValue, ua.TypeIDVariant:
		return true
	default:
		return false
	}
}

// walk maps the indexes of a value.
type walk struct {
	*Map
	received bool
}

var timeType = reflect.TypeFor[time.Time]()

// value maps the indexes below rv; bodies is the number of ExtensionObjects
// around it.
func (w *walk) value(rv reflect.Value, bodies int) error {
	switch rv.Kind() {
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		switch x := rv.Interface().(type) {
		case *ua.NodeID:
			return w.nodeID(x)
		case *ua.ExpandedNodeID:
			return w.expanded(x)
		case *ua.QualifiedName:
			return w.name(x)
		case *ua.Variant:
			if !indexed(x) {
				return nil
			}
			return w.value(reflect.ValueOf(x.Value()), bodies)
		case *ua.ExtensionObject:
			return w.object(x, bodies)
		}
		return w.value(rv.Elem(), bodies)
	case reflect.Struct:
		if rv.Type() == timeType || ownNamespaces(rv) {
			return nil
		}
		for i := range rv.NumField() {
			if !rv.Type().Field(i).IsExported() {
				continue
			}
			if err := w.value(rv.Field(i), bodies); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if !walked(rv.Type().Elem().Kind()) {
			return nil
		}
		for i := range rv.Len() {
			if err := w.value(rv.Index(i), bodies); err != nil {
				return err
			}
		}
	default:
	}
	return nil
}

// walked reports whether a value of kind k can have others below it.
func walked(k reflect.Kind) bool {
	return k == reflect.Pointer || k == reflect.Struct || k == reflect.Slice
}

// ownNamespaces reports whether rv is a structure with a namespace table of
// its own: "The index used in NodeId and QualifiedNames identify an element in
// this list" (OPC 10000-5 §12.31).
func ownNamespaces(rv reflect.Value) bool {
	switch x := rv.Interface().(type) {
	case ua.DataSetMetaDataType:
		return len(x.Namespaces) > 0
	case ua.DataTypeSchemaHeader:
		return len(x.Namespaces) > 0
	case ua.UABinaryFileDataType:
		return len(x.Namespaces) > 0
	}
	return false
}

func (w *walk) nodeID(n *ua.NodeID) error {
	if x := w.NodeID(n); x != nil {
		*n = *x
		return nil
	}
	if !w.received {
		return fmt.Errorf("%w: NodeId %v", ErrNamespace, n)
	}
	*n = *ua.NewStringNodeID(0, w.text(n))
	return nil
}

func (w *walk) expanded(e *ua.ExpandedNodeID) error {
	if e.NodeID == nil || e.NamespaceURI != "" {
		return nil
	}
	ns := e.NodeID.Namespace()
	uri := w.uri(ns)
	if _, ok := w.index(ns); ok || uri == "" {
		return w.nodeID(e.NodeID)
	}
	*e = *ua.NewExpandedNodeID(withIndex(e.NodeID, 0), uri, e.ServerIndex)
	return nil
}

func (w *walk) name(q *ua.QualifiedName) error {
	switch to, ok := w.index(q.NamespaceIndex); {
	case ok:
		q.NamespaceIndex = to
	case !w.received:
		return fmt.Errorf("%w: QualifiedName %v", ErrNamespace, q)
	default:
		*q = ua.QualifiedName{Name: w.text(q)}
	}
	return nil
}

// object maps an ExtensionObject: its TypeId ("This affects encoding NodeIds
// in ExtensionObjects", OPC 10000-14 §6.2.3.2.2) and its body.
func (w *walk) object(eo *ua.ExtensionObject, bodies int) error {
	if bodies >= ua.MaxBinaryNestingDepth {
		return fmt.Errorf("ExtensionObjects nested in %d others: %w", bodies, ua.StatusBadEncodingLimitsExceeded)
	}
	if err := w.typeID(eo); err != nil {
		return err
	}
	if w.received {
		if err := eo.DecodeForeign(); err != nil {
			return err
		}
	}
	if eo.Value == nil {
		return nil
	}
	return w.value(reflect.ValueOf(eo.Value), bodies+1)
}

// typeID maps the TypeId of eo, a NodeId on the wire (OPC 10000-6 §5.2.2.15).
// A received one with the URI of a namespace that is here gets its index.
func (w *walk) typeID(eo *ua.ExtensionObject) error {
	e := eo.TypeID
	if e == nil || e.NodeID == nil {
		return nil
	}
	if e.NamespaceURI != "" {
		to, ok := w.to[e.NamespaceURI]
		if !ok || !w.received {
			return nil
		}
		n, err := ua.ParseNodeID(withIndex(e.NodeID, to).String())
		if err == nil {
			eo.TypeID = &ua.ExpandedNodeID{NodeID: n, ServerIndex: e.ServerIndex}
		}
		return nil
	}
	if !w.received {
		return w.nodeID(e.NodeID)
	}
	return w.expanded(e)
}
