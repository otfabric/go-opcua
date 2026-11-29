// SPDX-License-Identifier: MIT

package fxcm

import (
	"reflect"

	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// indexMapper maps, in place, the NodeIds and QualifiedNames of a PubSub
// configuration to the server: "The NamespaceIndex in the PubSubConfiguration
// will need to be updated to reflect the NamespaceIndexes in the addressed
// Server" (§6.16.3.2). Those are the keys of the configuration properties, the
// values in their Variants, and the others in the structures of package ua. A
// DataSetMetaData with Namespaces has NodeIds of its own table (OPC 10000-14
// §6.2.3.2.2, OPC 10000-5 §12.31) and stays as it is.
type indexMapper struct {
	node func(*ua.NodeID) (*ua.NodeID, error)
	name func(*ua.QualifiedName) (*ua.QualifiedName, error)
	// done are the NodeIds that are those of the server already.
	done map[*ua.NodeID]bool
}

// walk maps what rv, part of a decoded structure, holds. An ExpandedNodeId with
// a NamespaceUri or of another server is not an index of this one, and namespace
// 0 is the same everywhere.
func (m *indexMapper) walk(rv reflect.Value) error {
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		switch x := rv.Interface().(type) {
		case *ua.NodeID:
			if x.Namespace() == 0 || m.done[x] {
				return nil
			}
			n, err := m.node(x)
			if err != nil {
				return err
			}
			*x = *n
			return nil
		case *ua.QualifiedName:
			if x.NamespaceIndex == 0 {
				return nil
			}
			q, err := m.name(x)
			if err != nil {
				return err
			}
			*x = *q
			return nil
		case *ua.ExpandedNodeID:
			if x.NamespaceURI != "" || x.ServerIndex != 0 {
				return nil
			}
		case *ua.Variant:
			return m.walk(reflect.ValueOf(x.Value()))
		}
		return m.walk(rv.Elem())
	case reflect.Struct:
		if nsindex.OwnNamespaces(rv.Interface()) {
			return nil
		}
		for i := range rv.NumField() {
			if !rv.Type().Field(i).IsExported() {
				continue
			}
			if err := m.walk(rv.Field(i)); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := range rv.Len() {
			if err := m.walk(rv.Index(i)); err != nil {
				return err
			}
		}
	default:
	}
	return nil
}

// mapName maps a QualifiedName of the scope of a ServerAddress (F.1.2.2) to the
// server.
func (t *target) mapName(q *ua.QualifiedName, scope namespaceScope) (*ua.QualifiedName, error) {
	uri, ok := scope.uri(q.NamespaceIndex)
	if !ok {
		return nil, failure(uafx.FxErrorResolvingNamespacesError, ua.StatusBadNoMatch, "the namespace index %d is not in the Namespaces of the ServerAddress", q.NamespaceIndex)
	}
	return t.qualifiedName(uri, q.Name)
}
