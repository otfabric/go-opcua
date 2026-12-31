// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"reflect"
	"sync"

	"github.com/otfabric/go-opcua/errors"
)

// TypeRegistry provides a registry for Go types.
//
// Each type is registered with a unique identifier
// which cannot be changed for the lifetime of the component.
//
// Types can be registered multiple times under different
// identifiers.
//
// The implementation is safe for concurrent use.
type TypeRegistry struct {
	mu    sync.RWMutex
	types map[string]reflect.Type
	ids   map[reflect.Type]*NodeID // not changed
	// numeric has the types of the numeric NodeIds of types: nearly all, and
	// a lookup does not have to make their string.
	numeric map[numericID]reflect.Type
}

type numericID struct {
	ns  uint16
	nid uint32
}

// NewTypeRegistry returns a new type registry.
func NewTypeRegistry() *TypeRegistry {
	return &TypeRegistry{
		types:   make(map[string]reflect.Type),
		ids:     make(map[reflect.Type]*NodeID),
		numeric: make(map[numericID]reflect.Type),
	}
}

// New returns a new instance of the type with the given id.
//
// If the id is nil or not known the function returns nil.
func (r *TypeRegistry) New(id *NodeID) interface{} {
	if id == nil {
		return nil
	}

	var typ reflect.Type
	var ok bool
	if id.isNumeric() {
		r.mu.RLock()
		typ, ok = r.numeric[numericID{id.ns, id.nid}]
		r.mu.RUnlock()
	} else {
		s := id.String()
		r.mu.RLock()
		typ, ok = r.types[s]
		r.mu.RUnlock()
	}
	if !ok {
		return nil
	}
	return reflect.New(typ.Elem()).Interface()
}

// Lookup returns the id of the type of v or nil if
// the type is not registered.
//
// If the type was registered multiple times the first
// registered id for this type is returned.
func (r *TypeRegistry) Lookup(v interface{}) *NodeID {
	if id := r.lookup(reflect.TypeOf(v)); id != nil {
		// The caller may change what it gets.
		return MustParseNodeID(id.String())
	}
	return nil
}

// lookup returns the id that Lookup returns a copy of.
func (r *TypeRegistry) lookup(typ reflect.Type) *NodeID {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.ids[typ]
}

// registered reports whether typ (the pointer type that was passed to
// Register) is registered under any id.
func (r *TypeRegistry) registered(typ reflect.Type) bool {
	return r.lookup(typ) != nil
}

// Register adds a new type to the registry.
//
// If the id is already registered as a different type the function returns an error.
//
// Register panics if id is nil.
func (r *TypeRegistry) Register(id *NodeID, v interface{}) error {
	if id == nil {
		panic("opcua: missing id in call to TypeRegistry.Register")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	typ := reflect.TypeOf(v)
	ids := id.String()

	if cur := r.types[ids]; cur != nil && cur != typ {
		return fmt.Errorf("%w: %s already registered as %v", errors.ErrTypeAlreadyRegistered, id, cur)
	}
	r.types[ids] = typ
	if id.isNumeric() {
		r.numeric[numericID{id.ns, id.nid}] = typ
	}

	if _, exists := r.ids[typ]; !exists {
		r.ids[typ] = MustParseNodeID(ids)
	}
	return nil
}
