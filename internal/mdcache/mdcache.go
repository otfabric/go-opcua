// SPDX-License-Identifier: MIT

// Package mdcache keeps what a PubSub decoder finds out about the
// DataSetMetaData of the messages it decodes, for the next message.
package mdcache

import (
	"sync"

	"github.com/otfabric/go-opcua/ua"
)

// DefaultLimit bounds the fields, namespaces and DataTypes of the DataSetMetaData
// of a Cache. It is a limit of this library.
const DefaultLimit = 1 << 22

// Cache keeps a T per DataSetMetaData, which it knows by its address. The
// DataSetMetaData have at most limit fields, namespaces and DataTypes together:
// others make room for a new one. It is safe for concurrent use.
type Cache[T any] struct {
	limit int

	mu      sync.Mutex
	entries map[*ua.DataSetMetaDataType]entry[T]
	size    int
}

type entry[T any] struct {
	v    T
	size int
}

// New returns an empty Cache.
func New[T any](limit int) *Cache[T] {
	return &Cache[T]{limit: limit, entries: map[*ua.DataSetMetaDataType]entry[T]{}}
}

// sizeOf is what an entry counts for.
func sizeOf(md *ua.DataSetMetaDataType) int {
	return 1 + len(md.Fields) + len(md.Namespaces) + len(md.StructureDataTypes) + len(md.EnumDataTypes) + len(md.SimpleDataTypes)
}

// Get returns what is kept for md, if it is valid, else what build returns.
// Both functions are called with the Cache locked.
func (c *Cache[T]) Get(md *ua.DataSetMetaDataType, valid func(T) bool, build func() T) T {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[md]; ok && valid(e.v) {
		return e.v
	}
	c.forgetLocked(md)
	e := entry[T]{v: build(), size: sizeOf(md)}
	for k := range c.entries {
		if c.size+e.size <= c.limit {
			break
		}
		// Any of them: an order would drop the one needed next if there
		// are more than fit and they come in turn.
		c.forgetLocked(k)
	}
	c.entries[md] = e
	c.size += e.size
	return e.v
}

// Forget drops what is kept for md.
func (c *Cache[T]) Forget(md *ua.DataSetMetaDataType) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forgetLocked(md)
}

func (c *Cache[T]) forgetLocked(md *ua.DataSetMetaDataType) {
	if e, ok := c.entries[md]; ok {
		c.size -= e.size
		delete(c.entries, md)
	}
}

// Len returns the number of DataSetMetaData, and Size the fields, namespaces and
// DataTypes they have.
func (c *Cache[T]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// Size is described with [Cache.Len].
func (c *Cache[T]) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.size
}
